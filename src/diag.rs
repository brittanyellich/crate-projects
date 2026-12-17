//! Sanitized, allowlisted failure diagnostics for Projects requests.
//!
//! A failing stage records one [`Diag`]: a fixed stage name, the upstream
//! HTTP status, an allowlisted XRPC error name, a fixed error class and a
//! random reference. It is printed to stderr and, inside [`scope`], kept for
//! the `x-crate-diag` response header that the Worker logs and strips. Raw
//! error text, tokens, keys and DIDs never reach either.

use std::{
    future::Future,
    sync::{Arc, Mutex},
};

pub const HEADER: &str = "x-crate-diag";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    PdsRefresh,
    GetDelegationToken,
    AuthorizeSpaceSync,
    GetSpace,
    PdsCall,
    DidResolve,
    PolicyRead,
    PolicyDecode,
    BrowserSessionDecode,
    ReplayVerify,
    Catalog,
    IndexRead,
    LocalStore,
    Storage,
    Callback,
    /// Connector issuance and renewal phases: fixed names, so the Worker's
    /// sanitized line tells them apart without any free text.
    ConnectorSeed,
    ConnectorSeal,
    ConnectorSlot,
    ConnectorSubject,
    ConnectorStore,
    ConnectorRestore,
    ConnectorOutage,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::PdsRefresh => "pds_refresh",
            Stage::GetDelegationToken => "get_delegation_token",
            Stage::AuthorizeSpaceSync => "authorize_space_sync",
            Stage::GetSpace => "get_space",
            Stage::PdsCall => "pds_call",
            Stage::DidResolve => "did_resolve",
            Stage::PolicyRead => "policy_read",
            Stage::PolicyDecode => "policy_decode",
            Stage::BrowserSessionDecode => "browser_session_decode",
            Stage::ReplayVerify => "replay_verify",
            Stage::Catalog => "catalog",
            Stage::IndexRead => "index_read",
            Stage::LocalStore => "local_store",
            Stage::Storage => "storage",
            Stage::Callback => "callback",
            Stage::ConnectorSeed => "connector_seed",
            Stage::ConnectorSeal => "connector_seal",
            Stage::ConnectorSlot => "connector_slot",
            Stage::ConnectorSubject => "connector_subject",
            Stage::ConnectorStore => "connector_store",
            Stage::ConnectorRestore => "connector_restore",
            Stage::ConnectorOutage => "connector_outage",
        }
    }

    /// The stage of an XRPC call by its method.
    pub fn for_nsid(nsid: &str) -> Self {
        match nsid {
            "com.atproto.space.getDelegationToken" => Stage::GetDelegationToken,
            "com.atproto.space.getSpace" => Stage::GetSpace,
            "com.atproto.space.authorizeSpaceSync" => Stage::AuthorizeSpaceSync,
            _ => Stage::PdsCall,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    XrpcAuth,
    XrpcInvalid,
    XrpcOther,
    Network,
    Decode,
    Timeout,
    Internal,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::XrpcAuth => "xrpc_auth",
            Class::XrpcInvalid => "xrpc_invalid",
            Class::XrpcOther => "xrpc_other",
            Class::Network => "network",
            Class::Decode => "decode",
            Class::Timeout => "timeout",
            Class::Internal => "internal",
        }
    }

    /// The class of an upstream HTTP failure status.
    pub fn for_status(status: u16) -> Self {
        match status {
            401 | 403 => Class::XrpcAuth,
            400 | 404 | 413 | 422 => Class::XrpcInvalid,
            _ => Class::XrpcOther,
        }
    }
}

/// Known atproto/XRPC error names. Anything else is reported as `other`.
pub const XRPC_ERRORS: &[&str] = &[
    "AuthMissing",
    "AuthRequired",
    "InvalidToken",
    "ExpiredToken",
    "InvalidRequest",
    "InvalidGrant",
    "InvalidClient",
    "InvalidDpopProof",
    "UseDpopNonce",
    "MethodNotImplemented",
    "InternalServerError",
    "UpstreamFailure",
    "UpstreamTimeout",
    "NotEnoughResources",
    "RateLimitExceeded",
    "AccountTakedown",
    "AccountDeactivated",
    "AccountNotFound",
    "RepoNotFound",
    "RecordNotFound",
    "InvalidSwap",
    "ScopeMissingError",
    "InsufficientScope",
    "SpaceNotFound",
    "SpaceAlreadyExists",
    "RecordAlreadyExists",
    "Forbidden",
    "NotFound",
    // OAuth authorization-response error codes (RFC 6749, OIDC).
    "invalid_scope",
    "invalid_request",
    "unauthorized_client",
    "unsupported_response_type",
    "server_error",
    "temporarily_unavailable",
    "login_required",
    "consent_required",
    "interaction_required",
    "account_selection_required",
];

pub fn xrpc_error_name(name: Option<&str>) -> &'static str {
    name.and_then(|name| XRPC_ERRORS.iter().find(|known| **known == name))
        .copied()
        .unwrap_or("other")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diag {
    pub stage: Stage,
    pub status: u16,
    pub error: &'static str,
    pub class: Class,
    pub reference: String,
}

impl Diag {
    pub fn header_value(&self) -> String {
        format!(
            "stage={};status={};error={};class={};ref={}",
            self.stage.as_str(),
            self.status,
            self.error,
            self.class.as_str(),
            self.reference
        )
    }
}

/// Whether a header value is exactly what [`Diag::header_value`] produces.
/// The Worker applies the same check.
const STAGES: [Stage; 22] = [
    Stage::PdsRefresh,
    Stage::GetDelegationToken,
    Stage::AuthorizeSpaceSync,
    Stage::GetSpace,
    Stage::PdsCall,
    Stage::DidResolve,
    Stage::PolicyRead,
    Stage::PolicyDecode,
    Stage::BrowserSessionDecode,
    Stage::ReplayVerify,
    Stage::Catalog,
    Stage::IndexRead,
    Stage::LocalStore,
    Stage::Storage,
    Stage::Callback,
    Stage::ConnectorSeed,
    Stage::ConnectorSeal,
    Stage::ConnectorSlot,
    Stage::ConnectorSubject,
    Stage::ConnectorStore,
    Stage::ConnectorRestore,
    Stage::ConnectorOutage,
];

const CLASSES: [Class; 7] = [
    Class::XrpcAuth,
    Class::XrpcInvalid,
    Class::XrpcOther,
    Class::Network,
    Class::Decode,
    Class::Timeout,
    Class::Internal,
];

pub fn valid_header(value: &str) -> bool {
    let mut parts = value.split(';');
    let mut field = |name: &str| {
        parts
            .next()
            .and_then(|part| part.strip_prefix(name))
            .and_then(|part| part.strip_prefix('='))
    };
    let stages = STAGES;
    let classes = CLASSES;
    let ok = field("stage").is_some_and(|s| stages.iter().any(|x| x.as_str() == s))
        && field("status").is_some_and(|s| {
            !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit())
        })
        && field("error").is_some_and(|e| e == "other" || XRPC_ERRORS.contains(&e))
        && field("class").is_some_and(|c| classes.iter().any(|x| x.as_str() == c))
        && field("ref").is_some_and(|r| {
            r.len() == 8
                && r.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    ok && parts.next().is_none()
}

fn reference() -> String {
    format!("{:08x}", rand::random::<u32>())
}

tokio::task_local! {
    static SLOT: Arc<Mutex<Option<Diag>>>;
}

/// Runs a request, returning the most specific failure recorded during it.
pub async fn scope<F: Future>(future: F) -> (F::Output, Option<Diag>) {
    let slot = Arc::new(Mutex::new(None));
    let output = SLOT.scope(slot.clone(), future).await;
    let diag = slot.lock().unwrap().take();
    (output, diag)
}

/// Records a failed stage: one sanitized stderr line, and the request's
/// header value. The first specific stage wins; a generic `storage` record
/// is replaced by any later specific one.
pub fn record(
    stage: Stage,
    status: Option<u16>,
    xrpc_error: Option<&str>,
    class: Class,
    kind: &str,
) -> Diag {
    let diag = Diag {
        stage,
        status: status.filter(|s| *s <= 999).unwrap_or(0),
        error: xrpc_error_name(xrpc_error),
        class,
        reference: reference(),
    };
    let line = log_line(&diag, kind);
    eprintln!("{line}");
    let mut captured = CAPTURED.lock().unwrap();
    if captured.len() >= 64 {
        captured.remove(0);
    }
    captured.push(line);
    drop(captured);
    let _ = SLOT.try_with(|slot| {
        let mut slot = slot.lock().unwrap();
        if slot
            .as_ref()
            .is_none_or(|kept| kept.stage == Stage::Storage)
        {
            *slot = Some(diag.clone());
        }
    });
    diag
}

/// The stderr line for a failure. `kind` is a type or short label; it is
/// redacted so it cannot carry a token, key or DID.
pub fn log_line(diag: &Diag, kind: &str) -> String {
    format!(
        "projects diag {} kind={}",
        diag.header_value().replace(';', " "),
        redact(kind)
    )
}

/// Removes token-, key- and DID-like substrings and bounds the length.
pub fn redact(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_inclusive(|c: char| c.is_whitespace() || c == ',' || c == '"') {
        let trimmed = word.trim_end_matches(|c: char| c.is_whitespace() || c == ',' || c == '"');
        let tail = &word[trimmed.len()..];
        let lower = trimmed.to_ascii_lowercase();
        let secret_like = lower.contains("did:")
            || lower.starts_with("ey") && trimmed.len() > 16
            || trimmed.matches('.').count() >= 2 && trimmed.len() > 20
            || trimmed.len() >= 20
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_+/=:".contains(&b));
        out.push_str(if secret_like { "<redacted>" } else { trimmed });
        out.push_str(tail);
        if out.len() > 120 {
            out.truncate(120);
            break;
        }
    }
    out.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The most recent sanitized lines, for tests.
pub static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_dids_and_keys() {
        let text = "Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl \
            did:plc:abcdefghijklmnopqrstuvwx zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme \
            DPoP-key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8 io::Error";
        let redacted = redact(text);
        for secret in ["eyJ", "did:plc", "zQ3sh", "AAECAw"] {
            assert!(!redacted.contains(secret), "{redacted}");
        }
        assert!(redacted.contains("io::Error"));
        assert!(redact("a\nb").find('\n').is_none());
        let line = log_line(
            &Diag {
                stage: Stage::GetSpace,
                status: 500,
                error: xrpc_error_name(Some("did:plc:abcdefghijklmnopqrstuvwx")),
                class: Class::XrpcOther,
                reference: "0a1b2c3d".into(),
            },
            "did:plc:abcdefghijklmnopqrstuvwx",
        );
        assert_eq!(
            line,
            "projects diag stage=get_space status=500 error=other class=xrpc_other ref=0a1b2c3d kind=<redacted>"
        );
    }

    #[test]
    fn header_allowlist() {
        assert!(valid_header(
            "stage=authorize_space_sync;status=502;error=UpstreamFailure;class=xrpc_other;ref=deadbeef"
        ));
        for bad in [
            "stage=get_space;status=500;error=Custom;class=xrpc_other;ref=deadbeef",
            "stage=get_space;status=500;error=other;class=xrpc_other;ref=deadbeef;x=1",
            "stage=did:plc:x;status=500;error=other;class=xrpc_other;ref=deadbeef",
            "stage=get_space;status=5000;error=other;class=xrpc_other;ref=deadbeef",
            "stage=get_space;status=500;error=other;class=xrpc_other;ref=DEADBEEF",
        ] {
            assert!(!valid_header(bad), "{bad}");
        }
    }

    #[test]
    fn worker_allowlists_match() {
        let worker = include_str!("../deploy/projects/projects-worker.js");
        let list = |name: &str| -> Vec<String> {
            let start = worker.find(&format!("const {name} = \"")).unwrap() + name.len() + 10;
            let end = start + worker[start..].find('"').unwrap();
            worker[start..end].split('|').map(str::to_owned).collect()
        };
        let mut stages: Vec<_> = list("diagStages");
        let mut expected: Vec<_> = STAGES.iter().map(|s| s.as_str().to_owned()).collect();
        stages.sort();
        expected.sort();
        assert_eq!(stages, expected);
        let mut errors = list("diagErrors");
        let mut expected: Vec<_> = XRPC_ERRORS.iter().map(|s| s.to_string()).collect();
        expected.push("other".into());
        errors.sort();
        expected.sort();
        assert_eq!(errors, expected);
        let mut classes = list("diagClasses");
        let mut expected: Vec<_> = CLASSES.iter().map(|c| c.as_str().to_owned()).collect();
        classes.sort();
        expected.sort();
        assert_eq!(classes, expected);
    }

    #[test]
    fn connector_phases_carry_only_fixed_fields() {
        let diag = Diag {
            stage: Stage::ConnectorSeed,
            status: 0,
            error: xrpc_error_name(Some("synthetic-refresh-secret-0123456789abcdef")),
            class: Class::Internal,
            reference: "0a1b2c3d".into(),
        };
        assert!(valid_header(&diag.header_value()));
        assert_eq!(
            log_line(&diag, "restore did:plc:abcdefghijklmnopqrstuvwx"),
            "projects diag stage=connector_seed status=0 error=other class=internal ref=0a1b2c3d kind=restore <redacted>"
        );
    }

    #[tokio::test]
    async fn scope_keeps_the_specific_stage() {
        let (_, diag) = scope(async {
            record(
                Stage::GetDelegationToken,
                Some(400),
                Some("InvalidToken"),
                Class::XrpcInvalid,
                "x",
            );
            record(Stage::Storage, None, None, Class::Internal, "y");
        })
        .await;
        let diag = diag.unwrap();
        assert_eq!(diag.stage, Stage::GetDelegationToken);
        assert!(valid_header(&diag.header_value()));
    }
}
