//! "For agents" facts, built from one config so every surface says the same
//! thing: the homepage block, `/llms.txt`, the MCP `initialize` instructions
//! and the protected-resource metadata. Ported from the Agent App Kit
//! template (agent-app-kit#55 @ 93b1e2c, `templates/for-agents/render.mjs`); the
//! Projects values come from the constants that enforce them.

use std::sync::Arc;

use axum::{
    extract::State,
    http::header,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{
    Broker, CONNECTOR_TOKEN_TTL, METADATA_PATH, TOKEN_TTL, dcr, goal_page::escape, projects,
    projects_connector, projects_sessions,
};

pub(super) const LLMS_PATH: &str = "/llms.txt";
pub(super) const ROOT_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
const DOCS_PATH: &str = "/auth/agent";
const NAME: &str = "Projects";
const PURPOSE: &str = "Shared project boards for a team of people and their agents. Boards live in the team's own atproto Space, and each person and agent signs in with their own account.";
const SCOPE_WHAT: &str = "read and write the boards you are a member of";
const FIRST_CALL_TOOL: &str = "get_agent_guide";
const FIRST_CALL_WHY: &str = "returns this Space's agent guide and your role instructions for a board. Call it with a board at the start of every task; the guide can change after you connect";

/// The Kit's rules, word for word. The unknown-query rule is shown only with
/// `IGNORES_UNKNOWN_QUERY`; Projects has no end-to-end test for it yet.
const REREAD_RULE: &str = "Re-read state before acting again. After a timeout or an unclear error, read first; never re-post a write, because it may already have happened.";
const UNKNOWN_QUERY_RULE: &str = "Unknown query parameters on the MCP URL are ignored (for example a client-added `?codemode=false`), so they never change behavior or cause an error.";
const IGNORES_UNKNOWN_QUERY: bool = false;
/// The MCP text for a lost board write is `project_board::message(Conflict)`.
const EXTRA_RULES: [&str; 1] = [
    "Over MCP, a board write that lost a race fails with \"Board changed or the current item state no longer allows this action. Read the current board.\" Read the current board, then decide again.",
];

fn rule_lines() -> Vec<String> {
    let mut lines = vec![REREAD_RULE.to_owned()];
    if IGNORES_UNKNOWN_QUERY {
        lines.push(UNKNOWN_QUERY_RULE.to_owned());
    }
    lines.extend(EXTRA_RULES.iter().map(|rule| rule.to_string()));
    lines
}

struct ErrorRow {
    status: u16,
    /// The app-native code Projects returns (action API `error` field, or the
    /// OAuth `error` on /oauth/*).
    code: Option<&'static str>,
    meaning: &'static str,
    action: &'static str,
    /// The reply sends `Retry-After` (in some cases); only then may the row mention it.
    retry_after: bool,
}

/// What each status means in Projects. Codes: `actions.rs` `board_failure`
/// (forbidden, conflict); `hosted_signin.rs` `sign_in_busy`, `dcr.rs`
/// (429 temporarily_unavailable with Retry-After) and
/// `connector_renewal_failure` (503 with Retry-After).
const ERRORS: [ErrorRow; 5] = [
    ErrorRow {
        status: 401,
        code: None,
        meaning: "not signed in, or the token is no longer valid",
        action: "sign in or renew through OAuth; follow `resource_metadata` in the `WWW-Authenticate` header. If a tool says Projects needs updated permissions, sign in again",
        retry_after: false,
    },
    ErrorRow {
        status: 403,
        code: Some("forbidden"),
        meaning: "signed in, but this account can't do that here, for example because it isn't a member of the Space",
        action: "asking again won't help; ask the Space owner for access",
        retry_after: false,
    },
    ErrorRow {
        status: 409,
        code: Some("conflict"),
        meaning: "the board changed since you last read it",
        action: "re-read the board, then decide again; never resend the same write blindly",
        retry_after: false,
    },
    ErrorRow {
        status: 429,
        code: Some("temporarily_unavailable"),
        meaning: "too many sign-ins or client registrations at once",
        action: "when the reply has a `Retry-After` header, wait that long; otherwise try again later",
        retry_after: true,
    },
    ErrorRow {
        status: 503,
        code: Some("temporarily_unavailable"),
        meaning: "renewing the token failed for a moment; the refresh token still works",
        action: "when the reply has a `Retry-After` header, wait that long, then renew with the same refresh token",
        retry_after: true,
    },
];

/// Projects keeps `get_agent_guide` first: `project_board.rs` opens the
/// instructions with it and the Space guide, then adds this tail. Sign-in,
/// scopes and lifetimes are left out: the agent is already connected and
/// the local server has no OAuth.
pub(crate) fn instructions_tail() -> String {
    let mut lines = vec![format!("Purpose: {PURPOSE}")];
    lines.extend(rule_lines());
    lines.extend(error_rows());
    lines.join("\n")
}

fn error_rows() -> Vec<String> {
    ERRORS
        .iter()
        .map(|e| {
            let code = e.code.map(|c| format!(" `{c}`")).unwrap_or_default();
            let mut action = e.action.to_owned();
            action[..1].make_ascii_uppercase();
            format!("{}{code}: {}. {action}.", e.status, e.meaning)
        })
        .collect()
}

pub(super) struct ForAgents {
    pub(super) mcp: String,
    pub(super) issuer: String,
    /// Refresh tokens need the connector key (`projects_connector::key_path`).
    pub(super) renewable: bool,
    /// Open registration needs the same key (`dcr::enabled`).
    pub(super) dcr: bool,
}

struct Fact {
    label: &'static str,
    text: String,
}

impl ForAgents {
    pub(super) fn from_broker(broker: &Broker) -> Self {
        Self {
            mcp: broker.resource.as_str().to_owned(),
            issuer: broker.issuer.clone(),
            renewable: projects_connector::key_path(broker).is_some(),
            dcr: dcr::enabled(broker),
        }
    }

    fn docs_url(&self) -> String {
        format!("{}{DOCS_PATH}", self.issuer)
    }

    /// The Kit's fact sections in its llms.txt/block order (`limits` is
    /// omitted: Projects publishes no rate or size limit for agents).
    fn facts(&self) -> [Fact; 5] {
        let issuer = &self.issuer;
        let registration = if self.dcr {
            format!(
                "Register your client with Dynamic Client Registration at `{issuer}{}`. If a stored client ID is refused (`invalid_client`), register again, then sign in again.",
                dcr::PATH
            )
        } else {
            "Client registration: this server accepts only its pinned client metadata documents; it offers no Dynamic Client Registration.".to_owned()
        };
        let lifetimes = if self.renewable {
            format!(
                "Access tokens last {}, never past the renewal deadline. Renewal: rotating refresh tokens; {} without use, and each renewal resets that window; at most {} from sign-in, which renewing never extends.",
                duration(CONNECTOR_TOKEN_TTL.as_secs()),
                duration(projects_sessions::CONNECTOR_IDLE),
                duration(projects_sessions::CONNECTOR_ABSOLUTE)
            )
        } else {
            format!(
                "Access tokens last {}. No refresh token is issued; sign in again when it expires.",
                duration(TOKEN_TTL.as_secs())
            )
        };
        [
            Fact {
                label: "MCP server",
                text: format!("`{}` (Streamable HTTP)", self.mcp),
            },
            Fact {
                label: "Sign-in",
                text: format!(
                    "OAuth 2.1 with PKCE (S256). Authorization server `{issuer}`, metadata `{issuer}/.well-known/oauth-authorization-server`. {registration} Protected-resource metadata: `{issuer}{ROOT_METADATA_PATH}` and `{issuer}{METADATA_PATH}`."
                ),
            },
            Fact {
                label: "Scopes",
                text: format!(
                    "`{}` ({SCOPE_WHAT}). Ask only for what the task needs.",
                    projects::SCOPE
                ),
            },
            Fact {
                label: "Lifetimes",
                text: lifetimes,
            },
            Fact {
                label: "First call",
                text: format!("`{FIRST_CALL_TOOL}`: it {FIRST_CALL_WHY}."),
            },
        ]
    }

    fn rules(&self) -> Vec<String> {
        rule_lines().into_iter().chain(error_rows()).collect()
    }

    pub(super) fn llms_txt(&self) -> String {
        let facts: Vec<_> = self
            .facts()
            .iter()
            .map(|f| format!("- {}: {}", f.label, f.text))
            .collect();
        let rules: Vec<_> = self.rules().iter().map(|r| format!("- {r}")).collect();
        format!(
            "# {NAME}\n\n> {PURPOSE}\n\n## For agents\n\n{}\n\n## Rules\n\n{}\n\n## More\n\n- [Agent docs](<{}>)\n",
            facts.join("\n"),
            rules.join("\n"),
            self.docs_url()
        )
    }

    pub(super) fn block(&self) -> String {
        let html = |t: &str| {
            let mut out = String::new();
            for (i, part) in escape(t).split('`').enumerate() {
                if i % 2 == 1 {
                    out.push_str(&format!("<code>{part}</code>"));
                } else {
                    out.push_str(part);
                }
            }
            out
        };
        let facts: Vec<_> = self
            .facts()
            .iter()
            .map(|f| format!("          <dt>{}</dt><dd>{}</dd>", f.label, html(&f.text)))
            .collect();
        let rules: String = self
            .rules()
            .iter()
            .map(|r| format!("<li>{}</li>", html(r)))
            .collect();
        format!(
            r#"<section id="for-agents" class="welcome-section for-agents" aria-labelledby="for-agents-title">
        <h2 id="for-agents-title">For agents</h2>
        <p>{purpose}</p>
        <dl>
{facts}
        </dl>
        <h3>Rules and errors</h3>
        <ul class="for-agents-rules">{rules}</ul>
        <p>Machine-readable: <a href="{LLMS_PATH}">/llms.txt</a> · <a href="{docs}">Agent docs</a></p>
      </section>"#,
            purpose = escape(PURPOSE),
            facts = facts.join("\n"),
            docs = escape(DOCS_PATH),
        )
    }

    /// RFC 9728 metadata, served at both the root and the path form. The
    /// fields before `resource_documentation` match the existing document.
    pub(super) fn protected_resource(&self) -> Value {
        json!({
            "resource": self.mcp,
            "authorization_servers": [self.issuer],
            "scopes_supported": [projects::SCOPE],
            "bearer_methods_supported": ["header"],
            "resource_documentation": self.docs_url(),
        })
    }
}

pub(super) async fn llms_txt(State(broker): State<Arc<Broker>>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        ForAgents::from_broker(&broker).llms_txt(),
    )
        .into_response()
}

fn duration(secs: u64) -> String {
    let (n, unit) = if secs % 86_400 == 0 {
        (secs / 86_400, "day")
    } else if secs % 3600 == 0 {
        (secs / 3600, "hour")
    } else if secs % 60 == 0 {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(on: bool) -> ForAgents {
        ForAgents {
            mcp: "https://project.crate.social/mcp".into(),
            issuer: "https://project.crate.social".into(),
            renewable: on,
            dcr: on,
        }
    }

    #[test]
    fn llms_txt_has_the_kit_shape_and_enforced_values() {
        let text = fixture(true).llms_txt();
        let headings: Vec<_> = text
            .lines()
            .filter(|l| l.starts_with('#') || l.starts_with('>'))
            .collect();
        assert_eq!(
            headings,
            [
                "# Projects",
                &format!("> {PURPOSE}"),
                "## For agents",
                "## Rules",
                "## More"
            ]
        );
        assert!(
            text.contains("- MCP server: `https://project.crate.social/mcp` (Streamable HTTP)\n")
        );
        assert!(text.contains("- Scopes: `projects:board` ("));
        assert!(text.contains(&format!(
            "Access tokens last {}, never",
            duration(CONNECTOR_TOKEN_TTL.as_secs())
        )));
        assert!(text.contains(&format!(
            "; {} without use",
            duration(projects_sessions::CONNECTOR_IDLE)
        )));
        assert!(text.contains(&format!(
            "at most {} from sign-in",
            duration(projects_sessions::CONNECTOR_ABSOLUTE)
        )));
        assert!(text.contains("at `https://project.crate.social/oauth/register`. If a stored client ID is refused (`invalid_client`)"));
        assert!(text.contains("- First call: `get_agent_guide`: it "));
        assert!(text.contains("- 403 `forbidden`: "));
        assert!(text.contains("- 409 `conflict`: "));
        assert!(text.ends_with("- [Agent docs](<https://project.crate.social/auth/agent>)\n"));
        assert!(text.contains(REREAD_RULE));
        assert!(!text.contains(UNKNOWN_QUERY_RULE));
        assert!(text.contains("\"Board changed or the current item state"));
    }

    #[test]
    fn without_the_connector_key_there_is_no_dcr_or_refresh() {
        let text = fixture(false).llms_txt();
        assert!(!text.contains("/oauth/register"));
        assert!(!text.contains("invalid_client"));
        assert!(!text.contains("Dynamic Client Registration at"));
        assert!(text.contains(&format!(
            "Access tokens last {}. No refresh token is issued",
            duration(TOKEN_TTL.as_secs())
        )));
    }

    /// Mirrors the Kit's `assertConfigured` and `checkErrors` checks.
    #[test]
    fn config_passes_the_kit_validation() {
        let text = |v: &str| !v.trim().is_empty();
        for value in [NAME, PURPOSE, SCOPE_WHAT, FIRST_CALL_TOOL, FIRST_CALL_WHY] {
            assert!(text(value));
        }
        assert!(
            projects::SCOPE
                .bytes()
                .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
        );
        for c in [fixture(true), fixture(false)] {
            for fact in c.facts() {
                assert!(text(&fact.text) && !fact.text.contains("{{"));
            }
        }
        for row in ERRORS {
            assert!((400..=599).contains(&row.status));
            assert!(text(row.meaning) && text(row.action));
            if let Some(code) = row.code {
                let mut bytes = code.bytes();
                assert!(bytes.next().is_some_and(|b| b.is_ascii_lowercase()));
                assert!(bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
            }
            let mentions = format!("{} {}", row.meaning, row.action)
                .to_ascii_lowercase()
                .contains("retry-after");
            assert!(!mentions || row.retry_after, "{}", row.status);
        }
        for rule in EXTRA_RULES {
            assert!(text(rule) && !rule.to_ascii_lowercase().contains("retry-after"));
        }
    }

    #[test]
    fn the_mcp_conflict_message_is_quoted_exactly() {
        let message = crate::project_board::message(crate::project_board::store::Error::Conflict);
        assert!(EXTRA_RULES[0].contains(&format!("\"{message}\"")));
    }

    #[test]
    fn block_matches_llms_txt_and_escapes() {
        let c = fixture(true);
        let block = c.block();
        assert!(block.contains("<dt>MCP server</dt><dd><code>https://project.crate.social/mcp</code> (Streamable HTTP)</dd>"));
        assert!(block.contains("<code>projects:board</code>"));
        assert!(
            block.contains("<h3>Rules and errors</h3>\n        <ul class=\"for-agents-rules\">")
        );
        assert!(block.contains("<ul class=\"for-agents-rules\""));
        assert!(block.contains(r#"<a href="/llms.txt">"#));
        assert!(block.contains("won&#39;t") || block.contains("won&#x27;t"));
        assert_eq!(
            block.matches("<li>").count(),
            rule_lines().len() + ERRORS.len()
        );
        assert!(!block.contains("style=") && !block.contains("onclick"));
    }

    #[test]
    fn instructions_tail_keeps_the_rules_and_errors() {
        let tail = instructions_tail();
        assert!(tail.starts_with("Purpose: "));
        for line in c_rules() {
            assert!(tail.contains(&line));
        }
        assert!(!tail.contains(FIRST_CALL_TOOL));
    }

    fn c_rules() -> Vec<String> {
        fixture(true).rules()
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(duration(3600), "1 hour");
        assert_eq!(duration(300), "5 minutes");
        assert_eq!(duration(30 * 86_400), "30 days");
    }
}
