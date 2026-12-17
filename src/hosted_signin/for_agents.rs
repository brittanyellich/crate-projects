//! "For agents" facts, built from one config so every surface says the same
//! thing: the homepage block, `/llms.txt`, the MCP `initialize` instructions
//! and the protected-resource metadata. Ported from the Agent App Kit
//! template (`templates/for-agents/render.mjs`); Projects-specific values
//! come from the constants that enforce them.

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
pub(super) const NAME: &str = "Projects";
pub(super) const PURPOSE: &str = "Shared project boards for a team of people and their agents. Boards live in the team's own atproto Space, and each person and agent signs in with their own account.";
pub(crate) const FIRST_CALL_TOOL: &str = "get_agent_guide";
pub(super) const FIRST_CALL_WHY: &str = "returns this Space's agent guide and your role instructions for a board; call it with a board at the start of every task, because the guide can change after you connect";

/// The Kit's rules, adapted where Projects behaves more specifically. Shared
/// with the MCP `initialize` instructions in `project_board.rs`.
pub(crate) const RULES: [&str; 4] = [
    "Re-read state before acting again. After a timeout or an unclear error, read first; never re-post a write, because it may already have happened. A board write that loses a race fails with HTTP 409 (`conflict`) or the tool error \"Board changed…\": read the current board and apply your change to the new revision.",
    "Unknown query parameters on the MCP URL are ignored (for example a client-added `?codemode=false`), so they never change behavior or cause an error. `role` and `board` are read when valid.",
    "A 401 means sign in (or renew) through OAuth; follow `resource_metadata` in the `WWW-Authenticate` header. A 403 means you are signed in but not allowed; asking again won't help. \"Projects needs updated permissions\" means sign in again to grant `projects:board`.",
    "A 429 or 503 `temporarily_unavailable` may carry `Retry-After`; wait that long (or a few seconds) before the next call.",
];

pub(super) struct ForAgents {
    pub(super) mcp: String,
    pub(super) issuer: String,
    pub(super) scope: &'static str,
    /// Refresh tokens and Dynamic Client Registration are both enabled by the
    /// connector key (`dcr::enabled` and `projects_connector::key_path`).
    pub(super) renewable: bool,
    pub(super) dcr: bool,
}

impl ForAgents {
    pub(super) fn from_broker(broker: &Broker) -> Self {
        Self {
            mcp: broker.resource.as_str().to_owned(),
            issuer: broker.issuer.clone(),
            scope: projects::SCOPE,
            renewable: projects_connector::key_path(broker).is_some(),
            dcr: dcr::enabled(broker),
        }
    }

    pub(super) fn metadata_root(&self) -> String {
        format!("{}{ROOT_METADATA_PATH}", self.issuer)
    }

    pub(super) fn metadata_path(&self) -> String {
        format!("{}{METADATA_PATH}", self.issuer)
    }

    pub(super) fn access_lifetime(&self) -> String {
        if self.renewable {
            format!(
                "{}, never past the connection's refresh deadline",
                duration(CONNECTOR_TOKEN_TTL.as_secs())
            )
        } else {
            duration(TOKEN_TTL.as_secs())
        }
    }

    pub(super) fn refresh_lifetime(&self) -> String {
        if self.renewable {
            format!(
                "{} without use, and each refresh resets that window; at most {} from the first sign-in, which refreshing never extends",
                duration(projects_sessions::CONNECTOR_IDLE),
                duration(projects_sessions::CONNECTOR_ABSOLUTE)
            )
        } else {
            "not offered; sign in again when the access token expires".to_owned()
        }
    }

    fn sign_in(&self) -> String {
        if self.dcr {
            format!(
                "OAuth 2.1 with PKCE (S256). Register your client with Dynamic Client Registration at {}/oauth/register; its metadata is at {}/.well-known/oauth-authorization-server. A registration left unused expires: `invalid_client` means register again.",
                self.issuer, self.issuer
            )
        } else {
            format!(
                "OAuth 2.1 with PKCE (S256). This server accepts only its pinned client metadata documents and does not offer Dynamic Client Registration; its metadata is at {}/.well-known/oauth-authorization-server.",
                self.issuer
            )
        }
    }

    pub(super) fn llms_txt(&self) -> String {
        let rules: Vec<_> = RULES.iter().map(|rule| format!("- {rule}")).collect();
        format!(
            "# {NAME}

> {PURPOSE}

## For agents

- MCP server (Streamable HTTP): {mcp}
- Sign-in: {sign_in}
- Protected-resource metadata: {root} and {path}
- Scopes: `{scope}` (read and write the boards you are a member of). It is the only scope.
- Lifetimes: access tokens {access}; refresh {refresh}.
- First call: `{FIRST_CALL_TOOL}`, which {FIRST_CALL_WHY}.

## Rules

{rules}

## More

- [Agent setup guide]({issuer}/auth/agent)
- [Agent prompt]({issuer}/projects-agent-prompt.txt)
",
            mcp = self.mcp,
            sign_in = self.sign_in(),
            root = self.metadata_root(),
            path = self.metadata_path(),
            scope = self.scope,
            access = self.access_lifetime(),
            refresh = self.refresh_lifetime(),
            rules = rules.join("\n"),
            issuer = self.issuer,
        )
    }

    pub(super) fn block(&self) -> String {
        let code = |s: &str| format!("<code>{}</code>", escape(s));
        let rule = |r: &str| {
            let mut out = String::new();
            for (i, part) in escape(r).split('`').enumerate() {
                if i % 2 == 1 {
                    out.push_str(&format!("<code>{part}</code>"));
                } else {
                    out.push_str(part);
                }
            }
            out
        };
        let sign_in = if self.dcr {
            "OAuth 2.1 with PKCE (S256) and Dynamic Client Registration."
        } else {
            "OAuth 2.1 with PKCE (S256); pinned client metadata documents only."
        };
        let rules: String = RULES
            .iter()
            .map(|r| format!("<li>{}</li>", rule(r)))
            .collect();
        format!(
            r#"<section id="for-agents" class="welcome-section for-agents" aria-labelledby="for-agents-title">
        <h2 id="for-agents-title">For agents</h2>
        <p>{purpose}</p>
        <dl>
          <dt>MCP server</dt><dd><code class="welcome-url">{mcp}</code></dd>
          <dt>Sign-in</dt><dd>{sign_in} Metadata: {root} and {path}</dd>
          <dt>Scopes</dt><dd><ul><li>{scope}: read and write the boards you are a member of</li></ul></dd>
          <dt>Lifetimes</dt><dd>Access tokens {access}; refresh {refresh}.</dd>
          <dt>First call</dt><dd>{first}: {why}.</dd>
        </dl>
        <ul class="for-agents-rules">{rules}</ul>
        <p>Machine-readable: <a href="{LLMS_PATH}">/llms.txt</a> · <a href="/auth/agent">Agent setup guide</a></p>
      </section>"#,
            purpose = escape(PURPOSE),
            mcp = escape(&self.mcp),
            root = code(&self.metadata_root()),
            path = code(&self.metadata_path()),
            scope = code(self.scope),
            access = escape(&self.access_lifetime()),
            refresh = escape(&self.refresh_lifetime()),
            first = code(FIRST_CALL_TOOL),
            why = escape(FIRST_CALL_WHY),
        )
    }

    /// RFC 9728 metadata, served at both the root and the path form. The
    /// fields before `resource_documentation` match the existing document.
    pub(super) fn protected_resource(&self) -> Value {
        json!({
            "resource": self.mcp,
            "authorization_servers": [self.issuer],
            "scopes_supported": [self.scope],
            "bearer_methods_supported": ["header"],
            "resource_documentation": format!("{}{LLMS_PATH}", self.issuer),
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
            scope: projects::SCOPE,
            renewable: on,
            dcr: on,
        }
    }

    #[test]
    fn llms_txt_states_the_enforced_values() {
        let text = fixture(true).llms_txt();
        assert!(
            text.contains("- MCP server (Streamable HTTP): https://project.crate.social/mcp\n")
        );
        assert!(text.contains("`projects:board`"));
        assert!(text.contains(&format!(
            "access tokens {}, never",
            duration(CONNECTOR_TOKEN_TTL.as_secs())
        )));
        assert!(text.contains(&format!(
            "refresh {} without use",
            duration(projects_sessions::CONNECTOR_IDLE)
        )));
        assert!(text.contains(&format!(
            "at most {} from the first sign-in",
            duration(projects_sessions::CONNECTOR_ABSOLUTE)
        )));
        assert!(text.contains("https://project.crate.social/oauth/register"));
        assert!(text.contains("https://project.crate.social/.well-known/oauth-protected-resource and https://project.crate.social/.well-known/oauth-protected-resource/mcp"));
        assert!(text.contains("First call: `get_agent_guide`"));
        for rule in RULES {
            assert!(text.contains(rule));
        }
    }

    #[test]
    fn without_the_connector_key_there_is_no_dcr_or_refresh() {
        let text = fixture(false).llms_txt();
        assert!(!text.contains("/oauth/register"));
        assert!(text.contains("does not offer Dynamic Client Registration"));
        assert!(text.contains(&format!("access tokens {};", duration(TOKEN_TTL.as_secs()))));
        assert!(text.contains("refresh not offered"));
    }

    #[test]
    fn block_matches_llms_txt_and_escapes() {
        let c = fixture(true);
        let block = c.block();
        assert!(
            block.contains(r#"<code class="welcome-url">https://project.crate.social/mcp</code>"#)
        );
        assert!(block.contains("<code>projects:board</code>"));
        assert!(block.contains(&escape(&c.refresh_lifetime())));
        assert!(block.contains(r#"<a href="/llms.txt">"#));
        assert!(block.contains("<code>get_agent_guide</code>"));
        assert!(block.contains("<code>conflict</code>"));
        assert!(
            block.contains("won&#39;t") || block.contains("won&#x27;t") || block.contains("won't")
        );
        assert!(!block.contains("style=") && !block.contains("onclick"));
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(duration(3600), "1 hour");
        assert_eq!(duration(300), "5 minutes");
        assert_eq!(duration(30 * 86_400), "30 days");
    }
}
