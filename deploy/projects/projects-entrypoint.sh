#!/bin/sh
set -eu
umask 077
projects_key_dir=$(mktemp -d /tmp/projects-signing.XXXXXX)
export PROJECTS_AT_JWK_PATH="$projects_key_dir/signing.jwk"
printf '%s' "${PROJECTS_SIGNING_JWK:?Missing Projects signing JWK}" > "$PROJECTS_AT_JWK_PATH"
unset PROJECTS_SIGNING_JWK
if [ "${PROJECTS_POLICY_WORKER:-}" = "1" ]; then
    export PROJECTS_POLICY_SESSION_KEY_PATH="$projects_key_dir/policy.key"
    printf '%s' "${PROJECTS_POLICY_KEY_B64:?Missing Projects policy encryption key}" |
        base64 --decode > "$PROJECTS_POLICY_SESSION_KEY_PATH"
    unset PROJECTS_POLICY_KEY_B64
fi
if [ -n "${PROJECTS_MCP_KEY_B64:-}" ]; then
    export PROJECTS_MCP_SESSION_KEY_PATH="$projects_key_dir/mcp.key"
    printf '%s' "$PROJECTS_MCP_KEY_B64" | base64 --decode > "$PROJECTS_MCP_SESSION_KEY_PATH"
    unset PROJECTS_MCP_KEY_B64
fi
if [ "${PROJECTS_BROWSER_WORKER:-}" = "1" ]; then
    export PROJECTS_BROWSER_SESSION_KEY_PATH="$projects_key_dir/browser.key"
    printf '%s' "${PROJECTS_BROWSER_KEY_B64:?Missing Projects browser encryption key}" |
        base64 --decode > "$PROJECTS_BROWSER_SESSION_KEY_PATH"
    unset PROJECTS_BROWSER_KEY_B64
fi
exec crate-projects project-board-hosted
