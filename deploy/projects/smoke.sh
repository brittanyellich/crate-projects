#!/bin/sh
set -eu
base=${1:-https://project.crate.social}
resource=https://project.crate.social/mcp
origin=https://project.crate.social
scratch=$(mktemp -d "${TMPDIR:-/tmp}/projects-smoke.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
fetch() {
    curl --silent --show-error --max-time 20 --header 'Host: project.crate.social' "$@"
}
health=$(fetch -o /dev/null -w '%{http_code}' "$base/healthz")
test "$health" = 204
fetch --fail "$base/" > "$scratch/home"
grep -Fq '<title>Project Board</title>' "$scratch/home"
grep -Fq 'data-auth="oauth"' "$scratch/home"
grep -Fq 'Sign in with Atmosphere' "$scratch/home"
fetch --fail -D "$scratch/icon-headers" "$base/projects-icon.png" > "$scratch/icon"
grep -Fqi 'content-type: image/png' "$scratch/icon-headers"
test "$(od -An -N8 -tx1 "$scratch/icon" | tr -d ' \n')" = 89504e470d0a1a0a
mcp=$(fetch -o "$scratch/mcp-body" -D "$scratch/mcp-headers" -w '%{http_code}' "$base/mcp")
test "$mcp" = 401
grep -Fqi 'resource_metadata="https://project.crate.social/.well-known/oauth-protected-resource/mcp"' "$scratch/mcp-headers"
fetch --fail "$base/.well-known/oauth-protected-resource/mcp" |
    jq -e --arg resource "$resource" --arg origin "$origin" '.resource == $resource and .authorization_servers == [$origin] and .scopes_supported == ["projects:board"]' >/dev/null
fetch --fail "$base/.well-known/oauth-authorization-server" |
    jq -e --arg origin "$origin" '.issuer == $origin and .authorization_endpoint == ($origin + "/oauth/authorize") and .code_challenge_methods_supported == ["S256"] and .client_id_metadata_document_supported == true and .authorization_response_iss_parameter_supported == true and (.token_endpoint_auth_methods_supported | index("none") != null)' >/dev/null
fetch --fail "$base/oauth/atproto/client-metadata.json" |
    jq -e --arg origin "$origin" '.client_name == "Projects" and .client_id == ($origin + "/oauth/atproto/client-metadata.json") and .dpop_bound_access_tokens == true and (.jwks.keys | length) == 1 and (.jwks.keys[0] | has("d") | not)' >/dev/null
fetch --fail "$base/auth/setup" > "$scratch/setup"
grep -Fq 'Continue with private Space setup' "$scratch/setup"
fetch --fail "$base/oauth/atproto/projects-setup-metadata.json" |
    jq -e --arg origin "$origin" '.client_id == ($origin + "/oauth/atproto/projects-setup-metadata.json") and (.scope | contains("manage=create")) and (.scope | contains("action=create") | not)' >/dev/null
fetch --fail "$base/oauth/atproto/projects-personal-setup-metadata.json" |
    jq -e --arg origin "$origin" '.client_id == ($origin + "/oauth/atproto/projects-personal-setup-metadata.json") and (.scope | contains("authority=self") and contains("manage=create") and (contains("action=create") | not))' >/dev/null
fetch --fail "$base/oauth/atproto/projects-personal-metadata.json" |
    jq -e --arg origin "$origin" '.client_id == ($origin + "/oauth/atproto/projects-personal-metadata.json") and (.scope | contains("authority=self") and contains("collection=social.crate.projects.event") and (contains("manage=") | not))' >/dev/null
fetch --fail "$base/oauth/atproto/projects-members-metadata.json" |
    jq -e --arg origin "$origin" '.client_id == ($origin + "/oauth/atproto/projects-members-metadata.json") and (.scope | contains("manage=update") and (contains("authority=self") | not))' >/dev/null
anonymous_setup=$(fetch -o /dev/null -w '%{http_code}' -H "Origin: $origin" --data 'confirm=initialize' "$base/auth/bootstrap")
test "$anonymous_setup" = 403
signed_out=$(fetch -o /dev/null -w '%{http_code}' "$base/boards")
test "$signed_out" = 401
printf 'Health %s, browser shell 200, anonymous board %s, anonymous MCP %s, exact OAuth metadata and owner setup guards verified.\n' "$health" "$signed_out" "$mcp"
