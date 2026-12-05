#!/bin/sh
set -eu
umask 077
image=${1:?usage: deploy/projects/smoke-container.sh <image>}
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/projects-container-smoke.XXXXXX")
container=
cleanup() {
    status=$?
    if [ -n "$container" ]; then
        if [ "$status" -ne 0 ]; then
            docker logs "$container" >&2 || true
        fi
        docker rm -f "$container" >/dev/null || true
    fi
    rm -rf "$scratch"
}
trap cleanup EXIT
node -e '
const key = require("node:crypto").generateKeyPairSync("ec", {namedCurve: "P-256"});
const jwk = {...key.privateKey.export({format: "jwk"}), kid: "projects-container-fixture"};
process.stdout.write("PROJECTS_SIGNING_JWK=" + JSON.stringify(jwk) + "\n");
' > "$scratch/fixture.env"
cat >> "$scratch/fixture.env" <<'ENV'
PROJECTS_AUTHORITY_DID=did:plc:abcdefghijklmnopqrstuvwx
PROJECTS_ROSTER={"did:plc:abcdefghijklmnopqrstuvwx":{"label":"Fixture owner","role":"human"}}
PROJECTS_PDS=https://fixture-pds.invalid
PROJECTS_SPACE_KEY=projects
PROJECTS_BIND=0.0.0.0:8084
ENV
container=$(docker run --detach --env-file "$scratch/fixture.env" --publish 127.0.0.1::8084 "$image")
test "$(docker inspect --format '{{.Config.User}}' "$container")" = '65532:65532'
wait_and_smoke() {
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if ! endpoint=$(docker port "$container" 8084/tcp 2>/dev/null); then
            test "$(docker inspect --format '{{.State.Running}}' "$container")" = true || return 1
            sleep 1
            continue
        fi
        status=$(curl --silent --max-time 2 --output /dev/null --write-out '%{http_code}' "http://$endpoint/healthz") || status=
        if [ "$status" = 204 ]; then
            test "$(docker exec "$container" id -u)" = 65532
            test "$(docker exec "$container" id -g)" = 65532
            "$script_dir/smoke.sh" "http://$endpoint"
            return
        fi
        sleep 1
    done
    printf '%s\n' 'Projects container failed to become ready' >&2
    return 1
}
wait_and_smoke
docker restart "$container" >/dev/null
wait_and_smoke
printf '%s\n' 'Projects boot and restart passed as 65532:65532.'
