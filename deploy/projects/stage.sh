#!/bin/sh
set -eu
umask 077
revision=${1:?usage: deploy/projects/stage.sh <reviewed-git-revision>}
root=$(git rev-parse --show-toplevel)
stage=$(mktemp -d "${TMPDIR:-/tmp}/projects-release.XXXXXX")
archive="$stage/source.tar"
git -C "$root" archive "$revision" Cargo.toml Cargo.lock src docs web .dockerignore deploy/projects > "$archive"
tar -x -f "$archive" -C "$stage"
rm "$archive"
for file in Dockerfile projects-entrypoint.sh projects-worker.js wrangler.jsonc; do
    cp "$stage/deploy/projects/$file" "$stage/$file"
done
printf '\n!projects-entrypoint.sh\n' >> "$stage/.dockerignore"
printf '%s\n' "$stage"
