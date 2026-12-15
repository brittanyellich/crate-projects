#!/usr/bin/env bash
set -euo pipefail

# Assemble the upstream test fixture in scratch space. No checkout is edited.
planner="$(cd "$(dirname "$0")/../.." && pwd)"
vlpds="${1:?usage: run-cross-pds.sh /path/to/vlpds}"
shift
revision=f6c464ee71d407a7df0bc64e29587ba89ed44539
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
git -C "$vlpds" archive "$revision" | tar -x -C "$scratch"

# Use the actual planner sources, with the fixture nested under SharedSync so
# test-only loopback origin and PLC injection need no public runtime API.
suite="$scratch/tests/all"
for module in package package_files personal schema shared shared_sync net_guard projects_members projects_invitation; do
    cp "$planner/src/$module.rs" "$suite/$module.rs"
done
# The fixture links one reqwest; the guard's 0.12 resolver is not needed here.
sed -i.orig -e 's/^use reqwest::dns/use atproto_space_client::reqwest::dns/' \
    -e 's/\([^:]\)reqwest::Client/\1atproto_space_client::reqwest::Client/g' \
    -e 's/\([^:]\)reqwest::redirect/\1atproto_space_client::reqwest::redirect/g' "$suite/net_guard.rs"
rm "$suite/net_guard.rs.orig"
mkdir -p "$suite/shared_sync"
cp "$planner/tests/vlpds/cross_pds_membership.rs" "$suite/shared_sync/tests.rs"
cat > "$suite/planner_membership.rs" <<'MODULES'
#![allow(dead_code)]
macro_rules! suite_only {
    ($($item:item)*) => { $($item)* };
}
mod common;
mod oauth;
MODULES
sed -n '/^pub use package::TemplatePackage;/,$p' "$planner/src/lib.rs" >> "$suite/planner_membership.rs"
for module in package package_files personal schema shared shared_sync net_guard projects_members projects_invitation; do
    printf 'mod %s;\n' "$module" >> "$suite/planner_membership.rs"
done
cat >> "$scratch/Cargo.toml" <<'DEPS'
atproto-space-client = "=0.15.0"
atproto-space = "=0.15.0"
atproto-identity = { version = "=0.15.0", default-features = false }
atrium-api = { version = "=0.26.0", default-features = false }
atrium-xrpc = "=0.12.4"
rustix = { version = "1", features = ["fs"] }
semver = "1"
url = "2"
chrono = "0.4"

[[test]]
name = "planner_membership"
path = "tests/all/planner_membership.rs"
DEPS

cd "$scratch"
export M8_PLANNER_ROOT="$planner"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$planner/target/vlpds-fixture}"
# The scratch lock is extended from the upstream lock for the planner SDKs.
cargo test --test planner_membership planner_cross_pds_membership "$@"
