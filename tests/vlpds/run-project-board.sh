#!/usr/bin/env bash
set -euo pipefail

board="$(cd "$(dirname "$0")/../.." && pwd)"
vlpds="${1:?usage: run-project-board.sh /path/to/vlpds [cargo-test-args]}"
shift
revision=ae0b5f8eb736527e7628c91aafc42fb75e7d7549
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
git -C "$vlpds" archive "$revision" | tar -x -C "$scratch"

suite="$scratch/tests/all"
cp "$board/src/project_board.rs" "$suite/"
cp -R "$board/src/project_board" "$suite/"
cp "$board/tests/vlpds/project_board.rs" "$suite/project_board/tests.rs"
cp "$board/tests/vlpds/oauth_deployment.rs" "$suite/project_board/"
mkdir -p "$scratch/tests/web"
cp "$board/web/project-board.html" "$scratch/tests/web/"
# The pinned PDS uses rand 0.8, while the app uses rand 0.10.
sed 's/rand::random/board_rand::random/g' "$suite/project_board/store.rs" > "$suite/project_board/store.next"
mv "$suite/project_board/store.next" "$suite/project_board/store.rs"
cat > "$suite/board_acceptance.rs" <<'MODULES'
#![allow(dead_code)]
macro_rules! suite_only {
    ($($item:item)*) => { $($item)* };
}
mod common;
mod oauth;
mod project_board;
MODULES
cat >> "$scratch/Cargo.toml" <<'DEPS'
async-trait = "0.1"
board_rand = { package = "rand", version = "0.10" }
rmcp = { version = "3.12", default-features = false, features = ["client", "server", "transport-io", "transport-streamable-http-server"] }
rustix = { version = "1", features = ["fs"] }
subtle = "2"
sha2 = "0.11"
tempfile = "3"

url = "2"

[[test]]
name = "board_acceptance"
path = "tests/all/board_acceptance.rs"
DEPS
cd "$scratch"
export CRATE_BOARD_BROWSER_SCRIPT="$board/tests/vlpds/project-board-browser.cjs"
export CRATE_BOARD_OAUTH_SCRIPT="$board/tests/vlpds/project-board-oauth.cjs"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$board/target/vlpds-fixture}"
filter=crate_board_private_space
if [[ -n "${CRATE_BOARD_SERVE:-}" ]]; then
    filter=crate_board_private_space_oauth
    set -- "$@" -- --nocapture
fi
cargo test --test board_acceptance "$filter" "$@"
