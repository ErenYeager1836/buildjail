#!/usr/bin/env bash
# End-to-end build benchmark: a clean debug build of a real project, plain and
# under each buildjail mode. Usage: benches/build.sh <project-dir> [runs]
# The project must already be fetched (`cargo fetch`), since jailed builds are offline.
set -euo pipefail
proj=$(cd "$1" && pwd)
runs=${2:-3}
jail=$(cd "$(dirname "$0")/.." && pwd)/target/release/buildjail
tdir=$(mktemp -d)
trap 'rm -rf "$tdir"' EXIT

time_build() { # label, command...
  local label=$1; shift
  local total=0
  for _ in $(seq "$runs"); do
    rm -rf "$tdir/target"
    local start end
    start=$(date +%s.%N)
    (cd "$proj" && CARGO_TARGET_DIR="$tdir/target" "$@" >/dev/null 2>&1)
    end=$(date +%s.%N)
    total=$(echo "$total + $end - $start" | bc)
  done
  printf '| %s | %.2f |\n' "$label" "$(echo "$total / $runs" | bc -l)"
}

echo "| mode | clean debug build, mean of $runs (s) |"
echo "|------|------|"
time_build "plain \`cargo build\`" cargo build --offline
time_build "\`buildjail run --cargo -- cargo build\`" "$jail" run --cargo -- cargo build --offline
time_build "\`RUSTC_WRAPPER=buildjail\`" env RUSTC_WRAPPER="$jail" cargo build --offline
if cargo +nightly --version >/dev/null 2>&1; then
  time_build "plain, nightly" cargo +nightly build --offline
  time_build "\`[host] runner\` (nightly)" cargo +nightly build --offline -Zhost-config -Ztarget-applies-to-host \
    --config "host.runner=[\"$jail\",\"cargo-runner\",\"--\"]"
fi
