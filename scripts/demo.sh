#!/usr/bin/env bash
# Real, disposable demo; reports and dashboard output are retained outside the test repository.
set -euo pipefail
bin="$(realpath "${AEGIS_BIN:-$(command -v aegis)}")"
out="$(realpath -m "${1:-$(mktemp -d)}")"
mkdir -p "$out"
tmp="$(mktemp -d)"
server_pid=""
cleanup() {
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
cd "$tmp"
git init -q -b main
git config user.name "AEGIS Demo"
git config user.email "demo@example.invalid"
cargo init --lib --name basket --vcs none --offline --quiet
cat > src/lib.rs <<'RUST'
//! A tiny shopping basket.

/// Calculate the total in cents.
#[must_use]
pub fn total(price: u32, count: u32) -> u64 {
    u64::from(price) * u64::from(count)
}

#[test]
fn three_items() {
    assert_eq!(total(250, 3), 750);
}
RUST
cat > .gitignore <<'IGNORE'
/target/
/.aegis/reports/
/.aegis/evidence/
/.aegis/tmp/
/.aegis/locks/
/.aegis/worktrees/
IGNORE
cargo generate-lockfile --offline
"$bin" init
git add .
git commit -qm "Trusted baseline"
base="$(git rev-parse HEAD)"
expect_exit() {
  local expected="$1" target="$2" actual=0
  shift 2
  "$@" > "$out/$target" || actual=$?
  if [ "$actual" -ne "$expected" ]; then
    cat "$out/$target"
    printf 'Expected exit %s, got %s\n' "$expected" "$actual" >&2
    return 1
  fi
}
expect_exit 0 baseline.json "$bin" validate --strict-clean --json
jq -e '.overall_status == "PASS"' "$out/baseline.json" >/dev/null
printf '\n// Reviewed comment.\n' >> src/lib.rs
git add src/lib.rs
git commit -qm "Clarify the implementation"
expect_exit 0 scoped.json "$bin" validate --strict-clean --require-base --base-commit "$base" --scope 'src/**' --json
jq -e '.overall_status == "PASS"' "$out/scoped.json" >/dev/null
printf 'Unplanned note\n' > note.md
expect_exit 3 stale.json "$bin" status --json
jq -e '.effective_status == "STALE"' "$out/stale.json" >/dev/null
expect_exit 1 rejection.json "$bin" validate --base-commit "$base" --scope 'src/**' --json
jq -e '.overall_status == "FAIL" and any(.gates[]; .gate == "scope" and .status == "FAIL" and any(.findings[]; .rule_id == "OUT_OF_SCOPE_WRITE"))' "$out/rejection.json" >/dev/null
"$bin" dashboard --bind 127.0.0.1:18765 > "$out/dashboard.log" 2>&1 &
server_pid=$!
ready=0
for attempt in $(seq 1 40); do
  if curl --silent --fail --max-time 2 http://127.0.0.1:18765/api/status > "$out/dashboard.json"; then ready=1; break; fi
  sleep 0.25
done
test "$ready" -eq 1
jq -e 'type == "object"' "$out/dashboard.json" >/dev/null
curl --silent --fail --max-time 5 http://127.0.0.1:18765/ > "$out/dashboard.html"
printf 'PASS: baseline, scoped change, stale report, rejection and dashboard response\nEvidence: %s\n' "$out"
