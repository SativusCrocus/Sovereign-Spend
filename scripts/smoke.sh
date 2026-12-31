#!/usr/bin/env bash
set -euo pipefail
umask 077
bin="$PWD/target/debug/sovereign-spend"
dir="$(mktemp -d)"
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  rm -rf "$dir"
}
trap cleanup EXIT
cp scripts/sample.toml "$dir/policy.toml"
cp scripts/spend_admin.py "$dir/"
cd "$dir"
"$bin" keygen
"$bin" sign-policy
"$bin" verify-policy
export SOVEREIGN_ADMIN_TOKEN="$(openssl rand -hex 32)"
"$bin" proxy --policy-pubkey policy.pub >proxy.log 2>&1 &
pid=$!
curl --retry 6 --retry-connrefused -fsS http://127.0.0.1:8787/health
auth() {
  curl -fsS -H "Authorization: Bearer $SOVEREIGN_ADMIN_TOKEN" "$@"
}
auth http://127.0.0.1:8788/ledger/summary
python3 spend_admin.py status
python3 spend_admin.py reload
auth -X POST http://127.0.0.1:8788/policy/reload
echo '# modified' >> policy.toml
if auth -X POST http://127.0.0.1:8788/policy/reload; then exit 1; fi
if grep -Fq "$SOVEREIGN_ADMIN_TOKEN" proxy.log; then exit 1; fi
