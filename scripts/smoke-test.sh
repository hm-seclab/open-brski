#!/usr/bin/env bash
# Runs the full BRSKI-PRM flow locally: generates test certificates, starts all four services,
# triggers the registrar-agent and checks that voucher, LDevID and status all went through.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --quiet
./target/debug/open-brski test-certs

log=$(mktemp)
./target/debug/open-brski all >"$log" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT

for _ in $(seq 1 30); do
  curl -s -o /dev/null http://localhost:3003/ && break
  sleep 0.5
done

status=$(curl -s -X POST -o /dev/null -w '%{http_code}' http://localhost:3003/.well-known/brski/init)
sleep 2

fail() { echo "smoke test failed: $1"; sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -E 'ERROR|panicked' | head -20; exit 1; }

[ "$status" = 200 ] || fail "init returned HTTP $status"
! grep -qE 'ERROR|panicked' "$log" || fail "errors in log"
for step in 'Issued voucher' 'Created certificate for pledge' 'Verifying enroll_status response'; do
  grep -q "$step" "$log" || fail "missing step: $step"
done
echo "smoke test passed"
