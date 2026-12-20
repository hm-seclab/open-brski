#!/usr/bin/env bash
# Runs the full BRSKI-PRM flow locally: generates test certificates, starts all four services,
# triggers the registrar-agent and checks that voucher, LDevID and status all went through.
# Runs once per pledge data format: CBOR with COSE signatures and JSON with JWS signatures, then
# once more with the agent discovering the pledge over mDNS (BRSKI-PRM section 6.1.2) on loopback.
# Without multicast on loopback the agent falls back to pledge_url; SMOKE_REQUIRE_MDNS=1 makes
# that a failure.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --quiet
./target/debug/open-brski test-certs >/dev/null

bin=$PWD/target/debug/open-brski
work=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill $pid 2>/dev/null || true; fi; rm -rf "$work"' EXIT

run() {
  local format=$1 discovery=${2:-} name=$1${2:+-$2} status
  local dir=$work/$name log=$work/$name.log
  # Config.toml is read from the working directory; paths in it are relative to it.
  mkdir -p "$dir"
  ln -s "$PWD/reference_keys" "$dir/reference_keys"
  sed "s/^idev_id = /data_format = \"$format\"\nidev_id = /" Config.toml >"$dir/Config.toml"
  if [ "$discovery" = mdns ]; then
    sed -i.bak 's/^autodiscover = false/autodiscover = true/' "$dir/Config.toml"
    grep -q '^autodiscover = true' "$dir/Config.toml"
  fi

  (cd "$dir" && exec "$bin" all) >"$log" 2>&1 &
  pid=$!

  for _ in $(seq 1 30); do
    curl -s -o /dev/null http://localhost:3003/ && break
    sleep 0.5
  done

  status=$(curl -s -X POST -o /dev/null -w '%{http_code}' http://localhost:3003/.well-known/brski/init)
  sleep 2
  kill $pid 2>/dev/null || true
  wait $pid 2>/dev/null || true
  pid=

  fail() { echo "smoke test ($name) failed: $1"; sed 's/\x1b\[[0-9;]*m//g' "$log" | grep -E 'ERROR|panicked' | head -20; exit 1; }

  [ "$status" = 200 ] || fail "init returned HTTP $status"
  ! grep -qE 'ERROR|panicked' "$log" || fail "errors in log"
  for step in 'Issued voucher' 'Created certificate for pledge' 'Verifying enroll_status response'; do
    grep -q "$step" "$log" || fail "missing step: $step"
  done
  if [ "$discovery" = mdns ]; then
    if grep -q 'Discovered pledge .* via mDNS' "$log"; then
      echo "smoke test ($name): pledge discovered via mDNS"
    elif [ "${SMOKE_REQUIRE_MDNS:-}" = 1 ]; then
      fail "pledge not discovered via mDNS"
    else
      echo "smoke test ($name): no multicast on loopback, agent fell back to pledge_url"
    fi
  fi
  echo "smoke test ($name) passed"
}

run cbor
run json
run cbor mdns
echo "smoke test passed"
