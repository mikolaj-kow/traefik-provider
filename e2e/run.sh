#!/usr/bin/env bash
# One security E2E scenario against a real Traefik v3.8.0 binary (Yaegi v2).
#
# Usage: TRAEFIK_BIN=/path/to/traefik bash e2e/run.sh <scenario>
# Scenarios: baseline enforce warn tls-auth badpin noauth insecure panic stale secure middleware
#
# Everything generated at runtime lives in a temporary directory: no logs,
# PIDs, keys or plugin copies are written into the repository.
set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$E2E_DIR/.." && pwd)"
SCENARIO="${1:?usage: run.sh <scenario>}"
TRAEFIK_BIN="${TRAEFIK_BIN:-}"
SECRET='TP-E2E-SECRET-DO-NOT-LOG-9f3a'
export TP_E2E_TOKEN="$SECRET"

if [[ -z "$TRAEFIK_BIN" || ! -x "$TRAEFIK_BIN" ]]; then
  echo "TRAEFIK_BIN must point to an executable Traefik v3.8.0 binary" >&2
  exit 2
fi

WORK="$(mktemp -d)"
MOCK_PID=""
TRAEFIK_PID=""

cleanup() {
  local rc=$?
  if [[ -n "${TP_E2E_LOG_DIR:-}" ]]; then
    mkdir -p "$TP_E2E_LOG_DIR"
    local log
    for log in "$WORK"/*.log; do
      [[ -f "$log" ]] && cp "$log" "$TP_E2E_LOG_DIR/${SCENARIO}-$(basename "$log")"
    done
  fi
  if [[ -n "$TRAEFIK_PID" ]]; then
    kill "$TRAEFIK_PID" 2>/dev/null || true
    wait "$TRAEFIK_PID" 2>/dev/null || true
  fi
  if [[ -n "$MOCK_PID" ]]; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
  fi
  if [[ $rc -ne 0 ]]; then
    echo "--- traefik.log (tail) ---" >&2
    tail -n 40 "$WORK/traefik.log" 2>/dev/null >&2 || true
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

fail() {
  echo "FAIL [$SCENARIO]: $*" >&2
  exit 1
}

render_static() {
  sed -e "s|__E2E_DIR__|$E2E_DIR|g" \
      -e "s|__TP_PIN__|${TP_PIN:-0000000000000000000000000000000000000000000000000000000000000000}|g" \
      "$E2E_DIR/static-$1.yml" > "$WORK/static.yml"
}

gen_certs() {
  local name
  for name in a b; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
      -keyout "$WORK/key-$name.pem" -out "$WORK/cert-$name.pem" \
      -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" \
      > /dev/null 2>&1
  done
  TP_PIN="$(openssl x509 -in "$WORK/cert-a.pem" -outform DER | sha256sum | cut -d' ' -f1)"
}

start_plain_mock() {
  printf '%s\n' "$1" > "$WORK/mock-mode"
  TP_MOCK_MODE_FILE="$WORK/mock-mode" TP_MOCK_PORT=18080 \
    python3 "$E2E_DIR/mock.py" > "$WORK/mock.log" 2>&1 &
  MOCK_PID=$!
}

start_tls_mock() {
  printf '%s\n' "$1" > "$WORK/tls-cert-mode"
  TP_TLS_CERT="$WORK/cert-a.pem" TP_TLS_KEY="$WORK/key-a.pem" \
  TP_TLS_CERT_B="$WORK/cert-b.pem" TP_TLS_KEY_B="$WORK/key-b.pem" \
  TP_TLS_MODE_FILE="$WORK/tls-cert-mode" TP_TLS_PORT=18082 \
    python3 "$E2E_DIR/tls_mock.py" > "$WORK/tls-mock.log" 2>&1 &
  MOCK_PID=$!
}

prepare_plugin_root() {
  if [[ -n "${TP_PLUGIN_ROOT:-}" ]]; then
    PLUGIN_ROOT="$TP_PLUGIN_ROOT"
  else
    # Local runs are self-contained; CI prepares the same layout once and
    # passes TP_PLUGIN_ROOT so every scenario does not recopy the plugin.
    PLUGIN_ROOT="$WORK/pluginroot"
    local dest="$PLUGIN_ROOT/plugins-local/src/github.com/mikolaj-kow/traefik-provider"
    mkdir -p "$dest"
    tar --exclude=.git --exclude=plugins-local -cf - -C "$REPO_ROOT" . | tar -xf - -C "$dest"
  fi
  grep -q '^runtimeVersion: v2' \
    "$PLUGIN_ROOT/plugins-local/src/github.com/mikolaj-kow/traefik-provider/.traefik.yml" \
    || fail "plugin copy must request runtimeVersion: v2"
}

start_traefik() {
  ( cd "$PLUGIN_ROOT" && exec "$TRAEFIK_BIN" --configFile="$WORK/static.yml" ) \
    > "$WORK/traefik.log" 2>&1 &
  TRAEFIK_PID=$!
}

api_ready() {
  curl -fsS --max-time 2 http://127.0.0.1:8080/api/rawdata -o "$WORK/api.json" 2>/dev/null
}

wait_api() {
  local i
  for i in $(seq 1 80); do
    if api_ready; then return 0; fi
    sleep 0.25
  done
  fail "Traefik API did not become ready"
}

has_router() {
  jq -e --arg n "$1" \
    '[.routers | keys[] | select(endswith("@plugin-traefik-provider")) | select(contains($n))] | length > 0' \
    "$WORK/api.json" > /dev/null 2>&1
}

wait_router() {
  local i
  for i in $(seq 1 80); do
    if api_ready && has_router "$1"; then return 0; fi
    sleep 0.25
  done
  fail "router containing '$1' was not published"
}

wait_no_router() {
  local i
  for i in $(seq 1 80); do
    if api_ready && ! has_router "$1"; then return 0; fi
    sleep 0.25
  done
  fail "router containing '$1' is still published"
}

wait_log() {
  local i
  for i in $(seq 1 80); do
    if grep -qF -- "$1" "$WORK/traefik.log" 2>/dev/null; then return 0; fi
    sleep 0.25
  done
  fail "log line not found: $1"
}

no_log() {
  if grep -qF -- "$1" "$WORK/traefik.log" 2>/dev/null; then
    fail "unexpected log line: $1"
  fi
}

audit_logs() {
  local hits
  hits="$(grep -nE 'budget exceeded|undefined:|interpretation failed|invalid operation|guardrail' \
    "$WORK/traefik.log" 2>/dev/null || true)"
  [[ -z "$hits" ]] || fail "Yaegi guardrail/interpretation error in traefik.log: $hits"

  hits="$(grep -nE 'Failed to stop the provider|Timeout while stopping the provider' \
    "$WORK/traefik.log" 2>/dev/null || true)"
  [[ -z "$hits" ]] || fail "provider stop error in traefik.log: $hits"

  hits="$(grep -nF -e "$SECRET" -e 'BEGIN CERTIFICATE' -e 'PRIVATE KEY' \
    "$WORK"/*.log 2>/dev/null || true)"
  [[ -z "$hits" ]] || fail "secret material leaked into logs: $hits"
}

prepare_plugin_root

case "$SCENARIO" in
  baseline)
    render_static baseline
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    wait_log 'poll: endpoints 1/1 reached'
    no_log 'violates policy'
    no_log 'rejected by policy'
    ;;
  enforce)
    render_static enforce
    start_plain_mock s2-host
    start_traefik
    wait_api
    wait_router 'ok-127_0_0_1__18080'
    wait_log 'router "sso@file" rejected by policy: host "sso.smartloft.eu" is not allowed'
    wait_no_router 'sso-127_0_0_1__18080'
    ;;
  warn)
    render_static warn
    start_plain_mock s2-host
    start_traefik
    wait_api
    wait_router 'ok-127_0_0_1__18080'
    wait_router 'sso-127_0_0_1__18080'
    wait_log 'violates policy (warn mode, kept): host "sso.smartloft.eu" is not allowed'
    ;;
  tls-auth)
    gen_certs
    render_static tls-auth
    start_tls_mock a
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18082'
    grep -qF 'token_present=True' "$WORK/tls-mock.log" 2>/dev/null || fail "auth header not sent"
    ;;
  badpin)
    gen_certs
    render_static tls-auth
    start_tls_mock a
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18082'
    # The leaf switches to a different certificate; the pin must reject it and
    # the provider must keep the last accepted (fail-safe) configuration.
    printf 'b\n' > "$WORK/tls-cert-mode"
    wait_log 'certificate pin mismatch'
    wait_log 'keeping last known configuration'
    wait_router 'whoami-127_0_0_1__18082'
    ;;
  noauth)
    gen_certs
    render_static noauth
    start_tls_mock a
    start_traefik
    wait_api
    wait_log 'unexpected status 403'
    wait_no_router 'whoami-127_0_0_1__18082'
    ;;
  insecure)
    gen_certs
    render_static insecure
    start_tls_mock a
    start_traefik
    wait_api
    wait_log 'WARN: tls.insecureSkipVerify enabled'
    wait_router 'whoami-127_0_0_1__18082'
    ;;
  panic)
    render_static baseline
    export TP_S4_PANIC_PROBE=1
    start_plain_mock default
    start_traefik
    wait_api
    wait_log 'panic in poll cycle'
    wait_router 'whoami-127_0_0_1__18080'
    ;;
  stale)
    render_static stale
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    printf 'down\n' > "$WORK/mock-mode"
    wait_log 'poll: endpoints 0/1 reached (stale 1'
    wait_log 'stale timeout elapsed'
    wait_no_router 'whoami-127_0_0_1__18080'
    ;;
  secure)
    render_static secure
    start_plain_mock s4-secure
    start_traefik
    wait_api
    wait_router 'secure-127_0_0_1__18080-secure'
    jq -e '.routers["secure-127_0_0_1__18080-secure@plugin-traefik-provider"].tls.certResolver == "s4resolver"' \
      "$WORK/api.json" > /dev/null || fail "TLS variant has no certResolver"
    jq -e '[.routers | keys[] | select(contains("plain-") and endswith("-secure@plugin-traefik-provider"))] | length == 0' \
      "$WORK/api.json" > /dev/null || fail "plain router got a TLS variant"
    ;;
  middleware)
    render_static baseline
    start_plain_mock middleware
    start_traefik
    wait_api
    wait_router 'bao-127_0_0_1__18080'
    wait_router 'bao-auth-127_0_0_1__18080'

    # Same endpoint suffix as the other assertions: host 127.0.0.1, API 18080.
    suffix='127_0_0_1__18080'
    router="bao-$suffix@plugin-traefik-provider"
    allowlist="bao-lan-allowlist-$suffix@plugin-traefik-provider"
    auth_router="bao-auth-$suffix@plugin-traefik-provider"

    jq -e --arg r "$router" --arg m "$allowlist" \
      '.routers[$r].middlewares == [$m]' \
      "$WORK/api.json" > /dev/null || fail "published bao router has no endpoint-suffixed middleware reference"
    jq -e --arg m "$allowlist" \
      '.middlewares[$m].ipAllowList.sourceRange == ["192.168.75.0/24", "192.168.80.0/24"]' \
      "$WORK/api.json" > /dev/null || fail "published ipAllowList is missing or lost sourceRange"
    jq -e --arg r "$auth_router" \
      '((.routers[$r].middlewares // []) | length) == 0' \
      "$WORK/api.json" > /dev/null || fail "disallowed forwardAuth middleware leaked into bao-auth router"
    jq -e \
      '[.middlewares | keys[] | select(startswith("bao-sso"))] | length == 0' \
      "$WORK/api.json" > /dev/null || fail "disallowed forwardAuth definition was published"
    jq -e \
      '[.routers | keys[] | select(contains("api-rawdata"))] | length == 0' \
      "$WORK/api.json" > /dev/null || fail "leaf-local api@internal router was published"
    if grep -q 'WARN: router "api-rawdata@file"' "$WORK/traefik.log"; then
      fail "leaf-local api@internal router produced a WARN (expected silent skip)"
    fi

    jq -r --arg r "$router" --arg m "$allowlist" \
      '"published \($r) middlewares: \(.routers[$r].middlewares | tojson)"' \
      "$WORK/api.json"
    jq -r --arg m "$allowlist" \
      '"published \($m): \(.middlewares[$m].ipAllowList | tojson)"' \
      "$WORK/api.json"
    ;;
  *)
    fail "unknown scenario '$SCENARIO'"
    ;;
esac

audit_logs
echo "OK [$SCENARIO]: assertions and log audit passed"
