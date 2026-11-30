#!/usr/bin/env bash
# One security E2E scenario against a real Traefik v3.8.0 binary (Yaegi v2).
#
# Usage: TRAEFIK_BIN=/path/to/traefik bash e2e/run.sh <scenario>
# Scenarios: baseline enforce warn tls-auth badpin noauth insecure panic stale
# secure secure-eptls mtls mtls-no-cert tls-conflict tls-leaf tls-leaf-badca
# middleware flapping malformed-json truncated-json slow-endpoint all-down
# all-down-ttl warn-dedupe pin-rotate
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
LEAF_PID=""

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
  if [[ -n "$LEAF_PID" ]]; then
    kill "$LEAF_PID" 2>/dev/null || true
    wait "$LEAF_PID" 2>/dev/null || true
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
      -e "s|__TP_CA__|${TP_CA:-/nonexistent}|g" \
      -e "s|__TP_CLIENT_CERT__|${TP_CLIENT_CERT:-/nonexistent}|g" \
      -e "s|__TP_CLIENT_KEY__|${TP_CLIENT_KEY:-/nonexistent}|g" \
      -e "s|__TP_SERVER_NAME__|${TP_SERVER_NAME:-leaf.local}|g" \
      -e "s|__TP_DYNAMIC__|${TP_DYNAMIC:-$E2E_DIR/dynamic.yml}|g" \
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

# S6b: a private CA with a CA-signed server leaf (DNS identity) and a client
# certificate for the plugin. Everything is generated into the temporary WORK
# directory and never committed.
gen_mtls() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/mtls-ca-key.pem" -out "$WORK/mtls-ca.pem" \
    -subj "/CN=S6b E2E CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" > /dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/mtls-server-key.pem" -out "$WORK/mtls-server.csr" \
    -subj "/CN=leaf.local" > /dev/null 2>&1
  openssl x509 -req -in "$WORK/mtls-server.csr" \
    -CA "$WORK/mtls-ca.pem" -CAkey "$WORK/mtls-ca-key.pem" \
    -out "$WORK/mtls-server-cert.pem" -days 1 \
    -extfile <(printf '%s\n' \
      "subjectAltName=DNS:leaf.local,IP:127.0.0.1" \
      "extendedKeyUsage=serverAuth") > /dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/mtls-client-key.pem" -out "$WORK/mtls-client.csr" \
    -subj "/CN=traefik-provider" > /dev/null 2>&1
  openssl x509 -req -in "$WORK/mtls-client.csr" \
    -CA "$WORK/mtls-ca.pem" -CAkey "$WORK/mtls-ca-key.pem" \
    -out "$WORK/mtls-client-cert.pem" -days 1 \
    -extfile <(printf '%s\n' "extendedKeyUsage=clientAuth") > /dev/null 2>&1

  TP_CA="$WORK/mtls-ca.pem"
  TP_CLIENT_CERT="$WORK/mtls-client-cert.pem"
  TP_CLIENT_KEY="$WORK/mtls-client-key.pem"
  TP_SERVER_NAME="leaf.local"
  export TP_CA TP_CLIENT_CERT TP_CLIENT_KEY TP_SERVER_NAME
}

# S6b leaf simulation: a private CA and a CA-signed server leaf whose only
# identity is a bare IP address (SAN IP:127.0.0.1). A Go client dialing an IP
# address never sends SNI, so the leaf Traefik must serve this certificate
# from its default certificate store and the plugin must verify it by
# serverName=IP alone. Everything is generated into WORK and never committed.
gen_leaf_certs() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/leaf-ca-key.pem" -out "$WORK/leaf-ca.pem" \
    -subj "/CN=S6b Leaf E2E CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" > /dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/leaf-server-key.pem" -out "$WORK/leaf-server.csr" \
    -subj "/CN=127.0.0.1" > /dev/null 2>&1
  openssl x509 -req -in "$WORK/leaf-server.csr" \
    -CA "$WORK/leaf-ca.pem" -CAkey "$WORK/leaf-ca-key.pem" \
    -out "$WORK/leaf-server-cert.pem" -days 1 \
    -extfile <(printf '%s\n' \
      "subjectAltName=IP:127.0.0.1" \
      "extendedKeyUsage=serverAuth") > /dev/null 2>&1

  TP_CA="$WORK/leaf-ca.pem"
  TP_SERVER_NAME="127.0.0.1"
  export TP_CA TP_SERVER_NAME
}

# Unrelated self-signed CA for the negative scenario: chain verification must
# fail while the handshake itself stays healthy (fail-safe, no crash).
gen_wrong_ca() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/wrong-ca-key.pem" -out "$WORK/wrong-ca.pem" \
    -subj "/CN=S6b Wrong E2E CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" > /dev/null 2>&1
}

# S6b EP-TLS: a private CA and a wildcard leaf that the hub serves from its
# default certificate store. The leaf never sees ACME.
gen_eptls_certs() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/eptls-ca-key.pem" -out "$WORK/eptls-ca.pem" \
    -subj "/CN=S6b E2E CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" > /dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/eptls-leaf-key.pem" -out "$WORK/eptls-leaf.csr" \
    -subj "/CN=*.example.com" > /dev/null 2>&1
  openssl x509 -req -in "$WORK/eptls-leaf.csr" \
    -CA "$WORK/eptls-ca.pem" -CAkey "$WORK/eptls-ca-key.pem" \
    -out "$WORK/eptls-leaf-cert.pem" -days 1 \
    -extfile <(printf '%s\n' "subjectAltName=DNS:*.example.com,DNS:example.com") \
    > /dev/null 2>&1

  cat > "$WORK/dynamic.yml" <<EOF
tls:
  stores:
    default:
      defaultCertificate:
        certFile: $WORK/eptls-leaf-cert.pem
        keyFile: $WORK/eptls-leaf-key.pem
EOF

  TP_CA="$WORK/eptls-ca.pem"
  export TP_CA
}

start_mtls_mock() {
  printf 'a\n' > "$WORK/tls-cert-mode"
  TP_TLS_CERT="$WORK/mtls-server-cert.pem" TP_TLS_KEY="$WORK/mtls-server-key.pem" \
  TP_TLS_CLIENT_CA="$WORK/mtls-ca.pem" \
  TP_TLS_MODE_FILE="$WORK/tls-cert-mode" TP_TLS_PORT=18082 \
    python3 "$E2E_DIR/tls_mock.py" > "$WORK/tls-mock.log" 2>&1 &
  MOCK_PID=$!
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

# S6b leaf simulation: a second Traefik (same pinned binary, no plugins) that
# terminates ROUTER-level TLS on a plain entry point (:18082) and proxies
# /api/rawdata to the plain mock. The IP-SAN certificate is served from the
# default store: a Go client dialing an IP address sends no SNI, so this is
# the only certificate the plugin can ever see. The access log proves the
# poll actually traversed the leaf's TLS router.
start_leaf() {
  cat > "$WORK/leaf-dynamic.yml" <<EOF
http:
  routers:
    leaf-api:
      entryPoints:
        - leaf
      rule: "PathPrefix(\`/api/rawdata\`)"
      service: leaf-mock
      tls: {}
  services:
    leaf-mock:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:18080"
tls:
  stores:
    default:
      defaultCertificate:
        certFile: $WORK/leaf-server-cert.pem
        keyFile: $WORK/leaf-server-key.pem
EOF
  cat > "$WORK/leaf-static.yml" <<EOF
entryPoints:
  leaf: {address: ":18082"}
log:
  level: DEBUG
accessLog:
  filePath: $WORK/leaf-access.log
providers:
  file:
    filename: $WORK/leaf-dynamic.yml
    watch: true
EOF
  ( cd "$PLUGIN_ROOT" && exec "$TRAEFIK_BIN" --configFile="$WORK/leaf-static.yml" ) \
    > "$WORK/leaf-traefik.log" 2>&1 &
  LEAF_PID=$!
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

# S6b tls-leaf: the mock is reachable only through the leaf's TLS router, so
# the leaf access log is the proof that the poll traversed it.
wait_leaf_access() {
  local i
  for i in $(seq 1 80); do
    grep -q 'api/rawdata' "$WORK/leaf-access.log" 2>/dev/null && return 0
    sleep 0.25
  done
  fail "leaf access log shows no /api/rawdata request: poll did not traverse the TLS router"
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

# Chaos scenarios must finish without a recovered panic. The `panic` scenario
# is deliberately excluded; it is the only one that injects one on purpose.
audit_no_panic() {
  local hits
  hits="$(grep -nE 'panic in poll cycle|panic in plugin routine|panic in fetch|runtime error:' \
    "$WORK/traefik.log" 2>/dev/null || true)"
  [[ -z "$hits" ]] || fail "panic in chaos scenario: $hits"
}

# Stronger secret audit for the certificate-rotation scenario: no PEM blocks,
# no PEM-shaped base64 body and no auth token anywhere in the captured logs.
audit_secret_material() {
  local hits
  hits="$(grep -nE 'BEGIN CERTIFICATE|PRIVATE KEY|-----BEGIN|MIID[A-Za-z0-9+/]{20,}' \
    "$WORK"/*.log 2>/dev/null || true)"
  [[ -z "$hits" ]] || fail "cert/key material leaked into logs: $hits"
  hits="$(grep -nF -- "$SECRET" "$WORK"/*.log 2>/dev/null || true)"
  [[ -z "$hits" ]] || fail "auth token leaked into logs: $hits"
}

log_count() {
  local count
  count="$(grep -cF -- "$1" "$WORK/traefik.log" 2>/dev/null || true)"
  printf '%s' "${count:-0}"
}

# Poll cadence and dedupe assertions need counts, not just presence. Steps are
# 0.25s so every helper has its own bounded wait (120 steps = 30s).
wait_log_count() {
  local needle="$1" want="$2" steps="${3:-120}" count=0 i
  for i in $(seq 1 "$steps"); do
    count="$(log_count "$needle")"
    (( count >= want )) && return 0
    sleep 0.25
  done
  fail "expected >= $want log lines matching '$needle', got $count"
}

wait_new_log_count() {
  local needle="$1" before="$2" steps="${3:-120}" count=0 i
  for i in $(seq 1 "$steps"); do
    count="$(log_count "$needle")"
    (( count > before )) && return 0
    sleep 0.25
  done
  fail "no new log line matching '$needle' after $before"
}

# Two fixed strings on one log line: used to prove the explicit empty config
# reaches the plugin provider, not just that the router list happens to shrink.
wait_log_pair() {
  local first="$1" second="$2" steps="${3:-120}" i
  for i in $(seq 1 "$steps"); do
    if grep -F -- "$first" "$WORK/traefik.log" 2>/dev/null | grep -Fq -- "$second"; then
      return 0
    fi
    sleep 0.25
  done
  fail "no log line containing both '$first' and '$second'"
}

# Sample the published configuration throughout an outage: a single snapshot
# taken after recovery would not prove that no router vanished mid-outage.
router_present_for() {
  local seconds="$1" router="$2" i
  for i in $(seq 1 "$seconds"); do
    if ! api_ready || ! has_router "$router"; then
      fail "router '$router' disappeared from published configuration during outage"
    fi
    sleep 1
  done
}

# S6b EP-TLS: the hub must terminate TLS on websecure with the default-store
# certificate and verify against the private CA (no ACME involved). Also
# proves a real HTTPS round trip through the -secure router's entry point.
verify_eptls_tls() {
  local i verify subject code
  for i in $(seq 1 80); do
    verify="$(echo | openssl s_client -connect 127.0.0.1:5181 \
      -servername secure.example.com -CAfile "$TP_CA" 2>/dev/null \
      | grep -E 'Verify return code' || true)"
    [[ "$verify" == *"0 (ok)"* ]] && break
    sleep 0.25
  done
  [[ "$verify" == *"0 (ok)"* ]] ||
    fail "websecure TLS did not verify against the private CA: ${verify:-no handshake}"

  subject="$(echo | openssl s_client -connect 127.0.0.1:5181 \
    -servername secure.example.com -CAfile "$TP_CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null || true)"
  grep -q 'example.com' <<<"$subject" ||
    fail "default-store certificate has an unexpected subject: ${subject:-none}"

  code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$TP_CA" \
    --resolve secure.example.com:5181:127.0.0.1 \
    "https://secure.example.com:5181/" || true)"
  [[ -n "$code" && "$code" != "000" ]] ||
    fail "no HTTP answer over the TLS entry point (code: ${code:-none})"
}

# S6b tls-leaf: the leaf must serve the IP-SAN certificate from its default
# store when the client sends no SNI (Go never sends SNI for an IP address).
# This is exactly the handshake the plugin's Go TLS client performs on the
# poll, verified here independently with openssl (no -servername flag).
verify_leaf_no_sni() {
  local i verify subject
  for i in $(seq 1 80); do
    verify="$(echo | openssl s_client -connect 127.0.0.1:18082 -CAfile "$TP_CA" 2>/dev/null \
      | grep -E 'Verify return code' || true)"
    [[ "$verify" == *"0 (ok)"* ]] && break
    sleep 0.25
  done
  [[ "$verify" == *"0 (ok)"* ]] ||
    fail "leaf TLS did not verify against the private CA without SNI: ${verify:-no handshake}"

  subject="$(echo | openssl s_client -connect 127.0.0.1:18082 -CAfile "$TP_CA" 2>/dev/null \
    | openssl x509 -noout -subject 2>/dev/null || true)"
  grep -q '127.0.0.1' <<<"$subject" ||
    fail "no-SNI handshake did not get the IP-SAN default-store certificate: ${subject:-none}"
}

# S6b scheme-fix regression under Yaegi v2: while the leaf's tls block is
# active, every published service must still target the plain-HTTP webPort.
# The old semantics upgraded the backend scheme to https and answered the
# whole @plugin traffic with 502s.
assert_published_urls_http() {
  local urls bad
  urls="$(jq -r '[.services | to_entries[]
      | select(.key | endswith("@plugin-traefik-provider"))
      | .value.loadBalancer.servers[]?.url] | unique | .[]' \
    "$WORK/api.json" 2>/dev/null || true)"
  [[ -n "$urls" ]] || fail "no published service URLs found in rawdata"
  bad="$(grep -- '^https://' <<<"$urls" || true)"
  [[ -z "$bad" ]] ||
    fail "published service URL uses https while the leaf tls block is active: $bad"
  echo "published service URLs (must stay plain http): $urls"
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
  secure-eptls)
    # S6b: secureEntryPoints WITHOUT tlsResolver. The -secure twin must be
    # published with no tls block of its own and terminate TLS on the
    # entry point configuration (EP-level http.tls plus the wildcard
    # default-store certificate from a private CA, no ACME).
    gen_eptls_certs
    TP_DYNAMIC="$WORK/dynamic.yml" render_static secure-eptls
    start_plain_mock s4-secure
    start_traefik
    wait_api
    wait_router 'secure-127_0_0_1__18080-secure'
    # Traefik reflects the inherited entrypoint TLS as an empty "tls: {}";
    # what must be absent is any router-level TLS source (resolver/options).
    jq -e '.routers["secure-127_0_0_1__18080-secure@plugin-traefik-provider"].tls | has("certResolver") or has("options") or has("domains") | not' \
      "$WORK/api.json" > /dev/null || fail "-secure twin must not carry a router-level TLS block"
    jq -e '.routers["secure-127_0_0_1__18080-secure@plugin-traefik-provider"].entryPoints == ["websecure"]' \
      "$WORK/api.json" > /dev/null || fail "-secure twin is not on the configured entry point"
    jq -e --arg m 'http2https-127_0_0_1__18080@plugin-traefik-provider' \
      '.middlewares[$m].redirectScheme.permanent == true' \
      "$WORK/api.json" > /dev/null || fail "redirect middleware is missing or not permanent"
    verify_eptls_tls
    ;;
  mtls)
    # S3/S6b spike, positive case: the leaf requires a client certificate
    # signed by its CA. The plugin presents certFile/keyFile, the poll
    # succeeds and the configuration is published.
    gen_mtls
    render_static mtls
    start_mtls_mock
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18082'
    wait_log 'poll: endpoints 1/1 reached'
    grep -qF 'client_cert_present=True' "$WORK/tls-mock.log" 2>/dev/null ||
      fail "client certificate was not presented to the leaf"
    grep -qF 'token_present=True' "$WORK/tls-mock.log" 2>/dev/null ||
      fail "auth header not sent"
    audit_secret_material
    audit_no_panic
    ;;
  mtls-no-cert)
    # Negative case: the same leaf, but the plugin has no client
    # certificate. The handshake must be refused by the leaf, the plugin
    # must enter fail-safe without crashing and log a readable error.
    gen_mtls
    render_static mtls-unsigned
    start_mtls_mock
    start_traefik
    wait_api
    wait_log 'remote error: tls:'
    wait_no_router 'whoami-127_0_0_1__18082'
    wait_log 'poll: endpoints 0/1 reached'
    api_ready || fail "Traefik API stopped serving after a failed handshake"
    grep -qF 'client_cert_present=True' "$WORK/tls-mock.log" 2>/dev/null &&
      fail "leaf accepted a request without a client certificate"
    audit_secret_material
    audit_no_panic
    ;;
  tls-conflict)
    # S6b: pinSha256 together with caFile is a startup error — one trust
    # anchor per endpoint. The provider must not start and must say why.
    gen_mtls
    render_static tls-conflict
    start_mtls_mock
    start_traefik
    wait_log 'mutually exclusive'
    ;;
  tls-leaf)
    # S6b leaf simulation, positive case: router-level TLS on a PLAIN entry
    # point of a second Traefik, serving an IP-SAN certificate from the
    # default store. Go never sends SNI for an IP address, so the plugin
    # (serverName = the bare IP, caFile = the private CA) must complete the
    # handshake with no SNI at all and verify the default-store certificate.
    # Also pins the S6b scheme fix under Yaegi v2: the published backend URL
    # stays plain http:// while the leaf's tls block is active.
    gen_leaf_certs
    render_static leaf
    start_plain_mock default
    start_leaf
    start_traefik
    wait_api
    verify_leaf_no_sni
    wait_router 'whoami-127_0_0_1__18082'
    wait_log 'poll: endpoints 1/1 reached'
    # The only path to the mock goes through the leaf's TLS router, so its
    # access log proves the poll traversed it (and that Traefik forwarded
    # the auth header untouched).
    wait_leaf_access
    assert_published_urls_http
    audit_secret_material
    audit_no_panic
    ;;
  tls-leaf-badca)
    # Negative case: the same leaf, but the plugin trusts the wrong CA. The
    # handshake must fail chain verification, nothing may be published, and
    # the provider must stay fail-safe (readable error, no crash, Traefik
    # keeps serving its API).
    gen_leaf_certs
    gen_wrong_ca
    TP_CA="$WORK/wrong-ca.pem"
    export TP_CA
    render_static leaf
    start_plain_mock default
    start_leaf
    start_traefik
    wait_api
    wait_log 'certificate signed by unknown authority'
    wait_log 'poll: endpoints 0/1 reached'
    wait_no_router 'whoami-127_0_0_1__18082'
    api_ready || fail "Traefik API stopped serving after failed TLS verification"
    audit_secret_material
    audit_no_panic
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
  flapping)
    render_static baseline
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    wait_log 'poll: endpoints 1/1 reached'

    # Down: the listener is closed, so the poll fails with ECONNREFUSED.
    # Fail-safe must keep the last good config for the whole outage.
    printf 'refuse\n' > "$WORK/mock-mode"
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1)' 2 160
    wait_log_count 'every endpoint failed; keeping last known configuration' 2 160
    router_present_for 4 'whoami-127_0_0_1__18080'
    no_log 'stale snapshot expired'

    # Up: recovery must happen within two poll intervals of the restore,
    # counted from the status lines rather than from wall-clock time.
    printf 'default\n' > "$WORK/mock-mode"
    before="$(log_count 'poll: ')"
    ok_before="$(log_count 'poll: endpoints 1/1 reached')"
    wait_new_log_count 'poll: endpoints 1/1 reached' "$ok_before" 160
    after="$(log_count 'poll: ')"
    (( after - before <= 2 )) || fail "recovery needed $((after - before)) polls (max 2)"

    # Repeat the down/up cycle against the same provider instance.
    printf 'refuse\n' > "$WORK/mock-mode"
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1)' 4 200
    router_present_for 3 'whoami-127_0_0_1__18080'
    printf 'default\n' > "$WORK/mock-mode"
    before="$(log_count 'poll: ')"
    ok_before="$(log_count 'poll: endpoints 1/1 reached')"
    wait_new_log_count 'poll: endpoints 1/1 reached' "$ok_before" 160
    after="$(log_count 'poll: ')"
    (( after - before <= 2 )) || fail "second recovery needed $((after - before)) polls (max 2)"

    audit_no_panic
    ;;
  malformed-json)
    render_static baseline
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    before="$(log_count 'poll: endpoints 1/1 reached')"
    printf 'malformed\n' > "$WORK/mock-mode"
    wait_log_count 'could not decode response' 1 160
    wait_log_count 'every endpoint failed; keeping last known configuration' 1 160
    router_present_for 3 'whoami-127_0_0_1__18080'
    no_log 'stale snapshot expired'

    printf 'default\n' > "$WORK/mock-mode"
    wait_new_log_count 'poll: endpoints 1/1 reached' "$before" 160
    wait_router 'whoami-127_0_0_1__18080'
    audit_no_panic
    ;;
  truncated-json)
    render_static baseline
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    before="$(log_count 'poll: endpoints 1/1 reached')"
    printf 'truncated\n' > "$WORK/mock-mode"
    wait_log_count 'could not decode response' 1 160
    wait_log 'unexpected EOF'
    wait_log_count 'every endpoint failed; keeping last known configuration' 1 160
    router_present_for 3 'whoami-127_0_0_1__18080'
    no_log 'stale snapshot expired'

    printf 'default\n' > "$WORK/mock-mode"
    wait_new_log_count 'poll: endpoints 1/1 reached' "$before" 160
    wait_router 'whoami-127_0_0_1__18080'
    audit_no_panic
    ;;
  slow-endpoint)
    render_static slow
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    wait_log 'poll: endpoints 1/1 reached'
    before="$(log_count 'poll: endpoints 1/1 reached')"

    # The mock replies after 2s, connTimeout is 300ms: the fetch must time
    # out. Three failed polls in a short window prove the 1s tick cadence is
    # preserved instead of one poll blocking for the full response delay.
    printf 'slow\n' > "$WORK/mock-mode"
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1)' 1 160
    first="$(date +%s)"
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1)' 3 200
    third="$(date +%s)"
    span=$((third - first))
    (( span >= 2 && span <= 7 )) || fail "poll cadence broken: 2 more failed polls took ${span}s"
    wait_log_count 'every endpoint failed; keeping last known configuration' 2 200
    router_present_for 2 'whoami-127_0_0_1__18080'

    printf 'default\n' > "$WORK/mock-mode"
    wait_new_log_count 'poll: endpoints 1/1 reached' "$before" 200
    wait_router 'whoami-127_0_0_1__18080'
    audit_no_panic
    ;;
  all-down)
    render_static baseline
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    wait_log 'poll: endpoints 1/1 reached'
    before="$(log_count 'poll: endpoints 1/1 reached')"

    # No staleTimeout in this config: client.go keeps no expiring cache, and
    # the provider must hold lastGood indefinitely (no TTL withdrawal).
    printf 'refuse\n' > "$WORK/mock-mode"
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1)' 4 200
    wait_log_count 'every endpoint failed; keeping last known configuration' 4 200
    router_present_for 5 'whoami-127_0_0_1__18080'
    no_log 'stale snapshot expired'
    no_log 'stale timeout elapsed'

    printf 'default\n' > "$WORK/mock-mode"
    wait_new_log_count 'poll: endpoints 1/1 reached' "$before" 160
    wait_router 'whoami-127_0_0_1__18080'
    audit_no_panic
    ;;
  all-down-ttl)
    render_static stale
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    wait_log 'poll: endpoints 1/1 reached'

    printf 'refuse\n' > "$WORK/mock-mode"
    wait_log_count 'poll: endpoints 0/1 reached (stale 1, failed 0)' 1 160
    router_present_for 3 'whoami-127_0_0_1__18080'

    # TTL path: client.go expires the cached snapshot, the provider publishes
    # an explicit empty configuration and Traefik withdraws the routers.
    wait_log 'stale snapshot expired after 5s'
    wait_log 'stale timeout elapsed for 1 endpoint(s)'
    # Traefik inserts ANSI resets inside the key=value pair, so match the
    # provider name as a separate fixed string on the same line.
    wait_log_pair '{"http":{},"tcp":{},"udp":{}}' 'plugin-traefik-provider'
    wait_no_router 'whoami-127_0_0_1__18080'
    wait_log 'poll: endpoints 0/1 reached (stale 0, failed 1), routers 0 published'

    printf 'default\n' > "$WORK/mock-mode"
    wait_log 'poll: endpoints 1/1 reached'
    wait_router 'whoami-127_0_0_1__18080'
    audit_no_panic
    ;;
  warn-dedupe)
    render_static baseline
    start_plain_mock default
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18080'
    warn='router "weighted@file" skipped: service "weighted@file" type "weighted" cannot be copied to this provider'

    # A persistent unsupported-service condition warns once, even across
    # several consecutive polls (commit 899dd7e).
    before="$(log_count 'poll: ')"
    printf 'unsupported\n' > "$WORK/mock-mode"
    wait_log "$warn"
    wait_log_count 'poll: ' $((before + 3)) 200
    (( $(log_count "$warn") == 1 )) || fail "steady-state WARN repeated: $(log_count "$warn")"

    # The condition disappears: prune re-arms the dedupe key.
    printf 'default\n' > "$WORK/mock-mode"
    cleared="$(log_count 'poll: ')"
    wait_log_count 'poll: ' $((cleared + 2)) 160
    (( $(log_count "$warn") == 1 )) || fail "WARN changed while condition was absent"

    # Its return must produce exactly one new WARN, then stay quiet again.
    printf 'unsupported\n' > "$WORK/mock-mode"
    wait_log_count "$warn" 2 200
    rearmed="$(log_count 'poll: ')"
    wait_log_count 'poll: ' $((rearmed + 2)) 160
    (( $(log_count "$warn") == 2 )) || fail "re-armed WARN repeated: $(log_count "$warn")"
    wait_router 'whoami-127_0_0_1__18080'
    audit_no_panic
    ;;
  pin-rotate)
    gen_certs
    render_static tls-auth
    start_tls_mock a
    start_traefik
    wait_api
    wait_router 'whoami-127_0_0_1__18082'
    grep -qF 'token_present=True' "$WORK/tls-mock.log" 2>/dev/null || fail "auth header not sent"

    # Rotate the leaf certificate while the provider is running: pinning must
    # reject it, lastGood must stay published and no key/cert PEM may appear.
    printf 'b\n' > "$WORK/tls-cert-mode"
    wait_log 'certificate pin mismatch'
    wait_log 'keeping last known configuration'
    wait_router 'whoami-127_0_0_1__18082'
    audit_secret_material
    audit_no_panic
    ;;
  *)
    fail "unknown scenario '$SCENARIO'"
    ;;
esac

audit_logs
echo "OK [$SCENARIO]: assertions and log audit passed"
