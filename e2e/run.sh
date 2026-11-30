#!/usr/bin/env bash
# One security E2E scenario against a real Traefik v3.8.0 binary (Yaegi v2).
#
# Usage: TRAEFIK_BIN=/path/to/traefik bash e2e/run.sh <scenario>
# Scenarios: baseline enforce warn tls-auth badpin noauth insecure panic stale
# secure secure-eptls mtls mtls-no-cert tls-conflict tls-leaf tls-leaf-badca
# tls-leaf-sni tls-leaf-sni-nocert middleware mw-multifield mw-chain flapping
# malformed-json truncated-json slow-endpoint all-down all-down-ttl warn-dedupe
# pin-rotate maxrouters-off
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
    if [[ -f "$WORK/leaf-traefik.log" ]]; then
      echo "--- leaf-traefik.log (ERR/WRN, tail) ---" >&2
      sed 's/\x1b\[[0-9;]*m//g' "$WORK/leaf-traefik.log" 2>/dev/null |
        grep -E ' ERR | WRN ' | tail -n 20 >&2 || true
      echo "--- leaf-access.log (tail) ---" >&2
      tail -n 10 "$WORK/leaf-access.log" 2>/dev/null >&2 || true
    fi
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

# S6b round 3 (E1): the transition state of the deployment plan on a real
# Traefik. One private CA signs a server certificate whose ONLY identity is the
# DNS name leaf.local (no IP SAN) and the hub's client certificate. The server
# certificate is NOT the default one: the leaf holds a separate, self-signed
# and CA-untrusted default-store certificate, so leaf.local is only ever
# served when a client asks for it by SNI. A client that does not send SNI
# gets the default certificate and cannot verify it against the CA.
# Everything is generated into WORK and never committed.
gen_sni_certs() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/sni-ca-key.pem" -out "$WORK/sni-ca.pem" \
    -subj "/CN=S6b SNI E2E CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" > /dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/sni-server-key.pem" -out "$WORK/sni-server.csr" \
    -subj "/CN=leaf.local" > /dev/null 2>&1
  openssl x509 -req -in "$WORK/sni-server.csr" \
    -CA "$WORK/sni-ca.pem" -CAkey "$WORK/sni-ca-key.pem" \
    -out "$WORK/sni-server-cert.pem" -days 1 \
    -extfile <(printf '%s\n' \
      "subjectAltName=DNS:leaf.local" \
      "extendedKeyUsage=serverAuth") > /dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK/sni-client-key.pem" -out "$WORK/sni-client.csr" \
    -subj "/CN=traefik-provider" > /dev/null 2>&1
  openssl x509 -req -in "$WORK/sni-client.csr" \
    -CA "$WORK/sni-ca.pem" -CAkey "$WORK/sni-ca-key.pem" \
    -out "$WORK/sni-client-cert.pem" -days 1 \
    -extfile <(printf '%s\n' "extendedKeyUsage=clientAuth") > /dev/null 2>&1
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$WORK/sni-default-key.pem" -out "$WORK/sni-default-cert.pem" \
    -subj "/CN=leaf-default" -addext "subjectAltName=IP:127.0.0.1" \
    > /dev/null 2>&1

  TP_CA="$WORK/sni-ca.pem"
  TP_CLIENT_CERT="$WORK/sni-client-cert.pem"
  TP_CLIENT_KEY="$WORK/sni-client-key.pem"
  TP_SERVER_NAME="leaf.local"
  export TP_CA TP_CLIENT_CERT TP_CLIENT_KEY TP_SERVER_NAME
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
  run_leaf
}

# S6b round 3 (E1): the transition state of the deployment plan, on a real
# Traefik. ONE plain entry point (:18082) carries TWO routers side by side: a
# plain one (no tls) and a TLS one with router-level tls.options that require
# a client certificate (mTLS).
#
# Two Traefik 3.8.0 rules shape this config:
#
#   - A router's TLS options are selected by SNI, from the Host matchers of
#     its rule. A rule without a Host matcher gets the default options ("No
#     domain found in rule ..., the TLS option ... cannot be applied") and
#     mTLS is silently NOT enforced, so the TLS router names the DNS name.
#   - Routing happens after the handshake, on the Host header. The plugin
#     dials the IP, so its Host header is the IP: the rule names it too.
#
# The leaf.local certificate comes from tls.certificates and is selected by
# SNI only; the store's default certificate is a different, CA-untrusted one.
# (The store is named on the certificate on purpose: without it Traefik logs
# at DEBUG that it falls back to the default store, quoting a PEM marker.)
start_leaf_sni() {
  cat > "$WORK/leaf-dynamic.yml" <<EOF
http:
  routers:
    leaf-api:
      entryPoints:
        - leaf
      rule: "(Host(\`leaf.local\`) || Host(\`127.0.0.1\`)) && PathPrefix(\`/api/rawdata\`)"
      service: leaf-mock
      tls:
        options: leaf-mtls
    leaf-plain:
      entryPoints:
        - leaf
      rule: "PathPrefix(\`/\`)"
      service: leaf-mock
  services:
    leaf-mock:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:18080"
tls:
  certificates:
    - certFile: $WORK/sni-server-cert.pem
      keyFile: $WORK/sni-server-key.pem
      stores:
        - default
  stores:
    default:
      defaultCertificate:
        certFile: $WORK/sni-default-cert.pem
        keyFile: $WORK/sni-default-key.pem
  options:
    leaf-mtls:
      clientAuth:
        clientAuthType: RequireAndVerifyClientCert
        caFiles:
          - $WORK/sni-ca.pem
EOF
  run_leaf
}

# run_leaf starts the second Traefik (same pinned binary, no plugins) with the
# dynamic config written to leaf-dynamic.yml and an access log.
run_leaf() {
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

plugin_router_count() {
  jq '[.routers // {} | keys[] | select(endswith("@plugin-traefik-provider"))] | length' \
    "$WORK/api.json" 2>/dev/null || echo 0
}

# Traefik applies a provider's configuration asynchronously: the plugin's own
# status line can already report a snapshot that the API has not listed yet.
wait_plugin_router_count() {
  local want="$1" i
  for i in $(seq 1 80); do
    if api_ready && [[ "$(plugin_router_count)" == "$want" ]]; then return 0; fi
    sleep 0.25
  done
  fail "expected $want routers @plugin-traefik-provider in rawdata, found $(plugin_router_count)"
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

# Waits for a line in the leaf access log (common format): "GET <path>
# <protocol>" answered with <status> by router <router>.
wait_leaf_access_line() {
  local path="$1" protocol="$2" status="$3" router="$4" i
  for i in $(seq 1 80); do
    if grep -F -- "\"GET $path $protocol\" $status" "$WORK/leaf-access.log" 2>/dev/null |
      grep -Fq -- "\"$router\""; then
      return 0
    fi
    sleep 0.25
  done
  fail "leaf access log has no '$path $protocol -> $status via $router' line"
}

# S6b round 3 (E1): the leaf must serve the leaf.local certificate by SNI and
# bind the router's TLS options (client certificate) to that name. Three
# probes with openssl pin down what does the work:
#
#   - SNI leaf.local + client certificate: verified against the private CA;
#   - no SNI, and an unknown SNI: the DEFAULT-store certificate, which is not
#     leaf.local and not CA-signed -- so the poll can only verify because it
#     sends SNI;
#   - SNI leaf.local WITHOUT a client certificate: the handshake is refused
#     with "certificate required". stdin is held open for a second so the
#     alert is read before s_client exits.
verify_leaf_sni() {
  local i out

  for i in $(seq 1 80); do
    out="$(echo | openssl s_client -connect 127.0.0.1:18082 -servername leaf.local \
      -CAfile "$TP_CA" -cert "$TP_CLIENT_CERT" -key "$TP_CLIENT_KEY" 2>/dev/null || true)"
    grep -q 'Verify return code: 0 (ok)' <<<"$out" && break
    sleep 0.25
  done
  grep -q 'subject=CN=leaf.local' <<<"$out" ||
    fail "SNI leaf.local did not get the leaf.local certificate: $(grep '^subject=' <<<"$out")"
  grep -q 'Verify return code: 0 (ok)' <<<"$out" ||
    fail "leaf.local certificate did not verify against the private CA: $(grep 'Verify return' <<<"$out")"

  for sni in other.local ""; do
    out="$(echo | openssl s_client -connect 127.0.0.1:18082 ${sni:+-servername "$sni"} \
      -cert "$TP_CLIENT_CERT" -key "$TP_CLIENT_KEY" 2>/dev/null || true)"
    grep -q 'subject=CN=leaf-default' <<<"$out" ||
      fail "SNI '${sni:-<none>}' did not get the default-store certificate: $(grep '^subject=' <<<"$out")"
    if grep -q 'subject=CN=leaf.local' <<<"$out"; then
      fail "leaf.local certificate served without asking for it by SNI"
    fi
  done

  out="$(( sleep 1; echo ) | openssl s_client -connect 127.0.0.1:18082 -servername leaf.local \
    -CAfile "$TP_CA" 2>&1 || true)"
  grep -q 'alert certificate required' <<<"$out" ||
    fail "leaf accepted the TLS handshake without a client certificate: $(grep -E 'alert|error|DONE' <<<"$out")"
}

# B1: the startup probe of the plain-HTTP webPort must not carry the auth
# credential. In the scenarios that use it, the mock on 18080 is that
# webPort: "/" is only ever requested by the probe, while the poll (forwarded
# by the leaf Traefik) must still authenticate.
assert_web_probe_without_token() {
  grep -qF 'path=/ token_present=False' "$WORK/mock.log" 2>/dev/null ||
    fail "webPort probe not seen, or it arrived without its report: $(grep -F 'path=/ ' "$WORK/mock.log" 2>/dev/null | head -n 3)"
  if grep -qF 'path=/ token_present=True' "$WORK/mock.log" 2>/dev/null; then
    fail "auth credential sent in clear text to the plain-HTTP webPort probe"
  fi
  grep -qF 'path=/api/rawdata token_present=True' "$WORK/mock.log" 2>/dev/null ||
    fail "the poll through the leaf did not carry the auth credential"
}

# A1: nothing under a forwardAuth key, anywhere in the hub's rawdata.
assert_no_forward_auth() {
  local hits
  hits="$(jq -c '[paths | select(.[-1] == "forwardAuth")]' "$WORK/api.json" 2>/dev/null || true)"
  [[ "$hits" == "[]" ]] || fail "forwardAuth reached the hub rawdata: $hits"
  if grep -qF 'evil' "$WORK/api.json" 2>/dev/null; then
    fail "the smuggled forwardAuth address reached the hub rawdata"
  fi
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
    # B1: that header belongs to the poll. The probe of the plain-HTTP
    # webPort (the mock on 18080) must arrive without it.
    assert_web_probe_without_token
    audit_secret_material
    audit_no_panic
    ;;
  tls-leaf-sni)
    # S6b round 3 (E1), positive: the transition state of the deployment plan
    # on a real Traefik 3.8.0. One plain entry point of the leaf carries a
    # plain router and a TLS router with router-level TLS options (client
    # certificate required) side by side. The hub dials the IP and identifies
    # as leaf.local: Go sends SNI for a ServerName that is a name, so the leaf
    # serves the SNI-selected certificate -- not the default-store one -- and
    # applies the mTLS options bound to that name.
    gen_sni_certs
    render_static leaf-sni
    start_plain_mock default
    start_leaf_sni
    start_traefik
    wait_api
    verify_leaf_sni
    wait_router 'whoami-127_0_0_1__18082'
    wait_log 'poll: endpoints 1/1 reached'
    # The poll traversed the leaf's TLS router: the mock behind the leaf is
    # only reachable through it, and the line carries the TLS router's name
    # over HTTP/2 (negotiated on the TLS side of the entry point).
    wait_leaf_access_line '/api/rawdata' 'HTTP/2.0' 200 'leaf-api@file'
    assert_published_urls_http
    # Parallel operation on the same entry point: while the plugin keeps
    # polling over TLS, a plain-HTTP request for the same path is answered by
    # the plain router (200), not by the TLS one.
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
      http://127.0.0.1:18082/api/rawdata || true)"
    [[ "$code" == "200" ]] ||
      fail "plain HTTP on the leaf entry point answered ${code:-nothing}, expected 200 from the plain router"
    wait_leaf_access_line '/api/rawdata' 'HTTP/1.1' 200 'leaf-plain@file'
    assert_web_probe_without_token
    audit_secret_material
    audit_no_panic
    ;;
  tls-leaf-sni-nocert)
    # Negative: the same leaf, SNI and CA, but the plugin has no client
    # certificate. The TLS router requires one, so the handshake is refused
    # and the provider stays fail-safe: nothing published, no crash, Traefik
    # keeps serving its API.
    gen_sni_certs
    render_static leaf-sni-nocert
    start_plain_mock default
    start_leaf_sni
    start_traefik
    wait_api
    wait_log 'remote error: tls: certificate required'
    wait_log 'poll: endpoints 0/1 reached'
    wait_no_router 'whoami-127_0_0_1__18082'
    no_log 'poll: endpoints 1/1 reached'
    # No handshake completed, so no request ever reached the leaf's routers
    # or the mock behind them.
    if grep -q 'api/rawdata' "$WORK/leaf-access.log" 2>/dev/null; then
      fail "a poll reached the leaf's TLS router without a client certificate"
    fi
    if grep -qF 'path=/api/rawdata' "$WORK/mock.log" 2>/dev/null; then
      fail "the poll reached the mock behind the leaf without a client certificate"
    fi
    api_ready || fail "Traefik API stopped serving after a failed handshake"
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
  mw-multifield)
    # S6b round 3 (E2 / A1): a leaf definition that sets TWO middleware
    # types, an allowed one (retry) and a blocked one (forwardAuth). It used
    # to pass the allow list as "retry" and publish the forwardAuth with it.
    # The middleware is skipped with a WARN naming both types, the router is
    # published without it and nothing under forwardAuth reaches the hub.
    render_static baseline
    start_plain_mock mw-multifield
    start_traefik
    wait_api
    wait_router 'bao-127_0_0_1__18080'
    wait_log 'middleware "bao-gate@file" skipped for router "bao@file": 2 middleware types set (retry, forwardAuth), exactly one is required'

    suffix='127_0_0_1__18080'
    jq -e --arg r "bao-$suffix@plugin-traefik-provider" \
      '((.routers[$r].middlewares // []) | length) == 0' \
      "$WORK/api.json" > /dev/null || fail "router published with the multi-type middleware attached"
    jq -e '[((.middlewares // {}) | keys[]) | select(contains("bao-gate"))] | length == 0' \
      "$WORK/api.json" > /dev/null || fail "the multi-type middleware definition was published"
    assert_no_forward_auth
    # The rejection names the real reason, not an allow-list miss.
    no_log 'not in passthroughMiddlewares'
    ;;
  mw-chain)
    # S6b round 4 (N5/N1): the first scenario that runs a middleware CHAIN
    # under Yaegi v2 (chain recursion never had E2E coverage). Positive: a
    # chain that nests another chain is copied with remapped member
    # references and the poll stays healthy. Negative (N1): a chain that
    # LOSES the bare-name competition must not lend its members a vote --
    # chain@file references allow@docker but loses "chain" to chain@docker
    # ("@docker" sorts before "@file"), and its member used to take the
    # published "allow" name away from the allow@file that bao-direct
    # references directly, leaving that router published without allowlist.
    render_static mw-chain
    start_plain_mock mw-chain
    start_traefik
    wait_api
    wait_router 'bao-chain-127_0_0_1__18080'
    wait_router 'bao-collide-127_0_0_1__18080'
    wait_router 'bao-direct-127_0_0_1__18080'
    wait_log 'poll: endpoints 1/1 reached'
    wait_log 'middleware name collision: source keys "chain@docker" and "chain@file"'

    suffix='127_0_0_1__18080'
    chain="mw-chain-$suffix@plugin-traefik-provider"
    inner="mw-inner-$suffix@plugin-traefik-provider"
    ip="mw-ip-$suffix@plugin-traefik-provider"
    headers="mw-headers-$suffix@plugin-traefik-provider"

    # Positive: the chain and its nested chain are copied with remapped
    # member references, and the leaf definitions survive the rewrite.
    jq -e --arg r "bao-chain-$suffix@plugin-traefik-provider" --arg m "$chain" \
      '.routers[$r].middlewares == [$m]' \
      "$WORK/api.json" > /dev/null || fail "published chain router does not reference the endpoint-scoped chain"
    jq -e --arg m "$chain" --arg ip "$ip" --arg inner "$inner" \
      '.middlewares[$m].chain.middlewares == [$ip, $inner]' \
      "$WORK/api.json" > /dev/null || fail "chain members were not remapped to endpoint-scoped names"
    jq -e --arg m "$inner" --arg h "$headers" \
      '.middlewares[$m].chain.middlewares == [$h]' \
      "$WORK/api.json" > /dev/null || fail "the nested chain member was not remapped"
    jq -e --arg m "$ip" \
      '.middlewares[$m].ipAllowList.sourceRange == ["10.0.0.0/8"]' \
      "$WORK/api.json" > /dev/null || fail "the chain leaf lost its ipAllowList sourceRange"

    # Negative (N1): chain@docker wins the bare "chain" name; the losing
    # chain@file's member (allow@docker) must not take the "allow" name.
    chain_won="chain-$suffix@plugin-traefik-provider"
    jq -e --arg r "bao-collide-$suffix@plugin-traefik-provider" --arg m "$chain_won" \
      '.routers[$r].middlewares == [$m]' \
      "$WORK/api.json" > /dev/null || fail "the chain collision winner is not what bao-collide references"
    jq -e --arg m "$chain_won" --arg c "compress-$suffix@plugin-traefik-provider" \
      '.middlewares[$m].chain.middlewares == [$c]' \
      "$WORK/api.json" > /dev/null || fail "the winning chain@docker was not copied with remapped members"
    jq -e --arg r "bao-direct-$suffix@plugin-traefik-provider" --arg m "allow-$suffix@plugin-traefik-provider" \
      '.routers[$r].middlewares == [$m]' \
      "$WORK/api.json" > /dev/null || fail "bao-direct lost its directly referenced allow@file (N1 regression)"
    jq -e --arg m "allow-$suffix@plugin-traefik-provider" \
      '.middlewares[$m].ipAllowList.sourceRange == ["10.99.0.0/16"]' \
      "$WORK/api.json" > /dev/null || fail "the published allow is not the directly referenced allow@file"
    jq -e '[.middlewares | keys[] | select(startswith("allow-"))] | length == 1' \
      "$WORK/api.json" > /dev/null || fail "the losing chain's member allow@docker was published under the allow name"
    no_log 'keeping "allow@docker"'

    jq -r --arg r "$chain" \
      '"published \($r): \(.middlewares[$r].chain.middlewares | tojson)"' \
      "$WORK/api.json"
    jq -r --arg m "allow-$suffix@plugin-traefik-provider" \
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
  maxrouters-off)
    # S6b round 3 (E3 / A3): maxRouters (default 500) with NO policy block,
    # the default configuration. The limit used to be skipped whenever the
    # mode was off, so a leaf could publish any number of routers and the
    # only bound was the 32 MiB body limit.
    render_static maxrouters
    start_plain_mock maxrouters-501
    start_traefik
    wait_api
    wait_log 'snapshot rejected: 501 routers exceed maxRouters 500'
    # Round 4 (N2/N3): the counter covers only routers the plugin would
    # process -- the mock adds 10 @internal routers, so the message says 501,
    # not 511. The WARN is deduped per endpoint: one line on entering the
    # rejected state, no repetition while it persists.
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1), routers 0 published' 3 200
    (( "$(log_count 'snapshot rejected: 501 routers exceed maxRouters 500')" == 1 )) ||
      fail "steady-state rejection WARN repeated: $(log_count 'snapshot rejected')"
    api_ready
    published="$(plugin_router_count)"
    [[ "$published" == "0" ]] || fail "a rejected snapshot published $published routers"
    # The rejection is the router count, not the body size.
    no_log 'response body too large'
    no_log 'poll: endpoints 1/1 reached'
    api_ready || fail "Traefik API stopped serving after a rejected snapshot"
    audit_no_panic

    # Negative control: the limit is not off by one and is not a ban. 500
    # routers is at the limit and is published in full -- on top of the 10
    # @internal routers the mock adds (510 map entries), which the old
    # counter that counted @internal would have rejected (N2 control).
    printf 'maxrouters-500\n' > "$WORK/mock-mode"
    wait_log 'poll: endpoints 1/1 reached (stale 0, failed 0), routers 500 published'
    wait_plugin_router_count 500

    # Back over the limit: a new rejected episode warns again, exactly once
    # (N3 re-arm after the accepted snapshot pruned the dedupe key). Without
    # a staleTimeout the provider-level fail-safe keeps the recovered 500
    # routers published while the endpoint stays rejected: the WARN count
    # must stay at 2 while those "keeping last known configuration" polls
    # accumulate.
    printf 'maxrouters-501\n' > "$WORK/mock-mode"
    wait_log_count 'snapshot rejected: 501 routers exceed maxRouters 500' 2 200
    wait_log_count 'poll: endpoints 0/1 reached (stale 0, failed 1), routers 500 published' 3 200
    (( "$(log_count 'snapshot rejected: 501 routers exceed maxRouters 500')" == 2 )) ||
      fail "re-armed rejection WARN repeated: $(log_count 'snapshot rejected')"
    api_ready || fail "Traefik API stopped serving after a rejected snapshot"
    ;;
  *)
    fail "unknown scenario '$SCENARIO'"
    ;;
esac

audit_logs
echo "OK [$SCENARIO]: assertions and log audit passed"
