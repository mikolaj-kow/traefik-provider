# E2E security harness (S5)

Committable scenarios used by the `security-e2e` CI job. They run a real
Traefik **v3.8.0** binary with the plugin loaded through `experimental.localPlugins`
(Yaegi **v2**) and assert both router state (via `/api/rawdata`) and log lines.

## Requirements

* `traefik` v3.8.0 binary (same pinned release as the `yaegi-e2e` job)
* `python3`, `curl`, `jq`, `openssl`, `tar`, `bash`
* A plugin copy at `plugins-local/src/github.com/mikolaj-kow/traefik-provider`
  under the directory Traefik is started from. The manifest must request
  `runtimeVersion: v2`.

`run.sh` prepares that copy in a temporary directory when `TP_PLUGIN_ROOT` is
not set; CI builds it once in the workspace and passes `TP_PLUGIN_ROOT`.

## Usage

```bash
TRAEFIK_BIN=/path/to/traefik bash e2e/run.sh baseline
# CI-style: log copies for the final audit step
TRAEFIK_BIN=/path/to/traefik TP_E2E_LOG_DIR=/tmp/e2e-logs bash e2e/run.sh enforce
bash e2e/audit.sh /tmp/e2e-logs
```

Scenarios (ports 8080/5180/5181/18080/18082; `tls-leaf`/`tls-leaf-badca` add a
third process — the leaf Traefik — on 18082):

| Scenario | What it proves |
| --- | --- |
| `baseline` | A leaf router is published; poll status line present; no policy WARN |
| `enforce` | Disallowed Host router is rejected, control router survives |
| `warn` | Disallowed Host router stays published with a `warn mode, kept` log |
| `tls-auth` | Correct leaf pin + `valueEnv` header → router published, mock saw the token |
| `badpin` | Leaf switches certificate → `certificate pin mismatch`, last good config kept |
| `noauth` | Missing auth header → `unexpected status 403`, nothing published |
| `insecure` | `insecureSkipVerify` → WARNING about missing integrity, polling still works |
| `panic` | `TP_S4_PANIC_PROBE=1` → panic logged, next tick publishes routers |
| `stale` | Leaf goes down → stale status line, TTL expiry, routers withdrawn |
| `secure` | `secureEntryPoints` → `-secure` router with the configured certResolver |
| `secure-eptls` | `secureEntryPoints` without `tlsResolver` → `-secure` router with **no** `tls` block, TLS inherited from the entry point (EP-level `http.tls` + private-CA wildcard in the default certificate store), verified with `openssl s_client` and a real HTTPS request |
| `mtls` | Leaf requires a client certificate (mTLS): plugin presents `certFile`/`keyFile` + `caFile`/`serverName` → handshake succeeds, poll OK, leaf logs `client_cert_present=True` |
| `mtls-no-cert` | Same leaf without a client certificate → handshake refused, readable `remote error: tls:` logged, fail-safe (nothing published, no panic, Traefik stays up) |
| `tls-conflict` | `pinSha256` + `caFile` together → startup error (one trust anchor per endpoint) |
| `tls-leaf` | Second (leaf) Traefik with **router-level TLS on a plain entry point**, serving an IP-SAN certificate from the default store: the plugin polls with `serverName` = the bare IP and `caFile` = the private CA — Go sends no SNI for IP addresses, so the handshake must succeed without SNI; poll OK, routers published, and the published service URLs stay plain `http://` while the tls block is active (S6b scheme-fix regression under Yaegi v2) |
| `tls-leaf-badca` | Same leaf, wrong `caFile` → handshake fails chain verification (`certificate signed by unknown authority`), fail-safe: nothing published, no crash, Traefik keeps serving |
| `middleware` | Leaf `ipAllowList@file` is copied under the endpoint-suffixed name, router reference rewritten and `sourceRange` preserved; `forwardAuth` stays out; the leaf-local `api-rawdata` router (`api@internal`) is skipped silently — never published, never warned |
| `flapping` | Two down/up cycles with the listener closed (ECONNREFUSED): fail-safe holds lastGood throughout each outage, recovery within two polls, no panic |
| `malformed-json` | HTTP 200 with undecodable body → decode failure, lastGood held, recovery on healthy response |
| `truncated-json` | Valid JSON prefix cut inside an object → `unexpected EOF`, lastGood held, recovery |
| `slow-endpoint` | Mock replies after 2s with `connTimeout: 300ms` → poll times out, 1s tick cadence preserved, lastGood held, recovery |
| `all-down` | Default config (no `staleTimeout`) → no expiring cache, routers stay published through a long outage without a TTL withdrawal |
| `all-down-ttl` | `staleTimeout: 5s` → stale served until TTL, then an explicit empty config withdraws the routers; recovery when the endpoint returns |
| `warn-dedupe` | Unsupported-service WARN logs once across a steady condition, re-arms after the condition disappears and returns |
| `pin-rotate` | Leaf certificate rotates mid-run → pin mismatch, lastGood kept, zero PEM/key or token material in logs |

Every scenario audits its own logs for Yaegi guardrail errors, leaked secrets
(token sentinel / PEM markers) and provider stop errors. `audit.sh` repeats the
audit across all collected CI logs and verifies Yaegi v2 evidence.

`panic` is the only scenario that sets `TP_S4_PANIC_PROBE`; the hook in
`provider.go` is inert otherwise and is to be removed before an upstream PR.
The chaos scenarios add `audit_no_panic` (and `pin-rotate` adds
`audit_secret_material`) on top of the common `audit_logs`.

All generated files (certificates, logs, rendered static config, API snapshots)
live in `mktemp -d` directories and are deleted on exit. Nothing from a test
run is written into the repository.
