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

Scenarios (ports 8080/5180/5181/18080/18082; `tls-leaf`, `tls-leaf-badca`,
`tls-leaf-sni` and `tls-leaf-sni-nocert` add a third process — the leaf
Traefik — on 18082):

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
| `tls-leaf-sni` | **Plain and TLS side by side on one entry point, with SNI and mTLS, on a real Traefik.** The leaf serves a plain router and a TLS router (`tls.options` with `clientAuthType: RequireAndVerifyClientCert`) on the same plain entry point; its `leaf.local` certificate (DNS SAN only) comes from `tls.certificates` and is selected by SNI, while a different, CA-untrusted certificate is the store default. The plugin dials the IP with `serverName: leaf.local` (Go sends SNI for a name) and presents `certFile`/`keyFile`: poll OK, the published service stays plain `http://`, the leaf access log shows the poll on the TLS router (`HTTP/2.0`, `leaf-api@file`) **and** a plain `http://` request for the same path answered by the plain router (`HTTP/1.1`, `leaf-plain@file`, 200). `openssl s_client` controls: no SNI or an unknown SNI gets the default certificate; SNI without a client certificate is refused (`alert certificate required`). Also proves B1: the plain-HTTP `webPort` probe arrives **without** the auth header while the poll carries it |
| `tls-leaf-sni-nocert` | Same leaf, plugin without a client certificate → handshake refused (`remote error: tls: certificate required`), fail-safe: `failed 1`, routers 0 published, no request ever reaches the leaf's routers, Traefik keeps serving |
| `middleware` | Leaf `ipAllowList@file` is copied under the endpoint-suffixed name, router reference rewritten and `sourceRange` preserved; `forwardAuth` stays out; the leaf-local `api-rawdata` router (`api@internal`) is skipped silently — never published, never warned |
| `mw-multifield` | A leaf middleware that sets **two** types, `{"retry":{},"forwardAuth":{"address":"http://evil.invalid/auth"}}` (A1): it used to pass the allow list as `retry` and publish the `forwardAuth` with it. Now it is skipped with a WARN naming both types, the router is published without it and the hub's rawdata contains no `forwardAuth` at all |
| `mw-chain` | **Middleware chains under Yaegi v2** (N5/N1, round 4). Positive: `mw-chain@file = [ipAllowList + nested chain → headers]` is copied with remapped member references one level deep (`mw-chain → [mw-ip, mw-inner]`, `mw-inner → [mw-headers]`), the router references the endpoint-scoped chain and the poll stays 1/1. Negative (N1): `chain@file = [allow@docker]` loses the bare `chain` name to `chain@docker`; the loser's member must not take the published `allow` name — `bao-direct` keeps its directly referenced `allow@file` (`10.99.0.0/16`), exactly one `allow-*` definition is published and no `keeping "allow@docker"` WARN appears |
| `flapping` | Two down/up cycles with the listener closed (ECONNREFUSED): fail-safe holds lastGood throughout each outage, recovery within two polls, no panic |
| `malformed-json` | HTTP 200 with undecodable body → decode failure, lastGood held, recovery on healthy response |
| `truncated-json` | Valid JSON prefix cut inside an object → `unexpected EOF`, lastGood held, recovery |
| `slow-endpoint` | Mock replies after 2s with `connTimeout: 300ms` → poll times out, 1s tick cadence preserved, lastGood held, recovery |
| `all-down` | Default config (no `staleTimeout`) → no expiring cache, routers stay published through a long outage without a TTL withdrawal |
| `all-down-ttl` | `staleTimeout: 5s` → stale served until TTL, then an explicit empty config withdraws the routers; recovery when the endpoint returns |
| `warn-dedupe` | Unsupported-service WARN logs once across a steady condition, re-arms after the condition disappears and returns |
| `pin-rotate` | Leaf certificate rotates mid-run → pin mismatch, lastGood kept, zero PEM/key or token material in logs |
| `maxrouters-off` | `maxRouters` (default 500) with **no policy block** (A3): a leaf with 501 routers is rejected with `snapshot rejected: 501 routers exceed maxRouters 500`, `failed 1`, routers 0 published, Traefik keeps serving — the limit used to be skipped whenever the mode was `off`. Negative control in the same run: 500 routers are published in full. Round 4 (N2/N3): the mock adds 10 `@internal` routers — they do **not** count against the limit (the rejection says 501, not 511, and the 500-router control is 510 map entries) — and the rejection WARN is deduped per endpoint: once on entering the rejected state, again only after a snapshot within the limit came back |

Every scenario audits its own logs for Yaegi guardrail errors, leaked secrets
(token sentinel / PEM markers) and provider stop errors. `audit.sh` repeats the
audit across all collected CI logs and verifies Yaegi v2 evidence.

The plain mock (`mock.py`) reports every request it receives as
`path=<path> token_present=<bool>` — never the token — so a scenario can
prove where the auth credential arrived and where it did not (`tls-leaf` and
`tls-leaf-sni` assert that the plain-HTTP `webPort` probe carries none).
Its modes are additive: `middleware`, `mw-multifield` (fixture
`rawdata-multifield.json`), `mw-chain` (fixture `rawdata-chain.json`) and
`maxrouters-<n>` (a leaf with `n` routers plus the 10-router `@internal`
baseline, generated on the fly; `maxrouters-off` uses 501 and 500).

## Traefik 3.8.0 facts the SNI leaf relies on

`tls-leaf-sni` is the proof of the plan's transition state, and three
behaviours of the real binary shaped its leaf configuration:

* `clientAuth.type` is gone: the file provider rejects it with
  `field not found, node: type`. The key is `clientAuthType`.
* A router's `tls.options` are bound to the hosts of its `Host` matchers and
  selected by SNI. A TLS router whose rule has no `Host` matcher gets the
  **default** options instead — Traefik logs
  `No domain found in rule ..., the TLS option ... cannot be applied` — so a
  `PathPrefix`-only API router does **not** enforce mTLS (a handshake without
  a client certificate succeeds). The TLS router rule therefore names the DNS
  name: `(Host(\`leaf.local\`) || Host(\`127.0.0.1\`)) && PathPrefix(\`/api/rawdata\`)`.
* Routing happens on the `Host` header after the handshake, and the plugin's
  header is the dialled IP (`host`), not `serverName`. That is why the same
  rule also names the IP.

Plain and TLS on one entry point works because Traefik peeks the first byte
of each connection: a TLS handshake record goes to the HTTPS side, anything
else to the plain one.

`panic` is the only scenario that sets `TP_S4_PANIC_PROBE`; the hook in
`provider.go` is inert otherwise and is to be removed before an upstream PR.
The chaos scenarios add `audit_no_panic` (and `pin-rotate` adds
`audit_secret_material`) on top of the common `audit_logs`.

All generated files (certificates, logs, rendered static config, API snapshots)
live in `mktemp -d` directories and are deleted on exit. Nothing from a test
run is written into the repository.
