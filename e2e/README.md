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

Scenarios (one process pair each, ports 8080/5180/5181/18080/18082):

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
| `middleware` | Leaf `ipAllowList@file` is copied under the endpoint-suffixed name, router reference rewritten and `sourceRange` preserved; `forwardAuth` stays out; the leaf-local `api-rawdata` router (`api@internal`) is skipped silently — never published, never warned |

Every scenario audits its own logs for Yaegi guardrail errors, leaked secrets
(token sentinel / PEM markers) and provider stop errors. `audit.sh` repeats the
audit across all collected CI logs and verifies Yaegi v2 evidence.

`panic` is the only scenario that sets `TP_S4_PANIC_PROBE`; the hook in
`provider.go` is inert otherwise and is to be removed before an upstream PR.

All generated files (certificates, logs, rendered static config, API snapshots)
live in `mktemp -d` directories and are deleted on exit. Nothing from a test
run is written into the repository.
