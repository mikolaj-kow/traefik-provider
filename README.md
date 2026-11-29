# Traefik Provider Plugin

![Traefik Provider Logo](.github/logo.png)

This is a custom provider plugin for [Traefik v3](https://doc.traefik.io/traefik/) that dynamically configures routing 
based on the state of another Traefik instance. It polls the `/api/rawdata` endpoint of the remote Traefik and translates 
the configuration into the current instance.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Runtime (Yaegi v2)](#runtime-yaegi-v2)
- [Configuration](#configuration)
   - [Endpoint Object](#endpoint-object)
   - [Hardening options (S0–S4)](#hardening-options-s0s4)
- [Security](#security)
- [Breaking changes](#breaking-changes)
- [Use Case](#use-case)
   - [🏡 Example: Distributed HomeLab with Multiple Docker Hosts](#-example-distributed-homelab-with-multiple-docker-hosts)
   - [✅ Perfect for:](#-perfect-for)
- [Relation to upstream](#relation-to-upstream)
- [Version](#version)
- [License](#license)

## Features

* Automatically synchronizes routes from a remote Traefik instance
* Supports multiple endpoints
* Customizable polling interval and timeout
* Integrates with existing TLS resolvers

## Installation

Requires **Traefik >= 3.8.0** (Yaegi v2, see [Runtime](#runtime-yaegi-v2)).
Earlier Traefik versions are not supported by this branch.

To use this provider plugin:

1. Enable the local plugin in the static configuration (source must be available at
   `./plugins-local/src/github.com/mikolaj-kow/traefik-provider`):

    ```yaml
    experimental:
      localPlugins:
        traefik-provider:
          moduleName: "github.com/mikolaj-kow/traefik-provider"
    ```

    Use `localPlugins` only. Adding an `experimental.plugins.traefik-provider` entry as
    well downloads the upstream module under the same plugin name and collides on start.
    Keep the `providers.plugin.traefik-provider` key unchanged: it is what gives routers
    their `@traefik-provider` suffix.

2. Configure the provider:
    ```yaml
    providers:
      plugin:
        traefik-provider:
          pollInterval: "5s"
          connTimeout: "15s"
          tlsResolver: "letsencrypt"
          endpoints:
            - host: localhost
              apiPort: 8080
              webPort: 5180
              # if you use HTTPS with a self-signed leaf, pin it:
              tls:
                pinSha256: "<64 hex chars>"
    ```

## Runtime (Yaegi v2)

The plugin manifest requests `runtimeVersion: v2`, so this version requires
**Traefik 3.8.0 or newer**. Yaegi v2 runs code with compiled-Go semantics
(correct `reflect`/`json` behaviour, generics, iterators) and adds execution,
goroutine and memory guardrails. Traefik 3.7.x only has Yaegi v1 and is not
supported by this branch.

## Configuration

### Hardening options (S0–S4)

| Key | Type | Default | Description |
| --- | ---- | ------- | ----------- |
| `pollInterval` | string | `"5s"` | Time between syncs with a remote Traefik (minimum `1s`) |
| `connTimeout` | string | `"15s"` | Per-request timeout while polling (minimum `100ms`) |
| `maxResponseBytes` | int | `33554432` (32 MiB) | Limit of the `/api/rawdata` body (64 KiB–1 GiB) |
| `maxRedirects` | int | `2` | Same-origin redirects; explicit `0` disables them (maximum `10`) |
| `passthroughMiddlewares` | list | safe built-in allowlist | Middleware types copied from the leaf; unknown type or duplicate is a startup error |
| `policy` | object | `off` | Publication policy: `mode`, `allowedHosts`, `allowedHostRegexp`, `allowedEntryPoints`, `requireHost`, `maxPriority`, `maxRouters` (500) |
| `tls` | object | none | Leaf identity: `pinSha256`, `ca`/`caFile`, `serverName`, `cert`/`key` (+ `File`/`Env`), `insecureSkipVerify` (alias `ignoreInsecure`) |
| `auth` | object | none | Request authentication: `basic`, `bearer`, `header` (each with an `...Env` variant for secrets) |
| `tlsResolver` | string | none | Cert resolver used by routers created for `secureEntryPoints` |
| `secureEntryPoints` | list | `[]` | Entry points that get an additional TLS-terminating `-secure` router |
| `staleTimeout` | string | `""` (disabled) | How long to keep the last accepted snapshot after an endpoint disappears; expiry withdraws routers explicitly (maximum `24h`) |
| `endpoints` | list | none | Up to 64 remote Traefik endpoints; `policy`, `tls` and `auth` may be overridden per endpoint |

Example with hardening enabled (start with `warn`, then switch to `enforce`):

```yaml
providers:
  plugin:
    traefik-provider:
      pollInterval: "5s"
      connTimeout: "15s"
      maxResponseBytes: 65536
      maxRedirects: 0
      passthroughMiddlewares: ["ipAllowList", "headers", "rateLimit"]
      policy:
        mode: warn                # off | warn | enforce
        allowedHosts: ["*.example.com"]
        allowedEntryPoints: ["web", "websecure"]
        requireHost: true
        maxPriority: 100
        maxRouters: 500
      tls:
        pinSha256: "<64 hex chars>"  # pin OR caFile+serverName, never both
      auth:
        header:
          name: X-Provider-Token
          valueEnv: TP_PROVIDER_TOKEN
      tlsResolver: letsencrypt
      secureEntryPoints: ["websecure"]
      staleTimeout: "10s"
      endpoints:
        - host: 127.0.0.1
          apiPort: 8080
          webPort: 5180
```

The `policy`, `tls` and `auth` blocks of an endpoint **replace** the global
block; they are not merged. If no policy block is present, `mode` is `off` and
no filtering happens. See [SECURITY.md](SECURITY.md) for the threat model,
defaults, fail-safe behaviour, limitations and a step-by-step rollout guide.

### Endpoint Object

Each endpoint in `endpoints` should include:

```yaml
- host: 127.0.0.1
  apiPort: 8080
  webPort: 80
  # HTTPS with a self-signed leaf: pin the leaf certificate (preferred),
  # or use caFile + serverName. Do not rely on ignoreInsecure in production:
  # it disables verification and emits a WARN at startup.
  tls:
    pinSha256: "<64 hex chars>"
  auth:
    bearer:
      tokenEnv: TP_LEAF_TOKEN
  policy:
    mode: enforce
    allowedHosts: ["*.example.com"]
```

* `host`: IP or hostname of the remote Traefik
* `apiPort`: Port used to fetch `/api/rawdata`
* `webPort`: Port used for service routing
* `tls.ignoreInsecure`: legacy alias of `tls.insecureSkipVerify` — verification
  off, no response integrity; use `pinSha256` or `caFile` instead

Ports must be in `1..65535`; IPv6 literals (for example `::1`) are supported.
Startup probes are diagnostic only: a `4xx` on `webPort` is normal, a `5xx` is
logged as unhealthy, and any endpoint is retried on the next poll.

## Security

Hardening from S0–S4 (fetch limits and host validation, middleware namespaces
and publication policy, TLS identity and request authentication, resilience and
stale handling) is documented in [SECURITY.md](SECURITY.md), including the
fail-safe rule for rejected snapshots and the known limitations.

The `security-e2e` CI job runs the committed harness in [`e2e/`](e2e/README.md)
against a real Traefik v3.8.0 / Yaegi v2 binary: baseline, enforced and warned
policy, bad TLS pin, missing auth, insecure TLS, panic recovery, stale
withdrawal and secure entry points, plus a short fuzz run of the S2 rule lexer.

## Breaking changes

Middleware names are now namespace-qualified per endpoint (S1). A leaf
middleware `bao-lan-allowlist@file` from `127.0.0.1:8080` is published as
`bao-lan-allowlist-127_0_0_1__8080`, and router references are rewritten to
match. Configurations on the hub that referenced the old bare names must be
updated. Passthrough is limited to the types in `passthroughMiddlewares`;
unknown types and duplicates fail at startup instead of being silently copied.

## Use Case

This provider is useful for:

* Multi-zone or distributed Traefik setups
* Scenarios where a central Traefik instance proxies traffic to internal instances

### 🏡 Example: Distributed HomeLab with Multiple Docker Hosts

Imagine a HomeLab environment consisting of **several Docker hosts**, each running its own stack of containers and services. On each of these hosts runs a **Traefik instance in "slave" mode**, responsible for watching local containers and exposing service metadata.

At the same time, there's a central **Traefik** — the **single point of entry** into your HomeLab. This primary instance:

- Connects to multiple Traefik workers via their API and WEB ports
- Aggregates and applies routing rules from all connected hosts
- Serves as the unified external access point into your local network
- Can use middlewares, TLS configurations, and plugins across the entire HomeLab

This plugin makes it possible to:

- Dynamically discover services from all Traefik worker nodes
- Filter them using labels (e.g. `traefik-internal=true`)
- Configure routing on the primary node without duplicating setup
- Apply unified access policies and security settings

#### Router attributes (fork v0.3.1-swx.1)

Discovered routers keep their `priority`, `entryPoints` and `middlewares`.
Middleware definitions are copied from the source `/api/rawdata` and referenced
by their bare name under this provider; `@internal` and undefined
(foreign-provider) middleware references are skipped so they cannot disable the
router on the destination. `ruleSyntax` is **not** propagated: the vendored
`github.com/traefik/genconf` v0.5.2 (latest release) has no such field on
`dynamic.Router`.

### ✅ Perfect for:

- A **distributed self-hosted environment**
- Managing microservices across **multiple lightweight servers or clusters**
- Building a robust and modular **smart home backend**
- Running isolated workloads in different zones while maintaining a **centralized entry point**

With this setup, your reverse proxy becomes **truly decentralized**, while remaining **centrally manageable**.

## Relation to upstream

This repository is a fork of `im-kulikov/traefik-provider`. It keeps its own
`endpoints` model and the `providers.plugin.traefik-provider` key (which gives
routers their `@plugin` suffix). There has been no contact with the upstream
maintainer so far. The intended next step is to propose this hardening work
upstream **as v2** — with `runtimeVersion: v2`, Traefik 3.8.0+ and no backport
to Yaegi v1. The test-only `panicProbe` hook is removed before that PR.

Use `experimental.localPlugins` only: adding an
`experimental.plugins.traefik-provider` entry as well downloads the upstream
module under the same plugin name and collides on start.

## Version

The work in progress is intended for **v0.5.0**. At this point it is prepared
locally only: no tag, no release and no push have been made, and publishing
requires the owner's approval. The current released version remains v0.4.0
(Yaegi v2).

## License

[MIT License](LICENSE)
