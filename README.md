# Traefik Provider Plugin

![Traefik Provider Logo](.github/logo.png)

This is a custom provider plugin for [Traefik v3](https://doc.traefik.io/traefik/) that dynamically configures routing 
based on the state of another Traefik instance. It polls the `/api/rawdata` endpoint of the remote Traefik and translates 
the configuration into the current instance.

> **Fork status (v0.5.0).** This repository is an actively maintained fork of
> [`im-kulikov/traefik-provider`](https://github.com/im-kulikov/traefik-provider). It uses its own Go module path and
> requires **Traefik 3.8.0 or newer**. Install it with `localPlugins` as shown below — the public Plugin Catalog lists
> the original upstream module, not this fork. Security work is developed on `feat/hardening` and released only after
> end-to-end verification against a real Traefik 3.8.0.

## Table of Contents

- [Fork status](#fork-status)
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
- [Releases](#releases)
- [License](#license)

## Fork status

| | |
| --- | --- |
| Latest release | **v0.5.0** ([tag](https://github.com/mikolaj-kow/traefik-provider/releases/tag/v0.5.0)) |
| Go module | `github.com/mikolaj-kow/traefik-provider` |
| Required Traefik | **3.8.0+** (Yaegi v2 runtime, requested in `.traefik.yml`) |
| Installation | `experimental.localPlugins` only — see below |
| Origin | Fork of `im-kulikov/traefik-provider`, MIT licensed |

What differs from the upstream release available in the Plugin Catalog:

* Yaegi v2 runtime with compiled-Go semantics and execution guardrails (upstream catalog entry is `v0.3.0-rc.1`).
* Fail-safe polling: one unreachable endpoint no longer discards routes collected from healthy endpoints.
* Discovered routers keep their `priority`, `entryPoints` and `middlewares`; foreign-provider and `@internal`
  middleware references are skipped instead of disabling the router.
* Fetch hardening: response size and redirect limits, strict host validation, publication policy and per-endpoint
  TLS identity / request authentication (S0–S3).
* Resilience: panic recovery per poll, explicit withdrawal of routers after `staleTimeout`, and a committed
  security E2E harness (S4–S5).
* Startup probes are diagnostic only, with IPv6 endpoint literals and strict config validation.
* Pinned CI with `govulncheck` and E2E jobs that run the plugin under Traefik 3.8.0.

## Features

* Automatically synchronizes routes from a remote Traefik instance
* Supports multiple endpoints
* Customizable polling interval and timeout
* Integrates with existing TLS resolvers
* Fail-safe aggregation: partial source failures do not wipe out the whole published configuration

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
| `tls` | object | none | Leaf identity for the **poll connection to `apiPort` only** (published backends stay plain `http://` on `webPort`): `ca`/`caFile` (chain verification) **or** `pinSha256` (leaf pin) — configuring both is a startup error, one trust anchor per endpoint; `serverName` (may be a bare IP — Go sends no SNI for IPs), client certificate for mTLS (`cert`/`key` + `File`/`Env`), `insecureSkipVerify` (alias `ignoreInsecure`, WARN at startup) |
| `auth` | object | none | Request authentication: `basic`, `bearer`, `header` (each with an `...Env` variant for secrets) |
| `tlsResolver` | string | none | Cert resolver carried by the `-secure` routers (ACME etc.). Without it, `-secure` routers created for `secureEntryPoints` inherit the TLS of their entry point instead |
| `secureEntryPoints` | list | `[]` | Entry points that get an additional TLS-terminating `-secure` router; works with a `tlsResolver` (explicit resolver) or without one (entry-point TLS: EP-level `http.tls` + default certificate store, e.g. a private CA or wildcard — no ACME) |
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
        # One trust anchor per endpoint: pinSha256 or ca/caFile, never both
        # (the mixture is a startup error since v0.5.1-S6b).
        pinSha256: "<64 hex chars>"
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
no router is filtered by host, entry point or rule. See [SECURITY.md](SECURITY.md)
for the threat model, defaults, fail-safe behaviour, limitations and a
step-by-step rollout guide.

Policy details:

* `maxRouters` (default 500) counts the routers of one leaf snapshot before
  any filtering and holds in **every** mode, `off` included: it bounds what one
  leaf can push into the hub regardless of filtering. A snapshot above the
  limit is rejected as a whole — the endpoint counts as failed, nothing of it
  is published and the fail-safe keeps the last good configuration. The
  rejection WARN is deduped per endpoint: it logs once when the snapshot
  enters the rejected state and again only after a snapshot within the limit
  came back. Since v0.6.0 the count covers only routers the plugin would
  process: routers whose name ends in `@internal` are skipped unconditionally
  and do not count against the limit (an honest leaf carrying many of them
  used to lose its whole snapshot 2 minutes after an upgrade), while routers
  the policy filters still count — they cost processing.
* `allowedEntryPoints`: a router without `entryPoints` is served by **every**
  entry point of the instance hosting it, so it cannot satisfy an allow list.
  As soon as `allowedEntryPoints` is set, such a router is rejected
  (`enforce`) or kept with a WARN (`warn`). The check looks at the **source**
  router's entry points: the `-secure` twins take their entry points from the
  operator's `secureEntryPoints` list (intersected with the source entry
  points) and are not themselves subject to `allowedEntryPoints`.
* `maxPriority` is compared against the priority Traefik applies: the explicit
  `priority` when it is set, otherwise the length of the rule (the longer rule
  wins). This is a heuristic for bounding one router's weight, not an
  ordering guarantee: it says nothing about the relative order between this
  provider's routers and other routers on the hub, and a hub-side router
  without an explicit priority is not bound by it.
* A published service carries exactly one server — the leaf's `webPort` —
  however many servers the source load balancer lists: they all map to that
  one URL, and N copies would only have built N identical upstreams.
* A middleware **name collision is a loss, not a substitution** (since
  v0.5.1-S6b): when two leaf definitions share a bare name, the smallest
  source key wins and routers referencing the loser are published **without**
  it — they are never handed the winner's definition (and a chain that loses
  the bare-name competition lends no name to its members either). The leaf
  keeps enforcing its own middlewares on its own entry points either way;
  only what the hub publishes changes.

### Endpoint Object

Each endpoint in `endpoints` should include:

```yaml
- host: 127.0.0.1
  apiPort: 8080
  webPort: 80
  # HTTPS with a self-signed leaf: pin the leaf certificate (preferred),
  # or use caFile + serverName — never both, that is a startup error.
  # Do not rely on ignoreInsecure in production: it disables verification
  # and emits a WARN at startup.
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
* `webPort`: Port used for service routing (always published as plain
  `http://` — the `tls` block applies to the `apiPort` poll connection only)
* `tls.ignoreInsecure`: legacy alias of `tls.insecureSkipVerify` — verification
  off, no response integrity; use `pinSha256` or `caFile` instead

### TLS to the leaf (`tls`) and `auth`

The `tls` block (global or per endpoint) defines how the plugin verifies and
talks to the leaf API. **One trust anchor per endpoint**: configure a chain
anchor (`ca` or `caFile` with optional `serverName`) **or** a leaf
`pinSha256` — the pin replaces chain verification internally, so the mixture
of both is rejected at startup with `pinSha256 and ca/caFile are mutually
exclusive` instead of silently demoting the CA.

`insecureSkipVerify` (alias `ignoreInsecure`) skips certificate verification
altogether, so a `ca`/`caFile` configured next to it takes no part in the
handshake: **the CA is ignored**. The combination is insecure rather than
invalid, so it is not an error and existing configurations keep starting, but
it is reported at startup with `WARN: tls.ca/caFile is ignored ...`. Remove
one of the two — the CA, or the insecure option.

`tls` governs **only the poll connection to `apiPort`**. It never changes the
scheme of the published backends: every published service targets `webPort`
over plain `http://`, because `webPort` TLS is not a plugin setting (and never
was). Without this rule a configured `tls` block would advertise
`https://<host>:<webPort>/` for services on a plain-HTTP port and answer the
whole `@plugin` traffic with 502s. When leaf IPs (no DNS names) are used,
`serverName` may be that IP: Go clients send no SNI for IP addresses, so the
leaf must serve the matching certificate (IP SAN) from its default
certificate store. The committed E2E scenarios `tls-leaf` (positive: poll
succeeds and backends stay `http://`) and `tls-leaf-badca` (negative: wrong
`caFile` fails safe) prove both paths under a real Traefik.

With a DNS name as `serverName` — `host` may stay the IP — Go sends SNI and
Traefik selects the certificate by SNI, so the leaf's default certificate is
left untouched and its router-level `tls.options` (for example a client
certificate requirement) apply to that name. Two Traefik 3.8 rules shape the
leaf's router: TLS options are bound to the hosts of the router's rule and
chosen by SNI, so a rule without a `Host` matcher gets the default options
(and no mTLS); and the request is routed on its `Host` header, which for this
plugin is the dialled IP. The leaf's TLS router rule has to name both, for
example `(Host(\`leaf.example\`) || Host(\`10.0.0.5\`)) && PathPrefix(\`/api/rawdata\`)`,
and `clientAuth` is configured as `clientAuthType`. The scenario `tls-leaf-sni`
proves this path on a real Traefik — SNI-selected certificate, mTLS, a plain
router on the same entry point — and `tls-leaf-sni-nocert` its refusal without
a client certificate.

For mutual TLS the same block carries the client identity: `certFile`/`keyFile`
(or `cert`/`key` inline, or `certEnv`/`keyEnv`) plus `caFile`/`serverName` for
the server side. A leaf that requires a client certificate and does not get
one rejects the handshake (`remote error: tls: certificate required`); the
plugin logs the failure, stays in fail-safe and keeps polling. The committed
E2E scenarios `mtls` and `mtls-no-cert` prove both paths under a real Traefik.

`secureEntryPoints` does not require a cert resolver: with `tlsResolver` set,
each `-secure` router carries `tls.certResolver` (ACME or any other resolver);
with no (or an empty) `tlsResolver`, the `-secure` router is published with no
`tls` block at all and inherits the TLS of its entry point — the entry point
`http.tls` configuration plus the default certificate store — which is how it
runs on a private CA or wildcard certificate without ACME. Without
`secureEntryPoints`, a resolver still creates `-secure` twins on every entry
point of the source router, and no resolver means no twins: both unchanged.

Ports must be in `1..65535`; IPv6 literals (for example `::1`) are supported.
Startup probes are diagnostic only: a `4xx` on `webPort` is normal, a `5xx` is
logged as unhealthy, and any endpoint is retried on the next poll. The probes
request `/` once per port: the `auth` credential goes to the `apiPort` probe
only, and the `webPort` probe — plain HTTP — carries none.

## Security

Hardening from S0–S4 (fetch limits and host validation, middleware namespaces
and publication policy, TLS identity and request authentication, resilience and
stale handling) is documented in [SECURITY.md](SECURITY.md), including the
fail-safe rule for rejected snapshots and the known limitations.

`/api/rawdata` exposes the source instance's full routing configuration, including any values carried in middleware
configuration. Treat the polling hop as sensitive:

* Bind the source API entrypoint to a private address — never `0.0.0.0`.
* Restrict the router exposing `api@internal` with `ipAllowList` (or equivalent) to the host that polls it.
* Use TLS or an authenticated channel when the hop crosses an untrusted network.

The provider only reads from the source and never writes to it. However, a forged response can inject routers into the
destination, so network controls around the source API are part of the deployment, not an optional extra. The S2
publication policy and S3 `tls`/`auth` blocks add in-protocol controls on top of those network measures.

The `security-e2e` CI job runs the committed harness in [`e2e/`](e2e/README.md)
against a real Traefik v3.8.0 / Yaegi v2 binary: baseline, enforced and warned
policy, bad TLS pin, missing auth, insecure TLS, panic recovery, stale
withdrawal, secure entry points (resolver mode and entry-point TLS mode),
mutual TLS with and without a client certificate, the pin+CA startup error,
leaf TLS without and with SNI (the latter with plain and TLS routers side by
side on one entry point and mTLS), a middleware definition that sets two
types, a middleware chain (nested, with a losing-chain name-collision
negative), `maxRouters` with the policy off, plus a short fuzz run of the S2
rule lexer.

## Breaking changes

Middleware names are now namespace-qualified per endpoint (S1). A leaf
middleware `bao-lan-allowlist@file` from `127.0.0.1:8080` is published as
`bao-lan-allowlist-127_0_0_1__8080`, and router references are rewritten to
match. Configurations on the hub that referenced the old bare names must be
updated. Passthrough is limited to the types in `passthroughMiddlewares`;
unknown types and duplicates fail at startup instead of being silently copied.
`chain` stays opt-in: it is not in the default list, because a chain copies a
nested set of definitions, so leaves that need it name it explicitly.

Since v0.6.0, `maxRouters` counts only the routers the plugin would actually
process: routers whose bare name ends in `@internal` are skipped by the
plugin anyway and no longer count against the limit, so an honest leaf that
carries many `@internal` routers (api, dashboard, ping) keeps its snapshot
after an upgrade instead of losing it 2 minutes in. Filtered
(policy-rejected) routers still count. The snapshot-rejection WARN is deduped
per endpoint: one line per rejected episode instead of one per poll.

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

#### Router attributes (since fork v0.3.1-swx.1)

Discovered routers keep their `priority`, `entryPoints` and `middlewares`.
Middleware definitions are copied from the source `/api/rawdata` and referenced
by their bare name under this provider; `@internal` and undefined
(foreign-provider) middleware references are skipped so they cannot disable the
router on the destination. `ruleSyntax` is **not** propagated: the vendored
`github.com/traefik/genconf` v0.5.2 (latest release) has no such field on
`dynamic.Router`.

A middleware definition is copied as it is, so it is copied only when it sets
**exactly one** type. A definition that sets several — for example `retry`
together with `forwardAuth` — would pass the allow list as the allowed type and
publish the blocked one with it, so it is skipped with a WARN naming every type
it sets, and the router is published without it. A reference to a middleware the
leaf does not define is skipped with a WARN as well (`@internal` references
stay silent). Endpoint-scoped names drop the provider suffix, so `foo@file` and
`foo@docker` would publish under the same name: when a router uses both, the
smallest source key wins — the same rule as for router names — and routers
referencing the other are published without it, with a WARN naming both.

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

The Traefik Plugin Catalog indexes the original repository and module path;
this fork is installed from source via `localPlugins` and is not affiliated
with the upstream maintainer. Use `experimental.localPlugins` only: adding an
`experimental.plugins.traefik-provider` entry as well downloads the upstream
module under the same plugin name and collides on start.

## Releases

### v0.5.0

* Security hardening S0–S5: fetch and host validation, middleware namespace isolation and publication policy,
  leaf TLS identity and request authentication, poll resilience, `secureEntryPoints` and `staleTimeout`.
* [SECURITY.md](SECURITY.md) documents the threat model, every option with its default and a step-by-step rollout guide.
* Committed [`e2e/`](e2e/README.md) harness: 10 scenarios against a real Traefik v3.8.0 / Yaegi v2 binary plus a
  short fuzz run of the S2 rule lexer; the `security-e2e` CI job runs it on every push.
* **Breaking:** middleware names are namespace-qualified per endpoint (S1) — see [Breaking changes](#breaking-changes).
* Requires Traefik 3.8.0+; there is no Yaegi v1 backport.

### v0.4.0

* Yaegi v2 runtime (Traefik 3.8.0+), verified end-to-end under a real Traefik instance.
* Pinned CI: `govulncheck`, conditional Codecov/GoReleaser steps and a Yaegi v2 E2E job.
* Fail-safe multi-endpoint polling, router attribute propagation, IPv6 literals and config validation carried over from
  the fork's earlier releases.

## License

[MIT License](LICENSE)
