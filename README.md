# Traefik Provider Plugin

![Traefik Provider Logo](.github/logo.png)

This is a custom provider plugin for [Traefik v3](https://doc.traefik.io/traefik/) that dynamically configures routing
based on the state of another Traefik instance. It polls the `/api/rawdata` endpoint of the remote Traefik and translates
the configuration into the current instance.

> **Fork status (v0.4.0).** This repository is an actively maintained fork of
> [`im-kulikov/traefik-provider`](https://github.com/im-kulikov/traefik-provider). It uses its own Go module path and
> requires **Traefik 3.8.0 or newer**. Install it with `localPlugins` as shown below — the public Plugin Catalog lists
> the original upstream module, not this fork. Security work is developed on `feat/hardening` and released only after
> end-to-end verification against a real Traefik 3.8.0.

## Table of Contents

- [Fork status](#fork-status)
- [Features](#features)
- [Installation](#installation)
- [Configuration](#configuration)
   - [Endpoint Object](#endpoint-object)
- [Runtime (Yaegi v2)](#runtime-yaegi-v2)
- [Security notes](#security-notes)
- [Use Case](#use-case)
   - [🏡 Example: Distributed HomeLab with Multiple Docker Hosts](#-example-distributed-homelab-with-multiple-docker-hosts)
   - [✅ Perfect for:](#-perfect-for)
- [Relation to upstream](#relation-to-upstream)
- [Releases](#releases)
- [License](#license)

## Fork status

| | |
| --- | --- |
| Latest release | **v0.4.0** ([tag](https://github.com/mikolaj-kow/traefik-provider/releases/tag/v0.4.0)) |
| Go module | `github.com/mikolaj-kow/traefik-provider` |
| Required Traefik | **3.8.0+** (Yaegi v2 runtime, requested in `.traefik.yml`) |
| Installation | `experimental.localPlugins` only — see below |
| Origin | Fork of `im-kulikov/traefik-provider`, MIT licensed |

What differs from the upstream release available in the Plugin Catalog:

* Yaegi v2 runtime with compiled-Go semantics and execution guardrails (upstream catalog entry is `v0.3.0-rc.1`).
* Fail-safe polling: one unreachable endpoint no longer discards routes collected from healthy endpoints.
* Discovered routers keep their `priority`, `entryPoints` and `middlewares`; foreign-provider and `@internal`
  middleware references are skipped instead of disabling the router.
* Startup probes are diagnostic only, with IPv6 endpoint literals and strict config validation.
* Pinned CI with `govulncheck` and an E2E job that runs the plugin under Traefik 3.8.0.

## Features

* Automatically synchronizes routes from a remote Traefik instance
* Supports multiple endpoints
* Customizable polling interval and timeout
* Integrates with existing TLS resolvers
* Fail-safe aggregation: partial source failures do not wipe out the whole published configuration

## Installation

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
              # if you use HTTPS
              tls:
                ignoreInsecure: true
    ```

## Configuration

| Key            | Type   | Default | Description                            |
| -------------- | ------ | ------- | -------------------------------------- |
| `pollInterval` | string | "5s"    | Time between syncs with remote Traefik |
| `connTimeout`  | string | "15s"   | Connection timeout when polling remote |
| `tlsResolver`  | string |         | Optional name of the TLS cert resolver |
| `endpoints`    | list   |         | List of remote Traefik endpoints       |

### Endpoint Object

Each endpoint in `endpoints` should include:

```yaml
- host: 127.0.0.1
  apiPort: 8080
  webPort: 80
  # if you use HTTPS
  tls:
    ignoreInsecure: true
```

* `host`: IP or hostname of the remote Traefik
* `apiPort`: Port used to fetch `/api/rawdata`
* `webPort`: Port used for service routing
* `tls.ignoreInsecure`: should be true, if you use HTTPS between public and private traefik, but need self-signed certs

Ports must be in `1..65535`; IPv6 literals (for example `::1`) are supported.
Startup probes are diagnostic only: a `4xx` on `webPort` is normal, a `5xx` is
logged as unhealthy, and any endpoint is retried on the next poll.

## Runtime (Yaegi v2)

The plugin manifest requests `runtimeVersion: v2`, so this version requires
**Traefik 3.8.0 or newer**. Yaegi v2 runs code with compiled-Go semantics
(correct `reflect`/`json` behaviour, generics, iterators) and adds execution,
goroutine and memory guardrails. Traefik 3.7.x only has Yaegi v1 and is not
supported by this branch.

## Security notes

`/api/rawdata` exposes the source instance's full routing configuration, including any values carried in middleware
configuration. Treat the polling hop as sensitive:

* Bind the source API entrypoint to a private address — never `0.0.0.0`.
* Restrict the router exposing `api@internal` with `ipAllowList` (or equivalent) to the host that polls it.
* Use TLS or an authenticated channel when the hop crosses an untrusted network.

The provider only reads from the source and never writes to it. However, a forged response can inject routers into the
destination, so network controls around the source API are part of the deployment, not an optional extra.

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

### ✅ Perfect for:

- A **distributed self-hosted environment**
- Managing microservices across **multiple lightweight servers or clusters**
- Building a robust and modular **smart home backend**
- Running isolated workloads in different zones while maintaining a **centralized entry point**

With this setup, your reverse proxy becomes **truly decentralized**, while remaining **centrally manageable**.

## Relation to upstream

This fork keeps the provider key `providers.plugin.traefik-provider` for compatibility, but its Go module path is
`github.com/mikolaj-kow/traefik-provider`. Loading the upstream module under the same plugin name as this local plugin
causes a startup collision. The Traefik Plugin Catalog indexes the original repository and module path; this fork is
installed from source via `localPlugins`. It is not affiliated with the upstream maintainer.

## Releases

### v0.4.0

* Yaegi v2 runtime (Traefik 3.8.0+), verified end-to-end under a real Traefik instance.
* Pinned CI: `govulncheck`, conditional Codecov/GoReleaser steps and a Yaegi v2 E2E job.
* Fail-safe multi-endpoint polling, router attribute propagation, IPv6 literals and config validation carried over from
  the fork's earlier releases.

## License

[MIT License](LICENSE)
