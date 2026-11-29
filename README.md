# Traefik Provider Plugin

![Traefik Provider Logo](.github/logo.png)

This is a custom provider plugin for [Traefik v3](https://doc.traefik.io/traefik/) that dynamically configures routing 
based on the state of another Traefik instance. It polls the `/api/rawdata` endpoint of the remote Traefik and translates 
the configuration into the current instance.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Configuration](#configuration)
   - [Endpoint Object](#endpoint-object)
- [Use Case](#use-case)
   - [🏡 Example: Distributed HomeLab with Multiple Docker Hosts](#-example-distributed-homelab-with-multiple-docker-hosts)
   - [✅ Perfect for:](#-perfect-for)
- [License](#license)

## Features

* Automatically synchronizes routes from a remote Traefik instance
* Supports multiple endpoints
* Customizable polling interval and timeout
* Integrates with existing TLS resolvers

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

## Runtime (Yaegi v2)

The plugin manifest requests `runtimeVersion: v2`, so this version requires
**Traefik 3.8.0 or newer**. Yaegi v2 runs code with compiled-Go semantics
(correct `reflect`/`json` behaviour, generics, iterators) and adds execution,
goroutine and memory guardrails. Traefik 3.7.x only has Yaegi v1 and is not
supported by this branch.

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

## License

[MIT License](LICENSE)
