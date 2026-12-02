<p align="center">
  <img src="docs/assets/banner.png" alt="ReverseDock — one reverse proxy for every dock" width="100%">
</p>

# ReverseDock

[![ci](https://github.com/Docker-Hunterpedia/ReverseDock/actions/workflows/ci.yml/badge.svg)](https://github.com/Docker-Hunterpedia/ReverseDock/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-F58F0A.svg)](LICENSE)
[![Status: v1.0 release candidate](https://img.shields.io/badge/status-v1.0%20Stable%20·%20release%20candidate-78716C.svg)](docs/07-roadmap.md)
[![DCO](https://img.shields.io/badge/DCO-required-1C1917.svg)](CONTRIBUTING.md#branches-and-commits)

**Links:** [Website](https://reversedock.oday-bakkour.com) · [Project page](https://oday-bakkour.com/projects/reversedock) · [Small-CPU benchmark write-up](https://oday-bakkour.com/blog/reversedock-small-cpu-performance) · [Why I built it](https://oday-bakkour.com/blog/reversedock-open-source-reverse-proxy)

> One reverse proxy for a laptop, a VPS, a Docker Swarm, or a Kubernetes cluster.
> Rust, built on [Cloudflare Pingora](https://github.com/cloudflare/pingora). 100 % free and open source (Apache-2.0). No account, no telemetry, no paid tier.

**Status: v1.0 "Stable", release candidate [`1.0.0-rc.1`](https://github.com/Docker-Hunterpedia/ReverseDock/releases/tag/v1.0.0-rc.1) ([ADR-0033](docs/decisions/0033-v1-0-stable.md)).** The final 1.0 waits for an independent security review, which has not been commissioned, so there is no third-party audit yet; until then releases are `1.0.0-rc.N`. It adds a written [stability promise](docs/10-stability.md) per surface with a deprecation policy, maturity levels (experimental, beta, stable) and an `experimental:` opt-in without which WASM plugins and HTTP/3 are refused; a CI gate that compares the public surfaces with the last release and enforces the promise from this release on; `rdock migrate config`, and `rdock migrate traefik` (labels, dynamic files, Traefik's static configuration, with a report of every item), `rdock migrate caddy` and `rdock migrate nginx` (both beta); a chaos suite and rules for a full disk (a change that cannot be stored or audited is refused with `507`); a [threat model](docs/11-threat-model.md), more fuzz targets and the fixes of two internal security reviews, some of which refuse requests and configurations that were accepted before (see the changelog's Security section); SBOMs read from the binaries and attested; and a benchmark method and a 60-second HTTPS proof. The 60-second proof ran once in CI (5.21 s on a runner against a test CA); the benchmark with the 1.0 method, a 60-second run on a real server, the dedicated-hardware benchmark, the 24-hour soak and the independent review are open. [The roadmap](docs/07-roadmap.md) says exactly what has run and what has not.

Released earlier as [`0.9.0-alpha.1`](https://github.com/Docker-Hunterpedia/ReverseDock/releases/tag/v0.9.0-alpha.1), v0.9 "Scale": it replaces its own binary while it serves (`rdock upgrade` hands the listening sockets to the new process on Linux without refusing a connection), runs as a cluster (`rdock control run` with enrolled data planes, versioned configuration with ACK/NACK, staged rollout and rollback, certificates ordered once per name under a lease, rate limits and quotas shared across instances with `scope: cluster`), balances by latency (`peak_ewma`) with outlier detection, priority tiers and zones, protects the edge (TLS client fingerprints with JA4 and JA3, GeoIP rules from your own MaxMind-format database, abuse bans, identity rules on client certificates and SPIFFE IDs), sheds load with admission control, scopes admin users and tokens to tenants, and lets you set listener socket, runtime and HTTP/2 options, with TLS session tickets shared per security class. HTTP/3 ingress is experimental and only in builds made with `--features http3`, not in the release binaries or images. The 24-hour soak criterion is not met: the weekly hosted soak (about 5 h 20 min) has not completed a full run, 8-CPU and dedicated-hardware measurements were not made, and the h3i interop suite is open; [the roadmap](docs/07-roadmap.md) lists what else is open. Released earlier, together as [`0.8.0-alpha.1`](https://github.com/Docker-Hunterpedia/ReverseDock/releases/tag/v0.8.0-alpha.1), were v0.7 "Kubernetes" and v0.8 "Cache and extensibility": it caches like NGINX (memory and disk stores, RFC 9111, `Vary`, `stale-if-error`, request coalescing, purge by URL or tag; the public RFC 9111 suite passes its gate with two allow-listed failures), runs native Rust plugins compiled into your own binary and out-of-process agents such as a CRS WAF, works as an API gateway (consumers and API keys, per-consumer rate limits and quotas, usage metering, OIDC login, JSON Schema and OpenAPI request validation, JSON Patch transformation, RFC 9457 problem details, Cloudflare Access), relays UDP, lists directories, and reads secrets from Vault or OpenBao; WASM plugins are experimental and only in builds with `--features wasm`, not in the release binaries or images (v0.8). In a cluster it is a Gateway API v1.7.0 controller with Ingress translation and a Helm chart; it passes the upstream conformance suite in CI on kind for all five profiles (GATEWAY-HTTP, GATEWAY-GRPC, GATEWAY-TLS, GATEWAY-TCP and GATEWAY-UDP: all core tests and every claimed extended feature), and the Helm install is tested on k3s in CI; no report has been submitted upstream yet (v0.7). No soak, benchmark or multi-node lab was run for 0.8.0-alpha.1. It routes Docker Swarm services from their `deploy.labels` (task mode by default, drained as soon as Swarm stops a task), forwards TCP by server name with TLS passthrough or termination (PostgreSQL included), reads and writes the PROXY protocol from trusted sources only, serves static sites with ranges, conditional requests, precompressed files and SPA fallback, gets certificates through DNS-01 with Route 53, Google Cloud DNS, Azure DNS, DigitalOcean, Hetzner, deSEC or RFC 2136, and retries a failed connection on another backend by default, with [published results](benchmarks/results/2026-11-07-v06/report.md) for a 3-node Swarm and a soak (v0.6). You operate it from an embedded dashboard and a versioned REST API with its OpenAPI document and generated clients: admin users with Argon2id passwords, sessions and TOTP, scoped API tokens, a hash-chained audit log, a configuration API with history and rollback, live traffic, logs and events, routing explanations, alerts to Slack, Discord, webhooks and email, a Grafana dashboard, and a security review of the admin surface; on 2 CPUs it completes about twice what 0.4 did and as much as NGINX, with [published benchmarks](benchmarks/results/2026-11-02-small-cpu/report.md) and a passed 24-hour soak (v0.5). It runs busy APIs: least-requests, power-of-two and consistent-hash balancing, signed sticky sessions, active (HTTP, TCP, gRPC) and passive health checks that fail open, retries with a retry budget, weighted splits and mirroring, limits and load shedding, client certificates and Cloudflare Authenticated Origin Pulls, JWT validation, zstd and Brotli, OpenTelemetry tracing, and [published benchmarks](benchmarks/) (v0.4). Point a DNS name at the server and add one label or one route: ReverseDock gets the certificate from Let's Encrypt or any ACME CA (HTTP-01, TLS-ALPN-01, or DNS-01 with Cloudflare, your own script or a webhook for wildcards), renews it inside the CA's ARI window, and alerts you when renewals fail; `localhost` and private names get certificates from a name-constrained local CA (`rdock trust`), and Cloudflare's edge ranges are trusted for the real client IP. It reads Docker labels, `rdock.*` or your existing `traefik.*` labels (v0.2), and replaces NGINX for host and path routing (v0.1): HTTP/1.1, HTTP/2, h2c, WebSocket, server-sent events and gRPC; the Traefik rule grammar; headers, redirects, rewrites, basic and forward authentication, IP filters, rate limits, CORS, gzip, error pages; reloads without dropping requests; JSON access logs and Prometheus metrics.

```bash
# With Docker: the example serves traefik/whoami on http://localhost
cd deploy/docker && docker compose up -d
curl -H 'Host: whoami.localhost' http://localhost/
docker compose exec rdock rdock status

# Docker labels: rdock.* and traefik.* labels on http://whoami.localhost
cd deploy/docker/examples/labels && docker compose up -d

# From source (Rust 1.89+, a C compiler and CMake)
cargo run -p rdock -- run -c examples/config/rdock.quickstart.yaml --data-dir ./data
cargo run -p rdock -- validate examples/config/rdock.full.yaml   # also lists what is not supported yet
just ci                                                           # everything CI checks
```

On a server, [`deploy/systemd/rdock.service`](deploy/systemd/rdock.service) runs it unprivileged with `CAP_NET_BIND_SERVICE`; `systemctl reload rdock` re-reads the configuration.

Editors with the YAML language server get completion and validation from the first line of any `rdock.yaml`:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/Docker-Hunterpedia/ReverseDock/main/schema/rdock.v1.json
```

## Where it is going

- **Traefik's discovery:** Docker, Compose, Swarm, Kubernetes Gateway API — with `rdock.*` labels *and* your existing `traefik.*` labels.
- **Caddy's HTTPS:** automatic certificates by default (HTTP-01, TLS-ALPN-01, DNS-01 with Cloudflare first), ARI-aware renewals ready for 45-day certificates.
- **NGINX's HTTP features:** rewrites, redirects, headers, compression, static files, caching, TCP/UDP.
- **HAProxy's reliability:** health checks, load-balancing policies, retries with budgets, circuit breakers, limits.
- **A Cloudflare-style dashboard** embedded in the single binary, plus a REST API with history and rollback.
- **Cloudflare-aware:** trusted IP sync, `CF-Connecting-IP`, Origin CA, Authenticated Origin Pulls, Tunnel examples, Access JWT.

```yaml
# docker-compose.yml — two labels: opt the container in, name the host
services:
  app:
    image: ghcr.io/me/app
    labels:
      rdock.enable: "true"             # containers are opt-in
      rdock.host: app.example.com      # route + service + automatic HTTPS
```

## Documentation

| | |
|---|---|
| [Vision](docs/01-vision.md) | why, audiences, principles, non-goals |
| [Research](docs/02-research.md) | verified facts and competitor landscape (Oct 2026) |
| [Feature matrix](docs/03-feature-matrix.md) | 171 capabilities vs NGINX, Traefik, Caddy, HAProxy, Envoy, Pingap, Pingora |
| [Requirements](docs/04-requirements.md) | Basics · Medium traffic · High traffic · Features · Works with |
| [Architecture](docs/05-architecture.md) | the engineering plan |
| [Repo layout](docs/06-repo-layout.md) | crates, conventions, CI, releases |
| [Roadmap](docs/07-roadmap.md) | M0 → v1.0 with acceptance criteria |
| [Design system](docs/08-design-system.md) | Harbor UI · dashboard mock `docs/design/dashboard-mock.html` ([preview](https://claude.ai/artifact/Svy4mzFgfqoWie4aGmHrxB)) · banner & logo sources in `docs/assets/` ([canvas](https://claude.ai/artifact/Kg8V5vPCPyYbokXwYEH8iu)); the in-repo files are canonical, the links are private previews |
| [Stability](docs/10-stability.md) | the stability promise, deprecations, maturity levels, support and MSRV policy |
| [Threat model](docs/11-threat-model.md) | assets, actors, trust boundaries, threats per entry point with the test behind each control, residual risks, the scope for an independent audit |
| [Decisions](docs/decisions/README.md) | ADRs |

## Roadmap at a glance

`M0 foundations → v0.1 hello proxy → v0.2 Docker-native → v0.3 automatic HTTPS → v0.4 production reliability → v0.5 management (dashboard + API) → v0.6 Swarm + L4 + static → v0.7 Kubernetes → v0.8 cache + plugins → v0.9 scale + HTTP/3 (0.9.0-alpha.1; HTTP/3 is experimental and not in release builds) → v1.0 stable (`1.0.0-rc.1`; final 1.0 after an independent security review)`

## Contributing

1.0.0-rc.1 is the 1.0 release candidate: configurations that `rdock migrate traefik`, `rdock migrate caddy` or `rdock migrate nginx` translate wrongly, compatibility breaks the gate misses, a 60-second HTTPS run on a fresh server, multi-instance setups you run (cluster limits against a real Redis or Valkey, upgrades under systemd; neither is tested in CI yet), HTTP/3 builds (`--features http3`) with interop and soak runs, benchmark runs with 8 CPUs and on dedicated hardware, Gateway API and Ingress setups in your cluster (RKE2 and cert-manager are not covered by CI yet), and Traefik labels that translate differently than expected are the most valuable contributions right now.

- [CONTRIBUTING.md](CONTRIBUTING.md): issues, PR rules, Conventional Commits, DCO sign-off (`git commit -s`)
- [Code of Conduct](CODE_OF_CONDUCT.md) · [Governance](GOVERNANCE.md) · [Support](SUPPORT.md)
- Security problems: [SECURITY.md](SECURITY.md), never a public issue; which versions get fixes: [Stability, deprecation and support](docs/10-stability.md)
- Questions: [Discussions](https://github.com/Docker-Hunterpedia/ReverseDock/discussions)

`main` is protected: every change goes through a reviewed pull request with green checks.

## License

[Apache-2.0](LICENSE). Free forever: no CLA, no open-core, no telemetry ([ADR-0005](docs/decisions/0005-license-apache2-dco.md)).

---

Built by [Oday Bakkour](https://oday-bakkour.com) · [More projects](https://oday-bakkour.com/projects)
