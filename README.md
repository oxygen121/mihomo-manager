# Mihomo Manager

**Centralized rule management, policy distribution and monitoring for Mihomo-powered routers.**

[![CI](https://github.com/oxygen121/mihomo-manager/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/oxygen121/mihomo-manager/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/oxygen121/mihomo-manager)](https://github.com/oxygen121/mihomo-manager/releases)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED)
![SQLite](https://img.shields.io/badge/Database-SQLite%20WAL-003B57)

English · [Русская документация](README.ru.md) · [Releases](https://github.com/oxygen121/mihomo-manager/releases) · [Changelog](CHANGELOG.md)

## Overview

Mihomo Manager is a self-hosted control plane for administrators managing multiple [Mihomo](https://github.com/MetaCubeX/mihomo) instances, including Mihomo containers on MikroTik RouterOS. Instead of editing domain lists and routing rules on every router, maintain a shared inventory, assign policies centrally and publish versioned rule providers tailored to each device.

The manager is not a proxy, VPN server or traffic gateway. Mihomo continues to handle traffic locally on each router. The manager distributes rule sets and optionally communicates with Mihomo's management API for monitoring and provider refreshes.

## Features

| Area | Capabilities |
| --- | --- |
| Rule management | FQDN rules, bulk imports, GeoSite/GeoIP catalog, external HTTPS sources, exclusions and scheduled synchronization |
| Policy matrix | Global, group and device-level assignments; inheritance, custom policies, per-device proxy targets and bulk editing |
| Rule providers | YAML, TEXT and binary MRS; official Mihomo compiler, per-device Bearer tokens, SHA-256 and HTTP ETag |
| Release management | Drafts, revision diffs, conflict diagnostics, atomic server-side publication, canary rollout, promotion and rollback |
| Monitoring | Device health, API status, provider metadata, traffic, connections, latency, Zashboard links, Prometheus and Zabbix |
| Administration | Local emergency administrator, optional OIDC/Keycloak SSO, group-based admission, user profile, session management and audit log |
| Data protection | Consistent SQLite backups, GZIP streaming, restore validation, encrypted offline migration and storage statistics |

### One rule, different policies

For example, maintain a single `DOMAIN-SUFFIX` rule for `example.com` and assign it differently across routers:

| Scope | Policy |
| --- | --- |
| All devices | PROXY |
| Branch group | DIRECT |
| Router A | BYEDPI |
| Router B | Inherit |
| Router C | Do not apply (NONE) |

For the same rule type and domain, the priority is **device → group → global**. NONE suppresses that assignment, not other matching rules or sources. Policy targets and priority can be customized; a target must already exist in the device's Mihomo configuration.

## Architecture

```mermaid
flowchart TD
    Admin["Administrator"] -->|HTTPS| Manager["Mihomo Manager"]
    IdP["OIDC / Keycloak"] <-->|SSO| Manager
    Sources["GeoSite / GeoIP / HTTPS sources"] -->|Sync| Manager
    Manager <-->|Rules, revisions, MRS, audit| DB[("SQLite · persistent volume")]
    Manager -->|Compile| Compiler["Official Mihomo CLI"]
    A["Mihomo · Router A"] -->|Authenticated provider pull| Manager
    B["Mihomo · Router B"] -->|Authenticated provider pull| Manager
    Manager <-->|Optional management API / traffic| A
    Manager <-->|Optional management API / traffic| B
    Monitoring["Zabbix / Prometheus"] -->|Read-only token| Manager
```

A single Docker container runs the Python/FastAPI backend, a lightweight web UI and the compiler. SQLite (AUTO journal mode: WAL on local/block, DELETE on recognized network filesystems) stores published binary artifacts as well as configuration. No separate PostgreSQL, Redis or router-side management agent is required. The current web UI is Russian-language.

## Quick start

Requirements: Docker Engine with Docker Compose v2, Git, and a persistent local filesystem. For production, prepare a trusted HTTPS reverse proxy and management-network access.

```bash
git clone https://github.com/oxygen121/mihomo-manager.git
cd mihomo-manager
cp .env.example .env
chmod 600 .env
openssl rand -hex 32
openssl rand -hex 24
```

Edit `.env`: use the first random value for `SECRET_KEY`, the second for `ADMIN_PASSWORD`. Never use the example placeholders.

For an isolated, local-only evaluation:

```dotenv
PUBLIC_URL=http://127.0.0.1:8080
ADMIN_URL=
BIND_ADDRESS=127.0.0.1
COOKIE_SECURE=false
OIDC_ALLOW_HTTP=false
```

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/healthz
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080) and sign in with the local credentials in `.env`. This loopback example is for evaluation only: remote routers cannot fetch providers from it. Follow the [production deployment guide](DEPLOYMENT.md) before connecting real devices.

### Container image

The tagged release workflow publishes the image to GitHub Container Registry:

```bash
docker pull ghcr.io/oxygen121/mihomo-manager:v1.0.2
```

To use this image instead of a local build, set the service's `image` in `compose.yaml` to the GHCR reference above and start with `docker compose up -d --no-build`. Package access follows GitHub's registry permissions.

## Connect a router

1. Configure a reachable HTTPS `PUBLIC_URL` and register a device in the manager. Select its provider format and existing Mihomo policy targets.
2. Add an FQDN or synchronize an external source, assign policies and review the draft.
3. Publish the rules and open the device's generated YAML configuration fragment (Конфиг).
4. Merge the generated `rule-providers` and `RULE-SET` entries into the existing Mihomo configuration, preserving local rules and placing the central entries before the final `MATCH` where appropriate.
5. Validate and reload the Mihomo configuration. Subsequent provider updates are pulled at the configured interval (60 seconds in generated fragments).
6. Optionally configure a protected Mihomo API endpoint for monitoring and manual refresh.

Do not replace an entire working router configuration with the generated fragment. Keep provider caches on persistent storage on the router.

| Rule type | Enter in the domain field | Match |
| --- | --- | --- |
| DOMAIN | `api.example.com` | Exact hostname |
| DOMAIN-SUFFIX | `example.com` | Domain and subdomains |
| DOMAIN-KEYWORD | `example` | Substring; YAML only |

Use plain domain names, without schemes, paths or wildcard prefixes. The manager converts them to the appropriate provider syntax. MRS supports domain and IP CIDR sets, not classical keyword rules. Empty MRS sets use reserved placeholder entries; see the [Russian guide](README.ru.md).

## Production and security

Set `ADMIN_URL` to the browser-facing HTTPS origin and `PUBLIC_URL` to the router-facing origin. They may be different. The included [Nginx example](deploy/nginx.conf.example) illustrates how to separate administrative and provider paths; environment variables alone do not enforce that separation.

Use secure cookies, a strong persistent secret, explicit network allowlists and management VLAN/VPN access. OIDC uses Authorization Code + PKCE S256 and signed ID tokens; admission requires the configured administrator group. All admitted administrators have full rights (no RBAC). Retain the local emergency login.

See [SECURITY.md](SECURITY.md) for network restrictions, trust boundaries, backup handling and hardening. Do not expose Mihomo's management API to the public Internet.

## Backups and migration

The Compose named volume `data` is mounted at `/data`. SQLite stores rules, device inventory, assignments, revision history and the actual binary MRS artifacts.

Download a consistent `.db` or `.db.gz` backup from the web UI, and separately preserve the original `.env`, especially `SECRET_KEY`. Restore on the destination instance, restart the manager and verify the active revision, provider hashes and tokens. A changed public origin requires updating provider URLs on routers.

For an encrypted offline export of the database and environment, use the `.mmig` CLI utility. See [MIGRATION.md](MIGRATION.md). Do not use `docker compose down -v` on an instance whose data must be retained.

## Documentation

| Guide | Purpose |
| --- | --- |
| [Russian user guide](README.ru.md) | Configuration, policies, OIDC, monitoring |
| [Deployment](DEPLOYMENT.md) | Production installation and acceptance checklist |
| [Kubernetes](KUBERNETES.md) | Single-Pod deployment, storage, probes and NFS migration |
| [Migration](MIGRATION.md) | Backups, restore and Windows-to-Linux migration |
| [Security](SECURITY.md) | Hardening and trust model |
| [Changelog](CHANGELOG.md) | Release history |
| [Test report](TEST-REPORT.md) | Original release validation record |
| [Historical documentation](README.history.md) | Archived version-specific instructions (may be outdated) |

## Development and validation

```bash
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
```

CI also checks Python dependencies with pip-audit, builds the Docker image and runs the test suite inside the image with the real compiler. The HTTP disconnect fix passed all 103 tests inside Docker ([CI run](https://github.com/oxygen121/mihomo-manager/actions/runs/49631565978)). The v1.0.2 versioned container is published by the tagged release workflow after its checks succeed. These checks do not replace a deployment-specific integration test, load test or independent security review.

## Scope and license

Mihomo Manager focuses on rule distribution and observability, rather than proxy switching, automatic failover or replacing the router configuration. It is an independent project, not an official MikroTik or MetaCubeX product.

No project license has been declared in this repository at the time of writing. Consult the repository owner before redistribution or reuse; upstream components retain their own licenses.

For Kubernetes, use a single replica, Recreate strategy and a suitable block PVC for the live database. See [KUBERNETES.md](KUBERNETES.md) for AUTO/DELETE/WAL, separate backup storage and probes.
