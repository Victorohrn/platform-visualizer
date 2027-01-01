<img src="assets/icon.svg" width="64" height="64" alt="">

# Platform Visualizer

One map of your applications, servers and networks, and what depends on what. Connectors read the systems you already run, so nothing has to be drawn by hand.

![Platform Visualizer demo showing dependency tracing, failure simulation, dark and light themes, access audit, monitoring and playbooks, and connectors](assets/demo.gif)

- **Dependencies:** select anything to see what it needs and what needs it, all the way down.
- **If this fails:** see what goes down with it and what is only at risk because a working replica or a second network remains.
- **Who has access:** search a user or a resource, see every permission and how it was given, and which ones look excessive.
- **Monitoring and playbooks:** watch topology state changes, investigate outages with structured RCA, and optionally run approval-gated Kubernetes rollbacks, restarts, scaling, or node cordoning ([docs/monitoring.md](docs/monitoring.md)).
- **One entity per real thing:** a VM that Proxmox, Tailscale and SSH all report is drawn once, with everything they know about it.

## Start

With Docker (single-user evaluation). This makes up a password and keeps it in `.env`, which Compose reads and Git ignores. It does not replace a `.env` that is already there:

```sh
(umask 077 && set -C && echo "PLATFORM_PASSWORD=$(openssl rand -base64 24)" > .env)
docker compose up -d --build
```

Or from source (needs Node.js 24 or later and pnpm):

```sh
pnpm install
pnpm build
pnpm start
```

Open http://127.0.0.1:4680, choose **See all connectors**, and add the first one. To look around first, add **Inventory file**: its form holds a small example, or paste [`examples/company.yaml`](examples/company.yaml) into it for a whole made-up company.

Reading the machine that it runs on is off by default. From source, on a machine you trust, set `PV_ALLOW_LOCAL_HOST_ACCESS=true`, and the first page offers what it finds there.

## Connectors

| Connector | What it finds on the map | How it connects |
| --- | --- | --- |
| Linux server | Networks, listening programs, live connections, neighbours | Local, or your own SSH setup |
| Docker | Containers, networks, compose dependencies, hosts in settings | Socket, SSH or TLS |
| Kubernetes | Nodes, workloads, services, ingresses | Kubeconfig, including EKS, AKS and GKE sign-in helpers |
| Proxmox VE | Nodes, VMs, LXC containers, bridges, VLANs | API token |
| VMware vSphere | Clusters, hosts, VMs, port groups | Read-only account |
| Tailscale | Devices, subnet routers | Local client or API |
| UniFi Network | Gateways, switches, access points, clients | Local view-only account |
| Cloudflare | DNS records, tunnels | API token |
| AWS | VPCs, EC2, RDS, load balancers, Lambda | Access key, profile or role |
| Azure | VNets, VMs, App Service, Container Apps, AKS, databases, storage | App registration or `az login` |
| Google Cloud | VPCs, Compute Engine, GKE, Cloud Run, Cloud SQL | Service account or `gcloud` |
| Terraform, OpenTofu | Resources and dependencies of any provider | State file |
| Inventory file | Whatever you write down | YAML or JSON |
| Push API | Whatever your scripts send | HTTP with a token |

Every form states which access the connector needs. Discovery connectors use read-only APIs by default, with three explicitly gated exceptions: optional Docker live-connection probing (`connections: true`, which invokes `docker exec cat /proc/net/tcp` and is disabled in enterprise mode), the Linux connector (which runs a read-only inspection script over SSH, optionally with `sudo -n ss`), and optional Kubernetes remediation (which is off by default and uses a separate `remediationKubeconfig`).

For anything else, use an [inventory file or the push API](docs/inventory.md), or [write a connector](docs/writing-connectors.md).

## Where dependencies come from

Each link says how it is known:

- **Declared:** the platform states it. A VM is on this host, compose says `depends_on`.
- **Found in configuration:** a setting such as `DATABASE_URL` points at it.
- **Seen at the last sync:** a live connection, drawn dashed. Short-lived connections are easy to miss, and one that was seen does not prove the program cannot do without it. In a failure these only count as a risk.

A private address such as `192.168.1.10` can exist at several sites. It is only linked to a machine that the program asking for it can reach. Otherwise it is drawn as an external host.

When a source stops answering, what it reported stays on the map with an unknown status until the next sync that works. When sources disagree about a status, down wins.

## Who has access

**Access** in the top bar switches from the map to an audit of permissions. It lists the most excessive ones first. Search users and accounts to see what somebody can reach and through which group, or search resources to see who can reach them. AWS, Azure, Google Cloud, Kubernetes, inventory files and the push API can report it.

The audit shows what was given, not what is used, and no connector sees everything. [What counts as excessive, and what is not seen](docs/access.md) lists both.

## Security

- Locally it listens on `127.0.0.1` only. Non-loopback bindings refuse to start without authentication. Enterprise deployments run with `PV_ENTERPRISE_MODE=true` behind a dedicated OIDC authenticating reverse proxy (`AUTH_MODE=proxy`, `AUTH_PROXY_HEADER`, high-entropy `AUTH_PROXY_SHARED_SECRET`, and explicit `AUTH_PROXY_ROLE_MAP`). Shared `PLATFORM_PASSWORD` mode requires at least 16 characters, explicit opt-in off loopback (`AUTH_ALLOW_SHARED_PASSWORD=true`), and is disallowed in enterprise mode.
- **Role-based access control (deny-by-default):** In proxy mode, unmapped authenticated users resolve to `none` (`403`). Only `admin` users can create, edit, or delete connectors; `/api/access` (IAM audit) is restricted to `auditor`, `operator`, `approver`, and `admin`; `/api/monitoring/audit` and integrity verification are restricted to `auditor` and `admin`.
- **Encryption at rest & secret handling:** Set `PV_ENCRYPTION_KEY` (required in `PV_ENTERPRISE_MODE=true`) to encrypt connector secrets and AI keys in SQLite with AES-256-GCM (AAD-bound, rotatable via `PV_ENCRYPTION_KEY_PREVIOUS` and `POST /api/admin/keys/rotate`), or set `PV_REQUIRE_MANAGED_SECRETS=true` to accept only `env:PV_*` references (only `PV_*` environment variables may be referenced by connectors). Push API bearer tokens are stored as salted `scrypt` hashes.
- **Host, network, and AI isolation:** Cloud metadata/link-local IPs, loopback egress, plaintext HTTP, insecure TLS overrides, local filesystem/Unix-socket/ambient-CLI access, kubeconfig `exec` plugins, kubeconfig file references, and dynamic custom connectors from `DATA_DIR` are all disabled by default. AI features are disabled in the reference Kubernetes and Docker auth-proxy stacks (`AI_DISABLED=true`); when enabled, `AI_ALLOWED_ORIGINS` gates endpoints and employee names/emails are pseudonymized before LLM egress.
- **Tamper-evident audit logs:** Security and operational events are chained with `HMAC-SHA256` (`AUDIT_HMAC_KEY`), verified at startup, periodically, and via `GET /api/monitoring/audit/verify`, and emitted as structured JSON to `stdout` for external SIEM/WORM archival.
- Environment variables of containers and Terraform state often hold passwords. Only host names, ports and variable names are kept from them.
- `GET /healthz` returns `{"ok":true}` without user authentication for internal container health checks and Kubernetes probes (blocked externally in the reference auth-proxy).

See [SECURITY.md](SECURITY.md), [docs/security-architecture.md](docs/security-architecture.md), and [docs/compliance.md](docs/compliance.md) for the vulnerability policy, threat model, framework mappings, and operational runbooks.

| Variable | Default | |
| --- | --- | --- |
| `PORT` | `4680` | |
| `HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Non-loopback hosts require `AUTH_MODE=proxy` (or `PLATFORM_PASSWORD` + `AUTH_ALLOW_SHARED_PASSWORD=true`) |
| `PV_ENTERPRISE_MODE` | `false` (`true` in reference K8s/auth-proxy stacks) | Enforces OIDC proxy auth, RBAC role map, encryption at rest, keyed HMAC audit logs, SoD, and host/TLS/AI lockdown |
| `AUTH_MODE` | inferred | `loopback`, `password`, or `proxy` |
| `AUTH_PROXY_HEADER` | | Required in `proxy` mode; HTTP header identifying the authenticated user (e.g. `X-Auth-Request-User`) |
| `AUTH_PROXY_SHARED_SECRET` | | Required in `proxy` mode (>= 32 safe chars) to authenticate proxy-to-app requests |
| `PV_ENCRYPTION_KEY` | | 32-byte key (64 hex or base64) for AES-256-GCM encryption at rest (`PV_ENCRYPTION_KEY_FILE` also supported) |
| `AUDIT_HMAC_KEY` | | >= 32-char secret for HMAC-SHA256 audit log chaining (`AUDIT_HMAC_KEY_FILE` also supported) |
| `DATA_DIR` | `data` (`/data` in Docker) | SQLite database (`0700` dir, `0600` DB/WAL/SHM) |

## Deploy in production

Run behind `oauth2-proxy` in Docker (with Platform Visualizer on a private network and no published port):

```sh
docker compose -f deploy/docker/compose.auth-proxy.yaml up -d --build
```

Deploy to Kubernetes with the hardened production Kustomize overlay (`AUTH_MODE=proxy`, `AUTH_PROXY_HEADER=X-Auth-Request-User`, non-root read-only container, single replica with PVC; set your verified release image digest, NetworkPolicy CIDRs, and encrypted StorageClass first):

```sh
kubectl apply -k deploy/k8s/overlays/production
```

See [docs/deployment.md](docs/deployment.md) for environment variables, the `production-mtls` native-mTLS overlay, the example nginx auth-proxy Ingress (`deploy/k8s/ingress-auth-proxy.yaml`), network isolation, SSE buffering, and configuration for `oauth2-proxy`, Authelia, Authentik, Cloudflare Access, nginx, and Traefik.

## Open core and commercial features

Everything outside [`ee/`](ee/) is MIT-licensed: the map, failure simulation, access audit, monitoring, and every security control, including `PV_ENTERPRISE_MODE`, proxy RBAC, encryption at rest, and the audit chain. None of it needs a license key.

`ee/` holds optional features under a [commercial license](ee/LICENSE). Two are available, both for Team and higher tiers:

- **Compliance evidence pack (`compliance_export`):** a point-in-time JSON or HTML report of assets, dependencies, access findings, and audit integrity, mapped to NIS2, ISO 27001, and SOC 2. It is evidence for an auditor, not a certification ([docs/compliance.md](docs/compliance.md)).
- **Drift alerts (`drift_alerts`):** Slack, Microsoft Teams, or signed webhook alerts for new internet exposure, new single points of failure, new excessive access, and entities that go down.

License keys are verified offline. Without one, the default image runs as the Community edition. To leave `ee/` out of the image, build with `--build-arg INCLUDE_EE=false`. See [ee/README.md](ee/README.md).

The website is in [`site/`](site), the service that turns a paid order into a license key is in [`services/license-fulfillment/`](services/license-fulfillment), and [docs/launch-phase1.md](docs/launch-phase1.md) is the runbook for putting them online.

## Development

```sh
pnpm dev        # server on 4680, web app with live reload on http://127.0.0.1:4690
pnpm test
pnpm typecheck
```

`src/server/connectors` holds one file per connector. `src/server/resolve.ts` merges what they report. `src/shared/analysis.ts` answers the dependency and failure questions, and `src/shared/access.ts` rates permissions. `src/web` is the interface.
