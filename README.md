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

With Docker:

```sh
PLATFORM_PASSWORD='change-me' docker compose up -d --build
```

Or from source (needs Node.js 24 or later and pnpm):

```sh
pnpm install
pnpm build
pnpm start
```

Open http://127.0.0.1:4680. The first page offers whatever it finds on this machine, and a made-up company to explore with.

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

Every form says which access the connector needs. Read access is always enough.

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

- Locally it listens on `127.0.0.1` only. The container image listens on `0.0.0.0` and refuses to start unless `PLATFORM_PASSWORD` or `AUTH_MODE=proxy` is set. Put HTTPS in front of any non-local deployment. Anyone who can reach the app can add connectors, which can read files and use the SSH keys of the account it runs as.
- Settings, secrets included, are stored unencrypted in `platform-visualizer.db` inside `DATA_DIR` (`data/` locally, `/data` in the container), readable by the owner only. To keep a secret out of it, enter `env:NAME` and set that environment variable.
- The access audit shows who your administrators are. Everyone who can open the map can read it.
- Environment variables of containers and Terraform state often hold passwords. Only host names, ports and variable names are kept from them.
- `GET /healthz` returns `{"ok":true}` without user authentication for container health checks and Kubernetes probes.

| Variable | Default | |
| --- | --- | --- |
| `PORT` | `4680` | |
| `HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Another address requires `PLATFORM_PASSWORD` or `AUTH_MODE=proxy` |
| `AUTH_MODE` | inferred | `loopback`, `password`, or `proxy`. Defaults to `password` when `PLATFORM_PASSWORD` is set, `proxy` when `AUTH_PROXY_HEADER` is set, or `loopback` otherwise |
| `PLATFORM_PASSWORD` | | Sign in with any user name and this password |
| `AUTH_PROXY_HEADER` | | HTTP header that an auth proxy sets on authenticated requests, such as `X-Forwarded-User` or `X-Auth-Request-User` |
| `DATA_DIR` | `data` (`/data` in Docker) | Settings, last results and your own connectors |

## Deploy in production

Run behind `oauth2-proxy` in Docker (with Platform Visualizer on a private network and no published port):

```sh
docker compose -f deploy/docker/compose.auth-proxy.yaml up -d --build
```

Deploy to Kubernetes with Kustomize (`AUTH_MODE=proxy`, `AUTH_PROXY_HEADER=X-Auth-Request-User`, non-root read-only container, single replica with PVC):

```sh
kubectl apply -k deploy/k8s
```

See [docs/deployment.md](docs/deployment.md) for environment variables, the example nginx auth-proxy Ingress (`deploy/k8s/ingress-auth-proxy.yaml`), network isolation, SSE buffering, and configuration for `oauth2-proxy`, Authelia, Authentik, Cloudflare Access, nginx, and Traefik.

## Development

```sh
pnpm dev        # server on 4680, web app with live reload on http://127.0.0.1:4690
pnpm test
pnpm typecheck
```

`src/server/connectors` holds one file per connector. `src/server/resolve.ts` merges what they report. `src/shared/analysis.ts` answers the dependency and failure questions, and `src/shared/access.ts` rates permissions. `src/web` is the interface.
