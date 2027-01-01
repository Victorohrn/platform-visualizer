# Deploying Platform Visualizer

Platform Visualizer runs as a single Node.js container and stores state in one SQLite database inside `DATA_DIR` (`/data` in the container image). Run one replica per data volume.

## Authentication modes

Configure request authentication with `AUTH_MODE`, `PLATFORM_PASSWORD`, and `AUTH_PROXY_HEADER`.

| `AUTH_MODE` | Required and optional variables | Behavior |
| --- | --- | --- |
| `loopback` | None | Allows requests only when the `Host` header is `localhost`, `127.0.0.1`, or `[::1]`. Startup fails if `HOST` is not a loopback address. |
| `password` | `PLATFORM_PASSWORD` (>= 16 chars) required; `AUTH_ALLOW_SHARED_PASSWORD=true` required off loopback | Single-user evaluation only. Requires HTTP Basic auth (RFC 7617 `user:password`) with rate limiting. Disallowed in `PV_ENTERPRISE_MODE=true`. |
| `proxy` | `AUTH_PROXY_HEADER` and `AUTH_PROXY_SHARED_SECRET` (>= 32 safe chars) required; `AUTH_PROXY_ROLE_HEADER`, `AUTH_PROXY_ROLE_MAP`, `AUTH_PROXY_SHARED_SECRET_HEADER` optional (RBAC + role map required in `PV_ENTERPRISE_MODE=true`) | Enterprise standard. Trusts an authenticating reverse proxy in front of the app, verifies the shared secret in constant time with rate limiting, and denies unmapped identities by default (`role: "none"`). |

When `AUTH_MODE` is unset, Platform Visualizer picks `password` if `PLATFORM_PASSWORD` is set, `proxy` if `AUTH_PROXY_HEADER` is set, or `loopback` otherwise. Setting both `PLATFORM_PASSWORD` and `AUTH_PROXY_HEADER` fails at startup.

Two routes bypass user authentication:

- `GET /healthz` returns `200` with `{"ok":true}` for container health checks and Kubernetes probes.
- `PUT /api/push/:id` authenticates with the connector's own `Authorization: Bearer` token.

## Docker

Build the image from the repository root:

```sh
docker build -t platform-visualizer:local .
# Or build a pure MIT Community image without the commercial ee/ directory:
docker build --build-arg INCLUDE_EE=false -t platform-visualizer:community .
```

The default image (`INCLUDE_EE=true`) runs in Community edition until a signed offline license is supplied via `PV_LICENSE_KEY` or `PV_LICENSE_FILE` (verified locally with Ed25519, zero phone-home). Core security controls (`PV_ENTERPRISE_MODE`, OIDC proxy RBAC, AES-256-GCM encryption, and HMAC audit chaining) are MIT-licensed and always available in both builds. See [ee/README.md](../ee/README.md) for commercial feature keys and grace-period behavior.

| Build | `ee/` code in the image | Evidence Pack and Drift Alerts |
| --- | --- | --- |
| `INCLUDE_EE=true` (default) | Yes | Return `403` until a Team+ license is configured |
| `INCLUDE_EE=false` | No | Always return `403`, even with a license key |

The container listens on `0.0.0.0:4680`, writes data to `/data`, and runs as user `node` (UID `1000`, GID `1000`). Start it with a named volume and a password:

```sh
docker run -d \
  --name platform-visualizer \
  -p 127.0.0.1:4680:4680 \
  -e AUTH_MODE=password \
  -e AUTH_ALLOW_SHARED_PASSWORD=true \
  -e PLATFORM_PASSWORD="$(openssl rand -base64 24)" \
  -e PV_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
  -e AUDIT_HMAC_KEY="$(openssl rand -hex 32)" \
  -v pv-data:/data \
  --read-only \
  --tmpfs /tmp:size=64m,noexec,nosuid,nodev \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --memory 512m --cpus 1.0 --pids-limit 256 \
  platform-visualizer:local
```

The runtime image includes `ca-certificates` and (unless built with `--build-arg INSTALL_SSH_CLIENT=false`) `openssh-client`. Application code under `/app` is owned by `root:root` (read-only to UID `1000`). Pass connector secrets with environment variables referenced as `env:PV_*` in connector settings, or encrypt inline secrets with `PV_ENCRYPTION_KEY`.

### Drift alert secrets and egress

Drift Alerts (`drift_alerts`, Team+) send HTTPS requests to Slack, Microsoft Teams, or your own webhook. The webhook URL and the signing secret can be `env:PV_*` references instead of stored values:

```sh
PV_DRIFT_SLACK_WEBHOOK=https://hooks.slack.com/services/...
PV_DRIFT_WEBHOOK=https://alerts.example.com/hook
PV_DRIFT_SECRET=<openssl rand -hex 32>
PV_ALLOWED_ENV_REFS=PV_DRIFT_SLACK_WEBHOOK=drift_alert,PV_DRIFT_WEBHOOK=drift_alert,PV_DRIFT_SECRET=host:alerts.example.com
```

- `VAR=drift_alert` allows the variable in any drift alert channel, for the URL or the signing secret.
- `VAR=host:<hostname>` allows it only when the webhook URL points at that exact host. Prefer this for signing secrets.
- `PV_ENTERPRISE_MODE=true` rejects any reference without one of these bindings. Outside enterprise mode, bindings are enforced only when `PV_ALLOWED_ENV_REFS` is set.
- `PV_REQUIRE_MANAGED_SECRETS=true` rejects stored webhook URLs and signing secrets, so every channel must use `env:PV_*`.

If you set `PV_ALLOWED_EGRESS_HOSTS` or restrict egress with a Kubernetes `NetworkPolicy`, allow the webhook hosts there too. The bindings do not open egress.

### Native TLS and Mutual TLS (mTLS)

To encrypt east-west traffic directly on port `4680` without a service mesh, mount TLS material read-only and set:

- `TLS_CERT_FILE`: PEM server certificate chain.
- `TLS_KEY_FILE`: PEM server private key.
- `TLS_CA_FILE` and `TLS_REQUIRE_CLIENT_CERT=true` (optional): enforce mutual TLS (mTLS) so only the authenticating reverse proxy carrying a trusted client certificate can connect to `:4680`.

## Docker Compose

### Standalone with a password (single-user evaluation)

Start Platform Visualizer on `127.0.0.1:4680` using `compose.yaml`:

```sh
PLATFORM_PASSWORD="$(openssl rand -base64 24)" docker compose up -d --build
```

Put a TLS-terminating reverse proxy in front of `127.0.0.1:4680` before exposing it on a network. For multi-user or regulated deployments, use `deploy/docker/compose.auth-proxy.yaml` or Kubernetes.

### Behind oauth2-proxy + nginx (production Compose)

`deploy/docker/compose.auth-proxy.yaml` runs Platform Visualizer with `PV_ENTERPRISE_MODE=true` on a private Docker bridge network with no published ports, behind `oauth2-proxy` and an unprivileged `nginx` proxy (`deploy/docker/auth-proxy.conf.template`) listening on `127.0.0.1:4180`. It enforces `X-Auth-Request-User`, `X-Auth-Request-Groups`, `AUTH_PROXY_ROLE_MAP`, `AUTH_PROXY_SHARED_SECRET`, `PV_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY`, and `AI_DISABLED=true`.

Generate the required secrets:

```sh
export AUTH_PROXY_SHARED_SECRET="$(openssl rand -hex 32)"
export PV_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export OAUTH2_PROXY_COOKIE_SECRET="$(openssl rand -base64 32 | tr '+/' '-_')"
```

Set the required variables in your shell or an `.env` file, then start the stack:

```sh
docker compose -f deploy/docker/compose.auth-proxy.yaml up -d --build
```

Configure the identity provider with these variables:

- **OIDC (default):** set `OAUTH2_PROXY_PROVIDER=oidc`, `OAUTH2_PROXY_OIDC_ISSUER_URL`, `OAUTH2_PROXY_CLIENT_ID`, `OAUTH2_PROXY_CLIENT_SECRET`, `OAUTH2_PROXY_COOKIE_SECRET`, `OAUTH2_PROXY_REDIRECT_URL`, and `OAUTH2_PROXY_EMAIL_DOMAINS`.
- **GitHub:** set `OAUTH2_PROXY_PROVIDER=github`, `OAUTH2_PROXY_GITHUB_ORG` (optional organization restriction), `OAUTH2_PROXY_CLIENT_ID`, `OAUTH2_PROXY_CLIENT_SECRET`, `OAUTH2_PROXY_COOKIE_SECRET`, `OAUTH2_PROXY_REDIRECT_URL`, and `OAUTH2_PROXY_EMAIL_DOMAINS`.
- **Google:** set `OAUTH2_PROXY_PROVIDER=google`, `OAUTH2_PROXY_CLIENT_ID`, `OAUTH2_PROXY_CLIENT_SECRET`, `OAUTH2_PROXY_COOKIE_SECRET`, `OAUTH2_PROXY_REDIRECT_URL`, and `OAUTH2_PROXY_EMAIL_DOMAINS` (set this to your company domain, not `*`).

Put your TLS-terminating reverse proxy in front of `127.0.0.1:4180`. Because `compose.auth-proxy.yaml` pins the `pv-internal` bridge subnet (`172.30.240.0/24`, gateway `172.30.240.1`), traffic forwarded from a host-side TLS proxy to `127.0.0.1:4180` arrives at nginx from `172.30.240.1`; set `AUTH_PROXY_TRUSTED_CIDR=172.30.240.1/32` when running a host-side TLS proxy that strips and sets `X-Forwarded-For` so per-client push rate limiting isolates individual clients. For local HTTP testing without TLS, set `OAUTH2_PROXY_COOKIE_SECURE=false`.

`compose.auth-proxy.yaml` sets `OAUTH2_PROXY_SKIP_AUTH_ROUTES="PUT=^/api/push/[A-Za-z0-9_-]+$"` so push connectors can authenticate directly with their `Authorization: Bearer` token, sets `OAUTH2_PROXY_COOKIE_EXPIRE="15m"` with `OAUTH2_PROXY_COOKIE_REFRESH="0"` for mandatory 15-minute reauthentication, and defaults `OAUTH2_PROXY_SCOPE` to `openid email profile` (add `groups` only for IdPs that require and support it, since Entra ID and Google reject an unknown `groups` scope).

## Kubernetes

The base manifests in `deploy/k8s/base/` deploy into the `platform-visualizer` namespace (configured in `deploy/k8s/base/kustomization.yaml`) with a ServiceAccount, PersistentVolumeClaim, single-replica Deployment, ClusterIP Service, dedicated in-namespace reverse auth proxy (`deploy/k8s/base/auth-proxy.yaml`), and NetworkPolicy (`deploy/k8s/base/networkpolicy.yaml`).

1. Retrieve the signed multi-arch index digest and per-architecture child digests (from the GitHub Actions Release job summary or `docker manifest inspect ghcr.io/victorohrn/platform-visualizer:<tag>`), then verify the keyless Sigstore Cosign signature, SLSA v1 build provenance, and both per-architecture SPDX v2.3 SBOM attestations before deploying:
   ```sh
   DIGEST="sha256:<verified-multiarch-index-digest>"
   AMD64_DIGEST="sha256:<verified-linux-amd64-digest>"
   ARM64_DIGEST="sha256:<verified-linux-arm64-digest>"
   # Cosign v3.x (v3.1+): verifies the native Sigstore OCI bundle published by
   # sigstore/cosign-installer@v4.1.4 (releases after v0.1.0).
   # For v0.1.0 and earlier releases signed with Cosign v2 (.sig format), verify with
   # Cosign v2.4+ or pass --new-bundle-format=false on Cosign v3.x.
   cosign verify \
     --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
     --certificate-identity-regexp="^https://github\.com/Victorohrn/platform-visualizer/\.github/workflows/release\.yml@refs/tags/v" \
     "ghcr.io/victorohrn/platform-visualizer@${DIGEST}"
   # Legacy v0.1.0 verification with Cosign v3.x:
   # cosign verify --new-bundle-format=false \
   #   --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
   #   --certificate-identity-regexp="^https://github\.com/Victorohrn/platform-visualizer/\.github/workflows/release\.yml@refs/tags/v" \
   #   "ghcr.io/victorohrn/platform-visualizer@${DIGEST}"
   gh attestation verify "oci://ghcr.io/victorohrn/platform-visualizer@${DIGEST}" \
     --repo Victorohrn/platform-visualizer \
     --signer-workflow Victorohrn/platform-visualizer/.github/workflows/release.yml
   gh attestation verify "oci://ghcr.io/victorohrn/platform-visualizer@${AMD64_DIGEST}" \
     --repo Victorohrn/platform-visualizer \
     --signer-workflow Victorohrn/platform-visualizer/.github/workflows/release.yml \
     --predicate-type https://spdx.dev/Document/v2.3
   gh attestation verify "oci://ghcr.io/victorohrn/platform-visualizer@${ARM64_DIGEST}" \
     --repo Victorohrn/platform-visualizer \
     --signer-workflow Victorohrn/platform-visualizer/.github/workflows/release.yml \
     --predicate-type https://spdx.dev/Document/v2.3
   ```
2. Copy or customize one of the production Kustomize overlays:
   - `deploy/k8s/overlays/production/` (when your cluster enforces east-west service-mesh mTLS via Istio, Linkerd, or Cilium), or
   - `deploy/k8s/overlays/production-mtls/` (native TLS + mutual TLS between `auth-proxy` and `platform-visualizer` with certificate verification, `fsGroup: 101` for nginx secret mounts, and dedicated `clientAuth` healthcheck credentials).
   Replace the full `digest:` scalar `REPLACE_WITH_VERIFIED_RELEASE_DIGEST` in `deploy/k8s/overlays/production/kustomization.yaml` with your verified `sha256:<64-hex>` digest, set `AUTH_PROXY_TRUSTED_CIDR` in `auth-proxy-realip-patch.yaml` to your cluster Ingress controller pod CIDR, set your real Ingress controller selector and API/IdP CIDRs in `networkpolicy-patch.yaml`, and set your encrypted `storageClassName` in `pvc-encrypted-patch.yaml`.
3. Apply `deploy/k8s/base/namespace.yaml` (enforces `pod-security.kubernetes.io/enforce: restricted`) and create the required Secrets in `platform-visualizer` before applying the overlay:
   - `platform-visualizer-proxy-secret` with key `shared-secret` (`openssl rand -hex 32`, validated at proxy pod startup by an initContainer to match `^[A-Za-z0-9._~+-]{32,}$`).
   - `platform-visualizer-crypto` with keys `encryption-key` (`openssl rand -hex 32` for AES-256-GCM at-rest encryption), `audit-hmac-key` (`openssl rand -hex 32` for HMAC-SHA256 audit chaining), and optional rotation keys `encryption-key-previous` and `audit-hmac-key-previous`.
   - `platform-visualizer-oauth2-proxy` with keys `oidc-issuer-url`, `client-id`, `client-secret`, `cookie-secret`, `redirect-url`, and `email-domains`.
   - For `production-mtls`: `platform-visualizer-tls` (`serverAuth` cert + `ca.crt`), `platform-visualizer-healthcheck-client-tls` (`clientAuth` cert/key for probes), and `platform-visualizer-auth-proxy-client-tls` (`clientAuth` cert/key + `ca.crt` for nginx upstream mTLS).
4. Validate rendered manifests (failing immediately on render error, missing/malformed `@sha256:<64-hex>` digest, or untouched placeholder) and apply your chosen overlay only when validation succeeds:

```sh
rendered="$(kubectl kustomize deploy/k8s/overlays/production)" \
  && ! printf '%s' "$rendered" | grep -q 'REPLACE_WITH_VERIFIED_RELEASE_DIGEST' \
  && printf '%s' "$rendered" | grep -Eq 'image: ghcr\.io/victorohrn/platform-visualizer@sha256:[0-9a-f]{64}$' \
  && kubectl apply -k deploy/k8s/overlays/production
# Or for clusters without a service mesh:
# rendered="$(kubectl kustomize deploy/k8s/overlays/production-mtls)" \
#   && ! printf '%s' "$rendered" | grep -q 'REPLACE_WITH_VERIFIED_RELEASE_DIGEST' \
#   && printf '%s' "$rendered" | grep -Eq 'image: ghcr\.io/victorohrn/platform-visualizer@sha256:[0-9a-f]{64}$' \
#   && kubectl apply -k deploy/k8s/overlays/production-mtls
```

The Deployment sets these defaults for production safety:

- `replicas: 1` and `strategy.type: Recreate` so only one pod opens the SQLite database at a time.
- `serviceAccountName: platform-visualizer` with `automountServiceAccountToken: false`, non-root UID and GID `1000`, `fsGroup: 1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and all Linux capabilities dropped. Because `automountServiceAccountToken` is `false`, Kubernetes connector discovery and remediation kubeconfigs must be supplied explicitly (via connector configuration, mounted secret files, or `env:PV_*`) rather than relying on an auto-mounted pod token.
- A PersistentVolumeClaim mounted at `/data` and an `emptyDir` mounted at `/tmp`.
- Liveness and readiness probes on `GET /healthz`.
- `PV_ENTERPRISE_MODE=true`, `AUTH_MODE=proxy`, `AUTH_PROXY_HEADER=X-Auth-Request-User`, `AUTH_PROXY_ROLE_HEADER=X-Auth-Request-Groups`, `AUTH_PROXY_SHARED_SECRET` (from `platform-visualizer-proxy-secret`), `AUTH_PROXY_ROLE_MAP` (`pv-admins=admin,pv-approvers=approver,pv-operators=operator,pv-auditors=auditor,pv-viewers=viewer`), `PV_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY`, and `AI_DISABLED=true` all enabled by default.
- Structured JSON audit logs emitted to `stdout` (mandatory in `PV_ENTERPRISE_MODE=true`). Ship container `stdout` logs to an external SIEM or WORM archive as the tamper-evidence anchor against SQLite database pruning, truncation, or local file replacement.
- For east-west encryption between Ingress, `auth-proxy`, and `platform-visualizer`, enable a cluster service mesh (Istio/Linkerd/Cilium mTLS) or native TLS/mTLS (`TLS_CERT_FILE`, `TLS_KEY_FILE`, `TLS_CA_FILE`, `TLS_REQUIRE_CLIENT_CERT=true`).

See [SECURITY.md](../SECURITY.md), [docs/security-architecture.md](security-architecture.md), and [docs/compliance.md](compliance.md) for the threat model, framework mappings, and operational runbooks.

Both discovery and remediation Kubernetes credentials must include `get` permission on `namespaces/kube-system` (provided by the `platform-visualizer-cluster-identity` `ClusterRole` in `deploy/k8s/rbac-remediation.yaml`) so mandatory cluster-identity verification succeeds without granting broader cluster-wide access.

### Dedicated in-namespace reverse auth proxy and Ingress

`deploy/k8s/base/auth-proxy.yaml` (included in `deploy/k8s/base/kustomization.yaml`) deploys `platform-visualizer-auth-proxy` in the `platform-visualizer` namespace. Each pod runs two hardened containers:

- **`oauth2-proxy`** listening strictly on loopback (`127.0.0.1:4180`) with `--reverse-proxy=true`, `--set-xauthrequest=true`, `--pass-user-headers=true`, and `--upstream=static://202`. It sets `OAUTH2_PROXY_SCOPE` to `openid email profile` by default (scopes are IdP-specific: add `groups` only for IdPs that require and support it, because Entra ID and Google reject an unknown `groups` scope). It sets `OAUTH2_PROXY_COOKIE_EXPIRE="15m"` and `OAUTH2_PROXY_COOKIE_REFRESH="0"` to enforce mandatory reauthentication every 15 minutes so IdP group and role revocations take effect deterministically regardless of whether an OIDC IdP returns a fresh ID token on refresh. `X-Auth-Request-User` carries the IdP subject or username emitted by `oauth2-proxy`.
- **`nginx`** listening on port `8080` with `client_max_body_size 20m`, running `auth_request /oauth2/auth` against `127.0.0.1:4180`, propagating `Set-Cookie` from `auth_request` back to clients (`auth_request_set $auth_cookie $upstream_http_set_cookie` and `add_header Set-Cookie $auth_cookie`), unconditionally overwriting `X-Auth-Request-User` and `X-Auth-Request-Groups` from the auth subrequest (stripping any client-supplied values), injecting `X-Auth-Proxy-Secret` from `platform-visualizer-proxy-secret`, and proxying to `http://platform-visualizer:4680` (or `https://platform-visualizer:4680` with client-cert mTLS in `overlays/production-mtls`).
- **Legacy pre-v9 database migration (`PV_MIGRATE_AUDIT_CHECKPOINT`)**: Leave unset during normal operation. Set `PV_MIGRATE_AUDIT_CHECKPOINT=true` strictly for a one-time authorized upgrade of a populated pre-v9 SQLite database that predates signed checkpoints (see [docs/compliance.md](compliance.md)), and remove it immediately afterwards (leaving it set on an initialized v9 database emits a `security_alert`).
- **Bearer-only push ingestion**: `nginx` exposes a narrow `PUT`-only location (`^/api/push/[A-Za-z0-9_-]+$`) that validates the raw `$request_uri` against `^/api/push/[A-Za-z0-9_-]+(\?.*)?$` (returning `400` on mismatch to prevent decoded-vs-raw path confusion), denies all non-`PUT` methods (`limit_except PUT { deny all; }`), enforces a per-client-IP `limit_req_zone` (`pv_push`, `30r/m`, burst `10`, returning `429`) before forwarding to the backend, bypasses `auth_request`, forwards the connector's `Authorization: Bearer` header to `PUT /api/push/:id`, and explicitly clears `X-Auth-Request-User`, `X-Auth-Request-Groups`, and `X-Auth-Proxy-Secret`. All three nginx templates (`deploy/k8s/base/auth-proxy.yaml`, `deploy/k8s/overlays/production-mtls/mtls-auth-proxy-patch.yaml`, and `deploy/docker/auth-proxy.conf.template`) wire `set_real_ip_from ${AUTH_PROXY_TRUSTED_CIDR}; real_ip_header X-Forwarded-For; real_ip_recursive on;` (defaulting safely to `127.0.0.1/32` so untrusted peers cannot spoof `X-Forwarded-For`). **When running behind an Ingress controller or L7 reverse proxy, you MUST set `AUTH_PROXY_TRUSTED_CIDR`** (in `deploy/k8s/overlays/production/auth-proxy-realip-patch.yaml` or Compose env) to your Ingress/proxy CIDR so `$binary_remote_addr` isolates per-client push buckets and audit `clientIp` — otherwise all callers behind that proxy share one nginx rate-limit bucket (and tune `rate=30r/m` if large push fleets share a single NAT IP). Previously verified push tokens also bypass the app-level shared-IP lockout check via constant-time digest verification.

`deploy/k8s/base/networkpolicy.yaml` restricts ingress on TCP port `4680` **only** to pods labeled `app.kubernetes.io/name: platform-visualizer-auth-proxy` in the same namespace. **Never admit a shared ingress controller directly to `platform-visualizer:4680`** (unless it is a dedicated controller configured with `--disable-svc-external-name` and restricted Ingress creation): in a multi-tenant cluster, another namespace could create an `ExternalName` Service or Ingress targeting `platform-visualizer:4680` without `auth-url`, letting the shared controller reach port `4680` and bypass authentication.

`deploy/k8s/ingress-auth-proxy.yaml` is an example nginx Ingress manifest (excluded from `deploy/k8s/base/kustomization.yaml` because hostnames and TLS secrets differ per cluster). It sets `nginx.ingress.kubernetes.io/proxy-body-size: "20m"` (matching `client_max_body_size 20m` in `auth-proxy.yaml` and the app's 20 MiB request body limit so large push snapshots pass the outer Ingress controller), terminates TLS, and routes directly to the `platform-visualizer-auth-proxy` Service rather than to `platform-visualizer:4680`, keeping authentication and header injection inside the dedicated in-namespace proxy pod. Update `host` and `secretName` before applying it.

## Production auth proxy setup

### Network isolation

Do not publish port `4680` on a public or shared interface when `AUTH_MODE=proxy` is active. Any client that reaches Platform Visualizer directly can forge `AUTH_PROXY_HEADER` and `AUTH_PROXY_ROLE_HEADER`.

In Docker, keep Platform Visualizer on a bridge network with no `ports` entry so only the auth proxy container can connect to it. Do not mark that Docker network `internal: true`, because connectors need outbound network access to reach cloud APIs, clusters, and SSH hosts. In Kubernetes, keep the Service as `ClusterIP` and restrict pod ingress with `deploy/k8s/base/networkpolicy.yaml` and `deploy/k8s/overlays/production/networkpolicy-patch.yaml`.

### Identity headers, shared secret, role mapping, and CSRF checks

Your auth proxy **must set or strip both `AUTH_PROXY_HEADER` and `AUTH_PROXY_ROLE_HEADER` on every request** after authentication succeeds. If the proxy only overwrites the user header, an external client can spoof `AUTH_PROXY_ROLE_HEADER` to escalate privileges. In Kubernetes, [`deploy/k8s/base/auth-proxy.yaml`](../deploy/k8s/base/auth-proxy.yaml) handles this inside the dedicated in-namespace proxy pod by overwriting `X-Auth-Request-User` and `X-Auth-Request-Groups` from `oauth2-proxy` (`--set-xauthrequest=true`) on every upstream request.

For defense-in-depth against direct pod or network bypass, configure `AUTH_PROXY_SHARED_SECRET` (and optionally `AUTH_PROXY_SHARED_SECRET_HEADER`, default `X-Auth-Proxy-Secret`) on Platform Visualizer and inject the same header from your dedicated auth proxy (enabled by default in `deploy/k8s/base/deployment.yaml` and `deploy/k8s/base/auth-proxy.yaml`). Generate `AUTH_PROXY_SHARED_SECRET` using hex or base64url characters only (no `"`, `$`, or trailing newline) so `nginx` template substitution cannot break or misparse the header value. Requests missing or mismatching the shared secret are rejected with HTTP `401` using constant-time comparison. `AUTH_PROXY_SHARED_SECRET` is only accepted in `proxy` mode. Note that `X-Auth-Request-User` carries the IdP subject/username emitted by `oauth2-proxy` (match that identifier if you configure per-user lists such as `MONITORING_ADMIN_USERS`).

`AUTH_PROXY_ROLE_HEADER` values are split only on commas (`,`) and semicolons (`;`), never on whitespace, so IdP group names containing spaces (such as `"Billing Admin"`) stay intact and never match `"admin"` by accident. Always set `AUTH_PROXY_ROLE_MAP` in production (enabled by default in `deploy/k8s/base/deployment.yaml` and required in `PV_ENTERPRISE_MODE=true`) to a comma-separated list of `group=role` entries (for example `pv-admins=admin,pv-approvers=approver,pv-operators=operator,pv-auditors=auditor,pv-viewers=viewer`, matched case-insensitively). Startup fails fast if `AUTH_PROXY_ROLE_MAP` contains malformed entries or unknown roles. When `AUTH_PROXY_ROLE_MAP` is set, only explicitly mapped groups grant roles; unmapped groups (including `admin`) resolve to `none` (`403 Forbidden`, deny-by-default).

Your auth proxy should overwrite `X-Real-IP` and `X-Forwarded-For` with `$remote_addr` (as configured in `deploy/k8s/base/auth-proxy.yaml` and `deploy/docker/auth-proxy.conf.template`). When running behind an outer L7 Ingress controller, configure nginx `set_real_ip_from <ingress-pod-cidr>;`, `real_ip_header X-Forwarded-For;`, and `real_ip_recursive on;` so `$remote_addr` reflects the real client IP rather than the Ingress pod IP. Platform Visualizer trusts forwarded client IPs only after verifying `AUTH_PROXY_SHARED_SECRET`; with `TRUSTED_PROXY_HOPS=1` (default) it reads `X-Real-IP` (falling back to the rightmost `X-Forwarded-For` hop), and with `TRUSTED_PROXY_HOPS > 1` it selects the rightmost untrusted hop in `X-Forwarded-For` first.

On non-GET requests, Platform Visualizer checks `Sec-Fetch-Site` and `Origin` to block cross-site requests. In `proxy` mode, it compares `Origin` against the first host in `X-Forwarded-Host` and falls back to `Host`. Ensure your proxy forwards `X-Forwarded-Host` or preserves the public `Host` header.

### Streaming SSE updates

The browser subscribes to live updates over Server-Sent Events at `GET /api/events`. Platform Visualizer sends `X-Accel-Buffering: no` on that response. Disable proxy response buffering and increase proxy read timeouts so the stream stays open without stalling updates.

### Common auth proxies

| Proxy | `AUTH_PROXY_HEADER` | Key proxy settings |
| --- | --- | --- |
| `oauth2-proxy` (direct proxy) | `X-Forwarded-User` | `OAUTH2_PROXY_PASS_USER_HEADERS=true`, `OAUTH2_PROXY_REVERSE_PROXY=true`, `OAUTH2_PROXY_FLUSH_INTERVAL=500ms` |
| `oauth2-proxy` (nginx `auth_request`) | `X-Auth-Request-User` | `OAUTH2_PROXY_SET_XAUTHREQUEST=true`, and copy `$upstream_http_x_auth_request_user` in nginx |
| Authelia | `Remote-User` | Copy `Remote-User` from nginx `auth_request` or Traefik `ForwardAuth` `authResponseHeaders` |
| Authentik | `X-authentik-username` | Use the Authentik proxy outpost or forward `X-authentik-username` via `ForwardAuth` |
| Cloudflare Access | `Cf-Access-Authenticated-User-Email` | Route through `cloudflared` on a private network so port `4680` is unreachable outside the tunnel |
| nginx `auth_request` | Match `auth_request_set` header | Set `proxy_buffering off;` and `proxy_read_timeout 3600s;` on `/api/events` or the whole location |
| Traefik `ForwardAuth` | Match `authResponseHeaders` header | Forward the user header in `authResponseHeaders`, pass `X-Forwarded-Host`, and keep `flushInterval` low for SSE |

## Public read-only demo mode (`PV_DEMO_MODE=true`)

Use `PV_DEMO_MODE=true` to host a public, unauthenticated interactive sandbox preloaded with `examples/company.yaml` (full topology, blast-radius simulation, IAM access audit, sample incidents/RCA, and sample advisor recommendations):

- **Fail-fast mutual exclusion:** startup refuses to run if `PV_DEMO_MODE=true` is combined with `PV_ENTERPRISE_MODE=true`, `PLATFORM_PASSWORD`, `AUTH_MODE=proxy`, or `AUTH_PROXY_*` variables.
- **Ephemeral in-memory state:** SQLite runs strictly in `:memory:` with zero disk writes (no persistent volume required).
- **Strict read-only API:** every mutating `/api/*` request (`POST`, `PUT`, `PATCH`, `DELETE`, including `PUT /api/push/:id`) is rejected with HTTP `403` (`code: "demo_read_only"`).
- **Zero outbound actions:** connector sync schedulers, manual syncs, remediation execution, local host access, and external AI calls are all disabled.
- **Drift alerts disabled:** every `/api/ee/drift-alerts/*` request, including reads, returns HTTP `403` (`code: "demo_mode_disabled"`), and no alert is sent, even with a license. The Evidence Pack export stays available in a licensed demo because it is read-only.
- **Visitors behind a proxy:** each client IP gets at most 10 live event streams (100 in total). Behind a reverse proxy every visitor shares the IP of the proxy, so set `TRUSTED_PROXY_HOPS=1`, let the proxy overwrite `X-Real-IP`, and do not publish the container port. Without the variable, forwarded headers are ignored.
- **Sanitized read responses:** `GET /api/connectors` omits connector config fields and errors.

### Hardened Compose deployment for a public sandbox

See [`deploy/docker/compose.demo.yaml`](../deploy/docker/compose.demo.yaml), or run a minimal read-only stack behind a TLS-terminating, rate-limiting reverse proxy (or Cloudflare Tunnel):

```yaml
services:
  platform-visualizer-demo:
    image: ghcr.io/victorohrn/platform-visualizer:latest
    ports:
      - "127.0.0.1:4680:4680"
    environment:
      PV_DEMO_MODE: "true"
      HOST: "0.0.0.0"
      PORT: "4680"
    read_only: true
    tmpfs:
      - /tmp:size=32m,noexec,nosuid,nodev
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 512m
    cpus: 1.0
    pids_limit: 256
    restart: unless-stopped
```

For public internet exposure, put a reverse proxy (Caddy, nginx, Traefik, or Cloudflare) in front of `127.0.0.1:4680` with TLS, per-IP request rate limiting, and connection limits on `/api/events`. Because demo mode never makes outbound requests, you can also attach the container to an `internal: true` Docker network (or block egress with a Kubernetes `NetworkPolicy`).
