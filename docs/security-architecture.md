# Security Architecture & Threat Model

This document describes Platform Visualizer's trust boundaries, security controls, threat model, and operational prerequisites.

## Trust Boundaries

```text
[Browser / Operator]
        │  HTTPS (TLS 1.2+, HSTS)
        ▼
[Outer TLS Ingress]
        │  TLS / Service Mesh mTLS
        ▼
[Dedicated In-Namespace Auth Proxy (oauth2-proxy + nginx)]
  - Enforces OIDC SSO + MFA (IdP) + 15m cookie expiry
  - Strips/overwrites X-Auth-Request-User & X-Auth-Request-Groups
  - Injects X-Auth-Proxy-Secret (>= 32 chars)
  - Blocks /healthz externally; isolates PUT /api/push/:id (Bearer only)
        │  Native TLS/mTLS (TLS_CERT_FILE/TLS_KEY_FILE/TLS_CA_FILE) or Service Mesh mTLS
        ▼
[Platform Visualizer Server (:4680, non-root UID 1000, read-only rootfs)]
  - Constant-time auth + per-IP rate limiting (429 + Retry-After)
  - Strict CSP (no inline scripts), CSRF Origin/Sec-Fetch-Site/custom-header checks
  - Deny-by-default RBAC (none | viewer | auditor | operator | approver | admin)
  - Separation of Duties for remediation approval
  - SSRF/IMDS/loopback BlockList + DNS-checked lookup + PV_ALLOWED_EGRESS_HOSTS
        ├──► [SQLite /data/platform-visualizer.db (0700/0600, AES-256-GCM secrets, HMAC audit chain)]
        ├──► [stdout / AUDIT_LOG_FILE -> External SIEM / WORM Archive]
        ├──► [Read-Only Discovery Targets (HTTPS / TLS 1.2+)]
        ├──► [Optional Separate Remediation Kubeconfig (Namespace-Scoped)]
        └──► [Optional AI Provider (AI_DISABLED=true default; AI_ALLOWED_ORIGINS + PII pseudonymization)]
```

## Authentication & Authorization

### Authentication Modes

| Mode | Intended Use | Enforcement |
| --- | --- | --- |
| `proxy` (enterprise standard) | Production & regulated environments | Requires `AUTH_PROXY_HEADER` and `AUTH_PROXY_SHARED_SECRET` (>= 32 safe chars). In `PV_ENTERPRISE_MODE=true`, also requires explicit RBAC (`AUTH_PROXY_ROLE_HEADER` + `AUTH_PROXY_ROLE_MAP`, or `MONITORING_*_USERS`). |
| `password` | Single-user evaluation only | Requires `PLATFORM_PASSWORD` >= 16 chars (rejects weak/placeholder values). Disallowed in `PV_ENTERPRISE_MODE=true`. Off loopback, requires explicit `AUTH_ALLOW_SHARED_PASSWORD=true`. |
| `loopback` | Local workstation development only | Refuses to start if `HOST` is not `127.0.0.1`, `::1`, or `localhost`; rejects non-loopback `Host` headers. Disallowed in `PV_ENTERPRISE_MODE=true`. |

`PUT /api/push/:id` authenticates independently using a per-connector `Authorization: Bearer` token (minimum 16 characters), stored as a salted `scrypt` hash (`scrypt:v1:...`) or resolved from `env:PV_*`.

All authentication paths (`password`, `proxy` shared secret / identity header, and `push` bearer tokens) enforce sliding-window rate limiting returning `429 Too Many Requests` with `Retry-After` and record structured `denied` audit events.

### Role-Based Access Control (Deny-by-Default)

Authenticated users with no matching role mapping resolve to `none` and receive `403 Forbidden` on all data and action endpoints.

| Role | Topology & Health | IAM `/api/access` & Advisor Report | Incident Pod Logs | Security Audit & Integrity Verify | Sync, Scan, Troubleshoot, Advisor Run | Remediation Approve & Resolve | Config, Connectors, Playbooks, Retention, Erasure |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `none` | Deny | Deny | Deny | Deny | Deny | Deny | Deny |
| `viewer` | Read | Deny | Redacted | Deny | Deny | Deny | Deny (sanitized connector status only) |
| `auditor` | Read | Read | Read | Read & Verify | Deny | Deny | Deny |
| `operator` | Read | Read | Read | Deny | Run (`approval_required`/`dry_run`) | Deny | Deny |
| `approver` | Read | Read | Read | Deny | Run (`approval_required`/`dry_run`) | Approve / Resolve | Deny |
| `admin` | Read | Read | Read | Read & Verify | Run (`approval_required`/`dry_run`) | Denied under SoD unless distinct `approver` | Full |

### Separation of Duties (SoD)

When `MONITORING_REQUIRE_SEPARATE_APPROVER=true` (forced on in `PV_ENTERPRISE_MODE=true`):

1. `admin` privileges alone do **not** satisfy remediation approval; the approver must explicitly hold the `approver` role.
2. Autonomous execution of mutating playbooks is prohibited (manual autonomous triggers return `403`; scanner-opened incidents downgrade to `approval_required`).
3. Approval fails closed if `triggeredBy` is missing or erased. An approver cannot approve an incident they triggered, an incident whose playbook they authored or last modified (`playbookUpdatedBy` / `playbook.updatedBy`), or any incident when they authored or last modified monitoring configuration (`configUpdatedBy` / `config.updatedBy`), compared case-insensitively.
4. System namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `platform-visualizer`, and `POD_NAMESPACE`) and any namespace in `deniedNamespaces` are evaluated **before** `allowedNamespaces` and cannot be overridden.

## Cryptography & Data Protection

- **At Rest:** Connector secret fields and `advisor_config.apiKey` are encrypted using AES-256-GCM (`enc:v1:<iv>:<tag>:<ciphertext>`) with Additional Authenticated Data (AAD) bound to `<table>:<recordId>:<field>` so ciphertexts cannot be transplanted across records. Keys are supplied via `PV_ENCRYPTION_KEY` / `PV_ENCRYPTION_KEY_FILE`, with key rotation via `PV_ENCRYPTION_KEY_PREVIOUS` and startup reconciliation (`reconcileSecretsForPolicy()`) plus `POST /api/admin/keys/rotate`. Setting `PV_REQUIRE_MANAGED_SECRETS=true` blocks all inline secrets and inline push tokens (both on creation and on legacy DB startup) so only `env:PV_*` references are accepted. `env:` references are allowed exclusively in `type: 'secret'` fields, block reserved internal `PV_*` names (`PV_ENCRYPTION_KEY*`, etc.), require explicit `PV_ALLOWED_ENV_REFS` target bindings in `PV_ENTERPRISE_MODE=true`, and mask resolved values in connector diagnostics.
- **Push Tokens:** Inline push bearer tokens are stored exclusively as salted `scrypt` digests (`N=16384, r=8, p=1`), never plaintext; legacy plaintext push tokens are upgraded at startup (or rejected under `PV_REQUIRE_MANAGED_SECRETS=true`).
- **SQLite Permissions:** Process startup sets `umask(0o077)`, enables `PRAGMA secure_delete = ON`, enforces `0700` on `DATA_DIR` when owned, and enforces `0600` on `platform-visualizer.db`, `-wal`, and `-shm`.
- **In Transit:** Native HTTPS and mutual TLS are supported directly on the Node.js listener (`TLS_CERT_FILE`, `TLS_KEY_FILE`, `TLS_CA_FILE`, `TLS_REQUIRE_CLIENT_CERT=true`, minimum TLS 1.2) alongside a TLS-aware healthcheck (`src/server/healthcheck.ts`) and production mTLS overlay (`deploy/k8s/overlays/production-mtls`). Outbound connector and AI requests use DNS-checked safe lookup (`createSafeLookup`) and require HTTPS with valid certificates by default (`PV_DISALLOW_INSECURE_TLS` default-enforced; `unifi` defaults `insecure: false`).
- **Diagnostics Redaction:** Connector `lastError`, `warnings`, subprocess stderr, HTTP error excerpts, incident fields, and audit `detail`/`metadata` pass through centralized secret redaction (`redactText` / `redactRecord`). In `PV_ENTERPRISE_MODE=true`, raw upstream HTTP error bodies are suppressed entirely.

## Connector Privilege Boundaries & Host Isolation

Connectors operate inside the server process with strict boundary controls:

- **Default Host Isolation:** Local filesystem reads (`inventory`, `terraform`, `kubernetes` file paths/refs), local Unix sockets (`docker`), local `sh -s` and SSH `identityFile` paths (`linux`), and ambient host/CLI credentials (`aws` default chain, `azure` `az` CLI, `gcp` `gcloud` CLI, `tailscale` local CLI) are blocked unless `PV_ALLOW_LOCAL_HOST_ACCESS=true` (unavailable in `PV_ENTERPRISE_MODE=true`).
- **Kubeconfig Hardening:** Both `MONITORING_DISALLOW_EXEC_KUBECONFIG` and `KUBECONFIG_DISALLOW_FILE_REFS` default to `true` in code.
- **Custom Connectors:** Dynamic module loading from `DATA_DIR/connectors` is disabled by default (`ENABLE_CUSTOM_CONNECTORS=false`). When explicitly enabled, it requires a separate non-group/world-writable directory outside `DATA_DIR` (`CUSTOM_CONNECTORS_DIR`).
- **Honest Connector Action Scope:** Most connectors perform read-only API calls. Three optional features execute commands or writes and are explicitly gated:
  1. **Docker live connections (`connections: true`)** invokes `POST /containers/{id}/exec` (`cat /proc/net/tcp`). Disabled when `PV_DISALLOW_DOCKER_EXEC=true` or `PV_ENTERPRISE_MODE=true`.
  2. **Linux connector** runs a read-only inspection script over SSH (optionally with `sudo -n ss`) using `-o BatchMode=yes -o StrictHostKeyChecking=yes`.
  3. **Kubernetes remediation** uses a separate `remediationKubeconfig` (`MONITORING_REQUIRE_SEPARATE_KUBECONFIG=true`) and is disabled by default (`remediationEnabled: false`).
- **Cross-Connector Isolation:** `push` and `inventory` connectors cannot emit reserved authoritative identity keys (`k8s-cluster:`, `k8s-node-uid:`, `aws:`, `azure:`, `gcp:`, `docker-engine:`, `docker-network:`, `container:`, `cloudflare-tunnel:`, `pve-node:`, `tailnet:`, `machine-id:`, `uuid:`, `mac:`), cannot merge onto `email:` IAM identities, cannot take precedence over authoritative connectors during entity merging, and cannot override authoritative cloud/Kubernetes entity status to `down`.

## Audit Log Integrity

- Every operational event in `audit_log` is chained with `HMAC-SHA256` keyed by `AUDIT_HMAC_KEY` (required in `PV_ENTERPRISE_MODE=true`; supports `AUDIT_HMAC_KEY_PREVIOUS` during key transitions).
- `audit_meta.chain_checkpoint` and its HMAC tag (`chain_checkpoint_hmac`) authenticate `{ anchor, auditCount, lastSeq, lastHash, denialCount, denialDigest }` atomically on every operational write, denial write, and contiguous-prefix retention prune. Before every keyed write or prune, the existing checkpoint is verified against live pre-write state, existing denial rows are cryptographically verified before coalescing, and every candidate `audit_log`/`audit_denials` row selected for retention or row-cap removal (plus operational chain continuity) is cryptographically authenticated before deletion or anchor advancement; on any mismatch, evidence is preserved, a `security_alert` (`audit_checkpoint_tamper_detected_on_write` / `audit_tamper_detected_during_prune`) is emitted, and the checkpoint is never re-signed. Brand-new database genesis initialization emits an explicit `audit_checkpoint_genesis_initialized` JSON lifecycle event to `stdout`. Wiping `audit_log`/`audit_denials`/`audit_meta` across a restart fails closed (`brokenAtId: 'checkpoint'`), including if an attacker downgrades `PRAGMA user_version` (legacy v1–v8 checkpoint migration requires explicit one-time opt-in via `PV_MIGRATE_AUDIT_CHECKPOINT=true`, which alerts if left set on v9 or on verification rollback). Note: inside SQLite alone, a host-privileged attacker who replaces the entire database file with a brand-new empty DB, or rolls back the database and `audit_meta` together to an earlier legitimately signed checkpoint snapshot, cannot be detected locally — independent external WORM/SIEM shipping of `stdout` is the mandatory control for rollback and file-replacement detection.
- Denied attempts are recorded in `audit_denials` with HMAC integrity tags, constant actor `'unauthenticated-push'` for unauthenticated push failures, and preservation of up to 50 distinct `observedTargets` and `observedIps` per coalescing window so denial floods cannot evict operational records or prior denial evidence.
- Chain verification runs automatically at startup (failing closed in `PV_ENTERPRISE_MODE=true` or `AUDIT_FAIL_CLOSED_ON_TAMPER=true`), every 15 minutes during runtime, and on demand via `GET /api/monitoring/audit/verify` (`auditor` / `admin`). If the 100,000-row local cap prunes rows, a `security_alert` (`audit_log_row_cap_pruned`) is emitted to `stderr`.
- Structured JSON audit lines are emitted to `stdout` (cannot be disabled in `PV_ENTERPRISE_MODE=true`) and optionally to `AUDIT_LOG_FILE`. External SIEM/WORM shipping is required for independent immutability.

## STRIDE Threat Model Summary

| Threat | Primary Controls | Residual Operational Prerequisite |
| --- | --- | --- |
| **Spoofing** | OIDC SSO via dedicated proxy, `AUTH_PROXY_SHARED_SECRET`, constant-time checks, rate limiting, mTLS option, hashed push tokens | Enforce MFA at IdP; isolate port 4680 with NetworkPolicy + mTLS/mesh |
| **Tampering** | AES-256-GCM AAD encryption, HMAC audit chain + head anchor, K8s UID/resourceVersion preconditions, SoD, read-only rootfs, root-owned `/app` | Ship `stdout` audit logs to external WORM/SIEM; pin release image digests and verify Cosign signatures |
| **Repudiation** | Individual IdP identities (no shared password in enterprise mode), forensic fields (`actor`, `role`, `authMode`, `clientIp`, `requestId`, `userAgent`), field-level diffs | Synchronize cluster clocks (NTP/Chrony); retain SIEM logs per regulatory period |
| **Information Disclosure** | Deny-by-default RBAC, granular read scopes, connector secret drop on endpoint change, centralized redaction, AI PII pseudonymization, `Cache-Control: no-store`, strict CSP | Encrypt PVCs and backups via KMS; review DPA/BAA before enabling external AI |
| **Denial of Service** | Linear-space $O(n \cdot m)$ wildcard matching (no ReDoS), scoped body limits (256 KiB / 2 MiB / 20 MiB push), bounded child stdout/stderr, K8s page caps, SSE client caps, HTTP timeouts, K8s CPU/memory/ephemeral limits | Place WAF / edge rate limiting at Ingress for internet-facing deployments |
| **Elevation of Privilege** | Non-root UID 1000, `drop: ALL`, `restricted` PodSecurity, disabled custom connectors & kubeconfig exec/file refs, separated discovery/remediation K8s SAs, immutable system namespaces | Pair K8s remediation Role with Kyverno/OPA policy restricting allowed workload patch paths |
