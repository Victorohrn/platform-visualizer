# Monitoring, Playbooks, and Remediation

Platform Visualizer watches topology changes across connectors, debounces outages across distinct connector syncs, collects diagnostic evidence, produces structured Root Cause Analysis (RCA) reports, and can optionally remediate Kubernetes workloads and nodes.

## Safe Defaults (Read-Only Posture)

Monitoring starts in a **read-only** posture:

- `remediationEnabled` is **`false`** by default. Playbooks run diagnostics, correlate changes, and generate RCA reports without mutating cluster resources until an admin explicitly opts in. In `AUTH_MODE=proxy`, enabling or running automated remediation requires a verified `AUTH_PROXY_HEADER` identity and explicit RBAC configuration (`AUTH_PROXY_ROLE_HEADER` or `MONITORING_*_USERS`). The server refuses to start if `remediationEnabled=true` is persisted in SQLite without them, and execution-time checks fail closed as well.
- `collectPodLogs` is **`false`** by default. Enable it only when you want redacted container log excerpts stored on incidents.
- `sendTelemetryToAi` is **`false`** by default. Even when an AI Advisor provider is configured, incident telemetry is never sent externally unless `sendTelemetryToAi` is enabled. When enabled, only an explicit allowlist of redacted summary fields is sent, and AI is strictly advisory: it may only refine prose `summary`, `rootCause`, and `preventiveActions`, never deterministic evidence, impact, change correlation, or restoration records.
- `deniedNamespaces` blocks `kube-system`, `kube-public`, and `kube-node-lease` by default. Setting `allowedNamespaces` switches to an explicit allowlist.

## Playbook Modes, Incident Lifecycle, and Approval Workflow

Each playbook runs in one of three modes:

| Mode | Behavior |
| --- | --- |
| `dry_run` | Runs diagnostics, records planned actions as skipped, and generates RCA without mutating anything. |
| `approval_required` | Captures an immutable execution plan (target UID, `generation`, `resourceVersion`, revision, target ReplicaSet UID and template hash, routing source entity, and TTL) and pauses at `awaiting_approval`. |
| `autonomous` | Executes planned mutations immediately when `remediationEnabled=true`, namespace policy allows it, and all guardrails pass. |

Operators cannot escalate a playbook's mode when triggering troubleshooting (HTTP `403`), cannot bypass a playbook's target scope (`connectorTypes`, `entityKinds`, `groupPattern`, `namePattern`, HTTP `400`), and roles below `approver` cannot run mutating playbooks in `autonomous` mode.

### Ongoing Outages vs. Resolved Incidents

- **`investigated`** (active): When a diagnostic-only playbook, `dry_run`, skipped approval, mass-outage-suppressed run, or "no safe remediation" run completes while the target entity is still `down`, the incident transitions to **`investigated`** rather than `resolved`. It remains active until the target recovers or an approver manually resolves it.
- **`remediated_unverified`** (active): If post-remediation rollout verification does not confirm completion within `verifyTimeoutSeconds`, if a PATCH encounters an ambiguous network/5xx error (marked `uncertain`), or if the server restarts while a mutation is executing or verifying, the incident is marked **`remediated_unverified`** and cannot be auto-resolved from a stale cached snapshot.
- **`resolved`**: Reached only when remediation passes live health verification, topology reports the target is `up` on a fresh observation, or an approver explicitly resolves the incident.

### Drift Revalidation and Preconditions

Before sending any Kubernetes mutation, Platform Visualizer revalidates:

1. `emergencyStop` is `false` and `remediationEnabled` is `true`.
2. The live playbook still exists, is enabled, has not been switched to `dry_run`, and matches the captured `playbookUpdatedAt`.
3. The approval plan has not expired (`approvalTtlMinutes`, default 60 minutes).
4. The Kubernetes connector is still enabled and topology routing (Ingress/Service to backing workload) still exists and routes to the same target.
5. The live Kubernetes resource still matches the captured `uid`, `generation`, `currentRevision`, `expectedReplicas` (for scaling), and (for rollbacks) the target ReplicaSet still matches `targetReplicaSetUid` and `targetTemplateHash`. Expired or drifted approvals transition to `failed` and return HTTP `409`.

All Kubernetes mutations (rollback, restart, scale, cordon, uncordon) use RFC 6902 JSON Patch (`application/json-patch+json`) with `/metadata/uid` and fresh `/metadata/resourceVersion` `test` preconditions, `fieldManager=platform-visualizer`, and audit annotations (`platform-visualizer/operation-id`, `platform-visualizer/incident-id`, `platform-visualizer/approved-by`). Rollbacks record `platform-visualizer/rolled-back-bad-template-hash` and `platform-visualizer/rolled-back-good-template-hash` to prevent oscillation, GitOps thrashing, and multi-revision walk-back. Scaling fails closed if HPA ownership cannot be verified (only HTTP `404` when `autoscaling/v2` is absent is treated as no HPA), and node uncordoning refuses to override manual maintenance cordons lacking Platform Visualizer ownership annotations.

After a workload mutation, Platform Visualizer polls Kubernetes controller rollout status for up to `verifyTimeoutSeconds` (default `120`s), requiring `observedGeneration >= generation`, explicit numeric `updatedReplicas`, `availableReplicas`, and `readyReplicas` matching `desiredReplicas`, and at least one running, ready pod belonging to the current revision.

## Circuit Breakers and Emergency Stop

| Setting | Default | Purpose |
| --- | --- | --- |
| `emergencyStop` | `false` | Immediately blocks all autonomous and approved mutations. |
| `consecutiveFailuresBeforeOpen` | `2` | Requires N consecutive distinct connector sync observations before opening an automatic incident; re-scanning the same cached snapshot never advances the streak. |
| `cooldownMinutes` | `15` | Minimum interval between automatic incidents for a flapping entity after recovery. |
| `maxAttemptsPerEntity` | `3` | Maximum remediation attempts per canonical target per rolling hour. |
| `maxMutationsPerHour` | `10` | Cluster-wide hourly mutation budget. |
| `maxConcurrentRuns` | `4` | Upper bound on concurrent playbook executions. |
| `massOutageThreshold` | `5` | Counts all currently failing canonical targets across the topology; while at or above this threshold, automatic mutations are suppressed in `dry_run` mode. |
| `maxCordonedNodePercent` | `25` | Serialized cluster-wide; refuses node cordoning if it would exceed this share of cluster nodes or leave zero other Ready schedulable nodes. Control-plane nodes are never cordoned by default. |
| `rolloutRecencyWindowMinutes` | `120` | Derived strictly from active ReplicaSet `creationTimestamp`; only treats a Deployment revision diff as a suspect rollout if it occurred within this window before the outage. |
| `approvalTtlMinutes` | `60` | Maximum lifetime of a captured approval plan before it expires. |
| `verifyTimeoutSeconds` | `120` | Maximum time to poll post-remediation rollout completion before marking `remediated_unverified`. |

## Role-Based Access Control (RBAC)

Per-user RBAC and four-eyes approval (`MONITORING_REQUIRE_SEPARATE_APPROVER=true`) **require `AUTH_MODE=proxy` with `AUTH_PROXY_HEADER`**. Shared `PLATFORM_PASSWORD` mode represents a single principal (`shared-password-operator`) and refuses to start if `AUTH_PROXY_ROLE_HEADER`, `MONITORING_*_USERS`, or `MONITORING_REQUIRE_SEPARATE_APPROVER=true` is configured. Your dedicated auth proxy **must set or strip both `AUTH_PROXY_HEADER` and `AUTH_PROXY_ROLE_HEADER` on every request** and inject `AUTH_PROXY_SHARED_SECRET` (see the dedicated in-namespace proxy in [`deploy/k8s/auth-proxy.yaml`](../deploy/k8s/auth-proxy.yaml)) so clients cannot spoof role headers or bypass authentication via a shared ingress controller.

When running behind an auth proxy, RBAC protects **both monitoring and platform mutation routes** across four roles (`viewer < operator < approver < admin`):

- **`viewer`**: Read topology, connectors, advisor reports, monitoring config, playbooks, incidents, topology changes, and audit log (`GET /api/*`).
- **`operator`**: Trigger connector syncs (`POST /api/sync`, `POST /api/connectors/:id/sync`), AI advisor analysis (`POST /api/advisor/analyze`), monitoring scans (`POST /api/monitoring/scan`), and scoped non-autonomous troubleshooting (`POST /api/monitoring/troubleshoot`).
- **`approver`**: Approve or skip planned remediations (`POST /api/monitoring/incidents/:id/approve`), manually resolve incidents (`POST /api/monitoring/incidents/:id/resolve`), and trigger autonomous mutating playbooks within scope.
- **`admin`**: Manage connectors (`POST/PATCH/DELETE /api/connectors*`), update AI advisor settings or clear reports (`PUT /api/advisor/config`, `DELETE /api/advisor/report`), update monitoring config (`PUT /api/monitoring/config`), create/edit/delete playbooks, and delete terminal incidents that have no executed or uncertain remediations.

Configure roles and security guardrails via environment variables:

| Variable | Description |
| --- | --- |
| `AUTH_PROXY_ROLE_HEADER` | HTTP header containing comma- or semicolon-separated role(s) or group(s) from your auth proxy (for example `X-Auth-Request-Groups` or `X-Forwarded-Roles`). Spaces inside group names (such as `"Billing Admin"`) are preserved and never split. The proxy must set or strip this header on every request alongside `AUTH_PROXY_HEADER`. |
| `AUTH_PROXY_ROLE_MAP` | Comma-separated `group=role` mapping (enabled by default in `deploy/k8s/deployment.yaml`, for example `pv-admins=admin,pv-approvers=approver,pv-operators=operator,pv-viewers=viewer`, case-insensitive). Malformed entries or unknown roles fail fast at startup. When set, only groups in this map grant roles; unmapped groups (including `admin`) resolve to `viewer`. |
| `AUTH_PROXY_SHARED_SECRET` | Shared secret (valid only in `AUTH_MODE=proxy`, enabled by default in `deploy/k8s/deployment.yaml`) injected by the dedicated auth proxy. Requests missing or mismatching this secret receive HTTP `401`. |
| `AUTH_PROXY_SHARED_SECRET_HEADER` | Optional HTTP header name carrying `AUTH_PROXY_SHARED_SECRET` (defaults to `X-Auth-Proxy-Secret`). |
| `MONITORING_ADMIN_USERS` | Comma-separated usernames granted `admin`. |
| `MONITORING_APPROVER_USERS` | Comma-separated usernames granted `approver`. |
| `MONITORING_OPERATOR_USERS` | Comma-separated usernames granted `operator`. |
| `MONITORING_VIEWER_USERS` | Comma-separated usernames granted `viewer`. |
| `MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN` | Authenticated proxy users default to `viewer` when no role header or user list is configured (fail-closed). Set to `true` only to opt into legacy `admin` access for non-remediation routes without explicit RBAC (automated remediation remains blocked). |
| `MONITORING_REQUIRE_SEPARATE_APPROVER` | Set to `true` (with `AUTH_MODE=proxy` + `AUTH_PROXY_HEADER`) to enforce four-eyes approval (approver must differ from `triggeredBy`). |
| `MONITORING_REQUIRE_SEPARATE_KUBECONFIG` | Set to `true` to require a dedicated `remediationKubeconfig` on Kubernetes connectors before executing cluster mutations. |
| `MONITORING_DISALLOW_EXEC_KUBECONFIG` | Set to `true` to unconditionally block all kubeconfigs that invoke external `exec` credential plugins (overrides `KUBECONFIG_ALLOW_EXEC`). |
| `KUBECONFIG_ALLOW_EXEC` | Inline kubeconfigs deny `user.exec` credential plugins by default. Set to `true` only if inline kubeconfigs must execute credential plugins (still denied when `MONITORING_DISALLOW_EXEC_KUBECONFIG=true`). |
| `KUBECONFIG_DISALLOW_FILE_REFS` | Defaults to `true` (cannot be disabled in `PV_ENTERPRISE_MODE=true`). Blocks local kubeconfig path loading and file references (`certificate-authority`, `client-certificate`, `client-key`, `tokenFile`). |

In loopback mode (`127.0.0.1`), local access runs as `local-operator` (`admin`). In `AUTH_MODE=proxy`, `AUTH_PROXY_HEADER` and `AUTH_PROXY_SHARED_SECRET` are required at startup, and unmapped authenticated users fail closed to `none` (`403 Forbidden`).

## Environment Variable References (`env:NAME`)

- **Connectors**: `env:NAME` references in connector configuration only allow variables matching `PV_*` (`/^PV_[A-Z0-9_]+$/`). All other host environment variables are rejected.
- **AI providers**: `env:NAME` references in AI Advisor configuration only allow `PV_*` variables, or the selected provider's own default environment variable (for example `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`) when using that provider's default origin.

## Tamper-Evident Audit Log & SIEM Export

Every authentication failure/lockout, CSRF rejection, connector mutation, push ingestion, sync trigger, AI advisor configuration/analysis action, monitoring configuration change, playbook edit, scan, troubleshooting trigger, approval decision, manual resolution, incident deletion, admin retention/erasure/key-rotation action, and RBAC denial is recorded and readable via `GET /api/monitoring/audit` (restricted to `auditor` and `admin`, with optional `?outcome=allowed|denied|succeeded|failed` filtering).

- **Keyed HMAC-SHA256 hash chain (`audit_log`)**: Operational events (`allowed`, `succeeded`, `failed`) are written to `audit_log` inside an atomic SQLite transaction with `prevHash` (linking to the previous row's `entryHash`, or `audit_meta.chain_anchor` / `genesis` for the first entry) and `entryHash` (HMAC-SHA256 digest keyed by `AUDIT_HMAC_KEY`, required in `PV_ENTERPRISE_MODE=true`). Verification runs automatically at startup (failing closed in `PV_ENTERPRISE_MODE=true` or `AUDIT_FAIL_CLOSED_ON_TAMPER=true`), every 15 minutes during runtime, and on demand via `GET /api/monitoring/audit/verify` (`auditor`/`admin`). Any local row tampering, interior deletion, or unauthorized head truncation breaks verification.
- **Separate denial retention and coalescing (`audit_denials`)**: RBAC, auth, and CSRF denials (`outcome = 'denied'`) are stored in `audit_denials` with HMAC integrity tags, 60-second `(actor, action)` coalescing, and preservation of up to 50 distinct `observedTargets` per window so repeated `401`/`403` floods cannot evict operational records in `audit_log` or hide target probing.
- **Structured JSON SIEM export (`AUDIT_LOG_STDOUT` & `AUDIT_LOG_FILE`)**: Every recorded event (including forensic `actor`, `role`, `authMode`, `clientIp`, `requestId`, and `userAgent` fields) is emitted as a single JSON line (`{"type":"audit_event",...}`) to `stdout` (mandatory and cannot be disabled when `PV_ENTERPRISE_MODE=true`) and optionally to `AUDIT_LOG_FILE`. Ship `stdout` to an external immutable SIEM or WORM archive as the independent tamper-evidence anchor.
- **Protected incident records**: Incidents with `executing`, `executed`, or `uncertain` remediations cannot be deleted so the remediation trail remains intact.

## Kubernetes Permissions and Credential Separation

Platform Visualizer never reads Kubernetes `Secret` objects directly. Keep the discovery `kubeconfig` strictly read-only (`platform-visualizer-discovery` ServiceAccount) and supply a separate least-privilege **`remediationKubeconfig`** (`platform-visualizer-remediator` ServiceAccount) on the Kubernetes connector for remediation writes (`MONITORING_REQUIRE_SEPARATE_KUBECONFIG=true`, enforced automatically in `PV_ENTERPRISE_MODE=true`). Pod log permissions (`platform-visualizer-pod-logs`) are separated into an opt-in Role and are not bound by default. Note that Kubernetes `patch` permissions on workloads (`Deployments`, `StatefulSets`, `DaemonSets`) can indirectly modify pod templates to reference Secrets in the same namespace; bind the remediation Role only to approved application namespaces and pair it with a Kubernetes admission policy (Kyverno/OPA) restricting allowed patch paths.

For Kubernetes deployments, use the hardened defaults in [`deploy/k8s/deployment.yaml`](../deploy/k8s/deployment.yaml) (`PV_ENTERPRISE_MODE=true`, `serviceAccountName: platform-visualizer` with `automountServiceAccountToken: false`), enforce the `restricted` PodSecurity Namespace in [`deploy/k8s/namespace.yaml`](../deploy/k8s/namespace.yaml), route traffic exclusively through [`deploy/k8s/auth-proxy.yaml`](../deploy/k8s/auth-proxy.yaml), and lock down pod ingress/egress with [`deploy/k8s/networkpolicy.yaml`](../deploy/k8s/networkpolicy.yaml).

[`deploy/k8s/rbac-remediation.yaml`](../deploy/k8s/rbac-remediation.yaml) also defines a minimal `ClusterRole` (`platform-visualizer-cluster-identity`) and `ClusterRoleBinding` granting only `get` on `namespaces` restricted to `resourceNames: ["kube-system"]`. **Both discovery and remediation Kubernetes credentials** require this `get` permission on `namespaces/kube-system` so mandatory `kube-system` UID verification confirms both credentials point to the expected cluster without granting cluster-wide read or write permissions.
