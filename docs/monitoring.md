# Monitoring, Playbooks, and Remediation

Platform Visualizer watches topology changes across connectors, debounces outages, collects diagnostic evidence, produces structured Root Cause Analysis (RCA) reports, and can optionally remediate Kubernetes workloads and nodes.

## Safe Defaults (Read-Only Posture)

Monitoring starts in a **read-only** posture:

- `remediationEnabled` is **`false`** by default. Playbooks run diagnostics, correlate changes, and generate RCA reports without mutating cluster resources until an admin explicitly opts in.
- `collectPodLogs` is **`false`** by default. Enable it only when you want redacted container log excerpts stored on incidents.
- `sendTelemetryToAi` is **`false`** by default. Even when an AI Advisor provider is configured, incident telemetry is never sent externally unless `sendTelemetryToAi` is enabled. When enabled, AI is strictly advisory: it may only refine prose `summary`, `rootCause`, and `preventiveActions`, never deterministic evidence, impact, change correlation, or restoration records.
- `deniedNamespaces` blocks `kube-system`, `kube-public`, and `kube-node-lease` by default. Setting `allowedNamespaces` switches to an explicit allowlist.

## Playbook Modes and Approval Workflow

Each playbook runs in one of three modes:

| Mode | Behavior |
| --- | --- |
| `dry_run` | Runs diagnostics, records planned actions as skipped, and generates RCA without mutating anything. |
| `approval_required` | Captures an immutable execution plan (target UID, `resourceVersion`, `generation`, revision, template hash, and TTL) and pauses at `awaiting_approval`. |
| `autonomous` | Executes planned mutations immediately when `remediationEnabled=true`, namespace policy allows it, and all guardrails pass. |

Operators cannot escalate a playbook's mode when triggering troubleshooting (for example, running a `dry_run` or `approval_required` playbook in `autonomous` mode returns HTTP `403`).

### Drift Revalidation and Preconditions

Before sending any Kubernetes mutation, Platform Visualizer revalidates:

1. `emergencyStop` is `false` and `remediationEnabled` is `true`.
2. The approval plan has not expired (`approvalTtlMinutes`, default 60 minutes).
3. The Kubernetes connector is still enabled and topology routing (Ingress/Service to backing workload) has not drifted.
4. The live Kubernetes resource still matches the captured `uid`, `resourceVersion`, `generation`, and (for rollbacks) `currentRevision`.

All Kubernetes patches use RFC 6902 JSON Patch (`application/json-patch+json`) with `/metadata/uid` and `/metadata/resourceVersion` `test` preconditions, `fieldManager=platform-visualizer`, and audit annotations (`platform-visualizer/operation-id`, `platform-visualizer/incident-id`, `platform-visualizer/approved-by`). Rollbacks also record the broken template hash in `platform-visualizer/rolled-back-bad-template-hash` to prevent oscillation.

After a workload mutation, Platform Visualizer polls Kubernetes controller rollout status (`observedGeneration >= generation`, `updatedReplicas`, `availableReplicas`, `readyReplicas`, and current-ReplicaSet pod health). If rollout completion is not confirmed, the incident is marked **`remediated_unverified`** rather than `resolved`.

## Circuit Breakers and Emergency Stop

| Setting | Default | Purpose |
| --- | --- | --- |
| `emergencyStop` | `false` | Immediately blocks all autonomous and approved mutations. |
| `consecutiveFailuresBeforeOpen` | `2` | Ignores single-poll blips before opening an automatic incident; edge-triggered per outage so a persistently down entity does not spawn repeated incidents. |
| `cooldownMinutes` | `15` | Minimum interval between automatic incidents for a flapping entity after recovery. |
| `maxAttemptsPerEntity` | `3` | Maximum remediation attempts per target per rolling hour. |
| `maxMutationsPerHour` | `10` | Cluster-wide hourly mutation budget. |
| `maxConcurrentRuns` | `4` | Upper bound on concurrent playbook executions. |
| `massOutageThreshold` | `5` | If this many targets fail in one scan, automatic mutations are suppressed in `dry_run` mode. |
| `maxCordonedNodePercent` | `25` | Refuses node cordoning if it would exceed this share of cluster nodes or leave zero other Ready schedulable nodes. Control-plane nodes are never cordoned by default. |
| `rolloutRecencyWindowMinutes` | `120` | Only treats a Deployment revision diff as a suspect rollout if it occurred within this window before the outage. |

## Role-Based Access Control (RBAC)

When running behind an auth proxy (`AUTH_MODE=proxy`) or with `PLATFORM_PASSWORD`, monitoring endpoints enforce four roles (`viewer < operator < approver < admin`):

- **`viewer`**: Read config, playbooks, incidents, topology changes, and audit log (`GET /api/monitoring/*`).
- **`operator`**: Trigger scans, manual troubleshooting, and resolve incidents (`POST /api/monitoring/scan`, `/troubleshoot`, `/incidents/:id/resolve`).
- **`approver`**: Approve or skip planned remediations (`POST /api/monitoring/incidents/:id/approve`).
- **`admin`**: Update monitoring config, create/edit/delete playbooks, and delete resolved non-mutating incidents.

Configure roles via environment variables:

| Variable | Description |
| --- | --- |
| `AUTH_PROXY_ROLE_HEADER` | HTTP header containing comma/space-separated role(s) from your auth proxy (for example `X-Auth-Request-Groups` or `X-Forwarded-Roles`). |
| `MONITORING_ADMIN_USERS` | Comma-separated usernames granted `admin`. |
| `MONITORING_APPROVER_USERS` | Comma-separated usernames granted `approver`. |
| `MONITORING_OPERATOR_USERS` | Comma-separated usernames granted `operator`. |
| `MONITORING_VIEWER_USERS` | Comma-separated usernames granted `viewer`. |
| `MONITORING_REQUIRE_SEPARATE_APPROVER` | Set to `true` to enforce four-eyes approval (the approver must differ from `triggeredBy`). |
| `MONITORING_DISALLOW_EXEC_KUBECONFIG` | Set to `true` to block kubeconfigs that invoke external `exec` credential plugins. |

When none of `AUTH_PROXY_ROLE_HEADER` or `MONITORING_*_USERS` are set, authenticated users default to `admin` for backward compatibility. In loopback mode (`127.0.0.1`), local access runs as `local-operator` (`admin`).

## Immutable Audit Log

Every configuration change, playbook edit, scan, troubleshooting trigger, approval decision, manual resolution, incident deletion, and RBAC denial is recorded in SQLite (`audit_log`) and readable via `GET /api/monitoring/audit`. Incidents with executed remediations cannot be deleted so the audit trail remains intact.

## Kubernetes Permissions

Platform Visualizer never reads Kubernetes `Secret` objects. For namespace-scoped remediation, apply the least-privilege manifest in [`deploy/k8s/rbac-remediation.yaml`](../deploy/k8s/rbac-remediation.yaml) to each target application namespace instead of granting cluster-wide admin roles.
