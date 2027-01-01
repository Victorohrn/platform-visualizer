# Enterprise Compliance & Operational Runbooks

Platform Visualizer provides technical security controls aligned with major enterprise security frameworks. **Software alone does not grant compliance or certification.** Compliance (such as SOC 2 Type II, ISO 27001, PCI-DSS, HIPAA, GDPR, or FedRAMP) depends on how your organization deploys, operates, monitors, and audits the system within its own control environment.

## Shared Responsibility Matrix

| Control Area | Provided by Platform Visualizer | Deploying Organization Responsibility |
| --- | --- | --- |
| Identity & MFA | OIDC proxy integration (`AUTH_MODE=proxy`), `AUTH_PROXY_SHARED_SECRET`, deny-by-default RBAC (`none`/`viewer`/`auditor`/`operator`/`approver`/`admin`), auth rate limiting | Configure enterprise IdP with MFA, enforce 15m reauthentication, maintain IdP group membership reviews, and **do not assign both `admin` and `approver` roles to the same user** |
| Encryption at Rest | AES-256-GCM envelope encryption (`PV_ENCRYPTION_KEY`) with AAD binding, startup secret reconciliation preflight, `scrypt` push token hashing, `PV_REQUIRE_MANAGED_SECRETS=true` option, `PRAGMA secure_delete = ON`, `0700`/`0600` file permissions | Store master keys in KMS/Vault/CSI Secrets Store, use encrypted Kubernetes StorageClass / disk volumes, encrypt volume backups |
| Encryption in Transit | Native TLS 1.2+ / mTLS listener (`TLS_CERT_FILE`/`TLS_KEY_FILE`/`TLS_CA_FILE`), TLS-aware healthcheck, `production-mtls` Kustomize overlay, default-enforced outbound HTTPS/TLS verification, HSTS | Provision trusted TLS certificates, terminate TLS at Ingress, deploy `overlays/production-mtls` or a service mesh (Istio/Linkerd/Cilium) for east-west pod traffic |
| Audit & SIEM | HMAC-SHA256 chained `audit_log` with HMAC-signed checkpoint (`anchor`, count, tail, denial digest), `AUDIT_HMAC_KEY_PREVIOUS` rotation support, startup & periodic verification, forensic metadata (`clientIp`, `requestId`, `authMode`), field-level diffs, mandatory `stdout` JSON in enterprise mode | Collect container `stdout` logs into an external immutable SIEM / WORM archive, alert on `security_alert` events, enforce regulatory retention |
| Change & Remediation Governance | Remediation disabled by default, separate discovery vs remediation K8s ServiceAccounts (namespace-scoped discovery or optional cluster-wide read-only profile), four-eyes SoD (`MONITORING_REQUIRE_SEPARATE_APPROVER=true` with author binding), immutable protected namespaces, RFC 6902 UID/resourceVersion preconditions | Do not grant the same individual both `admin` and `approver`; scope K8s remediation RoleBindings to approved namespaces only; apply admission policy (Kyverno/OPA) restricting patch paths; conduct change reviews |
| Network & Host Isolation | Default-deny + scoped `NetworkPolicy` + restrictive `overlays/production`, IMDS/loopback BlockList + DNS lookup check (including AI calls), `PV_ALLOWED_EGRESS_HOSTS`, `PV_ALLOWED_ENV_REFS`, disabled local host access / kubeconfig exec / custom connectors in enterprise mode | Customize `overlays/production/networkpolicy-patch.yaml` with real Ingress selectors, API server CIDRs, and approved egress gateways; ensure cluster CNI enforces NetworkPolicy |
| Supply Chain | Digest-pinned third-party images, root-owned `/app`, stripped runtime `npm`/`yarn`, CI `pnpm audit` + CodeQL + Trivy + enterprise smoke test, exact-commit release gate + per-arch (`amd64`/`arm64`) Trivy & SPDX SBOM before publish/Cosign signing/SLSA provenance | Verify Cosign signatures and pin the verified release digest in your production overlay; enforce signature admission control (Kyverno/Sigstore Policy Controller) before cluster deployment |
| Privacy & AI Governance | `AI_DISABLED=true` in reference manifests, `AI_ALLOWED_ORIGINS` allowlist, keyed HMAC-SHA256 IAM pseudonymization before LLM egress, configurable TTL retention with enterprise audit floor, schema-validated `/api/admin/erasure` | Execute DPA/BAA before enabling any external AI provider; review the AI Outbound Data Inventory below; maintain ROPA; respond to data subject requests |

## Framework Control Mapping

| Framework | Key Controls Supported | Required Enterprise Settings & Prerequisites |
| --- | --- | --- |
| **SOC 2 Type II** | CC6.1/CC6.3 (SSO, RBAC, SoD), CC6.6/CC6.7 (TLS, encryption at rest, SSRF/egress controls), CC7.1/CC7.2 (CI scanning, HMAC audit logs, SIEM), CC8.1 (change approvals, separate credentials) | `PV_ENTERPRISE_MODE=true`, external SIEM archival, organizational access reviews & operating evidence over audit window |
| **ISO/IEC 27001:2022** | A.5.3 (SoD), A.5.15/A.8.5 (deny-by-default RBAC, SSO), A.8.8 (Trivy/`pnpm audit`/CodeQL), A.8.10 (retention & erasure), A.8.15 (keyed audit logs), A.8.20/A.8.22 (TLS, NetworkPolicy), A.8.24 (AES-256-GCM, HMAC) | Integrate into organizational ISMS, risk register, and annual audit cycle |
| **NIST CSF 2.0 / SP 800-53 Rev 5** | AC-3/AC-5/AC-6/AC-7, AU-2/AU-3/AU-9/AU-11, CM-3/CM-7, IA-2/IA-5, RA-5, SA-11, SC-5/SC-7/SC-8/SC-28, SI-7/SI-12 | `PV_ENTERPRISE_MODE=true`, `PV_ALLOWED_EGRESS_HOSTS`, narrowed K8s `NetworkPolicy`, mTLS/mesh, external SIEM |
| **Zero Trust (NIST SP 800-207)** | Per-request proxy authentication (`AUTH_PROXY_SHARED_SECRET`), deny-by-default RBAC, least-privilege read scopes, native mTLS option, untrusted connector isolation | Enable native mTLS (`TLS_REQUIRE_CLIENT_CERT=true`) or service mesh mTLS between Ingress, auth-proxy, and app |
| **OWASP ASVS / Top 10** | A01 (RBAC, SoD, CSRF), A02 (AES-256-GCM, scrypt, TLS 1.2+), A05 (strict CSP without inline scripts, HSTS, `no-store`), A06 (CI CVE/SBOM gates), A07 (SSO + rate limiting), A09 (HMAC audit + SIEM), A10 (IMDS/loopback BlockList + DNS lookup check) | Use reference auth-proxy and `PV_ENTERPRISE_MODE=true` |
| **CIS Docker & Kubernetes Benchmarks** | Non-root UID 1000, read-only rootfs, root-owned `/app`, `cap_drop: ALL`, `no-new-privileges`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `restricted` PodSecurity Namespace, CPU/memory/ephemeral limits, default-deny NetworkPolicy, digest-pinned images | Enforce PodSecurity admission and NetworkPolicy CNI; restrict host/volume mounts |
| **PCI-DSS v4.0** | Req 3.5/8.3.2 (AES-256-GCM / managed secrets, hashed push tokens), Req 4.2.1 (TLS 1.2+ / mTLS), Req 6.3/6.4 (CI scans, SBOM, strict CSP), Req 7.2/7.3 (deny-by-default RBAC), Req 8.2/8.3 (individual SSO + MFA + lockout), Req 10.2/10.3/10.5 (HMAC audit + 12-month retention via SIEM) | **CDE Caveat:** Do not deploy inside a Cardholder Data Environment without QSA-scoped network segmentation, mTLS, external 12-month WORM SIEM retention, and `AI_DISABLED=true`. |
| **GDPR** | Art. 5(1)(c)/(e) (data minimization, PII pseudonymization, TTL retention), Art. 17 (erasure endpoint), Art. 25 (deny-by-default), Art. 28/44 (AI origin allowlist / kill-switch), Art. 32 (encryption, access controls) | Keep `AI_DISABLED=true` or execute a DPA + SCCs with approved EU/region-pinned AI provider in `AI_ALLOWED_ORIGINS`; maintain ROPA using the Data Inventory below. |
| **HIPAA Security Rule** | §164.312(a)(2)(i)/(iv) (unique IDs, encryption), §164.312(b) (audit controls), §164.312(e)(1) (transmission security), §164.316(b)(2) (retention via SIEM) | **ePHI Caveat:** Platform Visualizer is designed for infrastructure metadata, not ePHI. Keep `collectPodLogs: false` and `AI_DISABLED=true` if workloads process ePHI, execute BAAs with any external log/AI processors, and retain external audit logs for 6 years. |
| **FedRAMP** | SC-8(1), SC-28(1), AU-9, AC-5, CM-7, SI-7 | **FIPS 140-3 Prerequisite:** Standard upstream Node.js images use non-FIPS OpenSSL. For FedRAMP or FIPS 140-3 mandates, rebuild from a FIPS-validated base image and run Node.js with `--force-fips`, enforce mTLS on every hop, use KMS-backed secrets (`PV_REQUIRE_MANAGED_SECRETS=true`), and complete an organizational ATO package. |

## Optional Evidence Pack (`compliance_export`, Team+)

Every control in the tables above is MIT-licensed and works without a license. This includes `PV_ENTERPRISE_MODE`, proxy RBAC, encryption at rest, the HMAC audit chain with `GET /api/monitoring/audit/verify`, and the IAM access audit.

The commercial `compliance_export` feature collects what those controls already record into one JSON or HTML file for an auditor. It adds no security control, and no control depends on it.

| | MIT core | Evidence Pack (Team+) |
| --- | --- | --- |
| Topology, single points of failure, internet exposure | Map and failure simulation | Asset inventory, single points of failure, critical paths |
| IAM access audit | **Access** page, `GET /api/access` | Excessive grants, wide scopes, guest and external principals |
| Audit log integrity | `GET /api/monitoring/audit/verify` | Verification result at export time |
| Framework mapping | This document | Status, evidence, and gap per mapped control for NIS2, ISO 27001, and SOC 2 |

**The bundle is point-in-time technical evidence for auditor review. It is not a legal compliance certification, an audit opinion, or a guarantee of compliance.** It covers only what the configured connectors report at the time of export. An `observed` control means that Platform Visualizer found supporting technical evidence, not that the control operates effectively over an audit period.

An `auditor` or `admin` downloads it under **Monitor > Settings** or from the API:

```sh
curl -OJ "https://<host>/api/ee/compliance-export?format=html&framework=iso27001"
```

Each export is recorded as `ee.compliance.export` in the audit log. The file contains infrastructure names and the names of identities with excessive access, so apply your confidential-data handling and retention rules to downloaded copies. See [ee/README.md](../ee/README.md#compliance-evidence-pack-compliance_export) for the full contents and output security.

## Data Inventory & Classification

| Data Category | Storage Location | Contains Personal Data? | Protection & Retention |
| --- | --- | --- | --- |
| Connector credentials & AI keys | SQLite (`connectors.config`, `advisor_config`) | No (service credentials) | AES-256-GCM encrypted at rest (or `env:PV_*` only); never returned by API; dropped if connector endpoint changes |
| Push API tokens | SQLite (`connectors.config`) | No | Salted `scrypt` hash (or `env:PV_*`) |
| Topology snapshots & connector diagnostics | SQLite (`connectors.snapshot`, `connectors.last_error`, `connectors.warnings`) | Possibly (workstation/host names, user labels) | Overwritten on each sync; `POST /api/admin/erasure` scrubs text fields and attribute keys and rekeys matching entity/scope IDs, `keys`, `addresses`, `listens[].address`, `links`, `link.redundant`, `addressScope`, `scopes.contains`, and `grants.on` to distinct opaque `erased-ref:`/`erased-key:`/`erased-addr:`/`erased-redundancy:` IDs |
| IAM access snapshots | SQLite (`connectors.snapshot`) | Yes (employee/guest display names, corporate email addresses, identity IDs) | Restricted to `auditor`/`operator`/`approver`/`admin`; IAM names/IDs pseudonymized via HKDF-derived HMAC-SHA256 before AI egress; `POST /api/admin/erasure` rekeys matching identity IDs across `identities`/`memberOf`/`grants` to opaque `erased:<hash>` IDs and removes matched `email` fields |
| Incidents, entity changes, states, streaks & remediation ledger | SQLite (`incidents`, `entity_changes`, `entity_states`, `failure_streaks`, `remediation_ledger`) | Minimal (operator usernames; pod logs off by default) | Centralized secret redaction; TTL pruning (`INCIDENT_RETENTION_DAYS`, default 365; `ENTITY_CHANGE_RETENTION_DAYS`, default 90; `remediation_ledger` 5,000-row cap); `POST /api/admin/erasure` scrubs text fields/object keys and consistently rekeys resolver-qualified entity IDs and canonical target keys across `entity_states`, `failure_streaks`, `entity_changes`, `remediation_ledger`, and terminal `incidents` (active incidents and SoD attribution fields `triggeredBy`/`approvedBy`/`resolvedBy`/`playbookUpdatedBy`/`configUpdatedBy` are retained to preserve change-control accountability under GDPR Art. 17(3)(b)/(e)) |
| Playbooks & monitoring configuration | SQLite (`playbooks`, `monitoring_config`) | Minimal (`updatedBy` operator identifier) | Retained as SoD accountability metadata (`updatedBy` is not scrubbed by erasure so author-independence controls cannot be bypassed) |
| AI Advisor reports | SQLite (`advisor_reports`) | Indirectly (recommendations referencing entities/identities) | TTL pruning (`ADVISOR_REPORT_RETENTION_DAYS`, default 90); clearable via `DELETE /api/advisor/report`; prose fields, `affectedEntities`, and `affectedIdentities` scrubbed via `POST /api/admin/erasure` |
| Drift alert channels, baseline & delivery history (`drift_alerts`, Team+) | SQLite (`ee_drift_*`) | Possibly (names of identities with high-severity access findings) | Webhook URLs and signing secrets are encrypted at rest with AES-256-GCM when `PV_ENCRYPTION_KEY` is configured (required in `PV_ENTERPRISE_MODE=true` or `PV_REQUIRE_ENCRYPTION_AT_REST=true`), or referenced via `env:PV_*`; never returned by the API; delivery history capped at 200 rows; TTL pruning of deliveries, cooldowns, and pending events (`ENTITY_CHANGE_RETENTION_DAYS`, default 90); `POST /api/admin/erasure` scrubs the baseline and delivery summaries and deletes matching pending events and cooldowns; alerts leave the system to the configured Slack, Teams, or webhook destination |
| Security audit events | SQLite (`audit_log`, `audit_denials`) + `stdout` SIEM | Yes (operator usernames, client IPs, User-Agents) | HMAC-SHA256 chained with pre-write-verified signed checkpoint; local TTL (`AUDIT_RETENTION_DAYS`, default 365; enterprise minimum floor `AUDIT_MIN_RETENTION_DAYS` / `90`); **never mutated by erasure** (preserves forensic integrity under GDPR Art. 17(3)(b)/(e)) |

### AI Outbound Data Inventory

AI features are **disabled by default** (`AI_DISABLED=true` in reference manifests) and require explicit `AI_ALLOWED_ORIGINS` in enterprise mode. Two optional workflows can transmit data to a configured AI provider:

1. **AI Architecture Advisor (`POST /api/advisor/analyze`)** sends a structured `PlatformContext` JSON object plus the optional operator-provided `focus` free-text string:
   - `stats` (`entities`, `links`, `identities`, `grants`, `accessFindings`, `singlePointsOfFailure`) and `detection` (detected cloud/platform names and recommended frameworks).
   - `connectors` (enabled connector names and types, never credentials) and `entitiesByKind`.
   - `singlePointsOfFailure`, `internetExposed`, `unhealthyEntities`, and `sampleEntities` (entity IDs, names, kinds, groups/namespaces, status, exposure reasons, and blast-radius counts). Each entry in `internetExposed` also has up to 5 addresses and 10 ports.
   - `accessSummary` (`sources`, `identityCount`, `scopeCount`, `grantCount`, `wideScopes`, and `topFindings` containing `identityId`, `identityName`, `identityKind`, `guest`, `role`, `level`, `secrets`, `scopeNames`, `findingTitle`, and `severity`), where `identityId` and `identityName` are replaced with HKDF-derived keyed `HMAC-SHA256` pseudonyms (`<kind>-<10-hex-chars>`) unless `AI_ALLOW_IDENTIFIABLE_PII=true` (blocked in `PV_ENTERPRISE_MODE=true`), then passed through centralized secret redaction.
2. **Monitoring AI RCA refinement (opt-in `sendTelemetryToAi: true`, default `false`)** sends a bounded, redacted JSON payload containing:
   - `operatorPlaybookInstructions`: matched playbook `name` and `instructions` (up to 2,000 chars).
   - `deterministicFindings`: heuristic `rootCauseCategory`, `confidence`, `rootCause`, `changeCorrelation`, `evidence`, and `restorationActions`.
   - `untrustedObservedTelemetry`: redacted `entityName`, `entityKind`, `group`, `failingReasons`, optional `revisionDiff`, `redactedEvents`, `upstreamDown`, `downstreamCount`, and `executedActions` (never raw pod logs, approver notes, or raw event free-text).

Infrastructure names, namespaces, and operator-provided `focus`/playbook text remain in these payloads so recommendations are actionable. Keep `AI_DISABLED=true` and `sendTelemetryToAi: false` (or use a self-hosted/VPC-isolated LLM in `AI_ALLOWED_ORIGINS` with an executed DPA/BAA) if those metadata fields are restricted.

## Operational Runbooks

### 1. Encryption Key & Audit HMAC Key Rotation Runbook

Platform Visualizer runs as a single-replica `Recreate` deployment (`replicas: 1`), so restarting the pod to swap secrets causes a brief service restart window (not zero-downtime). Both `deploy/k8s/base/deployment.yaml` and `deploy/docker/compose.auth-proxy.yaml` wire optional `PV_ENCRYPTION_KEY_PREVIOUS` and `AUDIT_HMAC_KEY_PREVIOUS` variables.

**Rotating `PV_ENCRYPTION_KEY` (at-rest encryption):**

1. Generate a new 32-byte key: `openssl rand -hex 32`.
2. Update your secret manager / Kubernetes Secret (`platform-visualizer-crypto`):
   - Move the existing `encryption-key` (`PV_ENCRYPTION_KEY`) value into `encryption-key-previous` (`PV_ENCRYPTION_KEY_PREVIOUS`).
   - Store the new key in `encryption-key` (`PV_ENCRYPTION_KEY`).
3. Restart the `platform-visualizer` pod/container. Startup runs `reconcileSecretsForPolicy()` automatically, migrating any legacy plaintext connector/advisor secrets, hashing any legacy plaintext push tokens, and re-encrypting ciphertexts under the new primary key (or failing closed if `PV_REQUIRE_MANAGED_SECRETS=true` encounters any inline secret or hashed push token).
4. Optionally trigger on-demand re-encryption as an `admin` and verify the audit entry (`admin.keys.rotate`):
   ```sh
   curl -X POST https://<host>/api/admin/keys/rotate \
     -H "X-Requested-With: platform-visualizer"
   ```
5. Remove `encryption-key-previous` / `PV_ENCRYPTION_KEY_PREVIOUS` and restart. Verify connectors sync cleanly.

**Rotating `AUDIT_HMAC_KEY` (audit chain key):**

1. Archive existing `stdout` SIEM logs and run `GET /api/monitoring/audit/verify` before rotation.
2. **Single-rotation-window rule:** Verification holds at most two active HMAC key slots (`AUDIT_HMAC_KEY` and `AUDIT_HMAC_KEY_PREVIOUS`). Do **not** initiate a second `AUDIT_HMAC_KEY` rotation while retained rows in `audit_log` or `audit_denials` still require `AUDIT_HMAC_KEY_PREVIOUS` to verify (wait until those rows age past `AUDIT_RETENTION_DAYS`, or archive the database and SIEM stream and cut over to a fresh DB).
3. Move the existing `audit-hmac-key` (`AUDIT_HMAC_KEY`) value into `audit-hmac-key-previous` (`AUDIT_HMAC_KEY_PREVIOUS`) and store the newly generated key in `audit-hmac-key` (`AUDIT_HMAC_KEY`).
4. Restart `platform-visualizer`. Existing historical `audit_log` rows and checkpoints verify against `AUDIT_HMAC_KEY_PREVIOUS`, while all new audit events and updated checkpoints are signed with the new `AUDIT_HMAC_KEY`.
5. Keep `AUDIT_HMAC_KEY_PREVIOUS` configured until all historical rows signed with the old key age past `AUDIT_RETENTION_DAYS` (or until an approved archival cutover to a fresh SQLite database after preserving the archived DB and SIEM stream).

### 2. Retention Pruning & GDPR Data Subject Erasure Runbook

Automatic retention pruning runs every 6 hours using `AUDIT_RETENTION_DAYS` (default `365`), `ADVISOR_REPORT_RETENTION_DAYS` (default `90`), `INCIDENT_RETENTION_DAYS` (default `365`), and `ENTITY_CHANGE_RETENTION_DAYS` (default `90`, which also covers the `ee_drift_*` deliveries, cooldowns, and pending events). In `PV_ENTERPRISE_MODE=true`, manual `auditDays` requests below `AUDIT_MIN_RETENTION_DAYS` (or `AUDIT_RETENTION_DAYS` / `90` days) are rejected with HTTP `400`. SQLite runs with `PRAGMA secure_delete = ON` so overwritten/deleted cells are zeroed on disk (note that prior offline backups still retain historical snapshots until they expire).

- **Manual retention prune (`admin`):**
  ```sh
  curl -X POST https://<host>/api/admin/retention/prune \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: platform-visualizer" \
    -d '{"auditDays":365,"advisorDays":90,"incidentDays":365,"changeDays":90}'
  ```
- **Data subject erasure (`admin`):**
  ```sh
  curl -X POST https://<host>/api/admin/erasure \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: platform-visualizer" \
    -d '{"identifier":"former.employee@corp.example"}'
  ```
  Requires an identifier of at least 4 characters and uses boundary-aware, schema-validated scrubbing with a fresh per-erasure ephemeral 256-bit HMAC key (discarded after the transaction so opaque replacement tokens cannot be offline-reversed or guessed) across `connectors.snapshot` (including entity/scope IDs, scheme-preserving `keys`, normalized `addresses`, `cidr`, `listens`, `links`, string `link.redundant` labels, attribute keys, and IAM identities/grants), `connectors.last_error`, `connectors.warnings`, `advisor_reports`, terminal `incidents` (including `entityId`, `canonicalTargetKey`, `correlatedEntityIds`, `inspectedTarget`, `plannedRemediations`, `rca`, and prose fields), `entity_changes` (including `entity_id`), `entity_states`, `failure_streaks`, `remediation_ledger` (`entity_id`, `canonical_target_key`), and the `ee_drift_*` tables (names and IDs in the baseline and delivery summaries are replaced with `[ERASED]`; matching pending events and cooldowns are deleted, also when a delivery is in flight), preserving resolver-qualified `${connectorId}:<id>`, `<scheme>:erased-key:`, network-scoped private-address, and `external:` continuity so monitoring diffs and reserved-key trust boundaries remain intact, while preserving active incidents (and any `remediation_ledger` rows sharing an active incident's target key until those incidents complete — re-running erasure after resolution scrubs the now-terminal incident and ledger rows using a fresh ephemeral key, so those historical ledger keys will not rejoin the live entity's earlier rekeyed tokens; executed remediations normally key the ledger by cluster UID + resource UID without personal identifiers), schema discriminators, SoD attribution fields (`triggeredBy`, `approvedBy`, `resolvedBy`, `playbookUpdatedBy`, `configUpdatedBy`, `updatedBy`), and `audit_log`/`audit_denials`. Erasure matches the supplied identifier string — run it once per distinct identifier (for example both corporate email and display name or workstation hostname) when multiple unrelated strings identify the data subject. Only a truncated SHA-256 hash of the identifier is recorded in the audit log. Remove the user from upstream identity sources (IdP/cloud IAM) first so subsequent connector syncs do not re-import the identity.

### 3. Backup, Restore & Disaster Recovery Runbook

Platform Visualizer stores all state in `/data/platform-visualizer.db` (SQLite WAL mode) and runs as a single replica (`replicas: 1`, `strategy.type: Recreate`).

- **Backup:**
  1. Use an encrypted CSI VolumeSnapshot or `sqlite3 /data/platform-visualizer.db ".backup '/backup/pv-$(date -u +%Y%m%dT%H%M%SZ).db'"` so WAL frames are captured consistently.
  2. Record the active key version IDs (`PV_ENCRYPTION_KEY`, `PV_ENCRYPTION_KEY_PREVIOUS`, `AUDIT_HMAC_KEY`, `AUDIT_HMAC_KEY_PREVIOUS`) in non-secret backup metadata so restores always pair the backup with its exact key set.
  3. Encrypt backups at rest with an independently controlled KMS key. **Never store `PV_ENCRYPTION_KEY` or `AUDIT_HMAC_KEY` alongside database backups.**
- **Restore & DR Verification:**
  1. Scale `platform-visualizer` to `0` replicas (`kubectl -n platform-visualizer scale deployment/platform-visualizer --replicas=0`).
  2. Restore the consistent `.db` file to `/data/platform-visualizer.db` with ownership `1000:1000` and mode `0600` (remove stale `-wal`/`-shm` files if restoring from a `.backup` snapshot).
  3. Supply the complete matching key pair recorded in the backup metadata (`PV_ENCRYPTION_KEY` / `PV_ENCRYPTION_KEY_PREVIOUS` and `AUDIT_HMAC_KEY` / `AUDIT_HMAC_KEY_PREVIOUS`). If the backup spans an active HMAC rotation window (records signed by two successive keys), restore with that exact pair first before performing any new key rotation.
  4. Scale back to `1` replica and verify startup succeeds and `GET /api/monitoring/audit/verify` returns `{"valid":true,"keyed":true,"denialsValid":true}`.
  5. Exercise restore procedures at least quarterly to validate RPO/RTO targets.

### 4. Audit Integrity Alert & Incident Response Runbook

If startup fails with `startup_audit_chain_integrity_failure` or runtime emits a `security_alert` (`audit_chain_integrity_failure`) or `GET /api/monitoring/audit/verify` returns `valid: false`:

1. **Contain:** Activate `emergencyStop: true` (or scale down `platform-visualizer` if compromise is suspected) and revoke connector/remediation credentials.
2. **Preserve:** Snapshot `/data` and export raw external SIEM logs covering the same timeframe before making any modifications.
3. **Investigate:** Compare `brokenAtId` and `anchor` against the immutable external SIEM stream (`type: "audit_event"`) to identify deleted or altered records.
4. **Recover:**
   - **If `AUDIT_HMAC_KEY` was NOT compromised:** restore from a verified clean backup using the exact key pair recorded in the backup metadata (`PV_ENCRYPTION_KEY`/`PV_ENCRYPTION_KEY_PREVIOUS` and `AUDIT_HMAC_KEY`/`AUDIT_HMAC_KEY_PREVIOUS`) and verify `GET /api/monitoring/audit/verify` succeeds first. If the backup only used a single historical HMAC key, you may then move it to `AUDIT_HMAC_KEY_PREVIOUS`, install new primary `PV_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY`, `AUTH_PROXY_SHARED_SECRET`, and connector credentials, and run `/api/admin/keys/rotate`. If the backup spans an active two-key HMAC rotation window (requiring both `AUDIT_HMAC_KEY` and `AUDIT_HMAC_KEY_PREVIOUS`), preserve both historical keys until the older rows expire past `AUDIT_RETENTION_DAYS` (or archive the database + SIEM stream and cut over to a fresh DB) before authorizing another `AUDIT_HMAC_KEY` rotation; you can still rotate `PV_ENCRYPTION_KEY`, `AUTH_PROXY_SHARED_SECRET`, and connector credentials immediately.
   - **If `AUDIT_HMAC_KEY` itself was compromised:** archive the forensic backup and external SIEM logs as the permanent historical record, rotate all secrets (`PV_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY`, `AUTH_PROXY_SHARED_SECRET`, connector credentials), and initialize a fresh database rather than trusting signatures from the compromised HMAC key.

> **Legacy pre-v9 upgrade note:** Upgrading a populated database from pre-v9 schema (`user_version < 9`, before signed checkpoints existed) fails closed by default so a local DB-write attacker cannot launder an audit wipe by downgrading `PRAGMA user_version`. To perform an authorized one-time upgrade of a verified legacy database, start once with `PV_MIGRATE_AUDIT_CHECKPOINT=true` and the matching historical `AUDIT_HMAC_KEY` (and `AUDIT_HMAC_KEY_PREVIOUS` if applicable). The migration validates every operational and denial row atomically before committing `user_version = 9`, writing an `admin.audit.checkpoint_migrated` event, and emitting `audit_checkpoint_legacy_migration_completed` to `stderr`; if verification fails (e.g. wrong key), it rolls back cleanly so you can retry safely. Remove `PV_MIGRATE_AUDIT_CHECKPOINT` immediately after the upgrade completes.
