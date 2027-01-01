# Platform Visualizer Commercial Modules (`ee/`)

This directory contains optional commercial extensions for Platform Visualizer.
Files inside `ee/` are governed by [ee/LICENSE](./LICENSE); all files outside
`ee/` remain MIT-licensed under [../LICENSE](../LICENSE).

## Open-core commitment

Core security controls are MIT-licensed and are never paywalled:

- `PV_ENTERPRISE_MODE=true` strict security posture
- OIDC / authenticating reverse-proxy RBAC (`AUTH_MODE=proxy`, `AUTH_PROXY_ROLE_MAP`)
- AES-256-GCM encryption at rest (`PV_ENCRYPTION_KEY`)
- Tamper-evident HMAC-SHA256 audit log chaining (`AUDIT_HMAC_KEY`)
- Live topology mapping, blast-radius simulation, IAM access auditing, and monitoring

Commercial features in `ee/` are additive operational capabilities:

| Feature key | Tier | Status | Summary |
| --- | --- | --- | --- |
| [`compliance_export`](#compliance-evidence-pack-compliance_export) | Team+ | Available | Point-in-time topology, IAM, and audit-integrity evidence bundles |
| [`drift_alerts`](#topology-drift--exposure-alerts-drift_alerts) | Team+ | Available | Slack, Microsoft Teams, and webhook alerts for topology and IAM drift |
| `topology_history` | Enterprise+ | Not implemented | Historical topology snapshots and time-travel comparisons |
| `multi_workspace` | MSP | Not implemented | Tenant-isolated workspaces |

Both available features are on the **Monitor** page under **Settings**
(`#monitor/settings`).

## Compliance evidence pack (`compliance_export`)

```
GET /api/ee/compliance-export?format=json|html&framework=all|nis2|iso27001|soc2
```

`format` defaults to `json` and `framework` to `all`. Any other value returns
`400`. The JSON bundle has `schemaVersion: "pv-compliance-export/v1"`.

The bundle is point-in-time technical evidence for auditor review. It is not a
legal compliance certification, an audit opinion, or a guarantee of regulatory
compliance. Every bundle carries this disclaimer.

| Section | Contents |
| --- | --- |
| Asset inventory | Each entity's name, kind, layer, group, status, internet exposure, and sources. Raw entity attributes and secret values are never exported. |
| Dependencies | Single points of failure with their blast radius, and critical paths from internet-exposed entry points to single points of failure, databases, and storage. `criticalPathsTruncated` is `true` when the path search hit a limit, and the controls that use it then report `attention_needed`. |
| Access audit | Excessive grants with severity and advice, wide scopes, and guest or external principals. |
| Audit integrity | Result of verifying the HMAC-SHA256 audit chain and the denial log: valid or not, entries checked, and whether the chain is keyed. |
| Framework readiness | For NIS2, ISO 27001, and SOC 2, each mapped control is `observed`, `attention_needed`, or `not_configured`, with its evidence and any gap. |

The pack contains infrastructure names and the names of identities with
excessive access. Store it as confidential.

**HTML report.** One self-contained file to print or save as PDF. All source
data is HTML-escaped, and the report loads nothing over the network. Both
formats are sent with `Content-Disposition: attachment`. The HTML response also
sets this policy:

```
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'
```

**Access.** Requires the `auditor` or `admin` role. Each export writes an
`ee.compliance.export` audit event with the format, framework, license ID, and
tier.

**Demo mode.** The export is read-only and makes no outbound request, so it also
works with `PV_DEMO_MODE=true` when a license is configured. The bundle then
reports `posture.demoMode: true`. An unlicensed demo returns `403`.

## Topology drift & exposure alerts (`drift_alerts`)

After each sync, the current topology and IAM access are compared with the
previous snapshot. The first sync records the baseline and sends nothing.

| Rule | Fires when |
| --- | --- |
| `new_internet_exposure` | An entity becomes internet-exposed: it is a perimeter kind (ingress, load balancer, tunnel, or DNS record), it has a direct link to or from an `internet` entity, or a public external host links in to it. Outbound links to external hosts and links from private external hosts do not count. |
| `new_spof` | An entity becomes a single point of failure. |
| `new_excessive_access` | An identity gains a new high-severity access finding. |
| `entity_status_regression` | An entity goes from up to down, including `up` to `unknown` to `down`. |

Each channel subscribes to one or more rules. Its cooldown (1 to 1440 minutes,
default 60) suppresses repeat alerts for the same rule and target. The cooldown
starts only after a successful delivery, and a failed delivery is retried.

Each event is saved as pending before it is sent, so a slow webhook or a restart
does not lose it. It is retried after later syncs until it is delivered, the
channel is disabled, deleted, or no longer subscribes to its rule, or the event
is older than `ENTITY_CHANGE_RETENTION_DAYS`. Each channel keeps at most its 50
newest undelivered events after a failed delivery. `detectedAt` on an event is
the time of detection, which a retry keeps. The `timestamp` of the payload is
the time of sending.

### Channels

| Type | Format |
| --- | --- |
| `slack` | Block Kit message. Source text is escaped, and blocks are truncated to Slack's limits. |
| `teams` | Adaptive Card v1.4. Source text is escaped, and the message stays under 28 KB. |
| `webhook` | JSON with `schemaVersion: "pv-drift-alert/v1"`, `eventId`, `timestamp`, `organization`, `test`, `summary`, and `events`. Can be signed. |

### Verify a signed webhook

A `webhook` channel with a signing secret sends two headers. The secret needs at
least 16 characters. For an `env:PV_*` reference, this applies to the value of
the variable, which is checked when you save the channel and before each delivery.

- `X-PV-Timestamp`: Unix time in seconds.
- `X-PV-Signature-256`: `sha256=<hex>`, the HMAC-SHA256 of
  `${timestamp}.${rawBody}` keyed with the signing secret.

Compute the signature over the raw request body, before any JSON parsing. The
signature alone does not stop a replay, so also reject old timestamps. This
example allows 5 minutes either way:

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

function verify(rawBody, headers, secret) {
  const timestamp = headers['x-pv-timestamp'] ?? '';
  const age = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (!/^\d+$/.test(timestamp) || age > 300) return false;

  const expected = Buffer.from(
    `sha256=${createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex')}`,
  );
  const received = Buffer.from(headers['x-pv-signature-256'] ?? '');
  return received.length === expected.length && timingSafeEqual(received, expected);
}
```

### REST API

| Endpoint | Role | Action |
| --- | --- | --- |
| `GET /api/ee/drift-alerts/channels` | `viewer` | List channels |
| `POST /api/ee/drift-alerts/channels` | `admin` | Create a channel |
| `PATCH /api/ee/drift-alerts/channels/:id` | `admin` | Update a channel |
| `DELETE /api/ee/drift-alerts/channels/:id` | `admin` | Delete a channel |
| `POST /api/ee/drift-alerts/channels/:id/test` | `admin` | Send a synthetic test alert |
| `GET /api/ee/drift-alerts/deliveries?limit=50` | `viewer` | List recent deliveries (`limit` 1 to 200; the last 200 are kept) |

### Security

- **Secrets at rest.** Webhook URLs and signing secrets are encrypted with
  AES-256-GCM when `PV_ENCRYPTION_KEY` is set. `POST /api/admin/keys/rotate`
  re-encrypts them in the same transaction as connector secrets.
- **Environment references.** Both fields accept `env:PV_*`. Bind each variable
  in `PV_ALLOWED_ENV_REFS` with `VAR=drift_alert` or `VAR=host:<hostname>`. See
  [docs/deployment.md](../docs/deployment.md#drift-alert-secrets-and-egress).
- **Egress.** Destinations must use HTTPS. Cloud metadata, link-local, and
  loopback addresses are blocked, and `PV_ALLOWED_EGRESS_HOSTS` applies.
  `PV_ALLOW_INSECURE_TLS` and `PV_ALLOW_LOOPBACK_EGRESS` relax this outside
  enterprise mode only.
- **Reads.** The API returns only the scheme and host of a webhook URL, or the
  name of its `env:` reference. It never returns a signing secret. IAM principal
  details in the delivery history require the `auditor`, `operator`,
  `approver`, or `admin` role.
- **Audit.** Creating, updating, deleting, and testing a channel each write an
  audit event.
- **Demo mode.** With `PV_DEMO_MODE=true`, every drift alert endpoint returns
  `403` and no alert is sent.

## Offline Ed25519 licensing

Licensing is 100% offline with zero phone-home and zero outbound network calls:

- Configure a signed token with `PV_LICENSE_KEY` or `PV_LICENSE_FILE`.
- Tokens use compact format `pvlic1.<base64url-json>.<base64url-ed25519-sig>`.
- Expired licenses enter a configurable grace period (default 14 days).
- After the grace period ends (or on an invalid key), only `ee/` commercial
  features are gated off. Core read-only topology, access auditing, and
  monitoring never lock out operators during an outage.

## Community vs Enterprise builds

- **Default / Enterprise-ready build** (`INCLUDE_EE=true`): includes `ee/` and
  runs as Community edition until a valid license key is supplied.
- **Pure MIT Community build** (`INCLUDE_EE=false`): strips `ee/` at image build
  time (`docker build --build-arg INCLUDE_EE=false .`) or by deleting the `ee/`
  directory locally. The server starts cleanly in Community edition without `ee/`.
