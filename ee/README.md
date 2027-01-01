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

| Feature key | Tier | Summary |
| --- | --- | --- |
| `compliance_export` | Team+ | Point-in-time topology, IAM, and audit-integrity evidence bundles |
| `drift_alerts` | Team+ | Scheduled configuration and dependency drift alerting |
| `topology_history` | Enterprise+ | Historical topology snapshots and time-travel comparisons |
| `multi_workspace` | MSP | Tenant-isolated workspaces |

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
