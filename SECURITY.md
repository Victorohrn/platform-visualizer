# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and the latest tagged release.

| Version | Supported |
| --- | --- |
| `main` / latest `v0.x` release | Yes |
| Older releases | No |

## Reporting a Vulnerability

Do not open a public GitHub issue for suspected security vulnerabilities.

1. Use GitHub Private Vulnerability Reporting on this repository (`Security` -> `Advisories` -> `Report a vulnerability`).
2. Include the affected commit or release tag, reproduction steps or proof of concept, affected configuration/auth mode, and expected impact.
3. Do not include live customer credentials, tokens, or production data in reports.

### Response Targets

- **Acknowledgment:** within 2 business days.
- **Initial triage and severity assessment:** within 5 business days.
- **Patch target:** 7 days for Critical (P0), 14 days for High (P1), and next scheduled release for Medium/Low (P2/P3).
- Coordinated disclosure follows patch availability or 90 days, whichever comes first.

## Enterprise Deployment Security Baseline

For production and regulated enterprise deployments, run Platform Visualizer with `PV_ENTERPRISE_MODE=true`. Startup fails closed unless all required controls are configured:

- **Identity & SSO:** `AUTH_MODE=proxy` behind a dedicated authenticating OIDC reverse proxy (`deploy/k8s/base/auth-proxy.yaml` or `deploy/docker/compose.auth-proxy.yaml`), `AUTH_PROXY_HEADER`, high-entropy `AUTH_PROXY_SHARED_SECRET` (>= 32 safe characters), `AUTH_PROXY_ROLE_HEADER`, and explicit `AUTH_PROXY_ROLE_MAP` (deny-by-default for unmapped users).
- **Encryption at Rest:** `PV_ENCRYPTION_KEY` (or `PV_ENCRYPTION_KEY_FILE`) for AES-256-GCM envelope encryption of stored connector and AI secrets, or `PV_REQUIRE_MANAGED_SECRETS=true` to prohibit inline secrets entirely. Pair with a KMS-encrypted persistent volume and encrypted backups.
- **Tamper-Evident Audit Logging:** `AUDIT_HMAC_KEY` (or `AUDIT_HMAC_KEY_FILE`) for HMAC-SHA256 hash chaining with head-truncation anchoring, startup and periodic chain verification, and mandatory JSON audit export to `stdout` shipped to an external WORM/SIEM archive.
- **Transport Encryption:** TLS 1.2+ at the edge and native TLS/mTLS (`TLS_CERT_FILE`, `TLS_KEY_FILE`, `TLS_CA_FILE`, `TLS_REQUIRE_CLIENT_CERT=true`) or a cluster service mesh (Istio, Linkerd, Cilium mTLS) for east-west traffic. Outbound plaintext HTTP and `insecure` TLS are blocked by default.
- **Host & Network Isolation:** Local file reads, Unix sockets, local shell execution, kubeconfig `exec` plugins, kubeconfig file references, ambient host/CLI credentials, dynamic custom connector loading, and Docker `/exec` live connection probing are all disabled in enterprise mode. Cloud metadata / link-local IPs (`169.254.0.0/16`, `fd00:ec2::254`, `metadata.google.internal`) and loopback egress are blocked.
- **Separation of Duties:** `MONITORING_REQUIRE_SEPARATE_APPROVER=true` and `MONITORING_REQUIRE_SEPARATE_KUBECONFIG=true` are enforced automatically. Remediation is disabled by default; when enabled, `admin` privileges alone cannot approve remediations, autonomous mutating playbooks are blocked, and system namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `platform-visualizer`, and `POD_NAMESPACE`) are immutably protected.
- **AI Governance:** `AI_DISABLED=true` in the reference Kubernetes and Docker auth-proxy manifests. If AI analysis is enabled, `AI_ALLOWED_ORIGINS` is required and employee PII (names and email addresses) is pseudonymized before external LLM egress.

See [docs/security-architecture.md](docs/security-architecture.md) for the threat model and trust boundaries, and [docs/compliance.md](docs/compliance.md) for framework control mappings, data inventory, retention, erasure, key rotation, and disaster recovery runbooks.
