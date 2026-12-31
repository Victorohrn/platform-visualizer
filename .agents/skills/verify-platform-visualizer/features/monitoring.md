# Monitoring and incident response

Monitor detects down entities, tracks topology changes, runs read-only or playbook-driven troubleshooting and root-cause analysis, exposes an emergency stop kill switch, and displays the tamper-evident audit log and guardrails.

## Sub-features

- `monitor-summary` displays KPIs (`Active incidents`, `Awaiting approval`, `Restored`, `Enabled playbooks`, `Auto-monitoring`, `Remediation safety`) and actor/role bar.
- `monitor-scan` triggers a manual topology scan via `Scan now` and reports the scan status notice.
- `monitor-troubleshoot` opens an investigation for a down entity (`Warehouse sync` in `examples/company.yaml`) and records a persisted incident.
- `monitor-tabs` switches cleanly across `Incidents & RCA`, `Playbooks`, and `Changes, Audit & Settings` tabpanels.
- `monitor-emergency-stop` toggles `Emergency stop` on and off and verifies the `Emergency stop is active` alert banner and persisted audit events.

## How to get to it (user POV)

- Choose the `Monitor` link in the top navigation bar (`#monitor`).
- Click `Troubleshoot with agent` or `View active incident` inside any entity's Map inspector panel.

## Driving it with control-pv.mjs

Preconditions:

- Instance is launched with `--seed` (`Warehouse sync` has `status: down`) and `control-pv.mjs doctor --run-id "$RUN_ID"` reports `healthy: true`.
- In `--enterprise` mode, launch with `--groups pv-admins` for admin controls (or test role gating separately with `--groups pv-operators`, `pv-approvers`, `pv-auditors`, `pv-viewers`).

- **Open Monitor page.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Monitor"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role heading --name "Monitor"`. The KPI list `Monitoring summary` and `Incidents & RCA` tab (`selected=true`) appear, and `Read-only mode (diagnostics & RCA only)` is shown by default.
- **Run a manual scan.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Scan now"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role status`. A status notice reports the scanned entity count.
- **Toggle Emergency stop and confirm persistence.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Emergency stop"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --text "Emergency stop is active"`. Confirm via read-only API `timeout 15s "$CTL" api --run-id "$RUN_ID" GET /api/monitoring/config` (`emergencyStop: true`). Then click `Disable emergency stop` (or `Clear emergency stop`) and confirm `emergencyStop: false`.
- **Inspect Playbooks and Audit tabs.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role tab --name "Playbooks"` and confirm built-in playbooks render, then `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role tab --name "Changes, Audit & Settings"`. Verify audit chain integrity via `timeout 15s "$CTL" api --run-id "$RUN_ID" GET /api/monitoring/audit/verify` (`valid: true`, `denialsValid: true`).
- **Capture proof.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" snapshot --aria --path "$EVIDENCE/monitor.aria.txt"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/monitor.png"`.

## Gotchas

- In `--enterprise` mode, `operator`, `approver`, and `viewer` roles are intentionally denied `/api/monitoring/audit` (HTTP `403`); the page must still load cleanly with the Audit card hidden rather than failing initialization.
- Real Kubernetes remediation is disabled by default (`remediationEnabled: false`) and requires a separate `remediationKubeconfig` plus approval; never expect live cluster mutations from the seeded inventory fixture.
- Starting troubleshooting on an entity with an already-active incident returns HTTP `409` and displays an alert with an `Open Monitor` link.
