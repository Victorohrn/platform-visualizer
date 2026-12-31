---
name: verify-platform-visualizer
description: "Launch an isolated Platform Visualizer instance (Node.js 24 server + built React web UI + headless Chromium via CDP), drive user journeys across Map, Access, Monitor, Advisor, Connectors, and both themes, capture ARIA/screenshot/API/DB proof artifacts, and tear down cleanly. Use whenever verifying UI, API, auth, monitoring, or persistence changes in Platform Visualizer."
---

# Verify Platform Visualizer

Platform Visualizer is a local-first web application (React + Vite frontend served by a Node.js 24 Hono/SQLite server) with five hash-routed pages (`#map`, `#access`, `#monitor`, `#advisor`, `#connectors`) plus a JSON/SSE HTTP API and optional enterprise proxy auth mode.

All verification runs through the executable helper `.agents/skills/verify-platform-visualizer/scripts/control-pv.mjs` (zero external dependencies; requires Node.js 24+ and a local Chromium binary such as Playwright's cached Chromium or `PV_VERIFY_CHROME`).

Read [the feature map](./features/README.md) before driving a feature.

## Isolation

Multiple verification runs can execute side by side without interfering with each other or with a developer's `pnpm dev` session (`4680`/`4690`) or `./data` directory:

- Every run uses a unique `--run-id <id>` (for example `RUN_ID="v-$(date +%s)"`).
- `control-pv.mjs launch` allocates free ephemeral loopback ports (`127.0.0.1`) for both the server and Chromium CDP, creates a disposable `DATA_DIR` at `/tmp/pv-verify-<id>/data`, and uses a disposable Chromium profile at `/tmp/pv-verify-<id>/chrome-profile`.
- Never drive an instance not started by your run, and never point `DATA_DIR` at the repository's `./data`.

## Launch

Always run from the repository root (`/home/victor/.t3/projects/platform-visualizer`). Wrap commands in `timeout` so a hung browser or server cannot stall.

```sh
CTL=".agents/skills/verify-platform-visualizer/scripts/control-pv.mjs"
RUN_ID="verify-$(date +%s)"
EVIDENCE="/tmp/pv-verify-evidence-${RUN_ID}"
mkdir -p "$EVIDENCE"

# Standard loopback launch with seeded company topology + IAM data (examples/company.yaml):
timeout 60s "$CTL" launch --run-id "$RUN_ID" --seed

# Optional: rebuild dist/ before launching after frontend changes:
# timeout 90s "$CTL" launch --run-id "$RUN_ID" --seed --rebuild

# Optional: enterprise auth-proxy mode (generates ephemeral AES/HMAC/proxy keys):
# timeout 60s "$CTL" launch --run-id "$RUN_ID" --seed --enterprise --actor verify-admin --groups pv-admins
```

What `launch` guarantees before exiting `0`:
1. `dist/index.html` exists (runs `pnpm build` automatically if missing or `--rebuild` is set).
2. `node src/server/main.ts` starts against an empty disposable `DATA_DIR`, completes SQLite schema initialization/migrations, answers `GET /healthz` with `{"ok":true}`, AND answers `GET /api/connectors` with HTTP `200`.
3. With `--seed`, creates the `Example company` inventory connector via the real `POST /api/connectors` endpoint using `examples/company.yaml` and waits until `GET /api/topology` and `GET /api/access` report at least 25 resolved entities and 10 IAM identities (usable state, not just an open socket).
4. Headless Chromium starts at `1440x900` with CDP bound to `127.0.0.1` and responds to `/json/version`.

## Doctor

Run this read-only check right after `launch` and any time something looks off:

```sh
timeout 15s "$CTL" doctor --run-id "$RUN_ID"
```

`doctor` exits `0` only when the server PID and Chromium PID are alive, `DATA_DIR` is disposable (outside the repo), `platform-visualizer.db` exists, `/healthz`, `/api/topology`, `/api/access`, and `/api/connectors` respond, `gitSha` matches `HEAD`, and CDP is reachable. If `doctor` fails, run `cleanup`, inspect `/tmp/pv-verify-${RUN_ID}/server.log` (before cleanup removes it), and relaunch.

## Drive

Drive the live browser via `control-pv.mjs browser` (prefers ARIA roles and accessible names over CSS selectors; interacts via real CDP mouse/keyboard/input events) and verify persisted state via `control-pv.mjs api` and `control-pv.mjs db`.

Core commands:

```sh
# Navigate to a page or hash route
timeout 20s "$CTL" browser --run-id "$RUN_ID" goto "#map"

# Click by ARIA role and accessible name (preferred) or CSS selector
timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Connectors"
timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "If this fails"
timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role radio --name "Light mode"

# Fill a textbox, searchbox, or combobox (or load multiline YAML from a file)
timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role combobox --name "Search by name, address or port" --value "orders-api"
timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role textbox --name "Inventory" --value-file examples/company.yaml

# Select an option from a <select>
timeout 20s "$CTL" browser --run-id "$RUN_ID" select --name "Sync" --value "Every hour"

# Press a keyboard key via real CDP key events
timeout 20s "$CTL" browser --run-id "$RUN_ID" press --key "Enter"
timeout 20s "$CTL" browser --run-id "$RUN_ID" press --key "Escape"

# Wait for visible text or an ARIA handle (never use fixed sleeps)
timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role complementary --name "About orders-api"
timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --text "Goes down"

# Capture ARIA accessibility tree snapshot and PNG screenshot
timeout 20s "$CTL" browser --run-id "$RUN_ID" snapshot --aria --path "$EVIDENCE/map-inspector.aria.txt"
timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/map-inspector-dark.png"

# Read-only second-view checks (HTTP API and read-only SQLite)
timeout 15s "$CTL" api --run-id "$RUN_ID" GET /api/connectors
timeout 15s "$CTL" api --run-id "$RUN_ID" GET /api/monitoring/audit/verify
timeout 15s "$CTL" db --run-id "$RUN_ID" "SELECT id, name, type, enabled FROM connectors"
```

After any UI change (per `AGENTS.md`), capture screenshots in **both themes**:
```sh
timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role radio --name "Light mode"
timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/page-light.png"
timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role radio --name "Dark mode"
timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/page-dark.png"
```

## Evidence

Store all proof artifacts under `/tmp/pv-verify-evidence-${RUN_ID}/` (never inside `/tmp/pv-verify-${RUN_ID}/`, which `cleanup` removes).

Proof standards:
- **Real user path:** exercise the real UI controls and real HTTP/SQLite backend — never call internal React setters or test-only hooks.
- **Action + resulting state:** capture both the triggered action (or before-state) and the resulting rendered state, not only a final screenshot.
- **UI proof:** every UI check saves both an ARIA snapshot (`*.aria.txt`) and a PNG screenshot (`*.png`) showing the app header and feature state. For interface changes, include both `Light mode` and `Dark mode` screenshots.
- **Mutation proof:** confirm every write (connector create/edit/delete, monitoring scan, emergency stop toggle, playbook edit) with a read-only second view via `control-pv.mjs api GET ...` or `control-pv.mjs db "SELECT ..."` (and a reload or navigation back in the browser).
- **External boundaries:** mock external clouds, clusters, or AI providers only at their real HTTP/connector boundary. When testing read-only / dry-run modes (such as monitoring read-only remediation safety or `AI_DISABLED=true`), verify observed side effects (zero Kubernetes mutations, audit rows, HTTP status) rather than trusting the mode name.

## Cleanup

Always run `cleanup` at the end of a run — including after failed attempts — so no server or Chromium process is stranded:

```sh
timeout 20s "$CTL" cleanup --run-id "$RUN_ID"
```

`cleanup`:
- Sends `SIGTERM` (then `SIGKILL` after 4s if needed) ONLY to the exact `serverPid` and `chromePid` recorded in `/tmp/pv-verify-${RUN_ID}/state.json`. Never kills processes by name.
- Removes `/tmp/pv-verify-${RUN_ID}` (disposable `DATA_DIR`, Chrome profile, logs, and `state.json`).
- **Preserves** `/tmp/pv-verify-evidence-${RUN_ID}` untouched. Confirm your proof files still exist after `cleanup`.

## Helpers

| File | Purpose |
| --- | --- |
| [scripts/control-pv.mjs](./scripts/control-pv.mjs) | Executable Node.js 24+ CLI (`launch`, `doctor`, `browser`, `api`, `db`, `cleanup`). Zero npm dependencies; speaks CDP over Node's built-in `WebSocket`. |
| [features/README.md](./features/README.md) | Maintained verification feature map index and contract. |
