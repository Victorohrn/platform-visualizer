# Connectors management

Connectors lets users add infrastructure sources through a modal form, pause or resume syncing, edit saved configuration, remove a connector with confirmation, and verify persisted records across reloads.

## Sub-features

- `connectors-add-inventory` adds an `Inventory file` connector with inline YAML via the modal dialog and syncs its entities onto the map.
- `connectors-toggle` pauses and re-enables a connector via its `On` toggle.
- `connectors-edit` edits a connector name and persists the update.
- `connectors-remove` cancels removal via `Keep`, then removes the connector via `Remove` and confirms deletion in both UI and SQLite.
- `connectors-add-push` creates a `Push API` connector with a generated token and reveals its `PUT /api/push/<id>` endpoint.

## How to get to it (user POV)

- Choose the `Connectors` link in the top navigation bar (`#connectors`).
- Follow `Open connectors` or `See connectors` from an empty Map or Access page.

## Driving it with control-pv.mjs

Preconditions:

- Instance is launched (`--seed` or empty) and `control-pv.mjs doctor --run-id "$RUN_ID"` reports `healthy: true`.
- No connector named `Branch office` exists yet.

- **Open Connectors page.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Connectors"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role heading --name "Connectors"`. The catalogue lists `Servers and containers`, `Networks`, `Clouds`, and `Everything else`.
- **Add an Inventory connector.** Click `Add Inventory file`, set `Name` to `Branch office`, keep the default inline YAML (or supply custom YAML), and submit. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Add Inventory file"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role heading --name "Connect Inventory file"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role textbox --name "Name" --value "Branch office"`, and `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Connect"`. The dialog closes and `Branch office` appears in the `Connected` list.
- **Verify persisted side effects.** Confirm `Branch office` exists via read-only API and SQLite queries, and survives a reload. Run `timeout 15s "$CTL" api --run-id "$RUN_ID" GET /api/connectors` and `timeout 15s "$CTL" db --run-id "$RUN_ID" "SELECT name, type, enabled FROM connectors WHERE name = 'Branch office'"`. Both report one enabled `inventory` row named `Branch office`.
- **Pause and resume.** Click the `On` toggle for `Branch office` (or edit its name to `Branch office HQ` via `Edit Branch office` → `Name` → `Save`). Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Edit Branch office"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role textbox --name "Name" --value "Branch office HQ"`, and `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Save"`. The list item updates to `Branch office HQ`.
- **Cancel then confirm removal.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Remove Branch office HQ"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --text "Remove it and what it found?"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Keep"` (item remains), then click `Remove Branch office HQ` again followed by `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Remove"`. Verify zero matching rows remain via `timeout 15s "$CTL" db --run-id "$RUN_ID" "SELECT count(*) AS n FROM connectors WHERE name LIKE 'Branch office%'"`.
- **Capture proof.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" snapshot --aria --path "$EVIDENCE/connectors.aria.txt"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/connectors.png"`.

## Gotchas

- The `File` (`path`) field on `Inventory file` is blocked by default (`PV_ALLOW_LOCAL_HOST_ACCESS` is off and disallowed in enterprise mode). Use the inline `Inventory` textarea unless specifically verifying local-file access.
- `Push API` tokens are hashed with scrypt on save and never shown again after creation; copy the generated value from the dialog before clicking `Connect` if you plan to send a `PUT /api/push/<id>` payload.
- In `--enterprise` mode with `PV_REQUIRE_MANAGED_SECRETS=true`, inline secrets (including Push API tokens) are rejected unless supplied as an allowlisted `env:VAR_NAME` reference.
