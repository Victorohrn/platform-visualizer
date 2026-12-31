# Map exploration, failure simulation, and themes

The Map page renders the resolved infrastructure graph, lets users search and filter entities, inspect direct and indirect dependencies or failure blast radius in the side panel, isolate related nodes, and switch between Light and Dark themes.

## Sub-features

- `map-search` locates an entity by name, address, or port from the search combobox or `/` shortcut and opens its inspector.
- `map-inspector-links` shows `Depends on`, `Needed by`, and `Details` for the selected entity.
- `map-failure-sim` switches the inspector to `If this fails` and lists `Goes down` and `At risk` dependents.
- `map-isolate-and-filter` isolates related entities on the map and toggles kind visibility via the `Filter` popover.
- `map-themes` switches cleanly between `Light mode` and `Dark mode` and persists the preference.

## How to get to it (user POV)

- Open the application root (`#map`) or choose the `Map` link in the top navigation bar.
- Press `/` anywhere outside a text input (or click the search combobox) to jump to an entity.
- Click a node on the map canvas or follow a deep link (`#map/<encoded-entity-id>`).
- Choose `Light mode` or `Dark mode` in the `Theme` radio group in the top bar.

## Driving it with control-pv.mjs

Preconditions:

- Instance is launched with `--seed` and `control-pv.mjs doctor --run-id "$RUN_ID"` reports `healthy: true` with `>= 25` entities (`orders-api`, `orders-db`, `storefront-1`, `Warehouse sync` present).

- **Open map.** Navigate to `#map`. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" goto "#map"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role combobox --name "Search by name, address or port"`. The topbar shows `Platform Visualizer`, the `Map` nav link with `current=page`, search combobox, `Filter`, and `Sync now`.
- **Search and open inspector.** Search for `orders-api` and select the first match. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" fill --role combobox --name "Search by name, address or port" --value "orders-api"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role option --name "orders-api"`, and `timeout 20s "$CTL" browser --run-id "$RUN_ID" press --key "Enter"`. The complementary panel `About orders-api` opens showing `Dependencies` pressed, `Depends on`, and `Needed by`.
- **Run failure simulation.** Choose `If this fails`. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "If this fails"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --text "Goes down"`. The `If this fails` button becomes `pressed=true` and lists impacted downstream services (`storefront-1`, `storefront-2`).
- **Isolate related entities.** Toggle isolation on and off. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role checkbox --name "Hide everything else on the map"`. The checkbox becomes `checked=true` while `About orders-api` stays open.
- **Filter popover.** Open `Filter` and confirm layer checkboxes render. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role button --name "Filter"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --text "Dashed lines are live connections seen at the last sync."`. Press `Escape` to close the popover.
- **Switch themes and capture proof.** Capture both themes and the ARIA tree. Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role radio --name "Light mode"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/map-failure-light.png"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role radio --name "Dark mode"`, `timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/map-failure-dark.png"`, and `timeout 20s "$CTL" browser --run-id "$RUN_ID" snapshot --aria --path "$EVIDENCE/map-failure.aria.txt"`. Confirm `document.documentElement.dataset.theme` via `timeout 15s "$CTL" browser --run-id "$RUN_ID" eval --expr "document.documentElement.dataset.theme"` returns `"dark"`.
- **Close inspector via keyboard.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" press --key "Escape"`. `location.hash` returns to `#map` and `About orders-api` closes.

## Gotchas

- Pressing `/` while the search combobox already has focus types a literal `/` instead of focusing search; blur or press `Escape` first when proving the keyboard shortcut.
- Pressing `Escape` while the `Filter` popover is open closes only the popover, not the entity inspector.
- Entities from `Example company` use connector-qualified IDs (`<connectorId>:orders-api`), so search or click rather than hardcoding an unprefixed hash.
- `Filter` hides kinds in `localStorage` (`hiddenKinds`); uncheck/restore any hidden kinds before running subsequent map checks.
