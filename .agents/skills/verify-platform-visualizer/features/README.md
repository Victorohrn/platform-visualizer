# Platform Visualizer verification map

This directory is the maintained source for verifying the user-facing behavior of Platform Visualizer. Read this index before driving the app, then follow the matching feature file as the recipe.

## Baseline preconditions

- Set `CTL=".agents/skills/verify-platform-visualizer/scripts/control-pv.mjs"`, a unique `RUN_ID`, and `EVIDENCE="/tmp/pv-verify-evidence-${RUN_ID}"`.
- Launch an isolated instance with `timeout 60s "$CTL" launch --run-id "$RUN_ID" --seed` (adds the `Example company` inventory connector from `examples/company.yaml` into a disposable `/tmp/pv-verify-${RUN_ID}/data` directory).
- Run `timeout 15s "$CTL" doctor --run-id "$RUN_ID"` and require `healthy: true`, the expected `gitSha`, disposable `dataDir`, and seeded entity/identity counts (`>= 25` entities, `>= 10` identities).
- Never drive a developer's running `pnpm dev` instance (`4680`/`4690`) or `./data` directory.

## Driving conventions

- Start every recipe from the baseline seeded state unless its preconditions say otherwise.
- Prefer ARIA roles and accessible names over CSS selectors or DOM positions.
- Treat every command as literal. Keep quoted names and flags unchanged.
- Wrap every browser, API, or launch command in `timeout` so failures surface promptly.
- After any UI change, verify both `Light mode` and `Dark mode` (`radio` controls in the header theme switcher).
- Always run `timeout 20s "$CTL" cleanup --run-id "$RUN_ID"` when finished (including on failure). Cleanup removes `/tmp/pv-verify-${RUN_ID}` and preserves `$EVIDENCE`.

## Proof and skip reporting

- Capture both the user action and the resulting state, not only the final screen.
- UI proof includes an ARIA snapshot (`*.aria.txt`) and a PNG screenshot (`*.png`) with the `Platform Visualizer` topbar visible.
- Mutation proof includes a read-only second view via `control-pv.mjs api GET ...` or `control-pv.mjs db "SELECT ..."`, plus a browser reload or re-navigation confirming persistence.
- Record the feature ID and entry point used with every artifact.
- Report any unreachable path with the attempted command and unmet precondition. Never mark a skipped entry point as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by exactly four H2 sections in this order:

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with control-pv.mjs` starts with `Preconditions:` and pairs each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

## Features

- [Map exploration, failure simulation, and themes](./map-and-failure.md) covers map search, kind filtering, dependency inspection, failure-impact simulation, isolate toggle, and Light/Dark theme switching.
- [Connectors management](./connectors.md) covers adding, editing, pausing, and removing connectors through the browser dialog, plus verifying persisted SQLite/API state and Push API setup.
- [Access audit](./access-audit.md) covers switching between `Users and accounts` and `Resources`, searching identities, inspecting excessive-access findings, and cross-linking from the Map inspector.
- [Monitoring and incident response](./monitoring.md) covers topology scanning, `Incidents & RCA` / `Playbooks` / `Changes, Audit & Settings` tabs, manual troubleshooting on a down entity, emergency stop, and audit integrity checks.
- [AI Advisor](./advisor.md) covers platform detection, framework and pillar selection, unconfigured AI provider state, and enterprise `AI_DISABLED` guardrails.
