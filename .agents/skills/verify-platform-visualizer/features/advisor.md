# AI Advisor

AI Advisor detects cloud and hybrid platforms from the resolved topology, recommends security/architecture frameworks, lets users toggle frameworks and pillars, and enforces AI provider configuration and `AI_DISABLED` enterprise guardrails.

## Sub-features

- `advisor-detect` reports detected platforms (for example Proxmox VE / Hybrid from `examples/company.yaml`) and highlights `Recommended` frameworks.
- `advisor-frameworks` toggles framework and pillar checkboxes cleanly without triggering external network calls.
- `advisor-unconfigured-state` shows `AI provider not configured.` and keeps `Analyze platform` disabled until a provider key is configured.
- `advisor-enterprise-disabled` enforces `AI_DISABLED=true` in enterprise mode so no outbound AI requests occur.

## How to get to it (user POV)

- Choose the `Advisor` link in the top navigation bar (`#advisor`).

## Driving it with control-pv.mjs

Preconditions:

- Instance is launched with `--seed` and `control-pv.mjs doctor --run-id "$RUN_ID"` reports `healthy: true`.
- No live external AI API key is set in the shell environment (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` unset unless explicitly testing a mocked local endpoint).

- **Open Advisor page.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" click --role link --name "Advisor"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" wait --role heading --name "AI Advisor"`. The page shows `AI provider not configured.`, detected platform metadata, and the `Frameworks` fieldset.
- **Verify `Analyze platform` is disabled when unconfigured.** Confirm via ARIA snapshot and API check `timeout 15s "$CTL" api --run-id "$RUN_ID" GET /api/advisor/config` (`configured: false`). `Analyze platform` has `disabled=true`.
- **Toggle framework chips.** Click a framework checkbox (for example `ISO 27001`) twice and verify its `checked` state flips and restores cleanly.
- **Verify `AI_DISABLED=true` boundary (enterprise mode).** On an `--enterprise` run (or with `AI_DISABLED=true`), call `timeout 15s "$CTL" api --run-id "$RUN_ID" POST /api/advisor/analyze --body '{"frameworks":["zero_trust"],"pillars":["iam"]}' --allow-error`. Confirm HTTP `403` or `400` and zero outbound AI calls.
- **Capture proof.** Run `timeout 20s "$CTL" browser --run-id "$RUN_ID" snapshot --aria --path "$EVIDENCE/advisor.aria.txt"` and `timeout 20s "$CTL" browser --run-id "$RUN_ID" screenshot --path "$EVIDENCE/advisor.png"`.

## Gotchas

- If `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY` is exported in the parent shell, `launch` inherits it in non-enterprise mode and Advisor will show as configured; unset those variables when testing the unconfigured state.
- In `--enterprise` mode, AI provider env vars also require explicit `=ai` bindings in `PV_ALLOWED_ENV_REFS`, and `AI_DISABLED` defaults to disabled in the reference Kubernetes manifests.
- Do not call real third-party LLM APIs during routine verification; mock at the HTTP base-URL boundary only when specifically verifying report parsing/rendering.
