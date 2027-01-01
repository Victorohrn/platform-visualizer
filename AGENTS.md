# Platform Visualizer: agent guide

A map of applications, servers, and networks, built from what connectors read. Node.js 24 runs the TypeScript of the server directly. The web app is React with Vite.

## Commands

```sh
pnpm install
pnpm dev         # server on 4680, web app with live reload on 4690
pnpm typecheck
pnpm test
pnpm build
PLATFORM_PASSWORD="$(openssl rand -base64 24)" docker compose up -d --build --wait
```

Run `pnpm typecheck`, `pnpm test`, and `pnpm build` before you commit. `services/license-fulfillment` has its own `pnpm install`, `pnpm typecheck`, and `pnpm test`. `site` has its own `pnpm install`, `pnpm typecheck`, `pnpm build`, and `pnpm check`. After a change to licensing, also run `node deploy/production-launch/prove-local.ts`. After a change to the interface, open the page in both themes and look at it.

## Layout

| Path | Contents |
| --- | --- |
| `src/server/connectors` | One file per connector. `docs/writing-connectors.md` has the contract. |
| `src/server/resolve.ts` | Merges what the connectors report into one entity per real thing. |
| `src/shared` | The model, the failure analysis, and the access ratings. No I/O. |
| `src/web` | The interface. |
| `site` | The marketing site: static pages with their own package and image. The map on the landing page runs `src/shared/analysis.ts`. |
| `services/license-fulfillment` | Turns paid Polar and Paddle orders into license keys. Own package and image, signs with `src/server/license.ts`. |
| `deploy`, `Dockerfile`, `compose.yaml` | Docker and Kubernetes. `docs/deployment.md` explains them. |
| `deploy/production-launch` | The public stack: site, demo, and fulfillment. `docs/launch-phase1.md` is the runbook. |

## Conventions

- Discovery connectors are read-only by default. Explicitly gated exceptions are optional Docker live-connection probing (`docker exec cat /proc/net/tcp`, disabled in enterprise mode), the Linux connector's read-only SSH script (optional `sudo -n ss`), and optional Kubernetes remediation via a separate `remediationKubeconfig`.
- Keep host names, ports, and variable names from a source. Never store the values of environment variables or Terraform outputs.
- Outside loopback the app must refuse to start without a password or an auth proxy. `test/auth.test.ts` guards this.
- `assets/demo.json` is the storyboard of the README GIF. After a change that the GIF shows, run `pnpm build` and rebuild the GIF with the `repo-standard` skill.
