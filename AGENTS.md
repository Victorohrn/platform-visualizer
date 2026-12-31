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

Run `pnpm typecheck`, `pnpm test`, and `pnpm build` before you commit. After a change to the interface, open the page in both themes and look at it.

## Layout

| Path | Contents |
| --- | --- |
| `src/server/connectors` | One file per connector. `docs/writing-connectors.md` has the contract. |
| `src/server/resolve.ts` | Merges what the connectors report into one entity per real thing. |
| `src/shared` | The model, the failure analysis, and the access ratings. No I/O. |
| `src/web` | The interface. |
| `deploy`, `Dockerfile`, `compose.yaml` | Docker and Kubernetes. `docs/deployment.md` explains them. |

## Conventions

- Discovery connectors are read-only by default. Explicitly gated exceptions are optional Docker live-connection probing (`docker exec cat /proc/net/tcp`, disabled in enterprise mode), the Linux connector's read-only SSH script (optional `sudo -n ss`), and optional Kubernetes remediation via a separate `remediationKubeconfig`.
- Keep host names, ports, and variable names from a source. Never store the values of environment variables or Terraform outputs.
- Outside loopback the app must refuse to start without a password or an auth proxy. `test/auth.test.ts` guards this.
- `assets/demo.json` is the storyboard of the README GIF. After a change that the GIF shows, run `pnpm build` and rebuild the GIF with the `repo-standard` skill.
