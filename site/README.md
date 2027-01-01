# Platform Visualizer site

The public website: static pages, built with Vite and served by Caddy. It has no cookies, no analytics, and no requests to other hosts. The map on the first page runs the product's own analysis code from `src/shared`.

## Run it

Needs Node.js 24 and pnpm. This is its own package, apart from the one in the repository root.

```sh
cd site
pnpm install
pnpm dev         # http://127.0.0.1:4700
pnpm typecheck
pnpm build       # writes dist/
pnpm check       # builds and checks every page in Chromium, in about 10 seconds
```

`pnpm check` needs Chromium. It looks in the Playwright cache, or takes the path from `CHROMIUM`.

## Build the image

From the repository root, with BuildKit, which reads `site/Dockerfile.dockerignore`:

```sh
docker build -f site/Dockerfile -t platform-visualizer-site .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp -p 127.0.0.1:8080:8080 platform-visualizer-site
node site/scripts/check.mjs --url http://127.0.0.1:8080
```

It listens on port 8080 as user 1000, and answers `ok` on `/healthz`. Run the last command after a change to `Caddyfile`, because `pnpm check` only imitates Caddy.

## Settings

Read when the site is built, from the environment or `site/.env`. In Docker they are build arguments. Empty counts as unset. The build stops at an address that is not `https:`, or `http:` on localhost. Contact addresses may also be `mailto:`.

| Name | When unset |
| --- | --- |
| `VITE_SITE_URL` | `https://platformvisualizer.dev`. Used for canonical links, the sitemap, and social images. |
| `VITE_DEMO_URL` | `https://demo.platformvisualizer.dev` |
| `VITE_CHECKOUT_TEAM_MONTHLY_URL` | The price shows "Checkout opens soon" in place of a button. |
| `VITE_CHECKOUT_TEAM_ANNUAL_URL` | The same. |
| `VITE_ENTERPRISE_CONTACT_URL` | The public issues page on GitHub. The build stops if a checkout link is set. |
| `VITE_SUPPORT_URL` | The public issues page on GitHub. The build stops if a checkout link is set. |

## After a change to the product

Run `pnpm install` and `pnpm build` in the repository root first.

```sh
pnpm snapshot           # src/proof/company.json, the map on the first page
pnpm snapshot --check   # fails if that file is out of date
pnpm capture            # src/shots and public/og.png
pnpm capture failure    # only one of map, failure, access, evidence, drift
```

`capture` starts the real server with the sample company. The evidence pack and the drift alerts need a license, so it makes a key pair and a copy of the product in a temporary directory, and deletes both.

## Before the site goes live

Fill in `build/seller.ts`: the company, its address, a contact email, the governing law, the data protection authority, the hosting provider, and the date. While a `[TODO:` is left there, the pages in `legal/` say that they are templates and stay out of search engines.

The texts name Polar as the reseller and Resend as the email provider, and set a 14-day refund, a 12-month retention, and a limit on liability. Have a lawyer read them, and change them if you choose otherwise
