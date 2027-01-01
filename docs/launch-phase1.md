# Phase 1 launch runbook

This takes the repository from "builds" to "sells licenses". One host runs everything in [`deploy/production-launch`](../deploy/production-launch):

| Address | Service | Source |
| --- | --- | --- |
| `https://<DOMAIN>` | Marketing site | [`site/`](../site) |
| `https://demo.<DOMAIN>` | Public read-only demo (`PV_DEMO_MODE=true`) | root `Dockerfile` |
| `https://api.<DOMAIN>/webhooks/{polar,paddle}` | License fulfillment | [`services/license-fulfillment/`](../services/license-fulfillment) |

Caddy terminates TLS, requests the certificates, and limits requests per visitor. The site and the demo have no outbound network access. Only the fulfillment service does, for email and the Paddle API.

Do the steps in order. Each ends in a check.

## Before you start

- A Linux host with a public IP, Docker with Buildx and Compose, Node.js 24, and ports 80 and 443 (TCP, and UDP for HTTP/3) open.
- An account with [Polar](https://polar.sh) or [Paddle](https://www.paddle.com). One is enough. Either is the merchant of record, so it handles tax, invoices, and card data.
- An email provider: [Resend](https://resend.com) or any SMTP server with TLS.

Prove the paid path on your own machine first. It needs no account and no network:

```sh
pnpm install
pnpm --dir services/license-fulfillment install
node deploy/production-launch/prove-local.ts
```

**Check:** every line says `PASS`.

To see the whole stack on `https://localhost:8443` with a throwaway key, run `pnpm install` and then `bash deploy/production-launch/start-local.sh`. Add `stop` to remove it.

## 1. Fill in the legal pages

Replace the seven `[TODO: ...]` values in [`site/build/seller.ts`](../site/build/seller.ts). Then have a lawyer read the three pages in `site/legal/`. They are drafts, not legal advice. They promise a 14-day refund, a reply to Team customers within two business days as a goal, and deletion 12 months after the last license expires. They name Polar and Resend. Change them if you use Paddle or another email provider.

**Check:** `grep -n ": '\[TODO" site/build/seller.ts` prints nothing. Commit the result before the next step, because the release tag must contain it.

## 2. Create the production signing key

The server accepts only license keys that match the public key built into it. Whoever holds the private key can issue licenses, so create it once, on a trusted machine, and never commit it.

1. Generate the keypair outside the repository:

   ```sh
   umask 077 && mkdir -p ~/pv-license-key
   node scripts/sign-license.ts keygen \
     --out-private ~/pv-license-key/license-private.pem \
     --out-public ~/pv-license-key/license-public.pem
   ```

2. Save the private key in 1Password, then confirm that you can read it back:

   ```sh
   op document create ~/pv-license-key/license-private.pem --title "Platform Visualizer license signing key"
   op document get "Platform Visualizer license signing key" | cmp - ~/pv-license-key/license-private.pem && echo saved
   ```

3. Replace the PEM block of `EMBEDDED_LICENSE_PUBLIC_KEY_PEM` in `src/server/license.ts` with the contents of `license-public.pem`. Keys signed with the previous private key stop working from this build on.

4. **Check** that a key signed with the new private key is accepted:

   ```sh
   node scripts/sign-license.ts sign --private-key ~/pv-license-key/license-private.pem \
     --org "Key check" --tier team --features compliance_export,drift_alerts --days 1 --grace-days 0 > ~/pv-license-key/key-check
   node scripts/sign-license.ts verify --file ~/pv-license-key/key-check   # "state": "active"
   rm ~/pv-license-key/key-check
   ```

5. Commit the public key, merge it to `main`, and tag the first release that sells licenses. `v0.1.0` already exists and has no commercial features. The release workflow refuses a tag that is not on `main`:

   ```sh
   git tag v0.2.0 && git push origin v0.2.0
   ```

**Check:** the Release workflow is green, and `docker pull ghcr.io/victorohrn/platform-visualizer:0.2.0` works without signing in.

Losing the private key means that you can no longer renew any customer until you ship a release with a new public key. If it leaks, do the same at once, because an offline key cannot be revoked.

## 3. Point DNS

| Type | Name | Value |
| --- | --- | --- |
| `A` (and `AAAA`) | `@` | host IP |
| `A` (and `AAAA`) | `demo` | host IP |
| `A` (and `AAAA`) | `api` | host IP |

Do not put a caching or challenge proxy in front of `api`. The providers cannot solve a challenge, and a changed request body fails the signature check. If a proxy such as Cloudflare fronts `demo`, all visitors share its address and its rate limit, so leave these records DNS-only.

**Check:** `dig +short <DOMAIN> demo.<DOMAIN> api.<DOMAIN>` prints the host IP three times.

## 4. Set up the merchant of record

### Polar

Polar reviews the account, and asks for a live website and a verified support email. You can do steps 5 and 6 first and add the checkout links afterwards. Its acceptable use policy forbids selling human services and technical support, so ask in the review whether "priority support" may stay in the Team plan, and never sell custom connectors or an SLA through Polar.

1. Create two products: Team monthly ($399) and Team annual ($3,990). Do not add a trial: a free one gets no key until the first payment, and a paid one gets a full-length key. An order that a discount code makes free does get a key.
2. Create a checkout link for each, with `https://<DOMAIN>/thanks/` as the success URL.
3. Add a webhook endpoint `https://api.<DOMAIN>/webhooks/polar` with the raw format and these events: `order.paid`, `order.refunded`, `dispute.created`, `subscription.canceled`, `subscription.uncanceled`, `subscription.revoked`.
4. Copy the webhook secret and both product ids.

Polar switches an endpoint off after 10 failed events in a row and emails the organization. Orders placed while it is off are not queued. After an outage, turn it back on, compare the orders of that time with `cli.ts list`, and redeliver each missing `order.paid` from the endpoint's delivery page. Sending one twice is harmless.

### Paddle

1. Ask Paddle to approve your domain and hosted checkout for the live account. This can take days.
2. Create one product with a monthly and an annual price, both without a trial, and a hosted checkout link for each. The site's content security policy does not allow the Paddle.js overlay.
3. Add a notification destination `https://api.<DOMAIN>/webhooks/paddle` with these events: `transaction.completed`, `adjustment.created`, `adjustment.updated`, `subscription.updated`, `subscription.canceled`.
4. Create an API key with `customer.read` and `business.read`. Paddle webhooks contain no email address, so the service looks it up.
5. Copy the destination's secret key, the API key, and both price ids (`pri_...`).

## 5. Set up email

- **Resend:** verify the sending domain, including SPF and DKIM, and create an API key that can only send.
- **SMTP:** use `smtps://user:password@host:465`, or `smtp://` on port 587 with STARTTLS.

**Check:** the provider lists the domain as verified. A license email in a spam folder is a support ticket.

## 6. Configure and start

On the host:

```sh
git clone https://github.com/Victorohrn/platform-visualizer.git && cd platform-visualizer
git checkout v0.2.0
cd deploy/production-launch
install -m 600 .env.example .env
```

1. Fill in `.env`. The comments explain each value.
2. Put the private key in `secrets/license-private.pem`. The container runs as UID 1000 and must be able to read it:

   ```sh
   (umask 077 && op document get "Platform Visualizer license signing key" > secrets/license-private.pem)
   sudo chown 1000:1000 secrets/license-private.pem && sudo chmod 400 secrets/license-private.pem
   ```

3. Start:

   ```sh
   docker compose up -d --build --wait
   ```

The fulfillment service refuses to start when the private key does not match the public key in this checkout, when no provider is configured, or when the plan map is invalid. `docker compose logs fulfillment` names the variable.

Checkout and contact links are built into the site. After you change one, run `docker compose up -d --build site`.

## 7. Smoke test

```sh
cd ../..
node deploy/production-launch/smoke-test.ts --domain <DOMAIN>
```

It fails while a `[TODO]` marker or a missing checkout link remains. With Polar, place one signed test order. With Paddle only, skip it: the service looks the buyer up at Paddle, so only the real purchase below can test it. The order issues a real license to the address you give:

```sh
read -rs POLAR_WEBHOOK_SECRET && export POLAR_WEBHOOK_SECRET
node deploy/production-launch/smoke-test.ts --domain <DOMAIN> \
  --polar-product <monthly product id> --email <you@yourcompany>
```

**Check:** exactly one email arrives although the order was sent twice. Start the released image with the key from it, then `GET /api/license` must return `"state": "active"`.

Last, buy the monthly plan yourself through the public pricing page and refund it. This is the only test of the provider's own checkout, product ids, and webhook settings.

## Operate

Run these in `deploy/production-launch`.

| Task | Command |
| --- | --- |
| Find an order or a license | `docker compose exec fulfillment node src/cli.ts list` |
| Read a key to a customer who lost the email | `docker compose exec fulfillment node src/cli.ts show <licenseId>` |
| Retry a failed order, or send the email again | `docker compose exec fulfillment node src/cli.ts retry <polar\|paddle> <orderId>` |
| Watch for orders that need you | `docker compose logs fulfillment \| grep fulfillment_failed` |

Set an alert on `fulfillment_failed`: it means that somebody paid and has no key.

- **Renewals:** each paid renewal emails a new key, which the customer installs in place of the old one. A monthly customer does this every month, with 14 days of grace, so steer customers to the annual plan.
- **Cancellations and refunds:** no further key is issued. A key that was already sent works until it expires, because the server never phones home.
- **Personal data:** the privacy page promises deletion on request, and 12 months after the last license expires. An order that never got a license counts from the day it arrived. Delete an order with `docker compose exec fulfillment node src/cli.ts delete <polar|paddle> <orderId>`. Once a month, list what is due, and delete old backups too:

  ```sh
  docker compose exec -T fulfillment node src/cli.ts list \
    | jq -r 'select(((.expiresAt // .createdAt)[:19] + "Z" | fromdate) < now - 365 * 86400) | "\(.provider) \(.orderId)"'
  ```

- **Backup:** the ledger holds customer email addresses and every issued key. Stop the service so that the copy is consistent. Both providers retry what they could not deliver. Keep the copy outside the repository, readable only by you.

  ```sh
  mkdir -p -m 700 ~/pv-backup
  docker compose stop fulfillment
  docker run --rm -v platform-visualizer-launch_fulfillment-data:/data:ro -v ~/pv-backup:/backup alpine \
    sh -c "umask 077 && tar czf /backup/fulfillment-$(date +%F).tgz -C /data ."
  docker compose start fulfillment
  ```

- **Update:** `git checkout <tag> && docker compose up -d --build --wait`. To roll back, check out the previous tag and run the same command.
- **Demo capacity:** the demo serves 100 live event streams at a time. Further visitors see the map with an "offline" notice until one frees up.
