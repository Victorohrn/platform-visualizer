# License fulfillment

Turns paid Polar and Paddle orders into signed offline license keys for Platform Visualizer and emails each key to the customer.

A webhook is verified, written to SQLite, and answered. A worker in the same process then looks up the customer, signs the license with the code of the product itself, stores it, and sends it. A crash at any point is picked up after a restart, and the customer gets the key that was stored.

## Run it locally

```sh
pnpm install                                  # in the repository root, for the shared license code
cd services/license-fulfillment
pnpm install
node ../../scripts/sign-license.ts keygen --out-private /tmp/dev-key.pem --out-public /tmp/dev-key.pub

FULFILLMENT_ALLOW_UNTRUSTED_KEY=true \
PV_LICENSE_PRIVATE_KEY_FILE=/tmp/dev-key.pem \
FULFILLMENT_PLAN_MAP_JSON='{"polar":{"<product id>":{"tier":"team","features":["compliance_export","drift_alerts"],"durationDays":31,"graceDays":14}}}' \
POLAR_WEBHOOK_SECRET="$(openssl rand -hex 32)" \
EMAIL_PROVIDER=file EMAIL_FROM=licenses@example.com \
SUPPORT_URL=mailto:support@example.com DOCS_URL=https://example.com/docs \
pnpm start
```

`EMAIL_PROVIDER=file` writes each email to `data/outbox` and sends nothing. Check a change with `pnpm typecheck` and `pnpm test`.

Build the image from the repository root. Docker needs BuildKit, because the older builder ignores `Dockerfile.dockerignore`.

```sh
docker build -f services/license-fulfillment/Dockerfile -t license-fulfillment .
```

It runs as UID 1000 with `--read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp` and a volume on `/data`.

## Settings

The service refuses to start when a setting is missing or wrong, and names the variable. An empty variable counts as unset. Secrets can also come from a file, through the same name with `_FILE` added.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PV_LICENSE_PRIVATE_KEY` (secret) | required | Ed25519 private key in PEM. Must match the public key in `src/server/license.ts`. |
| `FULFILLMENT_PLAN_MAP_JSON` | required | `{"polar":{"<product id>":plan},"paddle":{"<price id>":plan}}`. A plan has `tier`, `features`, `durationDays`, `graceDays`, and optionally `maxWorkspaces`. |
| `POLAR_WEBHOOK_SECRET` (secret) | | Turns on Polar. Set at least one provider. |
| `PADDLE_WEBHOOK_SECRET` (secret) | | Turns on Paddle. |
| `PADDLE_API_KEY` (secret) | | Required with Paddle, whose webhooks carry no email address. Needs read access to customers and businesses. |
| `PADDLE_API_URL` | `https://api.paddle.com` | Sandbox: `https://sandbox-api.paddle.com`. |
| `EMAIL_PROVIDER` | required | `resend`, `smtp`, or `file`. |
| `EMAIL_FROM` | required | `Name <address>` or an address. |
| `EMAIL_REPLY_TO` | | Address for replies. |
| `SUPPORT_URL`, `DOCS_URL` | required | Links in the email. `SUPPORT_URL` may be `mailto:`. |
| `RESEND_API_KEY` (secret) | | Required for `resend`. |
| `SMTP_URL` (secret) | | Required for `smtp`. `smtps://user:password@host`, or `smtp://` with STARTTLS. |
| `SMTP_ALLOW_INSECURE` | `false` | Allows SMTP without TLS to a host other than loopback. |
| `EMAIL_FILE_DIR` | `DATA_DIR/outbox` | Used by `file`. |
| `DATA_DIR` | `./data`, `/data` in the image | Holds the SQLite ledger. |
| `HOST`, `PORT` | `127.0.0.1`, `8080` | The image listens on `0.0.0.0`. |
| `TRUST_PROXY` | `false` | Set to `true` behind a reverse proxy. The client is then the last address in `X-Forwarded-For`. Without it, all clients share the rate limit of the proxy. |
| `RATE_LIMIT_PER_MINUTE` | `120` | Requests per client address that may fail the signature check and still get a 401. Later ones get a 429, and are not logged. A valid signature always passes. |
| `WEBHOOK_TOLERANCE_SECONDS` | `300` | Largest accepted age of a signature. |
| `FULFILLMENT_ALLOW_UNTRUSTED_KEY` | `false` | Accepts a private key that released images reject. For tests only. |

## Connect a provider

| | Polar | Paddle |
| --- | --- | --- |
| Endpoint | `/webhooks/polar` | `/webhooks/paddle` |
| Orders | `order.paid`, `order.refunded`, `dispute.created` | `transaction.completed`, `adjustment.created`, `adjustment.updated` |
| Subscriptions | `subscription.canceled`, `subscription.uncanceled`, `subscription.revoked` | `subscription.updated`, `subscription.canceled` |

Each paid order gets one license, so every renewal sends a new key. An order that changes the plan of a running subscription pays for the rest of the current period, so its license ends with that period. If the provider does not say when that is, the order fails and waits for you. Do not offer trials: a free one gets no license, and a paid one gets the full duration. If an order has several mapped products, the highest tier wins, then the longest duration.

`GET /healthz` is the only other route. No route returns a license key.

## Operate it

```sh
docker exec <container> node src/cli.ts list --status failed
docker exec <container> node src/cli.ts show <licenseId>            # prints the key and the full address
docker exec <container> node src/cli.ts retry <provider> <orderId>  # retries now, or sends a delivered key again
docker exec <container> node src/cli.ts delete <provider> <orderId> # for a request to erase personal data
```

- **Alert on `"type":"fulfillment_failed"` in the log.** An unmapped product, a missing address, and a provider or email error are retried for about 21 hours. After that the order is `failed` and waits for `retry`. Each attempt before that logs `fulfillment_retry` with the reason.
- After you fix a setting, a restart retries orders that have no license yet. Use `retry` for the others.
- An order without a usable email address, or a plan change without an end date, cannot be fixed here. Sign a key with `scripts/sign-license.ts` and send it by hand.
- Back up `/data`. It holds every key and customer address, so treat the copy as confidential. Stop the container before you copy the files, because recent writes are in `fulfillment.db-wal`.

## Limits

- Run one replica. The ledger is a local SQLite file.
- An offline key cannot be revoked. A full refund or a chargeback before delivery stops the email. After delivery it only logs `refund_after_delivery`, and the key works until it expires. Partial refunds and reversed chargebacks change nothing here.
- Resend drops a repeated send for 24 hours. SMTP cannot: if the process dies after the mail server accepts a message and before that is recorded, the customer gets the same key twice.
