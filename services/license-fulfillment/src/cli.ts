import { existsSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { dataDirectory } from './config.ts';
import { Ledger, ORDER_STATUSES, ledgerFile, type Order } from './ledger.ts';

const USAGE = `Usage:
  node src/cli.ts list [--status ${ORDER_STATUSES.join('|')}]
  node src/cli.ts show <licenseId>            prints the key and the full email address
  node src/cli.ts retry <provider> <orderId>  retries now, or sends a delivered key again
  node src/cli.ts delete <provider> <orderId> deletes the order, its license, and the personal data in them`;

function stop(message: string): never {
  console.error(message);
  process.exit(1);
}

/** An unusable address, which can hold anything, is not shown at all. */
const maskEmail = (email: string) => /^(\S)\S*(@[^\s@]+)$/.exec(email)?.slice(1).join('***') ?? '(invalid)';

function summary(ledger: Ledger, order: Order) {
  const license = ledger.licenseFor(order);
  const email = license?.email ?? (order.paid?.customer.kind === 'inline' ? order.paid.customer.email : undefined);
  return {
    provider: order.provider,
    orderId: order.orderId,
    status: order.status,
    licenseId: license?.payload.licenseId,
    tier: license?.payload.tier,
    expiresAt: license?.payload.expiresAt,
    email: email && maskEmail(email),
    createdAt: order.createdAt,
    deliveredAt: order.deliveredAt,
    attempts: order.attempts,
    lastError: order.lastError,
  };
}

process.umask(0o077);
const { positionals, values } = parseArgs({ allowPositionals: true, options: { status: { type: 'string' } } });
const [command, ...args] = positionals;
const directory = dataDirectory(process.env);
if (!existsSync(ledgerFile(directory))) stop(`There is no ledger in ${directory}. Set DATA_DIR.`);
const ledger = new Ledger(directory);

switch (command) {
  case 'list':
    if (values.status && !(ORDER_STATUSES as readonly string[]).includes(values.status)) stop(USAGE);
    for (const order of ledger.orders(values.status)) console.log(JSON.stringify(summary(ledger, order)));
    break;
  case 'show': {
    const order = args[0] ? ledger.orderOfLicense(args[0]) : undefined;
    const license = order && ledger.licenseFor(order);
    if (!order || !license) stop('There is no license with this id.');
    const id = order.paid?.subscriptionId;
    const subscription = id && { id, status: ledger.subscriptionStatus(order.provider, id) ?? 'active' };
    const details = { ...summary(ledger, order), ...license.payload, email: license.email, subscription, token: license.token };
    console.log(JSON.stringify(details, null, 2));
    break;
  }
  case 'retry': {
    const [provider, orderId] = args;
    if (!provider || !orderId) stop(USAGE);
    const status = ledger.retry(provider, orderId, Date.now());
    if (!status) stop('There is no such order, or it was refunded.');
    console.log(`${provider} ${orderId} is ${status}. The service picks it up within seconds.`);
    break;
  }
  case 'delete': {
    const [provider, orderId] = args;
    if (!provider || !orderId) stop(USAGE);
    if (!ledger.delete(provider, orderId)) stop('There is no such order.');
    console.log(`${provider} ${orderId} is deleted. A key that was sent keeps working until it expires.`);
    break;
  }
  default:
    stop(USAGE);
}
ledger.close();
