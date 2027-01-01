import { createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { EMBEDDED_LICENSE_PUBLIC_KEY_PEM, licensePayloadSchema } from '../../../src/server/license.ts';
import { COMMERCIAL_FEATURES, LICENSE_TIERS, MAX_LICENSE_GRACE_DAYS } from '../../../src/shared/license.ts';
import { PROVIDERS, type Provider } from './events.ts';

const MIN_WEBHOOK_SECRET_LENGTH = 16;

const planSchema = z.strictObject({
  tier: z.enum(LICENSE_TIERS).exclude(['community']),
  features: z.array(z.enum(COMMERCIAL_FEATURES)).min(1),
  durationDays: z.number().int().min(1).max(36_500),
  graceDays: z.number().int().min(0).max(MAX_LICENSE_GRACE_DAYS),
  maxWorkspaces: licensePayloadSchema.shape.maxWorkspaces,
});
const planMapSchema = z.strictObject({
  polar: z.record(z.string().min(1), planSchema).optional(),
  paddle: z.record(z.string().min(1), planSchema).optional(),
});

export type Plan = z.infer<typeof planSchema>;
export type PlanMap = ReadonlyMap<string, Plan>;

export type Config = ReturnType<typeof loadConfig>;
export type PaddleConfig = NonNullable<Config['paddle']>;
export type EmailConfig = Config['email'];

export type Env = Record<string, string | undefined>;

const ADDRESS = '[^\\s@<>,;]+@[^\\s@<>,;]+';
const MAILBOX = new RegExp(`^(?:[^<>\\r\\n]+ <${ADDRESS}>|${ADDRESS})$`);

const isLoopback = (hostname: string) =>
  hostname === 'localhost' || hostname === '[::1]' || (isIPv4(hostname) && hostname.startsWith('127.'));

export const dataDirectory = (env: Env): string => resolve(env.DATA_DIR?.trim() || './data');

/** Messages name the variable and never its value, because they go to the log. */
export function loadConfig(env: Env) {
  const optional = (name: string) => env[name]?.trim() || undefined;

  const required = (name: string) => {
    const value = optional(name);
    if (!value) throw new Error(`${name} is required.`);
    return value;
  };

  const secret = (name: string) => {
    const direct = optional(name);
    const file = optional(`${name}_FILE`);
    if (!file) return direct;
    if (direct) throw new Error(`Set ${name} or ${name}_FILE, not both.`);
    let content: string;
    try {
      content = readFileSync(file, 'utf8').trim();
    } catch {
      throw new Error(`${name}_FILE cannot be read.`);
    }
    if (!content) throw new Error(`${name}_FILE points to an empty file.`);
    return content;
  };

  const requiredSecret = (name: string, why: string) => {
    const value = secret(name);
    if (!value) throw new Error(`${name} or ${name}_FILE is required${why}.`);
    return value;
  };

  const webhookSecret = (name: string) => {
    const value = secret(name);
    if (value && value.length < MIN_WEBHOOK_SECRET_LENGTH) {
      throw new Error(`${name} must have at least ${MIN_WEBHOOK_SECRET_LENGTH} characters.`);
    }
    return value;
  };

  const integer = (name: string, fallback: number, min: number, max: number) => {
    const value = optional(name);
    if (!value) return fallback;
    const parsed = /^\d{1,9}$/.test(value) ? Number(value) : Number.NaN;
    if (!(parsed >= min && parsed <= max)) throw new Error(`${name} must be a whole number from ${min} to ${max}.`);
    return parsed;
  };

  const flag = (name: string) => {
    const value = optional(name) ?? 'false';
    if (value !== 'true' && value !== 'false') throw new Error(`${name} must be true or false.`);
    return value === 'true';
  };

  const url = (name: string, value: string, protocols: string[]) => {
    const parsed = URL.canParse(value) ? new URL(value) : undefined;
    if (!parsed || !protocols.includes(parsed.protocol)) {
      throw new Error(`${name} must be a URL that starts with ${protocols.join(' or ')}`);
    }
    return parsed;
  };

  const mailbox = (name: string, value: string) => {
    if (!MAILBOX.test(value)) throw new Error(`${name} must be an address or "Name <address>".`);
    return value;
  };

  const signingKey = () => {
    const pem = requiredSecret('PV_LICENSE_PRIVATE_KEY', '').replaceAll('\\n', '\n');
    let key: KeyObject;
    try {
      key = createPrivateKey(pem);
    } catch {
      throw new Error('PV_LICENSE_PRIVATE_KEY is not an unencrypted PEM private key.');
    }
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('PV_LICENSE_PRIVATE_KEY must be an Ed25519 key.');
    const trusted = createPublicKey(key).equals(createPublicKey(EMBEDDED_LICENSE_PUBLIC_KEY_PEM));
    if (!trusted && !flag('FULFILLMENT_ALLOW_UNTRUSTED_KEY')) {
      throw new Error(
        'PV_LICENSE_PRIVATE_KEY does not match the public key embedded in Platform Visualizer. Released images would reject every license it signs.',
      );
    }
    return { key, trusted };
  };

  const planMap = (): Record<Provider, PlanMap> => {
    let json: unknown;
    try {
      json = JSON.parse(required('FULFILLMENT_PLAN_MAP_JSON'));
    } catch (error) {
      if (error instanceof SyntaxError) throw new Error('FULFILLMENT_PLAN_MAP_JSON is not valid JSON.');
      throw error;
    }
    const parsed = planMapSchema.safeParse(json);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      throw new Error(`FULFILLMENT_PLAN_MAP_JSON is invalid at "${issue?.path.join('.')}": ${issue?.message}`);
    }
    return {
      polar: new Map(Object.entries(parsed.data.polar ?? {})),
      paddle: new Map(Object.entries(parsed.data.paddle ?? {})),
    };
  };

  const paddleApiUrl = () => {
    const parsed = url('PADDLE_API_URL', optional('PADDLE_API_URL') ?? 'https://api.paddle.com', ['https:', 'http:']);
    if (parsed.protocol === 'http:' && !isLoopback(parsed.hostname)) {
      throw new Error('PADDLE_API_URL must use https.');
    }
    return parsed.origin;
  };

  const smtp = () => {
    const parsed = url('SMTP_URL', requiredSecret('SMTP_URL', ' when EMAIL_PROVIDER is smtp'), ['smtps:', 'smtp:']);
    if (!parsed.hostname) throw new Error('SMTP_URL has no host.');
    const secure = parsed.protocol === 'smtps:';
    let auth: { user: string; pass: string } | undefined;
    try {
      if (parsed.username) auth = { user: decodeURIComponent(parsed.username), pass: decodeURIComponent(parsed.password) };
    } catch {
      throw new Error('SMTP_URL has a user name or password that is not percent-encoded.');
    }
    return {
      provider: 'smtp' as const,
      host: parsed.hostname.replace(/^\[|\]$/g, ''),
      port: parsed.port ? Number(parsed.port) : secure ? 465 : 587,
      secure,
      requireTls: !secure && !isLoopback(parsed.hostname) && !flag('SMTP_ALLOW_INSECURE'),
      auth,
    };
  };

  const transport = () => {
    const provider = required('EMAIL_PROVIDER') as 'resend' | 'smtp' | 'file';
    switch (provider) {
      case 'resend':
        return {
          provider,
          apiKey: requiredSecret('RESEND_API_KEY', ' when EMAIL_PROVIDER is resend'),
          url: 'https://api.resend.com/emails',
        };
      case 'smtp':
        return smtp();
      case 'file':
        return { provider, directory: resolve(optional('EMAIL_FILE_DIR') ?? join(dataDirectory(env), 'outbox')) };
      default: {
        const _exhaustive: never = provider;
        throw new Error('EMAIL_PROVIDER must be resend, smtp, or file.');
      }
    }
  };

  const plans = planMap();
  const polarSecret = webhookSecret('POLAR_WEBHOOK_SECRET');
  const paddleSecret = webhookSecret('PADDLE_WEBHOOK_SECRET');
  if (!polarSecret && !paddleSecret) {
    throw new Error('Configure at least one provider with POLAR_WEBHOOK_SECRET or PADDLE_WEBHOOK_SECRET.');
  }
  const configured = { polar: polarSecret, paddle: paddleSecret };
  for (const provider of PROVIDERS) {
    if (configured[provider] && plans[provider].size === 0) {
      throw new Error(`FULFILLMENT_PLAN_MAP_JSON has no plan for ${provider}, which is configured.`);
    }
  }

  const signing = signingKey();
  const replyTo = optional('EMAIL_REPLY_TO');
  return {
    host: optional('HOST') ?? '127.0.0.1',
    port: integer('PORT', 8080, 0, 65_535),
    dataDirectory: dataDirectory(env),
    signingKey: signing.key,
    signingKeyTrusted: signing.trusted,
    polar: polarSecret ? { webhookSecret: polarSecret, plans: plans.polar } : undefined,
    paddle: paddleSecret
      ? {
          webhookSecret: paddleSecret,
          plans: plans.paddle,
          apiKey: requiredSecret('PADDLE_API_KEY', ' with PADDLE_WEBHOOK_SECRET'),
          apiUrl: paddleApiUrl(),
        }
      : undefined,
    email: {
      from: mailbox('EMAIL_FROM', required('EMAIL_FROM')),
      replyTo: replyTo && mailbox('EMAIL_REPLY_TO', replyTo),
      supportUrl: url('SUPPORT_URL', required('SUPPORT_URL'), ['https:', 'mailto:']).href,
      docsUrl: url('DOCS_URL', required('DOCS_URL'), ['https:']).href,
      transport: transport(),
    },
    toleranceSeconds: integer('WEBHOOK_TOLERANCE_SECONDS', 300, 1, 3600),
    trustProxy: flag('TRUST_PROXY'),
    rateLimitPerMinute: integer('RATE_LIMIT_PER_MINUTE', 120, 1, 1_000_000),
  };
}
