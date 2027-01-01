import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { HTTPException } from 'hono/http-exception';
import { streamSSE } from 'hono/streaming';
import { z } from 'zod';
import { advisorConfigInputSchema, analyzeRequestSchema } from '../shared/advisor.ts';
import {
  COMPLIANCE_FORMATS,
  COMPLIANCE_FRAMEWORKS,
  isComplianceFormat,
  isComplianceFramework,
  type DriftDelivery,
  type DriftServiceLike,
} from '../shared/ee.ts';
import {
  AUDIT_OUTCOMES,
  approveRemediationSchema,
  auditOutcomeSchema,
  monitoringConfigInputSchema,
  playbookInputSchema,
  triggerTroubleshootingSchema,
  type AuditOutcome,
  type Incident,
  type MonitoringRole,
} from '../shared/monitoring.ts';
import { actorHasRole, resolveActor, type ActorContext, type AuthConfig } from './auth.ts';
import { messageOf } from './connectors/contract.ts';
import { inventorySnapshot } from './connectors/inventory.ts';
import { assertAllowedEnvSecretRef } from './crypto.ts';
import { DEMO_READ_ONLY_ERROR } from './demo.ts';
import {
  LicenseFeatureError,
  LicenseManager,
  requireLicenseFeature,
} from './license.ts';
import { redactText, sha256Hex } from './monitoring/redact.ts';
import { ConflictError, ForbiddenError, InputError, NotFoundError, type Platform } from './platform.ts';
import { IncidentConflictError } from './store.ts';

export interface AppOptions {
  auth?: AuthConfig;
  webRoot?: string;
  license?: LicenseManager;
  driftService?: DriftServiceLike;
  demoMode?: boolean;
  authRateLimit?: {
    maxFailures?: number;
    windowMs?: number;
  };
}

const config = z.record(z.string(), z.union([z.string().max(1_000_000), z.boolean()]));
const settings = z.strictObject({
  name: z.string().trim().min(1, 'Give the connector a name').max(100),
  enabled: z.boolean().default(true),
  intervalMinutes: z.number().int().min(1).max(10_080).default(15),
  config,
});
const createBody = settings.extend({ type: z.string() });
const updateBody = z
  .strictObject({
    name: settings.shape.name,
    enabled: z.boolean(),
    intervalMinutes: z.number().int().min(1).max(10_080),
    config,
  })
  .partial();
const retentionPruneSchema = z
  .strictObject({
    auditDays: z.number().int().min(1).max(3650).optional(),
    advisorDays: z.number().int().min(1).max(3650).optional(),
    incidentDays: z.number().int().min(1).max(3650).optional(),
    changeDays: z.number().int().min(1).max(3650).optional(),
  })
  .default({});
const erasureSchema = z.strictObject({
  identifier: z.string().trim().min(4, 'Provide an identifier of at least 4 characters').max(256),
});

const LOOPBACK_HOST = /^(localhost|127(\.\d+){3}|\[::1\])(:\d+)?$/i;
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ');
const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const MAX_SSE_CLIENTS = 100;
const MAX_SSE_PER_ACTOR = 10;
const MAX_RATE_LIMIT_BUCKETS = 10_000;
const DEFAULT_AUTH_RATE_LIMIT_MAX = 10;
const DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS = 5 * 60_000;

const COMPARE_MAC_KEY = randomBytes(32);

const same = (a: string, b: string) => {
  const mac = (value: string) => createHmac('sha256', COMPARE_MAC_KEY).update(value).digest();
  return timingSafeEqual(mac(a), mac(b));
};

class AuthRateLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxFailures: number;
  private readonly windowMs: number;

  constructor(maxFailures: number, windowMs: number) {
    this.maxFailures = maxFailures;
    this.windowMs = windowMs;
  }

  check(key: string, now = Date.now()): { blocked: boolean; retryAfterSeconds: number } {
    if (this.maxFailures <= 0) return { blocked: false, retryAfterSeconds: 0 };
    const timestamps = this.prune(key, now);
    if (!timestamps || timestamps.length < this.maxFailures) {
      return { blocked: false, retryAfterSeconds: 0 };
    }
    const oldest = timestamps[0]!;
    const retryAfterMs = Math.max(1000, oldest + this.windowMs - now);
    return { blocked: true, retryAfterSeconds: Math.ceil(retryAfterMs / 1000) };
  }

  recordFailure(key: string, now = Date.now()): void {
    if (this.maxFailures <= 0) return;
    const timestamps = this.prune(key, now) ?? [];
    timestamps.push(now);
    if (this.buckets.size >= MAX_RATE_LIMIT_BUCKETS && !this.buckets.has(key)) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) this.buckets.delete(oldestKey);
    }
    this.buckets.set(key, timestamps);
  }

  recordSuccess(key: string): void {
    this.buckets.delete(key);
  }

  private prune(key: string, now: number): number[] | undefined {
    const existing = this.buckets.get(key);
    if (!existing) return undefined;
    const cutoff = now - this.windowMs;
    const kept = existing.filter((ts) => ts > cutoff);
    if (kept.length === 0) {
      this.buckets.delete(key);
      return undefined;
    }
    this.buckets.set(key, kept);
    return kept;
  }
}

function applySecurityHeaders(c: Context): void {
  if (!c.res.headers.has('content-security-policy')) {
    c.header('content-security-policy', CONTENT_SECURITY_POLICY);
  }
  c.header('x-content-type-options', 'nosniff');
  c.header('x-frame-options', 'DENY');
  c.header('referrer-policy', 'no-referrer');
  c.header('permissions-policy', PERMISSIONS_POLICY);
  c.header('cross-origin-opener-policy', 'same-origin');
  c.header('cross-origin-resource-policy', 'same-origin');
  const proto = c.req.header('x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase();
  if (proto === 'https' || c.req.url.startsWith('https://')) {
    c.header('strict-transport-security', 'max-age=31536000; includeSubDomains');
  }
  if (c.req.path.startsWith('/api/')) {
    c.header('cache-control', 'no-store');
    c.header('pragma', 'no-cache');
  }
}

function extractSocketIp(c: Context): string {
  const incoming = (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming;
  const remote = incoming?.socket?.remoteAddress;
  return remote ? remote.slice(0, 64) : 'unknown';
}

function trustedProxyHops(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.TRUSTED_PROXY_HOPS?.trim();
  const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
  return Number.isFinite(parsed) && parsed >= 1 && parsed <= 10 ? parsed : 1;
}

function extractClientIp(c: Context, trustForwarded: boolean): string {
  if (trustForwarded) {
    const hopsCount = trustedProxyHops();
    const rawForwarded = c.req.header('x-forwarded-for');
    if (hopsCount > 1 && rawForwarded) {
      const hops = rawForwarded
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
      if (hops.length > 0) {
        const index = Math.max(0, hops.length - hopsCount);
        return hops[index]!.slice(0, 64);
      }
    }
    const realIp = c.req.header('x-real-ip')?.trim();
    if (realIp) return realIp.slice(0, 64);
    if (rawForwarded) {
      const hops = rawForwarded
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
      if (hops.length > 0) {
        const index = Math.max(0, hops.length - hopsCount);
        return hops[index]!.slice(0, 64);
      }
    }
  }
  return extractSocketIp(c);
}

function extractUserAgent(c: Context): string | undefined {
  const ua = c.req.header('user-agent')?.replace(/[\x00-\x1f\x7f]/g, '').trim();
  return ua ? ua.slice(0, 200) : undefined;
}

/**
 * Browsers attach saved credentials to cross-site requests. Sec-Fetch-Site settles it over HTTPS
 * and localhost; Origin is checked otherwise. When both are absent and browser-like credentials are
 * present, require either a custom X-Requested-With header or JSON Content-Type to prevent simple
 * cross-site HTML form POSTs on plain-HTTP intranets.
 */
function fromAnotherSite(c: Context, trustForwardedHost: boolean): boolean {
  const site = c.req.header('sec-fetch-site');
  if (site) return site !== 'same-origin';
  const origin = c.req.header('origin');
  if (origin !== undefined) {
    const forwardedHost = trustForwardedHost
      ? c.req.header('x-forwarded-host')?.split(',')[0]?.trim().toLowerCase()
      : undefined;
    const expectedHost = forwardedHost || c.req.header('host')?.toLowerCase();
    return !(URL.canParse(origin) && new URL(origin).host === expectedHost);
  }
  const hasCookie = Boolean(c.req.header('cookie'));
  const contentType = c.req.header('content-type')?.toLowerCase() ?? '';
  const isJson = contentType.includes('application/json');
  const hasCustomHeader = Boolean(c.req.header('x-requested-with'));
  if (hasCookie && !isJson && !hasCustomHeader) {
    return true;
  }
  return false;
}

async function readBody<T>(c: Context, schema: z.ZodType<T>): Promise<T> {
  const parsed = schema.safeParse(
    await c.req.json().catch(() => {
      throw new InputError('The request is not valid JSON');
    }),
  );
  if (!parsed.success) throw new InputError(parsed.error.issues[0]!.message);
  return parsed.data;
}

function sanitizeIncidentForViewer(incident: Incident): Incident {
  return {
    ...incident,
    timeline: incident.timeline.map((entry) =>
      entry.action === 'k8s_collect_logs'
        ? { ...entry, detail: '[Restricted: requires auditor, operator, approver, or admin role]' }
        : entry,
    ),
  };
}

/** A delivery summary can name the identity that gained access. Viewers cannot read /api/access either. */
function sanitizeDeliveryForViewer(delivery: DriftDelivery): DriftDelivery {
  return delivery.rules.includes('new_excessive_access')
    ? {
        ...delivery,
        summary: 'Excessive IAM access drift alert (principal details require auditor, operator, or admin role)',
      }
    : delivery;
}

function rethrowDriftError(error: unknown): never {
  if (
    error instanceof InputError ||
    error instanceof NotFoundError ||
    error instanceof ForbiddenError ||
    error instanceof ConflictError ||
    error instanceof LicenseFeatureError
  ) {
    throw error;
  }
  if (error instanceof z.ZodError) {
    throw new InputError(redactText(error.issues[0]?.message ?? 'Invalid drift alert payload.'));
  }
  const errObj =
    typeof error === 'object' && error !== null
      ? (error as { name?: unknown; code?: unknown; statusCode?: unknown; message?: unknown; issues?: unknown })
      : undefined;
  const name = typeof errObj?.name === 'string' ? errObj.name : '';
  const code = typeof errObj?.code === 'string' ? errObj.code : '';
  const statusCode = typeof errObj?.statusCode === 'number' ? errObj.statusCode : undefined;
  const rawMessage =
    name === 'ZodError' && Array.isArray(errObj?.issues) && typeof errObj.issues[0]?.message === 'string'
      ? errObj.issues[0].message
      : messageOf(error);
  const safeMessage = redactText(rawMessage);

  if (statusCode === 400) throw new InputError(safeMessage);
  if (statusCode === 403) throw new ForbiddenError(safeMessage);
  if (statusCode === 404) throw new NotFoundError(safeMessage);
  if (statusCode === 409) throw new ConflictError(safeMessage);

  if (name === 'DriftNotFoundError' || name === 'NotFoundError' || code === 'NOT_FOUND') {
    throw new NotFoundError(safeMessage);
  }
  if (name === 'DriftForbiddenError' || name === 'ForbiddenError' || code === 'FORBIDDEN' || code === 'DEMO_MODE_DISABLED') {
    throw new ForbiddenError(safeMessage);
  }
  if (name === 'DriftConflictError' || code === 'CONFLICT') {
    throw new ConflictError(safeMessage);
  }
  if (
    name === 'DriftInputError' ||
    name === 'InputError' ||
    name === 'ZodError' ||
    code === 'INPUT_ERROR' ||
    code === 'VALIDATION_ERROR' ||
    code === 'EGRESS_BLOCKED'
  ) {
    throw new InputError(safeMessage);
  }
  throw error;
}

export function createApp(
  platform: Platform,
  { auth = { mode: 'loopback' }, webRoot, license, driftService, demoMode, authRateLimit }: AppOptions,
) {
  const isDemo = demoMode ?? platform.demoMode ?? auth.mode === 'demo';
  const effectiveAuth: AuthConfig = isDemo ? { mode: 'demo' } : auth;
  const licenseManager = license ?? new LicenseManager({ demoMode: isDemo });
  const eeStorage = platform.eeStorage();
  const loadedEe = licenseManager.eeModule();
  const activeDriftService: DriftServiceLike | undefined =
    driftService ??
    (loadedEe?.createDriftAlertService
      ? (loadedEe.createDriftAlertService({
          db: eeStorage.db,
          encryptionKeys: eeStorage.encryptionKeys,
          demoMode: isDemo,
          assertEnvRef: (
            name: string,
            contextOrHost?:
              | string
              | { scope?: 'connector' | 'ai' | 'drift_alert'; connectorType?: string; targetHost?: string },
            env?: NodeJS.ProcessEnv,
          ) => {
            const context =
              typeof contextOrHost === 'string'
                ? { scope: 'drift_alert' as const, targetHost: contextOrHost }
                : {
                    scope: contextOrHost?.scope ?? ('drift_alert' as const),
                    ...(contextOrHost?.connectorType ? { connectorType: contextOrHost.connectorType } : {}),
                    ...(contextOrHost?.targetHost ? { targetHost: contextOrHost.targetHost } : {}),
                  };
            assertAllowedEnvSecretRef(name, context, env ?? process.env);
          },
          getOrganization: () => licenseManager.status().org ?? 'Platform Visualizer',
          isFeatureEnabled: () => !isDemo && licenseManager.hasFeature('drift_alerts'),
        }) as DriftServiceLike)
      : undefined);

  if (activeDriftService) {
    eeStorage.registerSecretHooks(activeDriftService);
    // Called directly, because the service saves the drift before it waits for an earlier delivery.
    platform.onTopologySynced(async (topology, access) => {
      if (isDemo || !licenseManager.hasFeature('drift_alerts')) return;
      await activeDriftService.onTopologyUpdated(topology, access);
    });
  }

  const app = new Hono<{
    Variables: { actor: ActorContext; requestId: string; clientIp: string; socketIp: string; userAgent?: string };
  }>();

  const envMaxFailures = Number.parseInt(process.env.AUTH_RATE_LIMIT_MAX_FAILURES ?? '', 10);
  const envWindowMs = Number.parseInt(process.env.AUTH_RATE_LIMIT_WINDOW_MS ?? '', 10);
  const maxFailures =
    authRateLimit?.maxFailures ?? (Number.isFinite(envMaxFailures) ? envMaxFailures : DEFAULT_AUTH_RATE_LIMIT_MAX);
  const windowMs =
    authRateLimit?.windowMs ?? (Number.isFinite(envWindowMs) ? envWindowMs : DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS);
  const passwordLimiter = new AuthRateLimiter(maxFailures, windowMs);
  const proxyLimiter = new AuthRateLimiter(maxFailures, windowMs);
  const pushLimiter = new AuthRateLimiter(maxFailures, windowMs);
  const verifiedPushTokenDigestByConnector = new Map<string, string>();

  let activeSseClients = 0;
  const sseClientsByActor = new Map<string, number>();

  const hasValidProxySecret = (c: Context): boolean => {
    if (effectiveAuth.mode !== 'proxy') return false;
    if (effectiveAuth.sharedSecret === undefined) return true;
    const secretHeader = effectiveAuth.sharedSecretHeader ?? 'x-auth-proxy-secret';
    const provided = c.req.header(secretHeader) ?? '';
    return Boolean(effectiveAuth.sharedSecret) && same(provided, effectiveAuth.sharedSecret);
  };

  app.use('*', async (c, next) => {
    const requestId = c.req.header('x-request-id')?.replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 64) || randomUUID();
    const socketIp = extractSocketIp(c);
    const trustForwarded =
      (effectiveAuth.mode === 'proxy' && hasValidProxySecret(c)) ||
      // A demo has no proxy secret to check, so the operator opts in by setting TRUSTED_PROXY_HOPS.
      (effectiveAuth.mode === 'demo' && Number(process.env.TRUSTED_PROXY_HOPS) >= 1);
    const clientIp = extractClientIp(c, trustForwarded);
    const userAgent = extractUserAgent(c);
    c.set('requestId', requestId);
    c.set('socketIp', socketIp);
    c.set('clientIp', clientIp);
    if (userAgent) c.set('userAgent', userAgent);
    c.header('x-request-id', requestId);
    await next();
    applySecurityHeaders(c);
  });

  app.onError((error, c) => {
    applySecurityHeaders(c);
    if (error instanceof HTTPException) {
      const status = error.status;
      const message =
        status === 413
          ? 'Request payload exceeds the size limit.'
          : error.message || 'Request failed.';
      return c.json({ error: message }, status);
    }
    if (error instanceof InputError) return c.json({ error: error.message }, 400);
    if (error instanceof LicenseFeatureError) {
      return c.json(
        {
          error: error.message,
          code: 'license_required',
          feature: error.feature,
          licenseState: error.licenseState,
          tier: error.tier,
          edition: error.edition,
          eeModuleLoaded: error.eeModuleLoaded,
        },
        403,
      );
    }
    if (error instanceof ForbiddenError) return c.json({ error: error.message }, 403);
    if (error instanceof NotFoundError) return c.json({ error: error.message }, 404);
    if (error instanceof ConflictError || error instanceof IncidentConflictError) {
      return c.json({ error: error.message }, 409);
    }
    console.error(
      JSON.stringify({
        type: 'server_error',
        requestId: c.get('requestId'),
        method: c.req.method,
        path: c.req.path,
        message: redactText(messageOf(error)),
      }),
    );
    return c.json({ error: 'Something went wrong on the server. Its log has the details.' }, 500);
  });

  const unauthenticatedActor = (
    c: Context<{
      Variables: { actor: ActorContext; requestId: string; clientIp: string; socketIp: string; userAgent?: string };
    }>,
    authMode: ActorContext['authMode'],
    actorName = 'unauthenticated',
  ): ActorContext => ({
    actor: actorName,
    role: 'none',
    roles: [],
    authMode,
    verifiedIdentity: false,
    clientIp: c.get('clientIp'),
    requestId: c.get('requestId'),
    userAgent: c.get('userAgent'),
  });

  const requireRole = (
    c: Context<{
      Variables: { actor: ActorContext; requestId: string; clientIp: string; socketIp: string; userAgent?: string };
    }>,
    requiredRole: MonitoringRole,
    action: string,
    targetType: string,
    targetId: string,
  ): ActorContext => {
    const actor = c.get('actor');
    if (!actorHasRole(actor, requiredRole)) {
      platform.recordMonitoringAccessDenied(
        actor,
        action,
        targetType,
        targetId,
        `Role "${actor.role}" is not permitted to perform "${action}" (requires "${requiredRole}").`,
      );
      throw new ForbiddenError(`Insufficient role "${actor.role}" for ${action}; requires "${requiredRole}".`);
    }
    return actor;
  };

  const requireAnyRole = (
    c: Context<{
      Variables: { actor: ActorContext; requestId: string; clientIp: string; socketIp: string; userAgent?: string };
    }>,
    allowedRoles: readonly MonitoringRole[],
    action: string,
    targetType: string,
    targetId: string,
  ): ActorContext => {
    const actor = c.get('actor');
    if (!allowedRoles.some((role) => actorHasRole(actor, role))) {
      platform.recordMonitoringAccessDenied(
        actor,
        action,
        targetType,
        targetId,
        `Role "${actor.role}" is not permitted to perform "${action}" (requires one of: ${allowedRoles.join(', ')}).`,
      );
      throw new ForbiddenError(
        `Insufficient role "${actor.role}" for ${action}; requires one of: ${allowedRoles.join(', ')}.`,
      );
    }
    return actor;
  };

  app.get('/healthz', (c) => c.json({ ok: true, ...(isDemo ? { demoMode: true } : {}) }));

  if (isDemo) {
    app.use('/api/ee/drift-alerts/*', async (c) =>
      c.json(
        {
          error: DEMO_READ_ONLY_ERROR,
          code: 'demo_mode_disabled',
          demoMode: true,
        },
        403,
      ),
    );
    app.use('/api/*', async (c, next) => {
      if (c.req.method !== 'GET' && c.req.method !== 'HEAD') {
        return c.json(
          {
            error: DEMO_READ_ONLY_ERROR,
            code: 'demo_read_only',
            demoMode: true,
          },
          403,
        );
      }
      await next();
    });
  }

  app.put('/api/push/:id', bodyLimit({ maxSize: 20 * 1024 * 1024 }), async (c) => {
    const id = c.req.param('id');
    const rateIp = effectiveAuth.mode === 'proxy' && hasValidProxySecret(c) ? c.get('clientIp') : c.get('socketIp');
    const bucketKey = `push:${rateIp}:${id}`;
    const given = /^Bearer (.+)$/.exec(c.req.header('authorization') ?? '')?.[1] ?? '';
    const givenDigest = given ? sha256Hex(given) : '';
    const cachedDigest = verifiedPushTokenDigestByConnector.get(id);
    const matchesKnownValidToken = Boolean(givenDigest && cachedDigest && same(givenDigest, cachedDigest));
    const rateCheck = pushLimiter.check(bucketKey);
    if (rateCheck.blocked && !matchesKnownValidToken) {
      platform.recordMonitoringAccessDenied(
        unauthenticatedActor(c, 'token', 'unauthenticated-push'),
        'auth.push.rate_limited',
        'connector',
        id,
        `Rate limited push authentication attempts for connector ${id}`,
      );
      c.header('retry-after', String(rateCheck.retryAfterSeconds));
      return c.json({ error: 'Too many authentication attempts. Try again later.' }, 429);
    }
    if (!platform.verifyPushToken(id, given)) {
      if (matchesKnownValidToken) verifiedPushTokenDigestByConnector.delete(id);
      pushLimiter.recordFailure(bucketKey);
      platform.recordMonitoringAccessDenied(
        unauthenticatedActor(c, 'token', 'unauthenticated-push'),
        'auth.push.failed',
        'connector',
        id,
        `Rejected push ingestion for connector ${id}: unknown connector or invalid bearer token`,
      );
      return c.json({ error: 'Unknown connector or wrong token' }, 401);
    }
    if (givenDigest) verifiedPushTokenDigestByConnector.set(id, givenDigest);
    pushLimiter.recordSuccess(bucketKey);
    const body = await readBody(c, z.unknown());
    let snapshot;
    try {
      snapshot = inventorySnapshot(body);
    } catch (error) {
      throw new InputError(messageOf(error));
    }
    platform.receive(id, snapshot);
    platform.auditExternalAction(
      {
        actor: `push:${id}`,
        role: 'operator',
        authMode: 'token',
        verifiedIdentity: true,
        clientIp: c.get('clientIp'),
        requestId: c.get('requestId'),
        userAgent: c.get('userAgent'),
      },
      'connector.push.ingest',
      'connector',
      id,
      'succeeded',
      `Ingested push snapshot for connector ${id} (${snapshot.entities.length} entities, ${snapshot.links.length} links)`,
      { entities: snapshot.entities.length, links: snapshot.links.length },
    );
    return c.json({ entities: snapshot.entities.length, links: snapshot.links.length });
  });

  const connectorBodyLimit = bodyLimit({ maxSize: 2 * 1024 * 1024 });
  const defaultApiBodyLimit = bodyLimit({ maxSize: 256 * 1024 });
  app.use('/api/*', async (c, next) => {
    if (c.req.path === '/api/connectors' || c.req.path.startsWith('/api/connectors/')) {
      return connectorBodyLimit(c, next);
    }
    return defaultApiBodyLimit(c, next);
  });

  app.use(async (c, next) => {
    const clientIp = c.get('clientIp');
    const socketIp = c.get('socketIp');
    switch (effectiveAuth.mode) {
      case 'password': {
        const bucketKey = `password:${socketIp}`;
        const rateCheck = passwordLimiter.check(bucketKey);
        if (rateCheck.blocked) {
          platform.recordMonitoringAccessDenied(
            unauthenticatedActor(c, 'password'),
            'auth.password.rate_limited',
            'http',
            c.req.path,
            'Rate limited repeated Basic authentication failures',
          );
          c.header('retry-after', String(rateCheck.retryAfterSeconds));
          return c.text('Too many authentication attempts. Try again later.', 429);
        }
        const encoded = /^Basic (.+)$/.exec(c.req.header('authorization') ?? '')?.[1] ?? '';
        const decoded = encoded ? Buffer.from(encoded, 'base64').toString('utf8') : '';
        const colon = decoded.indexOf(':');
        if (colon === -1 || !same(decoded.slice(colon + 1), effectiveAuth.password)) {
          passwordLimiter.recordFailure(bucketKey);
          platform.recordMonitoringAccessDenied(
            unauthenticatedActor(c, 'password'),
            'auth.password.failed',
            'http',
            c.req.path,
            'Rejected Basic authentication attempt',
          );
          return c.text('Authentication required.', 401, {
            'www-authenticate': 'Basic realm="Platform Visualizer", charset="UTF-8"',
          });
        }
        passwordLimiter.recordSuccess(bucketKey);
        break;
      }
      case 'loopback': {
        if (!LOOPBACK_HOST.test(c.req.header('host') ?? '')) {
          platform.recordMonitoringAccessDenied(
            unauthenticatedActor(c, 'loopback'),
            'auth.loopback.host_rejected',
            'http',
            c.req.path,
            'Rejected non-loopback Host header in loopback auth mode',
          );
          return c.text('Set PLATFORM_PASSWORD or AUTH_MODE=proxy to use Platform Visualizer from another address.', 403);
        }
        break;
      }
      case 'demo': {
        break;
      }
      case 'proxy': {
        const secretBucketKey = `proxy-secret:${socketIp}`;
        const secretRateCheck = proxyLimiter.check(secretBucketKey);
        if (secretRateCheck.blocked) {
          platform.recordMonitoringAccessDenied(
            unauthenticatedActor(c, 'proxy'),
            'auth.proxy.rate_limited',
            'http',
            c.req.path,
            'Rate limited repeated proxy authentication failures',
          );
          c.header('retry-after', String(secretRateCheck.retryAfterSeconds));
          return c.text('Too many authentication attempts. Try again later.', 429);
        }
        if (effectiveAuth.sharedSecret !== undefined) {
          if (!hasValidProxySecret(c)) {
            proxyLimiter.recordFailure(secretBucketKey);
            platform.recordMonitoringAccessDenied(
              unauthenticatedActor(c, 'proxy'),
              'auth.proxy.secret_failed',
              'http',
              c.req.path,
              'Rejected request with invalid or missing auth proxy shared secret',
            );
            return c.text('Authentication required.', 401);
          }
        }
        proxyLimiter.recordSuccess(secretBucketKey);
        const identityBucketKey = `proxy-identity:${clientIp}`;
        const identityRateCheck = proxyLimiter.check(identityBucketKey);
        if (identityRateCheck.blocked) {
          platform.recordMonitoringAccessDenied(
            unauthenticatedActor(c, 'proxy'),
            'auth.proxy.rate_limited',
            'http',
            c.req.path,
            'Rate limited repeated proxy identity header failures',
          );
          c.header('retry-after', String(identityRateCheck.retryAfterSeconds));
          return c.text('Too many authentication attempts. Try again later.', 429);
        }
        if (!c.req.header(effectiveAuth.userHeader)?.trim()) {
          proxyLimiter.recordFailure(identityBucketKey);
          platform.recordMonitoringAccessDenied(
            unauthenticatedActor(c, 'proxy'),
            'auth.proxy.identity_missing',
            'http',
            c.req.path,
            'Rejected request missing authenticated user header from proxy',
          );
          return c.text('Authentication required.', 401);
        }
        proxyLimiter.recordSuccess(identityBucketKey);
        break;
      }
      default: {
        const _exhaustive: never = effectiveAuth;
        throw new Error(`Unhandled auth mode: ${JSON.stringify(_exhaustive)}`);
      }
    }

    const baseActor = resolveActor(effectiveAuth, { get: (name) => c.req.header(name) });
    const actor: ActorContext = {
      ...baseActor,
      clientIp,
      requestId: c.get('requestId'),
      userAgent: c.get('userAgent'),
    };
    c.set('actor', actor);

    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && fromAnotherSite(c, effectiveAuth.mode === 'proxy')) {
      platform.recordMonitoringAccessDenied(
        actor,
        'http.csrf.rejected',
        'http',
        c.req.path,
        `Rejected cross-site or unverified ${c.req.method} request`,
      );
      return c.json({ error: 'Requests from other sites are not allowed' }, 403);
    }

    await next();
  });

  app.get('/api/topology', (c) => {
    requireRole(c, 'viewer', 'topology.read', 'topology', 'default');
    return c.json(platform.topology());
  });
  app.get('/api/license', (c) => {
    requireRole(c, 'viewer', 'license.read', 'license', 'current');
    const status = licenseManager.status();
    return c.json(isDemo ? { ...status, demoMode: true } : status);
  });
  const requireDriftService = (): DriftServiceLike => {
    requireLicenseFeature(licenseManager, 'drift_alerts');
    if (!activeDriftService) {
      throw new ForbiddenError('Commercial drift_alerts module is not available in this build.');
    }
    return activeDriftService;
  };

  app.get('/api/ee/compliance-export', (c) => {
    const rawFormat = (c.req.query('format') ?? 'json').trim().toLowerCase() || 'json';
    const rawFramework = (c.req.query('framework') ?? 'all').trim().toLowerCase() || 'all';
    const auditTarget = isComplianceFramework(rawFramework) ? rawFramework : 'invalid';
    const actor = requireRole(c, 'auditor', 'ee.compliance.export', 'compliance_export', auditTarget);
    if (!isComplianceFormat(rawFormat)) {
      throw new InputError(`format must be one of: ${COMPLIANCE_FORMATS.join(', ')}`);
    }
    if (!isComplianceFramework(rawFramework)) {
      throw new InputError(`framework must be one of: ${COMPLIANCE_FRAMEWORKS.join(', ')}`);
    }
    const licenseStatus = requireLicenseFeature(licenseManager, 'compliance_export');
    const ee = licenseManager.eeModule();
    if (!ee?.buildComplianceExport) {
      throw new ForbiddenError('Commercial compliance_export module is not available in this build.');
    }
    if (rawFormat === 'html' && !ee.renderComplianceReportHtml) {
      throw new ForbiddenError('Commercial HTML compliance report renderer is not available in this build.');
    }
    const generatedAt = new Date().toISOString();
    const basePosture = platform.securityPosture();
    const bundle = ee.buildComplianceExport({
      generatedAt,
      framework: rawFramework,
      license: licenseStatus,
      topology: platform.topology(),
      access: platform.access(),
      auditIntegrity: platform.auditIntegrityStatus(),
      posture: isDemo ? { ...basePosture, demoMode: true, authMode: 'demo' } : basePosture,
    });
    let body: string;
    let headers: Record<string, string>;
    switch (rawFormat) {
      case 'html': {
        const rendered = ee.renderComplianceReportHtml!(bundle);
        body = rendered.html;
        headers = { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': rendered.csp };
        break;
      }
      case 'json':
        body = JSON.stringify(bundle);
        headers = { 'content-type': 'application/json' };
        break;
      default: {
        const _exhaustive: never = rawFormat;
        throw new InputError(`Unsupported compliance export format: ${String(_exhaustive)}`);
      }
    }
    if (actor.authMode !== 'demo') {
      platform.auditExternalAction(
        actor,
        'ee.compliance.export',
        'compliance_export',
        rawFramework,
        'allowed',
        `Generated commercial compliance export (${rawFramework}, ${rawFormat})`,
        {
          format: rawFormat,
          framework: rawFramework,
          licenseId: licenseStatus.licenseId,
          tier: licenseStatus.tier,
        },
      );
    }
    const dateSlug = generatedAt.slice(0, 10);
    const filename = `platform-visualizer-compliance-${rawFramework}-${dateSlug}.${rawFormat}`;
    return c.body(body, 200, { ...headers, 'content-disposition': `attachment; filename="${filename}"` });
  });

  app.get('/api/ee/drift-alerts/channels', (c) => {
    if (isDemo) {
      return c.json({ error: DEMO_READ_ONLY_ERROR, code: 'demo_mode_disabled', demoMode: true }, 403);
    }
    requireRole(c, 'viewer', 'ee.drift_alerts.read', 'drift_channel', 'list');
    const service = requireDriftService();
    try {
      return c.json({ channels: service.listChannels() });
    } catch (error) {
      rethrowDriftError(error);
    }
  });

  app.post('/api/ee/drift-alerts/channels', async (c) => {
    if (isDemo) {
      return c.json({ error: DEMO_READ_ONLY_ERROR, code: 'demo_mode_disabled', demoMode: true }, 403);
    }
    const actor = requireRole(c, 'admin', 'ee.drift_alerts.channel.create', 'drift_channel', 'new');
    const service = requireDriftService();
    const body = await readBody(c, z.unknown());
    let created;
    try {
      created = service.createChannel(body);
    } catch (error) {
      rethrowDriftError(error);
    }
    platform.auditExternalAction(
      actor,
      'ee.drift_alerts.channel.create',
      'drift_channel',
      created.id,
      'succeeded',
      `Created ${created.type} drift alert channel "${created.name}" (${created.id})`,
      {
        type: created.type,
        enabled: created.enabled,
        rules: created.rules,
        cooldownMinutes: created.cooldownMinutes,
        hmacSigned: created.signingSecretConfigured,
      },
    );
    return c.json(created, 201);
  });

  app.patch('/api/ee/drift-alerts/channels/:id', async (c) => {
    if (isDemo) {
      return c.json({ error: DEMO_READ_ONLY_ERROR, code: 'demo_mode_disabled', demoMode: true }, 403);
    }
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'ee.drift_alerts.channel.update', 'drift_channel', id);
    const service = requireDriftService();
    const body = await readBody(c, z.unknown());
    let updated;
    try {
      updated = service.updateChannel(id, body);
    } catch (error) {
      rethrowDriftError(error);
    }
    if (!updated) {
      throw new NotFoundError('That drift alert channel does not exist.');
    }
    platform.auditExternalAction(
      actor,
      'ee.drift_alerts.channel.update',
      'drift_channel',
      id,
      'succeeded',
      `Updated ${updated.type} drift alert channel "${updated.name}" (${id})`,
      {
        type: updated.type,
        enabled: updated.enabled,
        rules: updated.rules,
        cooldownMinutes: updated.cooldownMinutes,
        hmacSigned: updated.signingSecretConfigured,
      },
    );
    return c.json(updated);
  });

  app.delete('/api/ee/drift-alerts/channels/:id', (c) => {
    if (isDemo) {
      return c.json({ error: DEMO_READ_ONLY_ERROR, code: 'demo_mode_disabled', demoMode: true }, 403);
    }
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'ee.drift_alerts.channel.delete', 'drift_channel', id);
    const service = requireDriftService();
    let deleted: boolean | void;
    try {
      deleted = service.deleteChannel(id);
    } catch (error) {
      rethrowDriftError(error);
    }
    if (deleted === false) {
      throw new NotFoundError('That drift alert channel does not exist.');
    }
    platform.auditExternalAction(
      actor,
      'ee.drift_alerts.channel.delete',
      'drift_channel',
      id,
      'succeeded',
      `Deleted drift alert channel ${id}`,
    );
    return c.json({ deleted: true, id });
  });

  app.post('/api/ee/drift-alerts/channels/:id/test', async (c) => {
    if (isDemo) {
      return c.json({ error: DEMO_READ_ONLY_ERROR, code: 'demo_mode_disabled', demoMode: true }, 403);
    }
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'ee.drift_alerts.channel.test', 'drift_channel', id);
    const service = requireDriftService();
    let delivery;
    try {
      delivery = await service.testChannel(id);
    } catch (error) {
      rethrowDriftError(error);
    }
    platform.auditExternalAction(
      actor,
      'ee.drift_alerts.channel.test',
      'drift_channel',
      id,
      delivery.status === 'succeeded' ? 'succeeded' : 'failed',
      `Tested ${delivery.channelType} drift alert channel "${delivery.channelName}" (${delivery.status})`,
      {
        deliveryId: delivery.id,
        channelType: delivery.channelType,
        status: delivery.status,
        ...(delivery.httpStatus !== undefined ? { httpStatus: delivery.httpStatus } : {}),
      },
    );
    return c.json({ delivery });
  });

  app.get('/api/ee/drift-alerts/deliveries', (c) => {
    if (isDemo) {
      return c.json({ error: DEMO_READ_ONLY_ERROR, code: 'demo_mode_disabled', demoMode: true }, 403);
    }
    const actor = requireRole(c, 'viewer', 'ee.drift_alerts.deliveries.read', 'drift_delivery', 'list');
    const canReadPrincipals = actorHasRole(actor, 'auditor') || actorHasRole(actor, 'operator');
    const service = requireDriftService();
    const rawLimit = c.req.query('limit');
    let limit = 50;
    if (rawLimit !== undefined && rawLimit !== '') {
      const trimmed = rawLimit.trim();
      if (!/^\d+$/.test(trimmed)) {
        throw new InputError('limit must be an integer between 1 and 200');
      }
      const parsed = Number.parseInt(trimmed, 10);
      if (!Number.isFinite(parsed) || parsed < 1 || parsed > 200) {
        throw new InputError('limit must be an integer between 1 and 200');
      }
      limit = parsed;
    }
    try {
      const deliveries = service.listDeliveries(limit);
      return c.json({ deliveries: canReadPrincipals ? deliveries : deliveries.map(sanitizeDeliveryForViewer) });
    } catch (error) {
      rethrowDriftError(error);
    }
  });
  app.get('/api/access', (c) => {
    const actor = requireAnyRole(c, ['auditor', 'operator'], 'access.read', 'access', 'default');
    if (actor.authMode !== 'loopback' && actor.authMode !== 'demo') {
      platform.auditExternalAction(
        actor,
        'access.read',
        'access',
        'default',
        'allowed',
        'Read enterprise IAM access audit',
      );
    }
    return c.json(platform.access());
  });
  app.get('/api/advisor/config', (c) => {
    requireAnyRole(c, ['auditor', 'operator'], 'advisor.config.read', 'advisor_config', 'default');
    return c.json(platform.advisorConfig());
  });
  app.put('/api/advisor/config', async (c) => {
    const actor = requireRole(c, 'admin', 'advisor.config.update', 'advisor_config', 'default');
    const result = platform.saveAdvisorConfigWithDiff(await readBody(c, advisorConfigInputSchema));
    platform.auditExternalAction(
      actor,
      'advisor.config.update',
      'advisor_config',
      'default',
      'succeeded',
      `Updated AI advisor config (provider=${result.config.provider}, model=${result.config.model})`,
      {
        changedFields: result.changedFields,
        endpointChanged: result.endpointChanged,
        provider: result.config.provider,
        model: result.config.model,
      },
    );
    return c.json(result.config);
  });
  app.get('/api/advisor/report', (c) => {
    requireAnyRole(c, ['auditor', 'operator'], 'advisor.report.read', 'advisor_report', 'latest');
    return c.json(platform.advisorReport());
  });
  app.post('/api/advisor/analyze', async (c) => {
    const actor = requireRole(c, 'operator', 'advisor.analyze', 'advisor_report', 'new');
    const report = await platform.analyzeWithAdvisor(await readBody(c, analyzeRequestSchema));
    platform.auditExternalAction(
      actor,
      'advisor.analyze',
      'advisor_report',
      report.id,
      'succeeded',
      `Generated AI advisor report ${report.id}`,
      { provider: report.provider, model: report.model, frameworks: report.frameworks },
    );
    return c.json(report);
  });
  app.delete('/api/advisor/report', (c) => {
    const actor = requireRole(c, 'admin', 'advisor.report.clear', 'advisor_report', 'latest');
    platform.clearAdvisorReport();
    platform.auditExternalAction(
      actor,
      'advisor.report.clear',
      'advisor_report',
      'latest',
      'succeeded',
      'Cleared stored AI advisor reports',
    );
    return c.body(null, 204);
  });
  app.get('/api/monitoring/actor', (c) => {
    const { actor, role, roles, authMode, verifiedIdentity } = c.get('actor');
    return c.json({
      actor,
      role,
      ...(roles ? { roles } : {}),
      authMode,
      verifiedIdentity,
      ...(isDemo ? { demoMode: true } : {}),
    });
  });
  app.get('/api/monitoring/config', (c) => {
    requireRole(c, 'viewer', 'monitoring.config.read', 'monitoring_config', 'default');
    return c.json(platform.monitoringConfig());
  });
  app.put('/api/monitoring/config', async (c) => {
    const actor = requireRole(c, 'admin', 'monitoring.config.update', 'monitoring_config', 'default');
    return c.json(platform.saveMonitoringConfig(await readBody(c, monitoringConfigInputSchema), actor));
  });
  app.get('/api/monitoring/playbooks', (c) => {
    requireRole(c, 'viewer', 'monitoring.playbook.list', 'playbook', '*');
    return c.json(platform.playbooks());
  });
  app.post('/api/monitoring/playbooks', async (c) => {
    const actor = requireRole(c, 'admin', 'monitoring.playbook.create', 'playbook', 'new');
    return c.json(platform.createPlaybook(await readBody(c, playbookInputSchema), actor), 201);
  });
  app.put('/api/monitoring/playbooks/:id', async (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'monitoring.playbook.update', 'playbook', id);
    const updated = platform.updatePlaybook(id, await readBody(c, playbookInputSchema), actor);
    return updated ? c.json(updated) : c.json({ error: 'That playbook no longer exists' }, 404);
  });
  app.delete('/api/monitoring/playbooks/:id', (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'monitoring.playbook.delete', 'playbook', id);
    return platform.deletePlaybook(id, actor)
      ? c.body(null, 204)
      : c.json({ error: 'That playbook override does not exist' }, 404);
  });
  app.get('/api/monitoring/incidents', (c) => {
    const actor = requireRole(c, 'viewer', 'monitoring.incident.list', 'incident', '*');
    const canSeePodLogs = actorHasRole(actor, 'auditor') || actorHasRole(actor, 'operator');
    const incidents = platform.incidents();
    return c.json(canSeePodLogs ? incidents : incidents.map(sanitizeIncidentForViewer));
  });
  app.get('/api/monitoring/incidents/:id', (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'viewer', 'monitoring.incident.read', 'incident', id);
    const found = platform.incident(id);
    if (!found) return c.json({ error: 'That incident does not exist' }, 404);
    const canSeePodLogs = actorHasRole(actor, 'auditor') || actorHasRole(actor, 'operator');
    return c.json(canSeePodLogs ? found : sanitizeIncidentForViewer(found));
  });
  app.post('/api/monitoring/troubleshoot', async (c) => {
    const actor = requireRole(c, 'operator', 'monitoring.troubleshoot.trigger', 'incident', 'new');
    return c.json(await platform.triggerTroubleshooting(await readBody(c, triggerTroubleshootingSchema), actor), 201);
  });
  app.post('/api/monitoring/incidents/:id/approve', async (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'approver', 'monitoring.incident.approve', 'incident', id);
    return c.json(await platform.approveRemediation(id, await readBody(c, approveRemediationSchema), actor));
  });
  app.post('/api/monitoring/incidents/:id/resolve', async (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'approver', 'monitoring.incident.resolve', 'incident', id);
    const resolved = await platform.resolveIncident(id, actor);
    return resolved ? c.json(resolved) : c.json({ error: 'That incident does not exist' }, 404);
  });
  app.delete('/api/monitoring/incidents/:id', async (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'monitoring.incident.delete', 'incident', id);
    return (await platform.deleteIncident(id, actor))
      ? c.body(null, 204)
      : c.json({ error: 'That incident does not exist' }, 404);
  });
  app.post('/api/monitoring/scan', async (c) => {
    const actor = requireRole(c, 'operator', 'monitoring.scan', 'topology', 'scan');
    return c.json(await platform.scanMonitoring(actor));
  });
  app.get('/api/monitoring/changes', (c) => {
    requireRole(c, 'viewer', 'monitoring.changes.list', 'topology', 'changes');
    const entityId = c.req.query('entityId')?.trim() || undefined;
    const rawLimit = c.req.query('limit');
    let limit = 100;
    if (rawLimit !== undefined && rawLimit !== '') {
      const parsed = Number.parseInt(rawLimit, 10);
      if (!Number.isFinite(parsed) || parsed < 1) {
        throw new InputError('limit must be a positive integer');
      }
      limit = Math.min(parsed, 500);
    }
    return c.json(platform.entityChanges({ ...(entityId ? { entityId } : {}), limit }));
  });
  app.get('/api/monitoring/audit', (c) => {
    requireRole(c, 'auditor', 'monitoring.audit.list', 'audit_log', '*');
    const rawLimit = c.req.query('limit');
    let limit = 200;
    if (rawLimit !== undefined && rawLimit !== '') {
      const parsed = Number.parseInt(rawLimit, 10);
      if (!Number.isFinite(parsed) || parsed < 1) {
        throw new InputError('limit must be a positive integer');
      }
      limit = Math.min(parsed, 500);
    }
    const rawOutcome = c.req.query('outcome')?.trim();
    let outcome: AuditOutcome | undefined;
    if (rawOutcome !== undefined && rawOutcome !== '') {
      const parsedOutcome = auditOutcomeSchema.safeParse(rawOutcome);
      if (!parsedOutcome.success) {
        throw new InputError(`outcome must be one of: ${AUDIT_OUTCOMES.join(', ')}`);
      }
      outcome = parsedOutcome.data;
    }
    return c.json(platform.auditEvents(limit, outcome));
  });
  app.get('/api/monitoring/audit/verify', (c) => {
    const actor = requireRole(c, 'auditor', 'monitoring.audit.verify', 'audit_log', 'integrity');
    const status = platform.auditIntegrityStatus();
    if (!status.valid || !status.denialsValid) {
      platform.auditExternalAction(
        actor,
        'monitoring.audit.verify',
        'audit_log',
        'integrity',
        'failed',
        `Audit log integrity verification failed (brokenAtId=${status.brokenAtId ?? 'denials'})`,
        { checked: status.checked, keyed: status.keyed, denialsValid: status.denialsValid },
      );
    }
    return c.json(status);
  });
  app.post('/api/admin/keys/rotate', (c) => {
    const actor = requireRole(c, 'admin', 'admin.keys.rotate', 'encryption', 'master_key');
    const result = platform.rotateEncryptionKey();
    platform.auditExternalAction(
      actor,
      'admin.keys.rotate',
      'encryption',
      'master_key',
      'succeeded',
      `Rotated encryption key (${result.connectorsUpdated} connector(s), advisor=${result.advisorUpdated}, eeSecrets=${result.eeSecretsUpdated})`,
      result,
    );
    return c.json(result);
  });
  app.post('/api/admin/retention/prune', async (c) => {
    const actor = requireRole(c, 'admin', 'admin.retention.prune', 'retention', 'policy');
    const rawText = await c.req.text();
    let input: z.infer<typeof retentionPruneSchema> = {};
    if (rawText.trim()) {
      let decoded: unknown;
      try {
        decoded = JSON.parse(rawText);
      } catch {
        throw new InputError('The request is not valid JSON');
      }
      const parsed = retentionPruneSchema.safeParse(decoded);
      if (!parsed.success) {
        throw new InputError(parsed.error.issues[0]!.message);
      }
      input = parsed.data;
    }
    const result = platform.pruneRetention(input);
    platform.auditExternalAction(
      actor,
      'admin.retention.prune',
      'retention',
      'policy',
      'succeeded',
      `Pruned expired records (audit=${result.auditDeleted}, advisor=${result.advisorReportsDeleted}, incidents=${result.incidentsDeleted}, changes=${result.changesDeleted}, eeRecords=${result.eeRecordsDeleted})`,
      result as unknown as Record<string, unknown>,
    );
    return c.json(result);
  });
  app.post('/api/admin/erasure', async (c) => {
    const actor = requireRole(c, 'admin', 'admin.privacy.erasure', 'privacy', 'subject');
    const { identifier } = await readBody(c, erasureSchema);
    const result = platform.eraseIdentityData(identifier);
    const subjectHash = sha256Hex(identifier.toLowerCase()).slice(0, 16);
    platform.auditExternalAction(
      actor,
      'admin.privacy.erasure',
      'privacy',
      `sha256:${subjectHash}`,
      'succeeded',
      `Erased stored identity references (snapshots=${result.snapshotsUpdated}, advisorReports=${result.advisorReportsUpdated}, incidents=${result.incidentsUpdated}, entityChanges=${result.entityChangesUpdated}, entityStates=${result.entityStatesUpdated}, connectorMetadata=${result.connectorMetadataUpdated}, eeRecords=${result.eeRecordsUpdated}, skippedActiveIncidents=${result.skippedActiveIncidents})`,
      result as unknown as Record<string, unknown>,
    );
    return c.json(result);
  });
  app.get('/api/connector-types', (c) => {
    requireRole(c, 'viewer', 'connector.types.list', 'connector_type', '*');
    return c.json(platform.connectorTypes());
  });
  app.get('/api/suggestions', async (c) => {
    requireRole(c, 'admin', 'connector.suggestions.list', 'connector', 'suggestions');
    return c.json(await platform.suggestions());
  });
  app.get('/api/connectors', (c) => {
    const actor = requireRole(c, 'viewer', 'connector.list', 'connector', '*');
    return c.json(platform.connectors({ includeConfig: !isDemo && actorHasRole(actor, 'admin') }));
  });
  app.post('/api/connectors', async (c) => {
    const actor = requireRole(c, 'admin', 'connector.create', 'connector', 'new');
    const created = platform.create(await readBody(c, createBody));
    platform.auditExternalAction(
      actor,
      'connector.create',
      'connector',
      created.id,
      'succeeded',
      `Created ${created.type} connector "${created.name}" (${created.id})`,
      { type: created.type, enabled: created.enabled },
    );
    return c.json(created, 201);
  });
  app.patch('/api/connectors/:id', async (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'connector.update', 'connector', id);
    const result = platform.updateWithDiff(id, await readBody(c, updateBody));
    if (!result) return c.json({ error: 'That connector no longer exists' }, 404);
    platform.auditExternalAction(
      actor,
      'connector.update',
      'connector',
      id,
      'succeeded',
      `Updated ${result.connector.type} connector "${result.connector.name}" (enabled=${result.connector.enabled})`,
      {
        changedFields: result.changedFields,
        secretsDropped: result.secretsDropped,
        endpointChanges: result.endpointChanges,
      },
    );
    return c.json(result.connector);
  });
  app.delete('/api/connectors/:id', (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'connector.delete', 'connector', id);
    const deleted = platform.delete(id);
    if (!deleted) return c.json({ error: 'That connector no longer exists' }, 404);
    platform.auditExternalAction(
      actor,
      'connector.delete',
      'connector',
      id,
      'succeeded',
      `Deleted connector ${id}`,
    );
    return c.body(null, 204);
  });
  app.post('/api/sync', (c) => {
    const actor = requireRole(c, 'operator', 'connector.sync.all', 'connector', '*');
    const connectors = platform.connectors({ includeConfig: false });
    for (const { id } of connectors) void platform.sync(id);
    platform.auditExternalAction(
      actor,
      'connector.sync.all',
      'connector',
      '*',
      'succeeded',
      `Triggered sync for ${connectors.length} connector(s)`,
    );
    return c.body(null, 202);
  });
  app.post('/api/connectors/:id/sync', (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'operator', 'connector.sync', 'connector', id);
    const connector = platform.connectors({ includeConfig: false }).find((item) => item.id === id);
    if (!connector) return c.json({ error: 'That connector no longer exists' }, 404);
    void platform.sync(id);
    platform.auditExternalAction(
      actor,
      'connector.sync',
      'connector',
      id,
      'succeeded',
      `Triggered sync for ${connector.type} connector "${connector.name}" (${id})`,
    );
    return c.body(null, 202);
  });

  app.get('/api/events', (c) => {
    const actor = requireRole(c, 'viewer', 'events.stream', 'events', 'sse');
    const sseBucketKey = isDemo ? `demo:${c.get('clientIp')}` : actor.actor;
    const actorCount = sseClientsByActor.get(sseBucketKey) ?? 0;
    if (activeSseClients >= MAX_SSE_CLIENTS || actorCount >= MAX_SSE_PER_ACTOR) {
      return c.json({ error: 'Too many concurrent event streams.' }, 429);
    }
    activeSseClients += 1;
    sseClientsByActor.set(sseBucketKey, actorCount + 1);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      activeSseClients = Math.max(0, activeSseClients - 1);
      const nextCount = (sseClientsByActor.get(sseBucketKey) ?? 1) - 1;
      if (nextCount <= 0) sseClientsByActor.delete(sseBucketKey);
      else sseClientsByActor.set(sseBucketKey, nextCount);
    };

    c.header('x-accel-buffering', 'no');
    return streamSSE(c, async (stream) => {
      let wake = () => {};
      let changed = true;
      const onChange = () => {
        changed = true;
        wake();
      };
      platform.events.on('change', onChange);
      stream.onAbort(() => {
        platform.events.off('change', onChange);
        release();
        wake();
      });
      try {
        while (!stream.aborted) {
          await stream.writeSSE({ event: changed ? 'change' : 'ping', data: '' });
          changed = false;
          await new Promise<void>((resolve) => {
            wake = resolve;
            setTimeout(resolve, 25_000).unref();
          });
        }
      } finally {
        platform.events.off('change', onChange);
        release();
      }
    });
  });

  app.all('/api/*', (c) => c.json({ error: 'Not found' }, 404));
  if (webRoot) {
    app.use(serveStatic({ root: webRoot }));
    app.get('*', serveStatic({ root: webRoot, path: 'index.html' }));
  }
  return app;
}
