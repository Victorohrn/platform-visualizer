import { createHash, timingSafeEqual } from 'node:crypto';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { streamSSE } from 'hono/streaming';
import { z } from 'zod';
import { advisorConfigInputSchema, analyzeRequestSchema } from '../shared/advisor.ts';
import {
  AUDIT_OUTCOMES,
  approveRemediationSchema,
  auditOutcomeSchema,
  hasMonitoringRole,
  monitoringConfigInputSchema,
  playbookInputSchema,
  triggerTroubleshootingSchema,
  type AuditOutcome,
  type MonitoringRole,
} from '../shared/monitoring.ts';
import { resolveActor, type ActorContext, type AuthConfig } from './auth.ts';
import { messageOf } from './connectors/contract.ts';
import { inventorySnapshot } from './connectors/inventory.ts';
import { ConflictError, ForbiddenError, InputError, NotFoundError, type Platform } from './platform.ts';
import { IncidentConflictError } from './store.ts';

export interface AppOptions {
  auth?: AuthConfig;
  webRoot?: string;
}

const config = z.record(z.string(), z.union([z.string().max(1_000_000), z.boolean()]));
const settings = z.strictObject({
  name: z.string().trim().min(1, 'Give the connector a name').max(100),
  enabled: z.boolean().default(true),
  intervalMinutes: z.number().int().min(1).max(10_080).default(15),
  config,
});
const createBody = settings.extend({ type: z.string() });
const updateBody = z.strictObject({ name: settings.shape.name, enabled: z.boolean(), intervalMinutes: z.number().int().min(1).max(10_080), config }).partial();

const LOOPBACK_HOST = /^(localhost|127(\.\d+){3}|\[::1\])(:\d+)?$/i;

const same = (a: string, b: string) => {
  const digest = (value: string) => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(a), digest(b));
};

/**
 * Browsers attach the saved password to requests that other sites make, so those have to be told
 * apart. Sec-Fetch-Site settles it but is only sent over HTTPS and to this machine. Origin is sent
 * with every change, and is missing only when no browser is involved.
 */
function fromAnotherSite(c: Context, trustForwardedHost: boolean): boolean {
  const site = c.req.header('sec-fetch-site');
  if (site) return site !== 'same-origin';
  const origin = c.req.header('origin');
  if (origin === undefined) return false;
  const forwardedHost = trustForwardedHost ? c.req.header('x-forwarded-host')?.split(',')[0]?.trim().toLowerCase() : undefined;
  const expectedHost = forwardedHost || c.req.header('host')?.toLowerCase();
  return !(URL.canParse(origin) && new URL(origin).host === expectedHost);
}

async function readBody<T>(c: Context, schema: z.ZodType<T>): Promise<T> {
  const parsed = schema.safeParse(await c.req.json().catch(() => { throw new InputError('The request is not valid JSON'); }));
  if (!parsed.success) throw new InputError(parsed.error.issues[0]!.message);
  return parsed.data;
}

export function createApp(platform: Platform, { auth = { mode: 'loopback' }, webRoot }: AppOptions) {
  const app = new Hono<{ Variables: { actor: ActorContext } }>();

  app.onError((error, c) => {
    if (error instanceof InputError) return c.json({ error: error.message }, 400);
    if (error instanceof ForbiddenError) return c.json({ error: error.message }, 403);
    if (error instanceof NotFoundError) return c.json({ error: error.message }, 404);
    if (error instanceof ConflictError || error instanceof IncidentConflictError) {
      return c.json({ error: error.message }, 409);
    }
    console.error(error);
    return c.json({ error: 'Something went wrong on the server. Its log has the details.' }, 500);
  });

  const requireRole = (
    c: Context<{ Variables: { actor: ActorContext } }>,
    requiredRole: MonitoringRole,
    action: string,
    targetType: string,
    targetId: string,
  ): ActorContext => {
    const actor = c.get('actor');
    if (!hasMonitoringRole(actor.role, requiredRole)) {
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

  app.get('/healthz', (c) => c.json({ ok: true }));

  app.use('/api/*', bodyLimit({ maxSize: 20 * 1024 * 1024 }));

  app.put('/api/push/:id', async (c) => {
    const token = platform.pushToken(c.req.param('id'));
    const given = /^Bearer (.+)$/.exec(c.req.header('authorization') ?? '')?.[1] ?? '';
    if (token === undefined || !same(token, given)) return c.json({ error: 'Unknown connector or wrong token' }, 401);
    const body = await readBody(c, z.unknown());
    let snapshot;
    try {
      snapshot = inventorySnapshot(body);
    } catch (error) {
      throw new InputError(messageOf(error));
    }
    platform.receive(c.req.param('id'), snapshot);
    return c.json({ entities: snapshot.entities.length, links: snapshot.links.length });
  });

  app.use(async (c, next) => {
    switch (auth.mode) {
      case 'password': {
        const encoded = /^Basic (.+)$/.exec(c.req.header('authorization') ?? '')?.[1] ?? '';
        const given = Buffer.from(encoded, 'base64').toString('utf8');
        if (!same(given.slice(given.indexOf(':') + 1), auth.password)) {
          return c.text('Sign in with any user name and the password in PLATFORM_PASSWORD.', 401, { 'www-authenticate': 'Basic realm="Platform Visualizer", charset="UTF-8"' });
        }
        break;
      }
      case 'loopback': {
        if (!LOOPBACK_HOST.test(c.req.header('host') ?? '')) {
          return c.text('Set PLATFORM_PASSWORD to use Platform Visualizer from another address.', 403);
        }
        break;
      }
      case 'proxy': {
        if (auth.sharedSecret !== undefined) {
          const secretHeader = auth.sharedSecretHeader ?? 'x-auth-proxy-secret';
          const provided = c.req.header(secretHeader) ?? '';
          if (!auth.sharedSecret || !same(provided, auth.sharedSecret)) {
            return c.text('Authentication required. Invalid or missing auth proxy shared secret.', 401);
          }
        }
        if (auth.userHeader && !c.req.header(auth.userHeader)?.trim()) {
          return c.text(`Authentication required. Expected the ${auth.userHeader} header from the auth proxy.`, 401);
        }
        break;
      }
      default: {
        const _exhaustive: never = auth;
        throw new Error(`Unhandled auth mode: ${JSON.stringify(_exhaustive)}`);
      }
    }
    if (c.req.method !== 'GET' && fromAnotherSite(c, auth.mode === 'proxy')) return c.json({ error: 'Requests from other sites are not allowed' }, 403);
    c.set('actor', resolveActor(auth, { get: (name) => c.req.header(name) }));
    await next();
    c.header('x-content-type-options', 'nosniff');
    c.header('x-frame-options', 'DENY');
    c.header('referrer-policy', 'no-referrer');
  });

  app.get('/api/topology', (c) => c.json(platform.topology()));
  app.get('/api/access', (c) => c.json(platform.access()));
  app.get('/api/advisor/config', (c) => c.json(platform.advisorConfig()));
  app.put('/api/advisor/config', async (c) => {
    const actor = requireRole(c, 'admin', 'advisor.config.update', 'advisor_config', 'default');
    const saved = platform.saveAdvisorConfig(await readBody(c, advisorConfigInputSchema));
    platform.auditExternalAction(
      actor,
      'advisor.config.update',
      'advisor_config',
      'default',
      'succeeded',
      `Updated AI advisor config (provider=${saved.provider}, model=${saved.model})`,
    );
    return c.json(saved);
  });
  app.get('/api/advisor/report', (c) => c.json(platform.advisorReport()));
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
  app.get('/api/monitoring/actor', (c) => c.json(c.get('actor')));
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
    requireRole(c, 'viewer', 'monitoring.incident.list', 'incident', '*');
    return c.json(platform.incidents());
  });
  app.get('/api/monitoring/incidents/:id', (c) => {
    const id = c.req.param('id');
    requireRole(c, 'viewer', 'monitoring.incident.read', 'incident', id);
    const found = platform.incident(id);
    return found ? c.json(found) : c.json({ error: 'That incident does not exist' }, 404);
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
    requireRole(c, 'viewer', 'monitoring.audit.list', 'audit_log', '*');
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
  app.get('/api/connector-types', (c) => c.json(platform.connectorTypes()));
  app.get('/api/suggestions', async (c) => c.json(await platform.suggestions()));
  app.get('/api/connectors', (c) => c.json(platform.connectors()));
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
    );
    return c.json(created, 201);
  });
  app.patch('/api/connectors/:id', async (c) => {
    const id = c.req.param('id');
    const actor = requireRole(c, 'admin', 'connector.update', 'connector', id);
    const updated = platform.update(id, await readBody(c, updateBody));
    if (!updated) return c.json({ error: 'That connector no longer exists' }, 404);
    platform.auditExternalAction(
      actor,
      'connector.update',
      'connector',
      id,
      'succeeded',
      `Updated ${updated.type} connector "${updated.name}" (enabled=${updated.enabled})`,
    );
    return c.json(updated);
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
    const connectors = platform.connectors();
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
    const connector = platform.connectors().find((item) => item.id === id);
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
        wake();
      });
      while (!stream.aborted) {
        await stream.writeSSE({ event: changed ? 'change' : 'ping', data: '' });
        changed = false;
        await new Promise<void>((resolve) => {
          wake = resolve;
          setTimeout(resolve, 25_000).unref();
        });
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
