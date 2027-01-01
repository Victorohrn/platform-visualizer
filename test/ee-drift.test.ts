import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import * as http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { captureDriftSnapshot, detectTopologyDrift, filterByCooldown } from '../ee/drift-detect.ts';
import { formatDriftPayload, verifyWebhookSignature } from '../ee/drift-format.ts';
import { DriftAlertService } from '../ee/drift-service.ts';
import { DriftStore, maskWebhookUrl } from '../ee/drift-store.ts';
import type { DriftDeliveryPayload, DriftEvent } from '../ee/drift-types.ts';
import { HttpError, type Reply, type RequestOptions } from '../src/server/io.ts';
import type { Access } from '../src/shared/access.ts';
import type { Entity, Link, Topology } from '../src/shared/model.ts';

function entity(partial: Partial<Entity> & Pick<Entity, 'id' | 'kind' | 'name'>): Entity {
  return {
    status: 'up',
    addresses: [],
    ports: [],
    attributes: {},
    sources: ['test'],
    ...partial,
  };
}

function link(partial: Partial<Link> & Pick<Link, 'id' | 'from' | 'to' | 'relation'>): Link {
  return {
    evidence: 'declared',
    redundant: false,
    sources: ['test'],
    ...partial,
  };
}

const emptyAccess: Access = {
  identities: [],
  scopes: [],
  grants: [],
  sources: ['test'],
};

function makeKeyRing() {
  return { primary: randomBytes(32) };
}

describe('ee/drift-detect', () => {
  it('detects new_internet_exposure for perimeter kinds and external links', () => {
    const prevTopology: Topology = {
      entities: [
        entity({ id: 'internet', kind: 'internet', name: 'Internet' }),
        entity({ id: 'api', kind: 'service', name: 'payments-api', ports: ['443'] }),
        entity({ id: 'existing-lb', kind: 'load_balancer', name: 'edge-lb', ports: ['443'] }),
      ],
      links: [],
    };
    const currTopology: Topology = {
      entities: [
        ...prevTopology.entities,
        entity({ id: 'new-ing', kind: 'ingress', name: 'admin-ingress', ports: ['443', '8443'] }),
      ],
      links: [
        link({ id: 'l-ext', from: 'internet', to: 'api', relation: 'routes_to' }),
      ],
    };

    const prev = captureDriftSnapshot(prevTopology, emptyAccess);
    const curr = captureDriftSnapshot(currTopology, emptyAccess);
    const events = detectTopologyDrift(prev, curr);

    const exposed = events.filter((e) => e.rule === 'new_internet_exposure');
    assert.equal(exposed.length, 2);
    assert.deepEqual(
      exposed.map((e) => e.fingerprint).sort(),
      ['new_internet_exposure:api', 'new_internet_exposure:new-ing'],
    );
    // Existing perimeter LB and Internet entity itself must NOT fire
    assert.equal(exposed.some((e) => e.entityId === 'existing-lb'), false);
    assert.equal(exposed.some((e) => e.entityId === 'internet'), false);
    assert.equal(exposed.find((e) => e.entityId === 'api')?.metadata?.exposureReason, 'external_link');
    assert.equal(exposed.find((e) => e.entityId === 'new-ing')?.metadata?.exposureReason, 'perimeter_kind');
  });

  it('detects new_spof when a non-outside entity becomes a single point of failure', () => {
    const prevTopology: Topology = {
      entities: [
        entity({ id: 'app', kind: 'app', name: 'checkout' }),
        entity({ id: 'db-1', kind: 'database', name: 'postgres-1' }),
        entity({ id: 'db-2', kind: 'database', name: 'postgres-2' }),
      ],
      links: [
        link({ id: 'l1', from: 'app', to: 'db-1', relation: 'depends_on', redundant: 'pg-cluster' }),
        link({ id: 'l2', from: 'app', to: 'db-2', relation: 'depends_on', redundant: 'pg-cluster' }),
      ],
    };

    // Lose redundancy: db-2 is removed, leaving db-1 as a SPOF
    const currTopology: Topology = {
      entities: [
        entity({ id: 'app', kind: 'app', name: 'checkout' }),
        entity({ id: 'db-1', kind: 'database', name: 'postgres-1' }),
      ],
      links: [
        link({ id: 'l1', from: 'app', to: 'db-1', relation: 'depends_on', redundant: false }),
      ],
    };

    const prev = captureDriftSnapshot(prevTopology, emptyAccess);
    const curr = captureDriftSnapshot(currTopology, emptyAccess);
    assert.deepEqual(Object.keys(prev.spofs), []);
    const events = detectTopologyDrift(prev, curr);

    const spofs = events.filter((e) => e.rule === 'new_spof');
    assert.equal(spofs.length, 1);
    assert.equal(spofs[0]!.fingerprint, 'new_spof:db-1');
    assert.equal(spofs[0]!.entityId, 'db-1');
    assert.equal(spofs[0]!.metadata?.downCount, 1);
  });

  it('detects new_excessive_access for new high-severity IAM findings only', () => {
    const baseTopology: Topology = {
      entities: [entity({ id: 'cluster-1', kind: 'cluster', name: 'prod-k8s' })],
      links: [],
    };
    const prevAccess: Access = {
      identities: [
        { id: 'u-alice', kind: 'user', name: 'Alice', guest: false, memberOf: [], sources: ['k8s'] },
        { id: 'g-admins', kind: 'group', name: 'Cluster Admins', guest: false, memberOf: [], sources: ['k8s'] },
      ],
      scopes: [
        { id: 'scope-prod', kind: 'account', name: 'Production', wide: true, contains: ['cluster-1'] },
      ],
      grants: [
        {
          id: 'g-read',
          identity: 'u-alice',
          on: ['scope-prod'],
          role: 'Viewer',
          level: 'read',
          secrets: false,
          source: 'k8s',
        },
        {
          id: 'g-existing-admin',
          identity: 'g-admins',
          on: ['scope-prod'],
          role: 'Owner',
          level: 'admin',
          secrets: true,
          source: 'k8s',
        },
      ],
      sources: ['k8s'],
    };

    const currAccess: Access = {
      ...prevAccess,
      identities: [
        ...prevAccess.identities,
        { id: 'id-anyone', kind: 'anyone', name: 'Public Internet', guest: false, memberOf: [], sources: ['k8s'] },
        { id: 'u-contractor', kind: 'user', name: 'External Contractor', guest: true, memberOf: ['g-admins'], sources: ['k8s'] },
      ],
      grants: [
        ...prevAccess.grants,
        // High severity: anyone can write
        {
          id: 'g-public-write',
          identity: 'id-anyone',
          on: ['cluster-1'],
          role: 'Editor',
          level: 'write',
          secrets: false,
          source: 'k8s',
        },
        // Medium severity only: Alice gets wide full (not high)
        {
          id: 'g-alice-full',
          identity: 'u-alice',
          on: ['scope-prod'],
          role: 'Contributor',
          level: 'full',
          secrets: false,
          source: 'k8s',
        },
      ],
    };

    const prev = captureDriftSnapshot(baseTopology, prevAccess);
    const curr = captureDriftSnapshot(baseTopology, currAccess);
    const events = detectTopologyDrift(prev, curr);

    const accessEvents = events.filter((e) => e.rule === 'new_excessive_access');
    assert.deepEqual(
      accessEvents.map((e) => e.fingerprint).sort(),
      [
        'new_excessive_access:id-anyone:Editor:write:Anyone can change this',
        'new_excessive_access:u-contractor:Owner:admin:Someone from outside decides who has access',
      ],
    );
    assert.equal(accessEvents.every((e) => e.severity === 'high'), true);
  });

  it('detects entity_status_regression only on up -> down transitions', () => {
    const prevTopology: Topology = {
      entities: [
        entity({ id: 'svc-a', kind: 'service', name: 'auth-svc', status: 'up' }),
        entity({ id: 'svc-b', kind: 'service', name: 'billing-svc', status: 'unknown' }),
        entity({ id: 'svc-c', kind: 'service', name: 'search-svc', status: 'down' }),
      ],
      links: [],
    };
    const currTopology: Topology = {
      entities: [
        entity({ id: 'svc-a', kind: 'service', name: 'auth-svc', status: 'down' }),
        entity({ id: 'svc-b', kind: 'service', name: 'billing-svc', status: 'down' }),
        entity({ id: 'svc-c', kind: 'service', name: 'search-svc', status: 'down' }),
        entity({ id: 'svc-d', kind: 'service', name: 'new-svc', status: 'down' }),
      ],
      links: [],
    };

    const events = detectTopologyDrift(
      captureDriftSnapshot(prevTopology, emptyAccess),
      captureDriftSnapshot(currTopology, emptyAccess),
    );
    const regressions = events.filter((e) => e.rule === 'entity_status_regression');
    assert.equal(regressions.length, 1);
    assert.equal(regressions[0]!.fingerprint, 'entity_status_regression:svc-a');
    assert.equal(regressions[0]!.entityId, 'svc-a');
    assert.equal(regressions[0]!.severity, 'high');
  });

  it('suppresses flapping fingerprints inside cooldown window and allows after expiry', () => {
    const ev: DriftEvent = {
      id: 'ev-1',
      rule: 'entity_status_regression',
      fingerprint: 'entity_status_regression:svc-a',
      severity: 'high',
      title: 'Entity went down: auth-svc',
      detail: 'auth-svc went down',
    };
    const t0 = Date.parse('2026-01-01T12:00:00Z');
    const lookup = (_ch: string, fp: string) =>
      fp === ev.fingerprint ? t0 : undefined;

    // 30 minutes later with 60-min cooldown -> suppressed
    assert.equal(filterByCooldown([ev, ev], 'ch-1', 60, lookup, t0 + 30 * 60_000).length, 0);
    // 59m59s later -> suppressed
    assert.equal(filterByCooldown([ev], 'ch-1', 60, lookup, t0 + 60 * 60_000 - 1).length, 0);
    // Exactly 60m later -> fires once (deduped)
    const fired = filterByCooldown([ev, { ...ev, id: 'ev-2' }], 'ch-1', 60, lookup, t0 + 60 * 60_000);
    assert.equal(fired.length, 1);
    assert.equal(fired[0]!.fingerprint, ev.fingerprint);
  });
});

describe('ee/drift-format', () => {
  const samplePayload: DriftDeliveryPayload = {
    schemaVersion: 'pv-drift-alert/v1',
    eventId: 'evt-123',
    timestamp: '2026-05-01T10:20:30.000Z',
    organization: 'Acme Corp',
    test: false,
    summary: 'New internet exposure: admin-ingress',
    events: [
      {
        id: 'e-1',
        rule: 'new_internet_exposure',
        fingerprint: 'new_internet_exposure:ing-1',
        severity: 'high',
        title: 'New internet exposure: admin-ingress',
        detail: 'admin-ingress (ingress) became internet-exposed via perimeter kind.',
        entityId: 'ing-1',
        entityName: 'admin-ingress',
        entityKind: 'ingress',
      },
    ],
  };

  it('formats Slack Block Kit payload', () => {
    const { body, headers } = formatDriftPayload('slack', samplePayload);
    assert.equal(headers['content-type'], 'application/json');
    const parsed = JSON.parse(body) as { text: string; blocks: { type: string }[] };
    assert.match(parsed.text, /New internet exposure/);
    assert.equal(parsed.blocks[0]!.type, 'header');
    assert.equal(parsed.blocks[1]!.type, 'section');
    assert.equal(parsed.blocks.some((b) => b.type === 'context'), true);
  });

  it('formats Microsoft Teams Adaptive Card v1.4 payload', () => {
    const { body, headers } = formatDriftPayload('teams', samplePayload);
    assert.equal(headers['content-type'], 'application/json');
    const parsed = JSON.parse(body) as {
      type: string;
      attachments: {
        contentType: string;
        contentUrl: null;
        content: { $schema: string; type: string; version: string; body: unknown[] };
      }[];
    };
    assert.equal(parsed.type, 'message');
    assert.equal(parsed.attachments.length, 1);
    const card = parsed.attachments[0]!;
    assert.equal(card.contentType, 'application/vnd.microsoft.card.adaptive');
    assert.equal(card.contentUrl, null);
    assert.equal(card.content.$schema, 'http://adaptivecards.io/schemas/adaptive-card.json');
    assert.equal(card.content.type, 'AdaptiveCard');
    assert.equal(card.content.version, '1.4');
    assert.ok(card.content.body.length >= 4);
  });

  it('formats generic webhook JSON with HMAC-SHA256 signature and verifies it', () => {
    const secret = 'whsec_super_secret_signing_key_12345';
    const { body, headers } = formatDriftPayload('webhook', samplePayload, secret);
    const parsed = JSON.parse(body) as DriftDeliveryPayload;
    assert.equal(parsed.schemaVersion, 'pv-drift-alert/v1');
    assert.equal(parsed.eventId, 'evt-123');
    const ts = headers['X-PV-Timestamp'];
    const sig = headers['X-PV-Signature-256'];
    assert.ok(ts);
    assert.equal(ts, String(Math.floor(Date.parse(samplePayload.timestamp) / 1000)));
    assert.ok(sig && sig.startsWith('sha256='));

    assert.equal(verifyWebhookSignature(body, ts, sig, secret), true);
    assert.equal(verifyWebhookSignature(`${body} `, ts, sig, secret), false);
    assert.equal(verifyWebhookSignature(body, String(Number(ts) + 1), sig, secret), false);
    assert.equal(verifyWebhookSignature(body, ts, sig, 'wrong-secret'), false);
    assert.equal(verifyWebhookSignature(body, ts, 'sha256=nothex', secret), false);
  });
});

describe('ee/drift-store secrets, encryption, rotation, and env refs', () => {
  it('encrypts webhookUrl and signingSecret at rest, never leaks plaintext, and rotates keys', () => {
    const db = new DatabaseSync(':memory:');
    const key1 = randomBytes(32);
    const key2 = randomBytes(32);
    const rawWebhook = 'https://user:pass@hooks.slack.com/services/T111/B222/SECRET_SLACK_TOKEN?foo=bar';
    const rawSecret = 'whsec_ultra_secret_value_999';

    const store1 = new DriftStore({ db, encryptionKeys: { primary: key1 }, env: {} });
    const created = store1.createChannel({
      name: 'Security Slack',
      type: 'slack',
      webhookUrl: rawWebhook,
      signingSecret: rawSecret,
      rules: ['new_internet_exposure', 'new_spof'],
    });

    assert.equal(created.webhookPreview, 'https://hooks.slack.com/•••');
    assert.equal(created.signingSecretConfigured, true);
    assert.equal(JSON.stringify(created).includes('SECRET_SLACK_TOKEN'), false);
    assert.equal(JSON.stringify(created).includes(rawSecret), false);
    assert.equal(JSON.stringify(created).includes('user:pass'), false);
    assert.equal(maskWebhookUrl('env:PV_MY_HOOK'), 'env:PV_MY_HOOK');

    // Inspect raw SQLite row directly to prove AES-256-GCM ciphertext at rest
    const rawRow = db
      .prepare('SELECT webhook_url, signing_secret FROM ee_drift_channels WHERE id = ?')
      .get(created.id) as { webhook_url: string; signing_secret: string };
    assert.ok(rawRow.webhook_url.startsWith('enc:v1:'));
    assert.ok(rawRow.signing_secret.startsWith('enc:v1:'));
    assert.equal(rawRow.webhook_url.includes('hooks.slack.com'), false);
    assert.equal(rawRow.signing_secret.includes(rawSecret), false);

    // Update: undefined preserves secret, '' clears secret
    const updated1 = store1.updateChannel(created.id, { name: 'Renamed Slack' });
    assert.equal(updated1.signingSecretConfigured, true);
    assert.equal(store1.getChannelCredentials(created.id)?.signingSecret, rawSecret);

    // Key rotation from key1 -> key2
    const storeRotate = new DriftStore({
      db,
      encryptionKeys: { primary: key2, previous: key1 },
      env: {},
    });
    const rot = storeRotate.rotateEncryptionKey();
    assert.equal(rot.channelsUpdated, 1);

    // After dropping key1, store with only key2 must decrypt cleanly
    const storeKey2Only = new DriftStore({
      db,
      encryptionKeys: { primary: key2 },
      env: {},
    });
    const creds = storeKey2Only.getChannelCredentials(created.id);
    assert.equal(creds?.webhookUrl, rawWebhook);
    assert.equal(creds?.signingSecret, rawSecret);

    // Clearing signing secret with ''
    const cleared = storeKey2Only.updateChannel(created.id, { signingSecret: '' });
    assert.equal(cleared.signingSecretConfigured, false);
    assert.equal(storeKey2Only.getChannelCredentials(created.id)?.signingSecret, undefined);
  });

  it('enforces PV_REQUIRE_MANAGED_SECRETS, rejects raw envelopes, and validates env:PV_* + PV_ALLOWED_ENV_REFS', () => {
    const db = new DatabaseSync(':memory:');
    const keys = makeKeyRing();

    const managedEnv: NodeJS.ProcessEnv = {
      PV_REQUIRE_MANAGED_SECRETS: 'true',
      PV_ALLOWED_ENV_REFS: 'PV_DRIFT_HOOK=drift_alert,PV_DRIFT_SECRET=host:hooks.example.com',
      PV_DRIFT_HOOK: 'https://hooks.example.com/alerts/secret-path',
      PV_DRIFT_SECRET: 'signing-secret-from-env',
      PV_UNLISTED_HOOK: 'https://hooks.example.com/other',
    };
    const store = new DriftStore({ db, encryptionKeys: keys, env: managedEnv });

    // Rejects inline secrets in managed_only mode
    assert.throws(
      () =>
        store.createChannel({
          name: 'Inline Reject',
          type: 'webhook',
          webhookUrl: 'https://hooks.example.com/inline',
          rules: ['new_spof'],
        }),
      /PV_REQUIRE_MANAGED_SECRETS/,
    );

    // Rejects raw enc:v1: and scrypt:v1: envelopes
    assert.throws(
      () =>
        store.createChannel({
          name: 'Raw Enc',
          type: 'webhook',
          webhookUrl: 'enc:v1:fake:fake:fake',
          rules: ['new_spof'],
        }),
      /raw storage envelopes/,
    );
    assert.throws(
      () =>
        store.createChannel({
          name: 'Raw Scrypt',
          type: 'webhook',
          webhookUrl: 'env:PV_DRIFT_HOOK',
          signingSecret: 'scrypt:v1:fake:fake',
          rules: ['new_spof'],
        }),
      /raw storage envelopes/,
    );

    // Rejects reserved internal env vars and non-PV_* env vars
    assert.throws(
      () =>
        store.createChannel({
          name: 'Reserved Env',
          type: 'webhook',
          webhookUrl: 'env:PV_ENCRYPTION_KEY',
          rules: ['new_spof'],
        }),
      /reserved/,
    );
    assert.throws(
      () =>
        store.createChannel({
          name: 'Non PV Env',
          type: 'webhook',
          webhookUrl: 'env:HOME',
          rules: ['new_spof'],
        }),
      /PV_\[A-Z0-9_\]\+/,
    );

    // Rejects env var not in PV_ALLOWED_ENV_REFS
    assert.throws(
      () =>
        store.createChannel({
          name: 'Unlisted Env',
          type: 'webhook',
          webhookUrl: 'env:PV_UNLISTED_HOOK',
          rules: ['new_spof'],
        }),
      /PV_ALLOWED_ENV_REFS/,
    );

    // Accepts properly allowlisted env:PV_* references (including host-bound signingSecret)
    const created = store.createChannel({
      name: 'Managed Webhook',
      type: 'webhook',
      webhookUrl: 'env:PV_DRIFT_HOOK',
      signingSecret: 'env:PV_DRIFT_SECRET',
      rules: ['new_internet_exposure'],
    });
    assert.equal(created.webhookPreview, 'env:PV_DRIFT_HOOK');
    assert.equal(created.signingSecretConfigured, true);

    // Enterprise mode requires explicit target binding (bare VAR rejected)
    const enterpriseEnv: NodeJS.ProcessEnv = {
      PV_ENTERPRISE_MODE: 'true',
      PV_ALLOWED_ENV_REFS: 'PV_DRIFT_HOOK',
      PV_DRIFT_HOOK: 'https://hooks.example.com/alerts',
    };
    const entStore = new DriftStore({ db, encryptionKeys: keys, env: enterpriseEnv });
    assert.throws(
      () =>
        entStore.createChannel({
          name: 'Enterprise Bare',
          type: 'webhook',
          webhookUrl: 'env:PV_DRIFT_HOOK',
          rules: ['new_spof'],
        }),
      /PV_ALLOWED_ENV_REFS/,
    );
  });

  it('reconcileSecretsForPolicy encrypts legacy plaintext secrets and rejects inline under managed_only', () => {
    const db = new DatabaseSync(':memory:');
    // Create channel in optional mode with no key -> stored plaintext
    const plainStore = new DriftStore({ db, env: {} });
    const ch = plainStore.createChannel({
      name: 'Legacy',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/legacy-token',
      signingSecret: 'legacy-secret',
      rules: ['new_spof'],
    });

    // Adding key and reconciling encrypts at rest
    const keys = makeKeyRing();
    const encStore = new DriftStore({ db, encryptionKeys: keys, env: { PV_REQUIRE_ENCRYPTION_AT_REST: 'true' } });
    const res = encStore.reconcileSecretsForPolicy();
    assert.equal(res.channelsEncrypted, 1);

    const rawRow = db
      .prepare('SELECT webhook_url, signing_secret FROM ee_drift_channels WHERE id = ?')
      .get(ch.id) as { webhook_url: string; signing_secret: string };
    assert.ok(rawRow.webhook_url.startsWith('enc:v1:'));
    assert.ok(rawRow.signing_secret.startsWith('enc:v1:'));

    // Under managed_only, reconcile rejects inline encrypted secret
    const managedStore = new DriftStore({
      db,
      encryptionKeys: keys,
      env: { PV_REQUIRE_MANAGED_SECRETS: 'true' },
    });
    assert.throws(() => managedStore.reconcileSecretsForPolicy(), /PV_REQUIRE_MANAGED_SECRETS/);
  });
});

describe('ee/drift-service egress/SSRF, demo mode, baseline, cooldown, and live HTTP delivery', () => {
  it('blocks SSRF (IMDS, loopback, plaintext HTTP, enterprise HTTP, egress allowlist)', async () => {
    const db = new DatabaseSync(':memory:');
    const keys = makeKeyRing();
    let requestCalls = 0;
    const spyRequest = async (_url: string | URL, _opts?: RequestOptions): Promise<Reply> => {
      requestCalls += 1;
      return { status: 200, headers: {}, body: Buffer.from('ok') };
    };

    const service = new DriftAlertService({
      db,
      encryptionKeys: keys,
      env: {},
      requestFn: spyRequest,
    });

    // Direct create rejections
    for (const badUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'https://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:8080/hook',
      'https://127.0.0.1:8080/hook',
      'http://hooks.example.com/plain',
    ]) {
      assert.throws(() =>
        service.createChannel({
          name: 'Bad',
          type: 'webhook',
          webhookUrl: badUrl,
          rules: ['new_spof'],
        }),
      );
    }

    // Enterprise mode rejects plaintext HTTP even if PV_ALLOW_INSECURE_TLS=true
    const entService = new DriftAlertService({
      db,
      encryptionKeys: keys,
      env: { PV_ENTERPRISE_MODE: 'true', PV_ALLOW_INSECURE_TLS: 'true' },
      requestFn: spyRequest,
    });
    assert.throws(
      () =>
        entService.createChannel({
          name: 'Ent Plain',
          type: 'webhook',
          webhookUrl: 'http://hooks.example.com/plain',
          rules: ['new_spof'],
        }),
      /Plaintext HTTP/,
    );

    // PV_ALLOWED_EGRESS_HOSTS enforcement
    const allowlistService = new DriftAlertService({
      db,
      encryptionKeys: keys,
      env: { PV_ALLOWED_EGRESS_HOSTS: 'hooks.slack.com' },
      requestFn: spyRequest,
    });
    assert.throws(
      () =>
        allowlistService.createChannel({
          name: 'Disallowed Host',
          type: 'webhook',
          webhookUrl: 'https://evil.example.com/hook',
          rules: ['new_spof'],
        }),
      /PV_ALLOWED_EGRESS_HOSTS/,
    );

    // Env-referenced URL pointing at IMDS is blocked at delivery time with status='blocked' and 0 network calls
    const imdsEnv: NodeJS.ProcessEnv = {
      PV_IMDS_HOOK: 'https://169.254.169.254/latest/meta-data/iam/secret-token',
    };
    const imdsService = new DriftAlertService({
      db: new DatabaseSync(':memory:'),
      encryptionKeys: keys,
      env: imdsEnv,
      requestFn: spyRequest,
    });
    const ch = imdsService.createChannel({
      name: 'Env IMDS',
      type: 'webhook',
      webhookUrl: 'env:PV_IMDS_HOOK',
      rules: ['new_internet_exposure'],
    });
    const delivery = await imdsService.testChannel(ch.id);
    assert.equal(delivery.status, 'blocked');
    assert.match(delivery.error ?? '', /blocked|metadata|link-local/i);
    assert.equal((delivery.error ?? '').includes('secret-token'), false);
    assert.equal(requestCalls, 0);
  });

  it('strictly blocks all operations in demo mode with zero network calls', async () => {
    const db = new DatabaseSync(':memory:');
    let requestCalls = 0;
    const service = new DriftAlertService({
      db,
      demoMode: true,
      requestFn: async () => {
        requestCalls += 1;
        return { status: 200, headers: {}, body: Buffer.from('ok') };
      },
    });

    assert.throws(() => service.listChannels(), /demo mode/i);
    assert.throws(
      () =>
        service.createChannel({
          name: 'Demo',
          type: 'webhook',
          webhookUrl: 'https://hooks.example.com/demo',
          rules: ['new_spof'],
        }),
      /demo mode/i,
    );
    assert.throws(() => service.updateChannel('id', { enabled: false }), /demo mode/i);
    assert.throws(() => service.deleteChannel('id'), /demo mode/i);
    assert.throws(() => service.listDeliveries(), /demo mode/i);
    await assert.rejects(() => service.testChannel('id'), /demo mode/i);

    const deliveries = await service.onTopologyUpdated(
      { entities: [entity({ id: 'ing', kind: 'ingress', name: 'public' })], links: [] },
      emptyAccess,
    );
    assert.deepEqual(deliveries, []);
    assert.equal(requestCalls, 0);
  });

  it('silently captures initial baseline, suppresses flapping within cooldown, and masks secrets in errors', async () => {
    const db = new DatabaseSync(':memory:');
    let clockMs = Date.parse('2026-06-01T00:00:00Z');
    const calls: { url: string; body: string }[] = [];
    let failNext = false;

    const service = new DriftAlertService({
      db,
      encryptionKeys: makeKeyRing(),
      env: {},
      now: () => new Date(clockMs),
      getOrganization: () => 'TestOrg',
      requestFn: async (url, opts) => {
        const u = String(url);
        if (failNext) {
          throw new HttpError(502, `${u} failed with secret=my_signing_secret_xyz`);
        }
        calls.push({ url: u, body: String(opts?.body ?? '') });
        return { status: 200, headers: {}, body: Buffer.from('ok') };
      },
    });

    const channel = service.createChannel({
      name: 'Ops Webhook',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/services/SUPER_SECRET_PATH?token=abc',
      signingSecret: 'my_signing_secret_xyz',
      rules: ['entity_status_regression', 'new_internet_exposure'],
      cooldownMinutes: 30,
    });

    const upTopo: Topology = {
      entities: [
        entity({ id: 'svc-1', kind: 'service', name: 'api', status: 'up' }),
        entity({ id: 'existing-ing', kind: 'ingress', name: 'already-public', status: 'up' }),
      ],
      links: [],
    };
    const downTopo: Topology = {
      entities: [
        entity({ id: 'svc-1', kind: 'service', name: 'api', status: 'down' }),
        entity({ id: 'existing-ing', kind: 'ingress', name: 'already-public', status: 'up' }),
      ],
      links: [],
    };

    // 1. Initial baseline: silent (0 deliveries even though existing-ing is exposed)
    assert.deepEqual(await service.onTopologyUpdated(upTopo, emptyAccess), []);
    assert.equal(calls.length, 0);

    // 2. Regression up -> down: delivers 1 alert
    clockMs += 60_000;
    const d1 = await service.onTopologyUpdated(downTopo, emptyAccess);
    assert.equal(d1.length, 1);
    assert.equal(d1[0]!.status, 'succeeded');
    assert.equal(calls.length, 1);

    // 3. Flaps up then down 5 minutes later (within 30m cooldown): suppressed
    clockMs += 2 * 60_000;
    assert.deepEqual(await service.onTopologyUpdated(upTopo, emptyAccess), []);
    clockMs += 3 * 60_000;
    assert.deepEqual(await service.onTopologyUpdated(downTopo, emptyAccess), []);
    assert.equal(calls.length, 1);

    // 4. Flaps up then down 35 minutes after first alert (cooldown expired): fires again!
    clockMs += 31 * 60_000;
    assert.deepEqual(await service.onTopologyUpdated(upTopo, emptyAccess), []);
    clockMs += 60_000;
    const d2 = await service.onTopologyUpdated(downTopo, emptyAccess);
    assert.equal(d2.length, 1);
    assert.equal(d2[0]!.status, 'succeeded');
    assert.equal(calls.length, 2);

    // 5. Upstream error masks both webhook path and signing secret in delivery error
    failNext = true;
    const failedTest = await service.testChannel(channel.id);
    assert.equal(failedTest.status, 'failed');
    assert.equal(failedTest.httpStatus, 502);
    assert.equal((failedTest.error ?? '').includes('SUPER_SECRET_PATH'), false);
    assert.equal((failedTest.error ?? '').includes('my_signing_secret_xyz'), false);
  });

  it('delivers real signed HTTP POST requests to a local stub server and records delivery history', async () => {
    const received: {
      method: string | undefined;
      url: string | undefined;
      headers: http.IncomingHttpHeaders;
      body: string;
    }[] = [];

    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        received.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const webhookUrl = `http://127.0.0.1:${address.port}/hooks/drift`;

    try {
      const db = new DatabaseSync(':memory:');
      const signingSecret = 'live_test_signing_secret_42';
      const localEnv: NodeJS.ProcessEnv = {
        PV_ALLOW_LOOPBACK_EGRESS: 'true',
        PV_ALLOW_INSECURE_TLS: 'true',
      };

      // Uses real default requestFn from src/server/io.ts!
      const service = new DriftAlertService({
        db,
        encryptionKeys: makeKeyRing(),
        env: localEnv,
        getOrganization: () => 'LiveStubOrg',
      });

      const channel = service.createChannel({
        name: 'Local Stub Webhook',
        type: 'webhook',
        webhookUrl,
        signingSecret,
        rules: ['new_internet_exposure', 'entity_status_regression'],
      });

      // 1. Test delivery
      const testDelivery = await service.testChannel(channel.id);
      assert.equal(testDelivery.status, 'succeeded');
      assert.equal(testDelivery.httpStatus, 200);
      assert.equal(testDelivery.test, true);
      assert.equal(received.length, 1);

      const req1 = received[0]!;
      assert.equal(req1.method, 'POST');
      assert.equal(req1.url, '/hooks/drift');
      assert.equal(req1.headers['content-type'], 'application/json');
      const ts1 = String(req1.headers['x-pv-timestamp'] ?? '');
      const sig1 = String(req1.headers['x-pv-signature-256'] ?? '');
      assert.equal(verifyWebhookSignature(req1.body, ts1, sig1, signingSecret), true);
      const parsed1 = JSON.parse(req1.body) as DriftDeliveryPayload;
      assert.equal(parsed1.schemaVersion, 'pv-drift-alert/v1');
      assert.equal(parsed1.organization, 'LiveStubOrg');
      assert.equal(parsed1.test, true);

      // 2. Real drift delivery via onTopologyUpdated
      const t1: Topology = {
        entities: [entity({ id: 'web-1', kind: 'service', name: 'web-frontend', status: 'up' })],
        links: [],
      };
      const t2: Topology = {
        entities: [
          entity({ id: 'web-1', kind: 'service', name: 'web-frontend', status: 'down' }),
          entity({ id: 'ing-1', kind: 'ingress', name: 'web-ingress', ports: ['443'] }),
        ],
        links: [],
      };

      assert.deepEqual(await service.onTopologyUpdated(t1, emptyAccess), []);
      const liveDeliveries = await service.onTopologyUpdated(t2, emptyAccess);
      assert.equal(liveDeliveries.length, 1);
      assert.equal(liveDeliveries[0]!.status, 'succeeded');
      assert.equal(liveDeliveries[0]!.httpStatus, 200);
      assert.equal(liveDeliveries[0]!.eventCount, 2);
      assert.equal(liveDeliveries[0]!.test, false);
      assert.equal(received.length, 2);

      const req2 = received[1]!;
      const ts2 = String(req2.headers['x-pv-timestamp'] ?? '');
      const sig2 = String(req2.headers['x-pv-signature-256'] ?? '');
      assert.equal(verifyWebhookSignature(req2.body, ts2, sig2, signingSecret), true);
      const parsed2 = JSON.parse(req2.body) as DriftDeliveryPayload;
      assert.equal(parsed2.test, false);
      assert.equal(parsed2.events.length, 2);

      // Verify delivery history & channel summary updated
      const history = service.listDeliveries(10);
      assert.equal(history.length, 2);
      assert.equal(history[0]!.test, false);
      assert.equal(history[1]!.test, true);

      const summaries = service.listChannels();
      assert.equal(summaries.length, 1);
      assert.equal(summaries[0]!.lastDeliveryStatus, 'succeeded');
      assert.ok(summaries[0]!.lastDeliveryAt);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
