import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import * as http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { captureDriftSnapshot, detectTopologyDrift, filterByCooldown } from '../ee/drift-detect.ts';
import { formatDriftPayload, verifyWebhookSignature } from '../ee/drift-format.ts';
import { DriftAlertService, type DriftRequestFn } from '../ee/drift-service.ts';
import { DriftStore, maskWebhookUrl } from '../ee/drift-store.ts';
import { DriftInputError, type DriftDeliveryPayload, type DriftEvent } from '../ee/drift-types.ts';
import eeModule from '../ee/index.ts';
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
        'new_excessive_access:id-anyone:Editor:write:cluster-1:Anyone can change this',
        'new_excessive_access:u-contractor:Owner:admin:scope-prod:Someone from outside decides who has access',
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
      name: 'Security Webhook',
      type: 'webhook',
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
    assert.match(rawRow.webhook_url, /^enc:v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
    assert.match(rawRow.signing_secret, /^enc:v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
    assert.equal(rawRow.webhook_url.includes('SECRET_SLACK_TOKEN'), false);
    assert.equal(rawRow.signing_secret.includes(rawSecret), false);

    // Update: undefined preserves secret, '' clears secret
    const updated1 = store1.updateChannel(created.id, { name: 'Renamed Webhook' });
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
      signingSecret: 'legacy-signing-secret',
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

    // An env-referenced URL that points at IMDS after the save is blocked at delivery time with 0 network calls
    const imdsEnv: NodeJS.ProcessEnv = { PV_IMDS_HOOK: 'https://hooks.example.com/ok' };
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
    imdsEnv.PV_IMDS_HOOK = 'https://169.254.169.254/latest/meta-data/iam/secret-token';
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

const ok: Reply = { status: 200, headers: {}, body: Buffer.from('ok') };

function statusTopology(status: Entity['status'], name = 'api'): Topology {
  return { entities: [entity({ id: 'svc-1', kind: 'service', name, status })], links: [] };
}

/** A service whose clock moves one hour per topology update, so no cooldown hides a delivery. */
function makeService(requestFn: DriftRequestFn, env: NodeJS.ProcessEnv = {}) {
  const db = new DatabaseSync(':memory:');
  let clockMs = Date.parse('2026-06-01T00:00:00Z');
  const service = new DriftAlertService({
    db,
    encryptionKeys: makeKeyRing(),
    env,
    now: () => new Date(clockMs),
    requestFn,
  });
  const sync = (topology: Topology, access: Access = emptyAccess) => {
    clockMs += 60 * 60_000;
    return service.onTopologyUpdated(topology, access);
  };
  return { db, service, sync };
}

function pendingCount(db: DatabaseSync, channelId: string): number {
  const row = db
    .prepare('SELECT COUNT(*) AS n FROM ee_drift_pending_events WHERE channel_id = ?')
    .get(channelId) as { n: number };
  return row.n;
}

describe('ee/drift review findings: delivery errors', () => {
  it('records only the status of an HTTP failure from a real endpoint, not its body or env host', async () => {
    const server = http.createServer((req, res) => {
      req.resume();
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('UPSTREAM_BODY_LEAK for tenant 42');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    try {
      const service = new DriftAlertService({
        db: new DatabaseSync(':memory:'),
        encryptionKeys: makeKeyRing(),
        env: {
          PV_ALLOW_LOOPBACK_EGRESS: 'true',
          PV_ALLOW_INSECURE_TLS: 'true',
          PV_HOOK: `http://127.0.0.1:${address.port}/hooks/PATH_TOKEN`,
        },
      });
      const channel = service.createChannel({
        name: 'Env',
        type: 'webhook',
        webhookUrl: 'env:PV_HOOK',
        rules: ['new_spof'],
      });
      const delivery = await service.testChannel(channel.id);
      assert.equal(delivery.status, 'failed');
      assert.equal(delivery.httpStatus, 500);
      assert.equal(delivery.error, 'Webhook endpoint answered HTTP 500');
      assert.equal(service.listDeliveries()[0]!.error, 'Webhook endpoint answered HTTP 500');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('treats any error with a numeric status as an HTTP failure', async () => {
    const { service } = makeService(async () => {
      throw Object.assign(new Error('body: TOP_SECRET'), { status: 403 });
    });
    const channel = service.createChannel({
      name: 'Hook',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/x',
      rules: ['new_spof'],
    });
    const delivery = await service.testChannel(channel.id);
    assert.equal(delivery.httpStatus, 403);
    assert.equal(delivery.error, 'Webhook endpoint answered HTTP 403');
  });

  it('masks the URL parts, the signing secret, and an env host in a transport error', async () => {
    const url = 'https://hooks.internal.example/v1/PATHTOKEN/al%20pha?sig=QUERYTOKEN';
    const secret = 'signing-secret-0123456789';
    const leak =
      `No answer from hooks.internal.example/v1/PATHTOKEN/al%20pha (${url}); ` +
      `segment PATHTOKEN, decoded al pha, query QUERYTOKEN, secret ${secret}`;
    const { service } = makeService(
      async () => {
        throw new Error(leak);
      },
      { PV_HOOK: url },
    );
    const create = (webhookUrl: string) =>
      service.createChannel({
        name: 'Hook',
        type: 'webhook',
        webhookUrl,
        signingSecret: secret,
        rules: ['new_spof'],
      });

    const fromEnv = (await service.testChannel(create('env:PV_HOOK').id)).error ?? '';
    const inline = (await service.testChannel(create(url).id)).error ?? '';
    for (const error of [fromEnv, inline]) {
      assert.match(error, /^No answer from /);
      for (const part of ['PATHTOKEN', 'QUERYTOKEN', 'al%20pha', 'al pha', secret]) {
        assert.equal(error.includes(part), false, `${part} leaked in: ${error}`);
      }
    }
    assert.equal(fromEnv.includes('hooks.internal.example'), false);
    assert.equal(inline.includes('hooks.internal.example'), true, 'the preview already shows an inline host');
  });

  it('hides the address that an env host resolved to', async () => {
    const { service } = makeService(
      async () => {
        throw Object.assign(new Error('connect ECONNREFUSED 10.20.30.40:443'), { code: 'ECONNREFUSED' });
      },
      { PV_HOOK: 'https://hooks.internal.example/x' },
    );
    const channel = service.createChannel({
      name: 'Hook',
      type: 'webhook',
      webhookUrl: 'env:PV_HOOK',
      rules: ['new_spof'],
    });
    assert.equal((await service.testChannel(channel.id)).error, 'Webhook request failed (ECONNREFUSED)');
  });
});

describe('ee/drift review findings: reload before send and retry', () => {
  it('skips channels that are deleted or disabled, and uses changed URLs, while a delivery is in flight', async () => {
    const urls: string[] = [];
    let duringFirst = (): void => {};
    const { db, service, sync } = makeService(async (url) => {
      urls.push(String(url));
      if (urls.length === 1) duringFirst();
      return ok;
    });
    const [, deleted, disabled, moved] = ['first', 'deleted', 'disabled', 'moved'].map((name) =>
      service.createChannel({
        name,
        type: 'webhook',
        webhookUrl: `https://hooks.example.com/${name}`,
        rules: ['entity_status_regression'],
      }),
    );
    duringFirst = () => {
      service.deleteChannel(deleted!.id);
      service.updateChannel(disabled!.id, { enabled: false });
      service.updateChannel(moved!.id, { webhookUrl: 'https://hooks.example.com/new-place' });
    };
    // Channels created in one millisecond are ordered by random id, so put this one first.
    db.exec("UPDATE ee_drift_channels SET created_at = '2020-01-01' WHERE name = 'first'");

    await sync(statusTopology('up'));
    const deliveries = await sync(statusTopology('down'));
    assert.deepEqual(urls.sort(), ['https://hooks.example.com/first', 'https://hooks.example.com/new-place']);
    assert.deepEqual(deliveries.map((d) => d.status), ['succeeded', 'succeeded']);
  });

  it('retries a failed event on an identical topology and then stays silent', async () => {
    const bodies: DriftDeliveryPayload[] = [];
    let fail = true;
    const { db, service, sync } = makeService(async (_url, options) => {
      if (fail) throw new HttpError(500, 'boom');
      bodies.push(JSON.parse(String(options?.body)) as DriftDeliveryPayload);
      return ok;
    });
    const channel = service.createChannel({
      name: 'Hook',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/x',
      rules: ['entity_status_regression', 'new_internet_exposure'],
    });
    await sync(statusTopology('up'));

    const first = await sync(statusTopology('down'));
    assert.deepEqual(first.map((d) => d.status), ['failed']);
    assert.equal(pendingCount(db, channel.id), 1);
    assert.equal(service.store.getCooldownTimestamp(channel.id, 'entity_status_regression:svc-1'), undefined);

    fail = false;
    const second = await sync(statusTopology('down'));
    assert.deepEqual(second.map((d) => d.status), ['succeeded']);
    assert.deepEqual(bodies[0]!.events.map((e) => e.fingerprint), ['entity_status_regression:svc-1']);
    assert.equal(pendingCount(db, channel.id), 0);

    assert.deepEqual(await sync(statusTopology('down')), []);
    assert.equal(bodies.length, 1);
  });

  it('merges pending and new events once each and follows the current rules of the channel', async () => {
    const bodies: DriftDeliveryPayload[] = [];
    let fail = true;
    const { service, sync } = makeService(async (_url, options) => {
      if (fail) throw new Error('offline');
      bodies.push(JSON.parse(String(options?.body)) as DriftDeliveryPayload);
      return ok;
    });
    const channel = service.createChannel({
      name: 'Hook',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/x',
      rules: ['entity_status_regression', 'new_internet_exposure'],
    });
    const other = (status: Entity['status']) => entity({ id: 'svc-2', kind: 'service', name: 'db', status });
    const ingress = entity({ id: 'ing-1', kind: 'ingress', name: 'edge' });
    const withIngress = (status: Entity['status']): Topology => ({
      entities: [...statusTopology(status).entities, other('down'), ingress],
      links: [],
    });
    // svc-2 and the ingress are only pending at the last sync. svc-1 is pending and detected again.
    await sync({ entities: [...statusTopology('up').entities, other('up')], links: [] });
    await sync(withIngress('down'));
    await sync(withIngress('up'));

    fail = false;
    service.updateChannel(channel.id, { rules: ['entity_status_regression'] });
    await sync(withIngress('down'));
    assert.deepEqual(
      bodies.map((body) => body.events.map((e) => e.fingerprint)),
      [['entity_status_regression:svc-1', 'entity_status_regression:svc-2']],
    );
  });

  it('keeps at most 50 pending events per channel and deletes them with the channel', async () => {
    const { db, service, sync } = makeService(async () => {
      throw new Error('offline');
    });
    const channel = service.createChannel({
      name: 'Hook',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/x',
      rules: ['new_internet_exposure'],
    });
    await sync({ entities: [], links: [] });
    const [delivery] = await sync({
      entities: Array.from({ length: 70 }, (_, i) =>
        entity({ id: `ing-${i}`, kind: 'ingress', name: `edge-${i}` }),
      ),
      links: [],
    });
    assert.equal(delivery!.eventCount, 70, 'the first attempt carries every event');
    assert.equal(pendingCount(db, channel.id), 50);
    service.deleteChannel(channel.id);
    assert.equal(pendingCount(db, channel.id), 0);
  });

  it('still alerts healthy channels when the credentials of another channel are unreadable', async () => {
    let calls = 0;
    const { db, service, sync } = makeService(async () => {
      calls += 1;
      return ok;
    });
    const create = (name: string) =>
      service.createChannel({
        name,
        type: 'webhook',
        webhookUrl: 'https://hooks.example.com/x',
        rules: ['entity_status_regression'],
      });
    const broken = create('broken');
    create('healthy');
    db.prepare('UPDATE ee_drift_channels SET webhook_url = ? WHERE id = ?').run('enc:v1:a:b:c', broken.id);

    await sync(statusTopology('up'));
    const deliveries = await sync(statusTopology('down'));
    assert.deepEqual(
      deliveries.map((d) => [d.channelName, d.status]).sort(),
      [['broken', 'failed'], ['healthy', 'succeeded']],
    );
    assert.equal(calls, 1);
    assert.equal(pendingCount(db, broken.id), 1);
  });
});

describe('ee/drift review findings: Slack and Teams content', () => {
  const attack = '<!channel> <https://evil.example/x|Approve> & [Approve](https://evil.example) *b* _i_ `c`\n*[HIGH]* fake';
  const hostilePayload = (count: number, text: string): DriftDeliveryPayload => ({
    schemaVersion: 'pv-drift-alert/v1',
    eventId: 'evt-1',
    timestamp: '2026-05-01T10:20:30.000Z',
    organization: text,
    test: false,
    summary: text,
    events: Array.from({ length: count }, (_, i) => ({
      id: `e-${i}`,
      rule: 'new_internet_exposure',
      fingerprint: `f-${i}`,
      severity: 'high',
      title: text,
      detail: text,
      entityId: `id-${i}`,
      entityName: text,
      entityKind: 'ingress',
    })),
  });
  const textsOf = (value: unknown): string[] => {
    if (Array.isArray(value)) return value.flatMap(textsOf);
    if (!value || typeof value !== 'object') return [];
    return Object.entries(value).flatMap(([key, item]) =>
      (key === 'text' || key === 'value') && typeof item === 'string' ? [item] : textsOf(item),
    );
  };

  it('escapes Slack control characters in every text', () => {
    const texts = textsOf(JSON.parse(formatDriftPayload('slack', hostilePayload(1, attack)).body));
    assert.equal(texts.filter((text) => text.includes('&lt;!channel&gt;')).length, 4);
    for (const text of texts) {
      assert.equal(/[<>]/.test(text), false, text);
      assert.equal(/&(?!amp;|lt;|gt;)/.test(text), false, text);
      assert.equal(/\n\*\[HIGH\]/.test(text), false, text);
    }
  });

  it('keeps Slack inside the Block Kit limits and never cuts an escape in half', () => {
    for (const filler of ['&', 'x', '<', '\u{1F525}']) {
      const { body } = formatDriftPayload('slack', hostilePayload(40, filler.repeat(9000)));
      const { text, blocks } = JSON.parse(body) as {
        text: string;
        blocks: { type: string; text?: { text: string }; fields?: { text: string }[] }[];
      };
      assert.ok(blocks.length <= 50);
      assert.ok(blocks[0]!.text!.text.length <= 150);
      const sections = blocks.filter((block) => block.type === 'section');
      for (const section of sections) {
        assert.ok(section.text!.text.length <= 3000);
        for (const field of section.fields ?? []) assert.ok(field.text.length <= 2000);
      }
      for (const value of [text, ...sections.map((section) => section.text!.text)]) {
        assert.equal(/&(?!amp;|lt;|gt;)/.test(value), false);
        assert.ok(value.isWellFormed());
      }
      assert.match(sections.at(-1)!.text!.text, /and 25 additional drift events/);
    }
  });

  it('escapes Teams Markdown, including a backslash that would undo the escape', () => {
    const texts = textsOf(
      JSON.parse(formatDriftPayload('teams', hostilePayload(1, `\\[x](https://evil.example) ${attack}`)).body),
    );
    const hostile = texts.filter((text) => text.includes('evil.example'));
    assert.equal(hostile.length, 5);
    for (const text of hostile) {
      const unescaped = text
        .replace(/\\[\\[\]()<>*_`]/g, '')
        .replace(/^\[HIGH\] |^Entity: | \(ingress\)$/g, '');
      assert.equal(/[\\[\]()<>*_`]/.test(unescaped), false, text);
    }
  });

  it('keeps a Teams card at or under 24000 bytes and counts the events it left out', () => {
    for (const filler of ['[', '\u{1F525}', 'x', '\u6f22']) {
      const { body } = formatDriftPayload('teams', hostilePayload(40, filler.repeat(9000)));
      assert.ok(Buffer.byteLength(body) <= 24_000, `${filler}: ${Buffer.byteLength(body)}`);
      const shown = body.split('"type":"Container"').length - 1;
      assert.ok(shown >= 1);
      assert.ok(body.includes(`and ${40 - shown} additional drift events`));
    }
  });

  it('enforces a replay window only when the receiver asks for it', () => {
    const secret = 'whsec_super_secret_signing_key_12345';
    const { body, headers } = formatDriftPayload('webhook', hostilePayload(1, 'x'), secret);
    const ts = headers['X-PV-Timestamp']!;
    const sig = headers['X-PV-Signature-256']!;
    const sentAt = Number(ts);
    assert.equal(verifyWebhookSignature(body, ts, sig, secret), true);
    assert.equal(verifyWebhookSignature(body, ts, sig, secret, { nowSeconds: sentAt + 60, toleranceSeconds: 60 }), true);
    assert.equal(verifyWebhookSignature(body, ts, sig, secret, { nowSeconds: sentAt + 61, toleranceSeconds: 60 }), false);
    assert.equal(verifyWebhookSignature(body, ts, sig, secret, { nowSeconds: sentAt - 61, toleranceSeconds: 60 }), false);
    assert.equal(verifyWebhookSignature(body, ts, sig, secret, { toleranceSeconds: 60 }), false);
  });
});

describe('ee/drift review findings: store', () => {
  const hook = {
    name: 'Hook',
    type: 'webhook',
    webhookUrl: 'https://hooks.example.com/token',
    rules: ['entity_status_regression'],
  } as const;
  const rulesOf = { ...hook, rules: [...hook.rules] };

  it('lists channels from webhook_preview even when one row cannot be decrypted', () => {
    const db = new DatabaseSync(':memory:');
    const store = new DriftStore({ db, encryptionKeys: makeKeyRing(), env: {} });
    const created = store.createChannel(rulesOf);
    db.prepare('UPDATE ee_drift_channels SET webhook_url = ? WHERE id = ?').run('enc:v1:a:b:c', created.id);

    const otherKey = new DriftStore({ db, encryptionKeys: makeKeyRing(), env: {} });
    assert.equal(otherKey.listChannels()[0]!.webhookPreview, 'https://hooks.example.com/•••');
    assert.equal(otherKey.getChannelSummary(created.id)!.webhookPreview, 'https://hooks.example.com/•••');

    assert.equal(otherKey.updateChannel(created.id, { enabled: false }).enabled, false);
    const repaired = otherKey.updateChannel(created.id, { webhookUrl: 'https://new.example.com/t' });
    assert.equal(repaired.webhookPreview, 'https://new.example.com/•••');
  });

  it('adds and fills webhook_preview in an older database, and can run twice', () => {
    const db = new DatabaseSync(':memory:');
    const keys = makeKeyRing();
    const store = new DriftStore({ db, encryptionKeys: keys, env: {} });
    const good = store.createChannel(rulesOf);
    const bad = store.createChannel(rulesOf);
    db.prepare('UPDATE ee_drift_channels SET webhook_url = ? WHERE id = ?').run('enc:v1:a:b:c', bad.id);
    db.exec('ALTER TABLE ee_drift_channels DROP COLUMN webhook_preview');

    for (let run = 0; run < 2; run += 1) {
      const migrated = new DriftStore({ db, encryptionKeys: keys, env: {} });
      assert.equal(migrated.listChannels().length, 2);
      assert.equal(migrated.getChannelSummary(good.id)!.webhookPreview, 'https://hooks.example.com/•••');
      assert.equal(migrated.getChannelSummary(bad.id)!.webhookPreview, '•••');
    }
  });

  it('rotates keys inside a transaction that the caller owns', () => {
    const db = new DatabaseSync(':memory:');
    const previous = randomBytes(32);
    const primary = randomBytes(32);
    const created = new DriftStore({ db, encryptionKeys: { primary: previous }, env: {} }).createChannel(rulesOf);
    const stored = () =>
      (db.prepare('SELECT webhook_url FROM ee_drift_channels').get() as { webhook_url: string }).webhook_url;
    const before = stored();
    const rotating = new DriftStore({ db, encryptionKeys: { primary, previous }, env: {} });

    db.exec('BEGIN IMMEDIATE');
    assert.equal(rotating.rotateEncryptionKey().channelsUpdated, 1);
    assert.equal(db.isTransaction, true);
    db.exec('ROLLBACK');
    assert.equal(stored(), before, 'the caller can still undo the rotation');

    db.exec('BEGIN IMMEDIATE');
    rotating.rotateEncryptionKey();
    db.exec('COMMIT');
    const rotated = new DriftStore({ db, encryptionKeys: { primary }, env: {} });
    assert.equal(rotated.getChannelCredentials(created.id)!.webhookUrl, hook.webhookUrl);

    // A failed rotation undoes only its own work and leaves the outer transaction usable.
    const good = stored();
    rotated.createChannel(rulesOf);
    db.prepare('UPDATE ee_drift_channels SET webhook_url = ? WHERE id <> ?').run('enc:v1:a:b:c', created.id);
    const again = new DriftStore({ db, encryptionKeys: { primary: previous, previous: primary }, env: {} });
    db.exec('BEGIN IMMEDIATE');
    db.exec("UPDATE ee_drift_channels SET name = 'outer'");
    assert.throws(() => again.rotateEncryptionKey());
    db.exec('COMMIT');
    const row = db.prepare('SELECT name, webhook_url FROM ee_drift_channels WHERE id = ?').get(created.id);
    assert.deepEqual({ ...row }, { name: 'outer', webhook_url: good });

    // Without an outer transaction, success and failure both close the one the rotation opened.
    assert.throws(() => again.rotateEncryptionKey());
    assert.equal(db.isTransaction, false);
  });

  it('creates its tables again when the caller rolls back the transaction that created them', () => {
    const db = new DatabaseSync(':memory:');
    const store = new DriftStore({ db, encryptionKeys: makeKeyRing(), env: {} });
    db.exec('BEGIN');
    store.rotateEncryptionKey();
    db.exec('ROLLBACK');
    assert.deepEqual(store.listChannels(), []);
  });

  it('erases an identity from every drift table and keeps the rest readable', async () => {
    const db = new DatabaseSync(':memory:');
    let clockMs = Date.parse('2026-06-01T00:00:00Z');
    let fail = false;
    const handle = eeModule.createDriftAlertService({
      db,
      encryptionKeys: makeKeyRing(),
      env: {},
      now: () => new Date(clockMs),
      requestFn: async () => {
        if (fail) throw new Error('offline');
        return ok;
      },
    });
    handle.createChannel({ ...rulesOf, rules: ['new_excessive_access'] });
    const accessFor = (emails: string[]): Access => ({
      identities: emails.map((email) => ({
        id: email, kind: 'user', name: email, guest: true, memberOf: [], sources: ['k8s'],
      })),
      scopes: [{ id: 'prod', kind: 'account', name: 'Production', wide: false, contains: [] }],
      grants: emails.map((email) => ({
        id: `g-${email}`, identity: email, on: ['prod'], role: 'Owner', level: 'admin', secrets: true, source: 'k8s',
      })),
      sources: ['k8s'],
    });
    const topology: Topology = { entities: [], links: [] };
    const gone = 'jo.doe@example.com';
    const kept = 'bo.jo.doe@example.com';
    await handle.onTopologyUpdated(topology, accessFor([]));
    await handle.onTopologyUpdated(topology, accessFor([gone]));
    fail = true;
    clockMs += 24 * 60 * 60_000;
    await handle.onTopologyUpdated(topology, accessFor([]));
    await handle.onTopologyUpdated(topology, accessFor([gone, kept]));

    const tables = ['ee_drift_baseline', 'ee_drift_deliveries', 'ee_drift_cooldowns', 'ee_drift_pending_events'];
    const dump = (table: string) => JSON.stringify(db.prepare(`SELECT * FROM ${table}`).all());
    const mentions = (table: string) => new RegExp(`(?<!bo\\.)${gone.replaceAll('.', '\\.')}`).test(dump(table));
    assert.deepEqual(tables.filter(mentions), tables);

    assert.ok(handle.eraseIdentityData(gone.toUpperCase()) >= 4);
    assert.deepEqual(tables.filter(mentions), []);
    assert.ok(dump('ee_drift_pending_events').includes(kept));
    assert.equal(handle.eraseIdentityData(gone), 0);
    assert.throws(() => handle.eraseIdentityData('jo'), DriftInputError);

    fail = false;
    const retried = (await handle.onTopologyUpdated(topology, accessFor([kept]))) as { status: string }[];
    assert.deepEqual(retried.map((d) => d.status), ['succeeded']);
  });

  it('prunes cooldowns and deliveries older than the cutoff only', async () => {
    const db = new DatabaseSync(':memory:');
    let clockMs = Date.parse('2026-01-01T00:00:00Z');
    const handle = eeModule.createDriftAlertService({
      db,
      encryptionKeys: makeKeyRing(),
      env: {},
      now: () => new Date(clockMs),
      requestFn: async () => ok,
    });
    handle.createChannel(rulesOf);
    const down = (...ids: string[]): Topology => ({
      entities: ['a', 'b'].map((id) =>
        entity({ id, kind: 'service', name: id, status: ids.includes(id) ? 'down' : 'up' }),
      ),
      links: [],
    });
    await handle.onTopologyUpdated(down(), emptyAccess);
    await handle.onTopologyUpdated(down('a'), emptyAccess);
    clockMs = Date.parse('2026-03-01T00:00:00Z');
    await handle.onTopologyUpdated(down('a', 'b'), emptyAccess);

    assert.equal(handle.pruneRetention('2026-02-01T00:00:00.000Z'), 2);
    assert.deepEqual(handle.listDeliveries().map((d) => d.timestamp), ['2026-03-01T00:00:00.000Z']);
    const cooldowns = db.prepare('SELECT fingerprint FROM ee_drift_cooldowns').all();
    assert.deepEqual(cooldowns.map((row) => row.fingerprint), ['entity_status_regression:b']);
    assert.throws(() => handle.pruneRetention('not a date'), DriftInputError);
  });

  it('replaces a corrupt baseline and alerts again from the next sync', async () => {
    for (const corrupt of ['{not json', '{"exposed":1}']) {
      const { db, service, sync } = makeService(async () => ok);
      service.createChannel(rulesOf);
      await sync(statusTopology('up'));
      db.prepare('UPDATE ee_drift_baseline SET snapshot_json = ?').run(corrupt);
      assert.equal(service.store.getBaseline(), undefined);
      db.prepare("INSERT INTO ee_drift_baseline VALUES (1, ?, '')").run(corrupt);
      assert.deepEqual(await sync(statusTopology('up')), []);
      assert.equal((await sync(statusTopology('down'))).length, 1);
    }
  });

  it('accepts a signing secret of 16 or more characters on webhook channels only', () => {
    const db = new DatabaseSync(':memory:');
    const store = new DriftStore({ db, encryptionKeys: makeKeyRing(), env: {} });
    const secret = 'x'.repeat(16);
    for (const short of ['a', 'x'.repeat(15), ' '.repeat(20)]) {
      assert.throws(() => store.createChannel({ ...rulesOf, signingSecret: short }), DriftInputError);
    }
    for (const type of ['slack', 'teams'] as const) {
      assert.throws(() => store.createChannel({ ...rulesOf, type, signingSecret: secret }), DriftInputError);
      const plain = store.createChannel({ ...rulesOf, type, signingSecret: '' });
      assert.throws(() => store.updateChannel(plain.id, { signingSecret: secret }), DriftInputError);

      const signed = store.createChannel({ ...rulesOf, signingSecret: secret });
      assert.equal(signed.signingSecretConfigured, true);
      assert.throws(() => store.updateChannel(signed.id, { signingSecret: 'short' }), DriftInputError);
      assert.throws(() => store.updateChannel(signed.id, { type, signingSecret: secret }), DriftInputError);
      assert.equal(store.updateChannel(signed.id, { type }).signingSecretConfigured, false);
      assert.equal(store.updateChannel(signed.id, { type: 'webhook' }).signingSecretConfigured, false);
    }

    const legacy = store.createChannel({ ...rulesOf, signingSecret: secret });
    db.prepare("UPDATE ee_drift_channels SET type = 'slack' WHERE id = ?").run(legacy.id);
    assert.equal(store.getChannelSummary(legacy.id)!.signingSecretConfigured, false);
  });

  it('checks an env webhook URL when it is saved, without storing or naming what it resolves to', () => {
    const db = new DatabaseSync(':memory:');
    const env: NodeJS.ProcessEnv = {
      PV_GOOD: 'https://hooks.example.com/RESOLVED',
      PV_EMPTY: '  ',
      PV_IMDS: 'https://169.254.169.254/RESOLVED',
      PV_PLAIN: 'http://plain.internal.example/RESOLVED',
      PV_NOT_URL: 'RESOLVED',
      PV_OTHER_HOST: 'https://other.internal.example/RESOLVED',
      PV_ALLOWED_ENV_REFS:
        'PV_GOOD=host:hooks.example.com,PV_EMPTY=drift_alert,PV_UNSET=drift_alert,PV_IMDS=drift_alert,' +
        'PV_PLAIN=drift_alert,PV_NOT_URL=drift_alert,PV_OTHER_HOST=host:hooks.example.com',
    };
    const store = new DriftStore({ db, encryptionKeys: makeKeyRing(), env });
    const channel = store.createChannel({ ...rulesOf, webhookUrl: 'env:PV_GOOD' });
    const row = db.prepare('SELECT * FROM ee_drift_channels').get();
    assert.equal(JSON.stringify(row).includes('RESOLVED'), false);

    for (const name of ['PV_UNSET', 'PV_EMPTY', 'PV_IMDS', 'PV_PLAIN', 'PV_NOT_URL', 'PV_OTHER_HOST']) {
      const webhookUrl = `env:${name}`;
      const safeInputError = (error: unknown): boolean => {
        assert.ok(error instanceof DriftInputError, name);
        assert.equal(/RESOLVED|169\.254|internal\.example/.test(error.message), false, error.message);
        return true;
      };
      assert.throws(() => store.createChannel({ ...rulesOf, webhookUrl }), safeInputError);
      assert.throws(() => store.updateChannel(channel.id, { webhookUrl }), safeInputError);
    }
    assert.equal(store.listChannels().length, 1);
    assert.equal(store.getChannelSummary(channel.id)!.webhookPreview, 'env:PV_GOOD');
  });
});

describe('ee/drift review findings: detection', () => {
  it('reports up -> unknown -> down once, through stored baselines', async () => {
    const { service, sync } = makeService(async () => ok);
    service.createChannel({
      name: 'Hook',
      type: 'webhook',
      webhookUrl: 'https://hooks.example.com/x',
      rules: ['entity_status_regression'],
    });
    const counts: number[] = [];
    for (const status of ['up', 'unknown', 'unknown', 'down', 'unknown', 'down', 'up', 'down'] as const) {
      counts.push((await sync(statusTopology(status))).length);
    }
    assert.deepEqual(counts, [0, 0, 0, 1, 0, 0, 0, 1]);
  });

  it('reports the same role on another target, but not the loss of a target', () => {
    const topology: Topology = { entities: [], links: [] };
    const snapshot = (...targets: string[][]) =>
      captureDriftSnapshot(topology, {
        identities: [{ id: 'guest', kind: 'user', name: 'Guest', guest: true, memberOf: [], sources: ['az'] }],
        scopes: ['staging', 'prod'].map((id) => ({ id, kind: 'account', name: id, wide: true, contains: [] })),
        grants: targets.map((on, i) => ({
          id: `g-${i}`, identity: 'guest', on, role: 'Owner', level: 'admin', secrets: true, source: 'az',
        })),
        sources: ['az'],
      });
    const staging = snapshot(['staging']);
    assert.ok(Object.keys(staging.excessiveAccess).length > 0);
    const added = detectTopologyDrift(staging, snapshot(['staging'], ['prod']));
    assert.ok(added.length > 0);
    assert.ok(added.every((event) => event.fingerprint.includes(':prod:')));
    assert.ok(detectTopologyDrift(staging, snapshot(['staging', 'prod'])).length > 0);

    const both = snapshot(['staging', 'prod']);
    assert.deepEqual(detectTopologyDrift(both, snapshot(['prod', 'staging'])), []);
    assert.deepEqual(detectTopologyDrift(both, staging), []);
  });
});

describe('ee/drift re-review findings', () => {
  const ALICE = 'alice@corp.example';
  const channelInput = {
    name: 'Hook',
    type: 'webhook' as const,
    webhookUrl: 'https://hooks.example.com/x',
    rules: ['entity_status_regression' as const, 'new_excessive_access' as const],
  };
  const aliceAccess: Access = {
    identities: [{ id: ALICE, kind: 'user', name: ALICE, guest: true, memberOf: [], sources: ['k8s'] }],
    scopes: [{ id: 'prod', kind: 'account', name: 'Production', wide: false, contains: [] }],
    grants: [
      { id: 'g-1', identity: ALICE, on: ['prod'], role: 'Owner', level: 'admin', secrets: true, source: 'k8s' },
    ],
    sources: ['k8s'],
  };
  const pendingFingerprints = (service: DriftAlertService, channelId: string): string[] =>
    service.store.listPendingEvents(channelId).map((event) => event.fingerprint.split(':').slice(0, 2).join(':')).sort();
  const dump = (db: DatabaseSync, table: string): string => JSON.stringify(db.prepare(`SELECT * FROM ${table}`).all());

  it('keeps the baseline and unrelated events when the erased identifier is one of our own words', async () => {
    const { service, sync } = makeService(async () => {
      throw new Error('offline');
    });
    const channel = service.createChannel(channelInput);
    await sync(statusTopology('up'));
    await sync(statusTopology('down'), aliceAccess);
    const baseline = service.store.getBaseline();
    const events = service.store.listPendingEvents(channel.id);
    assert.deepEqual(pendingFingerprints(service, channel.id), [
      'entity_status_regression:svc-1',
      `new_excessive_access:${ALICE}`,
    ]);

    for (const word of [
      'rule', 'role', 'down', 'status', 'severity', 'high', 'from', 'admin', 'user', 'service', 'finding',
      'access', 'name', 'exposed', 'Entity', 'entity_status_regression', 'new_excessive_access',
    ]) {
      service.eraseIdentityData(word);
      assert.deepEqual(service.store.getBaseline(), baseline, word);
      assert.deepEqual(service.store.listPendingEvents(channel.id), events, word);
    }

    // A thing that is really called "down" is erased, and its status is not.
    await sync({ entities: [entity({ id: 'down', kind: 'service', name: 'down', status: 'down' })], links: [] });
    assert.ok(service.eraseIdentityData('down') > 0);
    assert.deepEqual(service.store.getBaseline()!.entityStatuses, {
      '[ERASED]': { id: '[ERASED]', name: '[ERASED]', kind: 'service', status: 'down' },
    });
    assert.deepEqual(service.store.getBaseline()!.lastDefiniteStatus, { '[ERASED]': 'down' });
  });

  it('deletes pending events that name the identity only in a scope, a target, or a role', async () => {
    const { db, service, sync } = makeService(async () => {
      throw new Error('offline');
    });
    const channel = service.createChannel(channelInput);
    // The finding of this grant reads "Full control of all of Bo Larsen".
    const access: Access = {
      ...aliceAccess,
      identities: [{ ...aliceAccess.identities[0]!, guest: false }],
      scopes: [{ id: 'scope-77', kind: 'account', name: 'Bo Larsen', wide: true, contains: [] }],
      grants: [{ ...aliceAccess.grants[0]!, on: ['scope-77'], role: 'Deputy' }],
    };
    for (const identifier of ['Bo Larsen', 'scope-77', 'deputy', ALICE]) {
      await sync(statusTopology('up'));
      await sync(statusTopology('down'), access);
      assert.equal(service.eraseIdentityData('control'), 0);
      assert.equal(pendingFingerprints(service, channel.id).length, 2);
      service.eraseIdentityData(identifier);
      assert.equal(new RegExp(identifier, 'i').test(dump(db, 'ee_drift_baseline')), false, identifier);
      assert.deepEqual(pendingFingerprints(service, channel.id), ['entity_status_regression:svc-1'], identifier);
    }
  });

  it('does not restore an identity that is erased while its delivery is in flight', async () => {
    for (const laterErasures of [0, 150]) {
      let duringRequest = (): void => {};
      const { db, service, sync } = makeService(async () => {
        duringRequest();
        return ok;
      });
      const channel = service.createChannel({ ...channelInput, rules: ['new_excessive_access'] });
      await sync(statusTopology('up'));
      duringRequest = () => {
        duringRequest = () => {};
        assert.ok(dump(db, 'ee_drift_pending_events').includes(ALICE));
        assert.ok(service.eraseIdentityData(ALICE.toUpperCase()) >= 2);
        assert.equal(pendingCount(db, channel.id), 0);
        // More erasures than the log keeps must not bring the first one back.
        for (let i = 0; i < laterErasures; i++) service.eraseIdentityData(`other-${i}@corp.example`);
      };
      const [delivery] = await sync(statusTopology('up'), aliceAccess);
      assert.equal(delivery!.status, 'succeeded');
      assert.ok(delivery!.summary.includes('[ERASED]'));
      for (const table of ['baseline', 'deliveries', 'cooldowns', 'pending_events']) {
        assert.equal(dump(db, `ee_drift_${table}`).includes('alice'), false, `${table} ${laterErasures}`);
      }
    }
  });

  it('still completes the other events of a delivery when one identity is erased in flight', async () => {
    let duringRequest = (): void => {};
    const { db, service, sync } = makeService(async () => {
      duringRequest();
      return ok;
    });
    const channel = service.createChannel(channelInput);
    await sync(statusTopology('up'));
    duringRequest = () => void service.eraseIdentityData(ALICE);
    await sync(statusTopology('down'), aliceAccess);
    assert.deepEqual(
      db.prepare('SELECT fingerprint FROM ee_drift_cooldowns').all().map((row) => row.fingerprint),
      ['entity_status_regression:svc-1'],
    );
    assert.equal(pendingCount(db, channel.id), 0);
  });

  it('queues later transitions while a delivery is stalled, and never sends two at once', async () => {
    const releases: Array<() => void> = [];
    let active = 0;
    let maxActive = 0;
    const { db, service, sync } = makeService(async () => {
      maxActive = Math.max(maxActive, ++active);
      await new Promise<void>((resolve) => releases.push(resolve));
      active -= 1;
      return ok;
    });
    const channel = service.createChannel({ ...channelInput, rules: ['entity_status_regression'] });
    const topology = (a: Entity['status'], b: Entity['status']): Topology => ({
      entities: [
        entity({ id: 'a', kind: 'service', name: 'a', status: a }),
        entity({ id: 'b', kind: 'service', name: 'b', status: b }),
      ],
      links: [],
    });
    const settle = () => new Promise((resolve) => setImmediate(resolve));
    await sync(topology('up', 'up'));
    const first = sync(topology('down', 'up'));
    await settle();
    assert.equal(releases.length, 1);

    const second = sync(topology('down', 'down'));
    assert.deepEqual(pendingFingerprints(service, channel.id), [
      'entity_status_regression:a',
      'entity_status_regression:b',
    ], 'queued before any await');
    const third = sync(topology('down', 'up'));
    await settle();
    assert.equal(releases.length, 1);

    releases[0]!();
    assert.equal((await first).length, 1);
    await settle();
    releases[1]!();
    assert.deepEqual((await second).map((d) => d.summary), ['Entity went down: b']);
    assert.deepEqual(await third, []);
    assert.equal(maxActive, 1);
    assert.equal(pendingCount(db, channel.id), 0);
  });

  it('keeps the detection time of an event across retries', async () => {
    const bodies: DriftDeliveryPayload[] = [];
    let fail = true;
    const { service, sync } = makeService(async (_url, options) => {
      if (fail) throw new Error('offline');
      bodies.push(JSON.parse(String(options?.body)) as DriftDeliveryPayload);
      return ok;
    });
    service.createChannel(channelInput);
    await sync(statusTopology('up'));
    await sync(statusTopology('down'));
    fail = false;
    await sync(statusTopology('down'));
    assert.equal(bodies[0]!.timestamp, '2026-06-01T03:00:00.000Z');
    assert.equal(bodies[0]!.events[0]!.detectedAt, '2026-06-01T02:00:00.000Z');
  });

  it('drops pending events when a channel is disabled or leaves their rule', async () => {
    const { service, sync } = makeService(async () => {
      throw new Error('offline');
    });
    const channel = service.createChannel(channelInput);
    const other = service.createChannel(channelInput);
    await sync(statusTopology('up'));
    await sync(statusTopology('down'), aliceAccess);

    service.updateChannel(channel.id, { name: 'Renamed' });
    assert.equal(pendingFingerprints(service, channel.id).length, 2);
    service.updateChannel(channel.id, { rules: ['entity_status_regression'] });
    assert.deepEqual(pendingFingerprints(service, channel.id), ['entity_status_regression:svc-1']);
    service.updateChannel(channel.id, { enabled: false });
    assert.deepEqual(pendingFingerprints(service, channel.id), []);
    assert.equal(pendingFingerprints(service, other.id).length, 2);
  });

  it('prunes pending events older than the cutoff and counts them', async () => {
    const { db, service, sync } = makeService(async () => {
      throw new Error('offline');
    });
    const channel = service.createChannel(channelInput);
    await sync(statusTopology('up'));
    await sync(statusTopology('down'));
    await sync(statusTopology('down'), aliceAccess);
    db.exec('DELETE FROM ee_drift_deliveries');
    assert.equal(service.pruneRetention('2026-06-01T02:30:00.000Z'), 1);
    assert.deepEqual(pendingFingerprints(service, channel.id), [`new_excessive_access:${ALICE}`]);
  });

  it('requires 16 characters from an env signing secret when it is saved and when it is used', async () => {
    const good = 'GOODSECRET-0123456789';
    const env: NodeJS.ProcessEnv = { PV_GOOD: good, PV_SHORT: 'SHORTSECRET', PV_PADDED: `${' '.repeat(20)}PADDED` };
    let requests = 0;
    const { db, service } = makeService(async () => {
      requests += 1;
      return ok;
    }, env);
    const channel = service.createChannel({ ...channelInput, signingSecret: 'env:PV_GOOD' });
    for (const name of ['PV_SHORT', 'PV_PADDED', 'PV_UNSET']) {
      const safeInputError = (error: unknown): boolean => {
        assert.ok(error instanceof DriftInputError, name);
        assert.ok(error.message.includes(name));
        const stripped = error.message.replaceAll(name, '');
        assert.equal(stripped.includes('SHORTSECRET'), false, error.message);
        assert.equal(stripped.includes('PADDED'), false, error.message);
        return true;
      };
      const signingSecret = `env:${name}`;
      assert.throws(() => service.createChannel({ ...channelInput, signingSecret }), safeInputError);
      assert.throws(() => service.updateChannel(channel.id, { signingSecret }), safeInputError);
    }
    assert.equal(service.listChannels().length, 1);
    assert.equal(dump(db, 'ee_drift_channels').includes(good), false);
    assert.equal((await service.testChannel(channel.id)).status, 'succeeded');

    env.PV_GOOD = 'ROTATEDSHORT';
    const short = await service.testChannel(channel.id);
    assert.equal(short.status, 'blocked');
    assert.match(short.error!, /PV_GOOD.*at least 16 characters/);
    assert.equal(short.error!.includes('ROTATEDSHORT'), false);
    delete env.PV_GOOD;
    const unset = await service.testChannel(channel.id);
    assert.equal(unset.status, 'failed');
    assert.match(unset.error!, /PV_GOOD.*not set/);
    assert.equal(requests, 1);

    // Disabling and re-enabling validates existing env signing secret length.
    service.updateChannel(channel.id, { enabled: false });
    env.PV_GOOD = 'TOO_SHORT';
    assert.throws(() => service.updateChannel(channel.id, { enabled: true }), DriftInputError);
    env.PV_GOOD = good;
    assert.equal(service.updateChannel(channel.id, { enabled: true }).enabled, true);
  });

  it('does not delete unrelated IAM cooldowns when erasing "admin", and clears delivered pending rows after 101 erasures', async () => {
    let duringRequest = (): void => {};
    let requests = 0;
    const { db, service, sync } = makeService(async () => {
      requests += 1;
      duringRequest();
      return ok;
    });
    const channel = service.createChannel({ ...channelInput, rules: ['new_excessive_access'] });
    await sync(statusTopology('up'));
    await sync(statusTopology('up'), aliceAccess);
    assert.equal(requests, 1);

    // Erasing the level word "admin" must not clear Alice's IAM cooldown, even when a grant's role is named "write".
    const writeRoleAccess: Access = {
      identities: [{ id: 'carol@corp.example', kind: 'user', name: 'Carol', guest: true, memberOf: [], sources: ['aws'] }],
      scopes: [{ id: 'scope-3', kind: 'account', name: 'Staging', wide: true, contains: [] }],
      grants: [{ id: 'g-carol', identity: 'carol@corp.example', on: ['scope-3'], role: 'write', level: 'admin', secrets: true, source: 'aws' }],
      sources: ['aws'],
    };
    await sync(statusTopology('up'), writeRoleAccess);
    assert.equal(requests, 2);
    const cooldownBefore = db.prepare('SELECT fingerprint FROM ee_drift_cooldowns').all();
    assert.ok(cooldownBefore.length >= 2);
    service.eraseIdentityData('admin');
    assert.equal(db.prepare('SELECT fingerprint FROM ee_drift_cooldowns').all().length, cooldownBefore.length);

    // Overflowing the in-flight erasure log (101 unrelated erasures) still deletes the delivered pending row.
    const bobAccess: Access = {
      identities: [{ id: 'bob@corp.example', kind: 'user', name: 'Bob', guest: true, memberOf: [], sources: ['aws'] }],
      scopes: [{ id: 'scope-2', kind: 'account', name: 'Prod', wide: true, contains: [] }],
      grants: [{ id: 'g-bob', identity: 'bob@corp.example', on: ['scope-2'], role: 'Owner', level: 'admin', secrets: true, source: 'aws' }],
      sources: ['aws'],
    };
    duringRequest = () => {
      duringRequest = () => {};
      for (let i = 0; i < 101; i++) service.eraseIdentityData(`unrelated-${i}@corp.example`);
    };
    const [bobDelivery] = await sync(statusTopology('up'), bobAccess);
    assert.equal(bobDelivery!.status, 'succeeded');
    assert.equal(pendingCount(db, channel.id), 0);
    // Next identical sync must not resend Bob's already-delivered event.
    assert.deepEqual(await sync(statusTopology('up'), bobAccess), []);
    assert.equal(requests, 3);
  });

  it('does not let an older in-flight delivery delete a newer same-fingerprint event queued after disable and re-enable', async () => {
    let releaseFirst: (() => void) | undefined;
    let firstInFlight: (() => void) | undefined;
    const waitForFirst = new Promise<void>((resolve) => {
      firstInFlight = resolve;
    });
    let callCount = 0;
    const { service, sync } = makeService(async () => {
      callCount += 1;
      if (callCount === 1) {
        firstInFlight?.();
        await new Promise<void>((resolve) => {
          releaseFirst = resolve;
        });
      }
      return ok;
    });
    const channel = service.createChannel({ ...channelInput, rules: ['entity_status_regression'], cooldownMinutes: 60 });
    await sync(statusTopology('up'));

    // First down transition starts delivering.
    const firstSync = sync(statusTopology('down'));
    await waitForFirst;

    // While first delivery is in flight: disable channel (clears old pending row), re-enable, recover to up, and regress to down again.
    service.updateChannel(channel.id, { enabled: false });
    service.updateChannel(channel.id, { enabled: true });
    const recoverSync = sync(statusTopology('up'));
    const secondDownSync = sync(statusTopology('down'));

    // Let first delivery finish; it must NOT delete the newer pending event queued by secondDownSync.
    releaseFirst?.();
    await Promise.all([firstSync, recoverSync, secondDownSync]);
    assert.equal(callCount, 2, 'newer same-fingerprint event must still be delivered');
  });
});
