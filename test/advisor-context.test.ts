import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { parse } from 'yaml';
import { inventorySnapshot } from '../src/server/connectors/inventory.ts';
import { resolveSources } from '../src/server/resolve.ts';
import { Store } from '../src/server/store.ts';
import type { Access, Grant, Identity, Scope } from '../src/shared/access.ts';
import {
  AI_PROVIDERS,
  advisorConfigInputSchema,
  aiResponseSchema,
  analyzeRequestSchema,
  buildPlatformContext,
  detectPlatforms,
  sanitizeAdvisorConfig,
  type AdvisorReport,
  type StoredAdvisorConfig,
} from '../src/shared/advisor.ts';
import type { Entity, Link, Topology } from '../src/shared/model.ts';

const tempDir = mkdtempSync(join(tmpdir(), 'pv-advisor-test-'));
after(() => rmSync(tempDir, { recursive: true, force: true }));

const emptyTopology: Topology = { entities: [], links: [] };
const emptyAccess: Access = { identities: [], scopes: [], grants: [], sources: [] };

const makeEntity = (overrides: Partial<Entity> & Pick<Entity, 'id' | 'kind' | 'name'>): Entity => ({
  status: 'up',
  addresses: [],
  ports: [],
  attributes: {},
  sources: ['c0'],
  ...overrides,
});

const makeLink = (from: string, to: string, overrides: Partial<Link> = {}): Link => ({
  id: `${from}>${to}`,
  from,
  to,
  relation: 'depends_on',
  evidence: 'declared',
  redundant: false,
  sources: ['c0'],
  ...overrides,
});

describe('detectPlatforms', () => {
  test('Azure connector puts azure_caf_lz first alongside zero_trust and iso_27001', () => {
    const result = detectPlatforms([{ type: 'azure', enabled: true }], emptyTopology);
    assert.deepEqual(result.platforms, ['Microsoft Azure']);
    assert.deepEqual(result.recommendedFrameworks, ['azure_caf_lz', 'zero_trust', 'iso_27001']);
  });

  test('Azure entities are detected even without an Azure connector', () => {
    const topology: Topology = {
      entities: [
        makeEntity({
          id: 'c0:/subscriptions/sub-1/resourcegroups/rg-prod/providers/microsoft.sql/servers/sql1',
          kind: 'database',
          name: 'sql1',
          group: 'rg-prod',
          attributes: { Type: 'SQL server', Location: 'westeurope' },
        }),
      ],
      links: [],
    };
    const result = detectPlatforms([], topology);
    assert.equal(result.recommendedFrameworks[0], 'azure_caf_lz');
    assert.ok(result.recommendedFrameworks.includes('zero_trust'));
    assert.ok(result.recommendedFrameworks.includes('iso_27001'));
    assert.ok(result.platforms.includes('Microsoft Azure'));
  });

  test('AWS connector recommends aws_caf with zero_trust and iso_27001', () => {
    const result = detectPlatforms([{ type: 'aws', enabled: true }], emptyTopology);
    assert.deepEqual(result.platforms, ['Amazon Web Services']);
    assert.deepEqual(result.recommendedFrameworks, ['aws_caf', 'zero_trust', 'iso_27001']);
  });

  test('multi-cloud Azure + AWS + Kubernetes includes all three plus Zero Trust and ISO 27001 with Azure first', () => {
    const result = detectPlatforms(
      [
        { type: 'kubernetes', enabled: true },
        { type: 'aws', enabled: true },
        { type: 'azure', enabled: true },
      ],
      emptyTopology,
    );
    assert.equal(result.recommendedFrameworks[0], 'azure_caf_lz');
    assert.deepEqual(result.recommendedFrameworks, ['azure_caf_lz', 'aws_caf', 'cncf_k8s', 'zero_trust', 'iso_27001']);
    assert.deepEqual(result.platforms, ['Microsoft Azure', 'Amazon Web Services', 'Kubernetes']);
  });

  test('on-prem and network connectors recommend hybrid_platform', () => {
    for (const type of ['proxmox', 'vsphere', 'linux', 'docker', 'unifi', 'tailscale', 'cloudflare', 'terraform', 'inventory', 'push']) {
      const result = detectPlatforms([{ type, enabled: true }], emptyTopology);
      assert.deepEqual(result.recommendedFrameworks, ['hybrid_platform', 'zero_trust', 'iso_27001'], `expected hybrid_platform for ${type}`);
      assert.deepEqual(result.platforms, ['Hybrid / On-Premises']);
    }
  });

  test('disabled connectors are ignored while baseline frameworks remain recommended', () => {
    const result = detectPlatforms(
      [
        { type: 'azure', enabled: false },
        { type: 'aws', enabled: false },
      ],
      emptyTopology,
    );
    assert.deepEqual(result.platforms, []);
    assert.deepEqual(result.recommendedFrameworks, ['zero_trust', 'iso_27001']);
  });
});

describe('buildPlatformContext', () => {
  test('computes real SPOFs via failure simulation and ignores resilient replicas', () => {
    const topology: Topology = {
      entities: [
        makeEntity({ id: 'lb', kind: 'load_balancer', name: 'public-lb', addresses: ['203.0.113.10'], ports: ['443'] }),
        makeEntity({ id: 'app-1', kind: 'app', name: 'app-1' }),
        makeEntity({ id: 'app-2', kind: 'app', name: 'app-2' }),
        makeEntity({ id: 'db', kind: 'database', name: 'orders-db' }),
        makeEntity({ id: 'storage', kind: 'storage', name: 'san-01' }),
        makeEntity({ id: 'internet', kind: 'internet', name: 'Internet', status: 'unknown' }),
        makeEntity({ id: 'ext-pay', kind: 'external', name: 'api.payments.example', status: 'unknown' }),
        makeEntity({ id: 'broken', kind: 'service', name: 'stale-worker', status: 'down' }),
      ],
      links: [
        makeLink('internet', 'lb', { relation: 'routes_to' }),
        makeLink('lb', 'app-1', { relation: 'routes_to', redundant: true }),
        makeLink('lb', 'app-2', { relation: 'routes_to', redundant: true }),
        makeLink('app-1', 'db'),
        makeLink('app-2', 'db'),
        makeLink('app-1', 'ext-pay', { relation: 'connects_to', evidence: 'observed' }),
        makeLink('db', 'storage'),
      ],
    };

    const ctx = buildPlatformContext({
      topology,
      access: emptyAccess,
      connectors: [
        { id: 'c0', type: 'azure', name: 'Prod Azure', enabled: true },
        { id: 'c1', type: 'aws', name: 'Disabled AWS', enabled: false },
      ],
    });

    assert.deepEqual(ctx.connectors, [{ name: 'Prod Azure', type: 'azure' }]);
    assert.equal(ctx.stats.entities, 8);
    assert.equal(ctx.stats.links, 7);
    assert.equal(ctx.stats.singlePointsOfFailure, 2);

    assert.deepEqual(ctx.singlePointsOfFailure, [
      { id: 'storage', name: 'san-01', kind: 'storage', downCount: 4, atRiskCount: 0 },
      { id: 'db', name: 'orders-db', kind: 'database', downCount: 3, atRiskCount: 0 },
    ]);

    assert.deepEqual(
      ctx.internetExposed.map((e) => ({ id: e.id, reason: e.exposureReason })),
      [
        { id: 'lb', reason: 'both' },
        { id: 'app-1', reason: 'external_link' },
      ],
    );

    assert.equal(ctx.unhealthyEntities[0]!.id, 'broken');
    assert.equal(ctx.unhealthyEntities[0]!.status, 'down');
  });

  test('detects a surviving replica as a SPOF when its peer is already down', () => {
    const topology: Topology = {
      entities: [
        makeEntity({ id: 'lb', kind: 'load_balancer', name: 'edge-lb' }),
        makeEntity({ id: 'web-1', kind: 'vm', name: 'web-1', status: 'up' }),
        makeEntity({ id: 'web-2', kind: 'vm', name: 'web-2', status: 'down' }),
      ],
      links: [
        makeLink('lb', 'web-1', { relation: 'routes_to', redundant: true }),
        makeLink('lb', 'web-2', { relation: 'routes_to', redundant: true }),
      ],
    };
    const ctx = buildPlatformContext({ topology, access: emptyAccess, connectors: [] });
    assert.ok(ctx.singlePointsOfFailure.some((s) => s.id === 'web-1' && s.downCount === 1));
  });

  test('computes real IAM findings via auditAccess sorted by severity with real identity and scope metadata', () => {
    const prodScope: Scope = { id: 'sub-prod', kind: 'Subscription', name: 'Production', wide: true, contains: ['rg-app'] };
    const rgScope: Scope = { id: 'rg-app', kind: 'Resource group', name: 'App RG', wide: false, contains: ['db-1'] };
    const identities: Identity[] = [
      { id: 'grp-admins', kind: 'group', name: 'Cloud Admins', guest: false, memberOf: [], sources: ['c0'] },
      { id: 'user-alice', kind: 'user', name: 'Alice', email: 'alice@example.com', guest: false, memberOf: ['grp-admins'], sources: ['c0'] },
      { id: 'user-guest', kind: 'user', name: 'External Bob', email: 'bob@vendor.example', guest: true, memberOf: ['grp-devs'], sources: ['c0'] },
      { id: 'grp-devs', kind: 'group', name: 'App Devs', guest: false, memberOf: [], sources: ['c0'] },
      { id: 'svc-ci', kind: 'service', name: 'ci-deployer', guest: false, memberOf: [], sources: ['c0'] },
      { id: 'anyone', kind: 'anyone', name: 'Public Internet', guest: false, memberOf: [], sources: ['c0'] },
    ];
    const grants: Grant[] = [
      { id: 'g1', identity: 'grp-admins', on: ['sub-prod'], role: 'Owner', level: 'admin', secrets: true, source: 'c0' },
      { id: 'g2', identity: 'grp-devs', on: ['rg-app'], role: 'Contributor', level: 'write', secrets: false, source: 'c0' },
      { id: 'g3', identity: 'svc-ci', on: ['sub-prod'], role: 'Key Vault Reader', level: 'read', secrets: true, source: 'c0' },
      { id: 'g4', identity: 'anyone', on: ['db-1'], role: 'Public Admin', level: 'write', secrets: false, source: 'c0' },
    ];

    const topology: Topology = {
      entities: [makeEntity({ id: 'db-1', kind: 'database', name: 'customers-db' })],
      links: [],
    };
    const access: Access = { identities, scopes: [prodScope, rgScope], grants, sources: ['c0'] };

    const ctx = buildPlatformContext({
      topology,
      access,
      connectors: [{ id: 'c0', type: 'azure', name: 'Azure Prod', enabled: true }],
    });

    assert.equal(ctx.accessSummary.identityCount, 6);
    assert.equal(ctx.accessSummary.scopeCount, 2);
    assert.equal(ctx.accessSummary.grantCount, 4);
    assert.deepEqual(ctx.accessSummary.wideScopes.map((s) => s.id), ['sub-prod']);
    assert.equal(ctx.stats.accessFindings, ctx.accessSummary.topFindings.length);

    // High findings come before medium findings.
    const severities = ctx.accessSummary.topFindings.map((f) => f.severity);
    assert.deepEqual(severities, ['high', 'high', 'medium', 'medium']);

    const ownerFinding = ctx.accessSummary.topFindings.find((f) => f.identityId === 'grp-admins');
    assert.ok(ownerFinding);
    assert.equal(ownerFinding.severity, 'high');
    assert.equal(ownerFinding.level, 'admin');
    assert.equal(ownerFinding.secrets, true);
    assert.deepEqual(ownerFinding.scopeNames, ['Production']);

    // Guest inheriting write through grp-devs is specifically surfaced even though grp-devs itself has no findings.
    const guestFinding = ctx.accessSummary.topFindings.find((f) => f.identityId === 'user-guest');
    assert.ok(guestFinding);
    assert.equal(guestFinding.guest, true);
    assert.equal(guestFinding.severity, 'medium');
    assert.deepEqual(guestFinding.scopeNames, ['App RG']);

    // Public write on db-1 resolves entity name 'customers-db'.
    const publicFinding = ctx.accessSummary.topFindings.find((f) => f.identityId === 'anyone');
    assert.ok(publicFinding);
    assert.equal(publicFinding.severity, 'high');
    assert.deepEqual(publicFinding.scopeNames, ['customers-db']);
  });

  test('caps large topologies and access datasets while preserving valid IDs and total stats', () => {
    const entities: Entity[] = [];
    const links: Link[] = [];
    for (let i = 0; i < 30; i++) {
      entities.push(makeEntity({ id: `db-${i}`, kind: 'database', name: `db-${i}`, status: i < 25 ? 'down' : 'up' }));
      entities.push(makeEntity({ id: `app-${i}`, kind: 'app', name: `app-${i}` }));
      links.push(makeLink(`app-${i}`, `db-${i}`));
    }
    for (let i = 0; i < 35; i++) {
      entities.push(makeEntity({ id: `ing-${i}`, kind: 'ingress', name: `ing-${i}`, ports: ['443'] }));
    }
    for (let i = 0; i < 30; i++) {
      entities.push(makeEntity({ id: `vm-${i}`, kind: 'vm', name: `vm-${i}`, status: 'up' }));
    }

    const wideScope: Scope = { id: 'org', kind: 'Account', name: 'Org', wide: true, contains: [] };
    const identities: Identity[] = [];
    const grants: Grant[] = [];
    for (let i = 0; i < 50; i++) {
      identities.push({ id: `user-${i}`, kind: 'user', name: `User ${i}`, guest: false, memberOf: [], sources: ['c0'] });
      grants.push({ id: `g-${i}`, identity: `user-${i}`, on: ['org'], role: 'Owner', level: 'admin', secrets: true, source: 'c0' });
    }

    const ctx = buildPlatformContext({
      topology: { entities, links },
      access: { identities, scopes: [wideScope], grants, sources: ['c0'] },
      connectors: [{ id: 'c0', type: 'aws', name: 'Large AWS', enabled: true }],
    });

    assert.equal(ctx.stats.entities, 125);
    assert.equal(ctx.stats.singlePointsOfFailure, 30);
    assert.equal(ctx.singlePointsOfFailure.length, 20);
    assert.equal(ctx.internetExposed.length, 25);
    assert.equal(ctx.unhealthyEntities.length, 20);
    assert.equal(ctx.stats.accessFindings, 50);
    assert.equal(ctx.accessSummary.topFindings.length, 35);
    assert.equal(ctx.sampleEntities.length, 60);

    const entityIds = new Set(entities.map((e) => e.id));
    for (const sample of ctx.sampleEntities) assert.ok(entityIds.has(sample.id));
    for (const spof of ctx.singlePointsOfFailure) {
      assert.ok(entityIds.has(spof.id));
      assert.ok(ctx.sampleEntities.some((s) => s.id === spof.id), 'SPOFs are prioritized into sampleEntities');
    }
    const identityIds = new Set(identities.map((i) => i.id));
    for (const finding of ctx.accessSummary.topFindings) assert.ok(identityIds.has(finding.identityId));
  });

  test('produces real SPOFs and IAM findings on the example company inventory', () => {
    const resolved = resolveSources([
      {
        connectorId: 'demo',
        snapshot: inventorySnapshot(parse(readFileSync(new URL('../examples/company.yaml', import.meta.url), 'utf8'))),
      },
    ]);
    const ctx = buildPlatformContext({
      topology: resolved.topology,
      access: resolved.access,
      connectors: [{ id: 'demo', type: 'inventory', name: 'Company Demo', enabled: true }],
    });

    assert.ok(ctx.detection.recommendedFrameworks.includes('hybrid_platform'));
    assert.ok(ctx.singlePointsOfFailure.length > 0);
    assert.ok(ctx.accessSummary.topFindings.some((f) => f.identityId === 'email:robin@consultancy.example' && f.guest));
    assert.ok(ctx.unhealthyEntities.some((e) => e.name === 'Warehouse sync' && e.status === 'down'));
  });
});

describe('advisor schemas and config sanitization', () => {
  test('validates provider config inputs and rejects invalid Azure or URL payloads', () => {
    assert.equal(advisorConfigInputSchema.safeParse({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-test' }).success, true);
    assert.equal(
      advisorConfigInputSchema.safeParse({
        provider: 'azure_openai',
        model: 'gpt-4.1',
        baseUrl: 'https://contoso.openai.azure.com',
        deployment: 'gpt41-prod',
        apiVersion: '2024-10-21',
        apiKey: 'secret',
      }).success,
      true,
    );
    assert.equal(
      advisorConfigInputSchema.safeParse({ provider: 'azure_openai', model: 'gpt-4.1' }).success,
      false,
      'Azure OpenAI requires baseUrl and deployment',
    );
    assert.equal(
      advisorConfigInputSchema.safeParse({ provider: 'openai_compatible', model: 'llama3.3', baseUrl: 'ftp://bad-scheme' }).success,
      false,
    );
    assert.equal(
      advisorConfigInputSchema.safeParse({ provider: 'openai', model: 'gpt-4.1', extraField: true }).success,
      false,
    );
  });

  test('sanitizeAdvisorConfig never exposes apiKey and computes configured state from provider metadata', () => {
    const stored: StoredAdvisorConfig = {
      provider: 'openai',
      model: AI_PROVIDERS.openai.defaultModel,
      baseUrl: '',
      deployment: '',
      apiVersion: '',
      apiKey: 'sk-super-secret-value',
    };
    const sanitized = sanitizeAdvisorConfig(stored);
    assert.equal('apiKey' in sanitized, false);
    assert.doesNotMatch(JSON.stringify(sanitized), /sk-super-secret-value/);
    assert.equal(sanitized.apiKeySet, true);
    assert.equal(sanitized.configured, true);

    const localOllama = sanitizeAdvisorConfig({
      provider: 'openai_compatible',
      model: 'llama3.3',
      baseUrl: 'http://localhost:11434/v1',
      deployment: '',
      apiVersion: '',
      apiKey: '',
    });
    assert.equal(localOllama.apiKeySet, false);
    assert.equal(localOllama.configured, true);

    const unconfigured = sanitizeAdvisorConfig(undefined);
    assert.equal(unconfigured.configured, false);
  });

  test('analyzeRequestSchema enforces focus limit and aiResponseSchema validates structured output', () => {
    assert.equal(analyzeRequestSchema.safeParse({ frameworks: ['azure_caf_lz'], pillars: ['iam'], focus: 'Focus on Entra ID' }).success, true);
    assert.equal(analyzeRequestSchema.safeParse({ focus: 'x'.repeat(1001) }).success, false);

    const parsed = aiResponseSchema.parse({
      executiveSummary: 'High privilege and database SPOFs require remediation.',
      recommendations: [
        {
          id: 'rec-1',
          title: 'Scope subscription Owner assignments via PIM',
          severity: 'high',
          pillar: 'iam',
          framework: 'azure_caf_lz',
          controlRef: 'ALZ-IAM-01 / ISO 27001 A.8.2',
          summary: 'Replace standing subscription Owner roles with PIM eligible assignments.',
          rationale: 'Standing wide admin access violates least privilege and Zero Trust.',
          steps: ['Enable Entra ID PIM', 'Convert permanent Owner assignments to eligible'],
          effort: 'medium',
        },
      ],
    });
    assert.deepEqual(parsed.recommendations[0]!.affectedEntities, []);
    assert.deepEqual(parsed.recommendations[0]!.affectedIdentities, []);
  });
});

describe('Store advisor persistence', () => {
  test('round-trips advisor config and reports across reopen and supports clearing reports', () => {
    const dir = join(tempDir, 'store-roundtrip');
    const store = new Store(dir);

    assert.equal(store.getAdvisorConfig(), undefined);
    assert.equal(store.getLatestAdvisorReport(), undefined);

    const initialConfig: StoredAdvisorConfig = {
      provider: 'anthropic',
      model: 'claude-sonnet-4-5',
      baseUrl: '',
      deployment: '',
      apiVersion: '',
      apiKey: 'sk-ant-1',
    };
    store.saveAdvisorConfig(initialConfig);
    assert.deepEqual(store.getAdvisorConfig(), initialConfig);

    const updatedConfig: StoredAdvisorConfig = {
      provider: 'azure_openai',
      model: 'gpt-4.1',
      baseUrl: 'https://contoso.openai.azure.com',
      deployment: 'advisor-gpt41',
      apiVersion: '2024-10-21',
      apiKey: 'az-key-2',
    };
    store.saveAdvisorConfig(updatedConfig);
    assert.deepEqual(store.getAdvisorConfig(), updatedConfig);

    const report1: AdvisorReport = {
      id: 'rep-1',
      generatedAt: '2026-01-01T10:00:00.000Z',
      provider: 'azure_openai',
      model: 'gpt-4.1',
      detectedPlatforms: ['Microsoft Azure'],
      frameworks: ['azure_caf_lz', 'zero_trust', 'iso_27001'],
      pillars: ['iam', 'security', 'scalability'],
      focus: 'Check landing zone network segmentation',
      executiveSummary: 'First report summary.',
      recommendations: [
        {
          id: 'r1',
          title: 'Deploy Azure Firewall in hub VNet',
          severity: 'high',
          pillar: 'security',
          framework: 'azure_caf_lz',
          controlRef: 'ALZ-NET-01',
          summary: 'Centralize egress filtering in the hub virtual network.',
          rationale: 'Direct internet exposure increases lateral movement risk.',
          steps: ['Create hub VNet', 'Route spoke traffic through Azure Firewall'],
          effort: 'high',
          affectedEntities: ['c0:vm-1'],
          affectedIdentities: [],
        },
      ],
      contextStats: {
        entities: 12,
        links: 15,
        identities: 8,
        grants: 10,
        accessFindings: 3,
        singlePointsOfFailure: 2,
      },
    };

    const report2: AdvisorReport = {
      ...report1,
      id: 'rep-2',
      generatedAt: '2026-01-02T10:00:00.000Z',
      executiveSummary: 'Second, newer report summary.',
    };

    store.saveAdvisorReport(report1);
    store.saveAdvisorReport(report2);
    assert.deepEqual(store.getLatestAdvisorReport(), report2);
    store.close();

    // Reopen SQLite file from disk to verify persistence.
    const reopened = new Store(dir);
    assert.deepEqual(reopened.getAdvisorConfig(), updatedConfig);
    assert.deepEqual(reopened.getLatestAdvisorReport(), report2);

    reopened.clearAdvisorReports();
    assert.equal(reopened.getLatestAdvisorReport(), undefined);
    reopened.close();
  });
});
