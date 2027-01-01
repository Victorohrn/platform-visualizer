import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  buildAccessAuditSummary,
  detectCriticalPaths,
  detectCriticalPathsWithMeta,
  detectInternetExposure,
  detectSinglePointsOfFailure,
} from '../ee/analysis.ts';
import {
  COMPLIANCE_EVIDENCE_DISCLAIMER,
  COMPLIANCE_FRAMEWORKS,
  buildComplianceExport,
  type ComplianceExportInput,
  type CompliancePosture,
} from '../ee/compliance.ts';
import {
  COMPLIANCE_HTML_CSP,
  escapeHtml,
  renderComplianceReportHtml,
} from '../ee/compliance-html.ts';
import type { Access } from '../src/shared/access.ts';
import type { LicenseStatus } from '../src/shared/license.ts';
import type { Entity, Link, Topology } from '../src/shared/model.ts';

function makeEntity(overrides: Partial<Entity> & Pick<Entity, 'id' | 'kind' | 'name'>): Entity {
  return {
    status: 'up',
    addresses: [],
    ports: [],
    attributes: {},
    sources: ['k8s-prod'],
    ...overrides,
  };
}

function makeLink(overrides: Partial<Link> & Pick<Link, 'id' | 'from' | 'to' | 'relation'>): Link {
  return {
    evidence: 'declared',
    redundant: false,
    sources: ['k8s-prod'],
    ...overrides,
  };
}

function makeLicense(overrides: Partial<LicenseStatus> = {}): LicenseStatus {
  return {
    edition: 'enterprise',
    tier: 'enterprise',
    state: 'active',
    eeModuleLoaded: true,
    licenseId: 'lic_comp_001',
    org: 'Northwind Cloud Ltd',
    features: ['compliance_export', 'drift_alerts'],
    licensedFeatures: ['compliance_export', 'drift_alerts'],
    catalog: [],
    ...overrides,
  };
}

function makeSampleTopology(): Topology {
  const entities: Entity[] = [
    makeEntity({ id: 'net-internet', kind: 'internet', name: 'Public Internet' }),
    makeEntity({ id: 'ext-partner', kind: 'external', name: 'Partner API' }),
    makeEntity({ id: 'ing-edge', kind: 'ingress', name: 'Edge Ingress', group: 'prod' }),
    makeEntity({ id: 'dns-public', kind: 'dns_record', name: 'app.example.test', group: 'prod' }),
    makeEntity({ id: 'app-gateway', kind: 'app', name: 'API Gateway', group: 'prod' }),
    makeEntity({
      id: 'app-orders',
      kind: 'app',
      name: 'Orders API',
      group: 'prod',
      addresses: ['10.0.1.25'],
      ports: ['8080/tcp'],
      attributes: {
        DATABASE_PASSWORD: 'super-secret-db-password-999',
        apiToken: 'tok_live_do_not_export_12345',
        replicas: 2,
      },
      sources: ['k8s-prod', 'aws-eu'],
    }),
    makeEntity({ id: 'db-orders', kind: 'database', name: 'Orders Postgres', group: 'prod' }),
    makeEntity({ id: 'store-blobs', kind: 'storage', name: 'Invoices Bucket', group: 'prod' }),
    makeEntity({ id: 'vm-worker-a', kind: 'vm', name: 'Worker VM A', group: 'prod' }),
    makeEntity({ id: 'vm-worker-b', kind: 'vm', name: 'Worker VM B', group: 'prod' }),
    makeEntity({ id: 'app-worker', kind: 'workload', name: 'Batch Worker', group: 'prod' }),
    makeEntity({ id: 'app-telemetry', kind: 'app', name: 'Telemetry Collector', group: 'ops' }),
  ];

  const links: Link[] = [
    makeLink({ id: 'l1', from: 'net-internet', to: 'ing-edge', relation: 'routes_to' }),
    makeLink({ id: 'l2', from: 'ing-edge', to: 'app-orders', relation: 'routes_to' }),
    makeLink({ id: 'l3', from: 'dns-public', to: 'ing-edge', relation: 'routes_to' }),
    makeLink({ id: 'l4', from: 'app-gateway', to: 'ext-partner', relation: 'connects_to' }),
    makeLink({ id: 'l5', from: 'app-orders', to: 'db-orders', relation: 'depends_on' }),
    makeLink({ id: 'l6', from: 'app-orders', to: 'store-blobs', relation: 'depends_on' }),
    makeLink({ id: 'l7', from: 'app-worker', to: 'vm-worker-a', relation: 'runs_on', redundant: 'pool-1' }),
    makeLink({ id: 'l8', from: 'app-worker', to: 'vm-worker-b', relation: 'runs_on', redundant: 'pool-1' }),
    makeLink({ id: 'l9', from: 'app-telemetry', to: 'db-orders', relation: 'connects_to', evidence: 'observed' }),
  ];

  return { entities, links };
}

function makeSampleAccess(): Access {
  return {
    sources: ['aws-iam', 'k8s-rbac'],
    identities: [
      {
        id: 'id-alice',
        kind: 'user',
        name: 'Alice Admin',
        email: 'alice@example.test',
        guest: false,
        memberOf: ['id-ops-group'],
        sources: ['aws-iam'],
      },
      {
        id: 'id-ops-group',
        kind: 'group',
        name: 'Platform Ops',
        guest: false,
        memberOf: [],
        sources: ['aws-iam'],
      },
      {
        id: 'id-contractor',
        kind: 'user',
        name: 'Bob Contractor',
        guest: true,
        memberOf: [],
        sources: ['aws-iam'],
      },
      {
        id: 'id-external-role',
        kind: 'outside',
        name: 'Vendor Support Role',
        guest: false,
        memberOf: [],
        sources: ['aws-iam'],
      },
      {
        id: 'id-anyone',
        kind: 'anyone',
        name: 'Public Anonymous',
        guest: false,
        memberOf: [],
        sources: ['k8s-rbac'],
      },
      {
        id: 'id-readonly',
        kind: 'service',
        name: 'Metrics Reader',
        guest: false,
        memberOf: [],
        sources: ['k8s-rbac'],
      },
    ],
    scopes: [
      {
        id: 'scope-prod-account',
        kind: 'account',
        name: 'Production AWS Account',
        wide: true,
        contains: ['db-orders', 'store-blobs', 'scope-orders-ns'],
      },
      {
        id: 'scope-orders-ns',
        kind: 'namespace',
        name: 'orders-ns',
        wide: false,
        contains: ['app-orders'],
      },
    ],
    grants: [
      {
        id: 'g-ops-admin',
        identity: 'id-ops-group',
        on: ['scope-prod-account'],
        role: 'AdministratorAccess',
        level: 'admin',
        secrets: true,
        source: 'aws-iam',
      },
      {
        id: 'g-contractor-write',
        identity: 'id-contractor',
        on: ['scope-orders-ns'],
        role: 'OrdersDeployer',
        level: 'write',
        secrets: false,
        source: 'aws-iam',
      },
      {
        id: 'g-external-full',
        identity: 'id-external-role',
        on: ['scope-prod-account'],
        role: 'VendorPowerUser',
        level: 'full',
        secrets: true,
        source: 'aws-iam',
      },
      {
        id: 'g-anyone-read',
        identity: 'id-anyone',
        on: ['store-blobs'],
        role: 'PublicBucketRead',
        level: 'read',
        secrets: false,
        source: 'k8s-rbac',
      },
      {
        id: 'g-metrics-read',
        identity: 'id-readonly',
        on: ['scope-orders-ns'],
        role: 'PodViewer',
        level: 'read',
        secrets: false,
        source: 'k8s-rbac',
      },
    ],
  };
}

describe('ee/analysis helpers', () => {
  test('detectInternetExposure classifies perimeter_kind, external_link, and both while excluding outside kinds', () => {
    const topology = makeSampleTopology();
    const exposed = detectInternetExposure(topology);

    assert.equal(exposed.get('ing-edge'), 'both');
    assert.equal(exposed.get('dns-public'), 'perimeter_kind');
    assert.equal(exposed.has('app-gateway'), false, 'an outbound call to a partner API exposes nothing');
    assert.equal(exposed.has('net-internet'), false);
    assert.equal(exposed.has('ext-partner'), false);
    assert.equal(exposed.has('app-orders'), false);
    assert.equal(exposed.has('db-orders'), false);
    assert.equal(exposed.size, 2);
  });

  test('detectInternetExposure counts external hosts only when a public one connects in', () => {
    const reasonFor = (peer: Partial<Entity> & Pick<Entity, 'kind' | 'name'>, direction: 'in' | 'out') => {
      const topology: Topology = {
        entities: [makeEntity({ id: 'app', kind: 'app', name: 'App' }), makeEntity({ id: 'peer', ...peer })],
        links: [
          direction === 'in'
            ? makeLink({ id: 'l', from: 'peer', to: 'app', relation: 'connects_to' })
            : makeLink({ id: 'l', from: 'app', to: 'peer', relation: 'connects_to' }),
        ],
      };
      return detectInternetExposure(topology).get('app');
    };

    assert.equal(reasonFor({ kind: 'internet', name: 'Internet' }, 'in'), 'external_link');
    assert.equal(reasonFor({ kind: 'internet', name: 'Internet' }, 'out'), 'external_link');

    for (const name of ['10.0.0.7', '203.0.113.9', 'api.partner.example']) {
      assert.equal(reasonFor({ kind: 'external', name }, 'out'), undefined, `outbound to ${name}`);
    }
    for (const name of ['203.0.113.9', '203.0.113.9:443', '172.32.0.1', '2001:db8::1', 'api.partner.example', 'internal.example']) {
      assert.equal(reasonFor({ kind: 'external', name }, 'in'), 'external_link', `inbound from ${name}`);
    }
    for (const name of [
      '10.0.0.7', '10.0.0.7:5432', '10.0.0.0/8', '172.16.3.4', '172.31.255.1', '192.168.1.1', '127.0.0.1', '169.254.1.1',
      'fd12::1', 'fe80::1', 'fe80::1%eth0', '::1', '[::1]', '::ffff:10.0.0.7',
      'localhost', 'nas.local', 'db.corp.internal', 'DB.Corp.Internal.', 'printer.lan',
    ]) {
      assert.equal(reasonFor({ kind: 'external', name }, 'in'), undefined, `inbound from ${name}`);
    }

    assert.equal(reasonFor({ kind: 'external', name: 'Partner', addresses: ['10.0.0.7', 'fd12::1'] }, 'in'), undefined);
    assert.equal(
      reasonFor({ kind: 'external', name: 'Partner', addresses: ['10.0.0.7', '203.0.113.9'] }, 'in'),
      'external_link',
      'one public address is enough',
    );
  });

  test('detectSinglePointsOfFailure caps the listed entities at 25 and keeps exact counts', () => {
    const hard = Array.from({ length: 20 }, (_, i) => `hard-${String(i).padStart(2, '0')}`);
    const soft = Array.from({ length: 30 }, (_, i) => `a-soft-${String(i).padStart(2, '0')}`);
    const topology: Topology = {
      entities: [
        makeEntity({ id: 'db', kind: 'database', name: 'Shared DB' }),
        ...[...soft, ...hard].reverse().map((id) => makeEntity({ id, kind: 'app', name: id })),
      ],
      links: [
        ...hard.map((id) => makeLink({ id: `l-${id}`, from: id, to: 'db', relation: 'depends_on' })),
        ...soft.map((id) =>
          makeLink({ id: `l-${id}`, from: id, to: 'db', relation: 'connects_to', evidence: 'observed' }),
        ),
      ],
    };
    const [spof] = detectSinglePointsOfFailure(topology);
    assert.ok(spof);
    assert.deepEqual([spof.downCount, spof.atRiskCount, spof.blastRadius], [20, 30, 50]);
    assert.deepEqual(spof.affectedEntities.map((e) => e.id), [...hard, ...soft.slice(0, 5)]);

    const html = renderComplianceReportHtml(
      buildComplianceExport({
        generatedAt: '2027-01-01T12:00:00.000Z',
        license: makeLicense(),
        topology,
        access: makeSampleAccess(),
        auditIntegrity: { valid: true, checked: 1, keyed: true, denialsValid: true, denialsChecked: 0 },
      }),
    );
    assert.ok(html.includes('+42 more'), 'the report counts entities beyond the cap');
  });

  test('detectCriticalPaths stays fast on a large dense graph and bounds path length', () => {
    const size = 3_000;
    const entities = Array.from({ length: size }, (_, i) => makeEntity({ id: `n${i}`, kind: 'ingress', name: `n${i}` }));
    const links = entities.flatMap((_, i) =>
      Array.from({ length: 20 }, (_, j) =>
        makeLink({ id: `l${i}-${j}`, from: `n${i}`, to: `n${(i + j + 1) % size}`, relation: 'routes_to' }),
      ),
    );
    // Reachable from nothing, so without a work limit every entrypoint would walk the whole graph.
    entities.push(makeEntity({ id: 'lonely-db', kind: 'database', name: 'Lonely DB' }));
    const exposed = new Map(entities.slice(0, size).map((e) => [e.id, 'perimeter_kind' as const]));
    const started = performance.now();
    assert.deepEqual(detectCriticalPaths({ entities, links }, exposed, []), []);
    const elapsed = performance.now() - started;
    assert.ok(elapsed < 2_000, `took ${Math.round(elapsed)} ms`);

    const chain = Array.from({ length: 40 }, (_, i) => makeEntity({ id: `c${i}`, kind: 'database', name: `c${i}` }));
    const chainLinks = chain
      .slice(1)
      .map((e, i) => makeLink({ id: `cl${i}`, from: `c${i}`, to: e.id, relation: 'depends_on' }));
    const chainPaths = detectCriticalPaths(
      { entities: chain, links: chainLinks },
      new Map([['c0', 'external_link' as const]]),
      [],
      100,
    );
    assert.equal(chainPaths.length, 25);
    assert.equal(Math.max(...chainPaths.map((p) => p.hops)), 25);
  });

  test('detectCriticalPathsWithMeta reports truncation only when a limit hid something', () => {
    const search = (databases: number, maxPaths?: number, entrypoints = ['ing']) => {
      const dbs = Array.from({ length: databases }, (_, i) => makeEntity({ id: `db${i}`, kind: 'database', name: `db${i}` }));
      const entities = [...entrypoints.map((id) => makeEntity({ id, kind: 'ingress', name: id })), ...dbs];
      const links = entrypoints.flatMap((from) =>
        dbs.map((db) => makeLink({ id: `${from}-${db.id}`, from, to: db.id, relation: 'connects_to' })),
      );
      const exposed = new Map(entrypoints.map((id) => [id, 'perimeter_kind' as const]));
      const { paths, truncated } = detectCriticalPathsWithMeta({ entities, links }, exposed, [], maxPaths);
      return [paths.length, truncated];
    };
    assert.deepEqual(search(25), [25, false]);
    assert.deepEqual(search(26), [25, true]);
    assert.deepEqual(search(2, 2, ['ing-1', 'ing-2']), [2, true]);
    assert.deepEqual(search(1, 2, ['ing-1', 'ing-2']), [2, false]);
    assert.deepEqual(search(1, 0), [0, true]);
    assert.deepEqual(search(0), [0, false]);

    const hub = makeEntity({ id: 'hub', kind: 'ingress', name: 'hub' });
    const spokes = Array.from({ length: 100_001 }, (_, i) => makeEntity({ id: `s${i}`, kind: 'service', name: 's' }));
    const db = makeEntity({ id: 'db', kind: 'database', name: 'db' });
    const wide: Topology = {
      entities: [hub, ...spokes, db],
      links: [
        ...spokes.map((s) => makeLink({ id: s.id, from: 'hub', to: s.id, relation: 'routes_to' })),
        makeLink({ id: 'last', from: spokes.at(-1)!.id, to: 'db', relation: 'depends_on' }),
      ],
    };
    const result = detectCriticalPathsWithMeta(wide, new Map([['hub', 'perimeter_kind' as const]]), []);
    assert.deepEqual(result, { paths: [], truncated: true });
  });

  test('detectCriticalPaths keeps the heaviest targets of an entrypoint when it reaches the cap', () => {
    const dbs = Array.from({ length: 10 }, (_, i) => makeEntity({ id: `db${i}`, kind: 'database', name: `db${i}` }));
    const topology: Topology = {
      entities: [
        makeEntity({ id: 'ing', kind: 'ingress', name: 'ing' }),
        makeEntity({ id: 'app', kind: 'app', name: 'app' }),
        ...dbs,
      ],
      links: [
        ...dbs.slice(0, 9).map((db) => makeLink({ id: db.id, from: 'ing', to: db.id, relation: 'connects_to', evidence: 'observed' })),
        makeLink({ id: 'ing-app', from: 'ing', to: 'app', relation: 'routes_to' }),
        makeLink({ id: 'app-db9', from: 'app', to: 'db9', relation: 'depends_on' }),
      ],
    };
    const paths = detectCriticalPaths(topology, detectInternetExposure(topology), detectSinglePointsOfFailure(topology), 1);
    assert.deepEqual(paths.map((p) => p.targetId), ['db9']);
  });

  test('detectSinglePointsOfFailure computes accurate blast radius, respects redundancy, and excludes outside kinds', () => {
    const topology = makeSampleTopology();
    const spofs = detectSinglePointsOfFailure(topology);

    // db-orders brings down app-orders, ing-edge, dns-public (3 down) and puts app-telemetry at_risk (observed link)
    // store-blobs brings down app-orders, ing-edge, dns-public (3 down, 0 at_risk)
    // app-orders brings down ing-edge, dns-public (2 down)
    // ing-edge brings down dns-public (1 down; net-internet is outside and excluded)
    // vm-worker-a and vm-worker-b are redundant peers (0 down)
    const ids = spofs.map((s) => s.id);
    assert.deepEqual(ids, ['db-orders', 'store-blobs', 'app-orders', 'ing-edge']);

    const dbSpof = spofs[0]!;
    assert.equal(dbSpof.downCount, 3);
    assert.equal(dbSpof.atRiskCount, 1);
    assert.equal(dbSpof.blastRadius, 4);
    assert.equal(dbSpof.affectedEntities.length, 4);
    assert.deepEqual(
      dbSpof.affectedEntities.map((a) => `${a.id}:${a.impact}`),
      ['dns-public:down', 'ing-edge:down', 'app-orders:down', 'app-telemetry:at_risk'],
    );

    const ingSpof = spofs.find((s) => s.id === 'ing-edge')!;
    assert.equal(ingSpof.downCount, 1);
    assert.equal(ingSpof.affectedEntities.some((a) => a.id === 'net-internet'), false);

    // If vm-worker-b is already down, vm-worker-a becomes a SPOF for app-worker
    const degradedTopology: Topology = {
      ...topology,
      entities: topology.entities.map((e) =>
        e.id === 'vm-worker-b' ? { ...e, status: 'down' } : e,
      ),
    };
    const degradedSpofs = detectSinglePointsOfFailure(degradedTopology);
    const vmSpof = degradedSpofs.find((s) => s.id === 'vm-worker-a');
    assert.ok(vmSpof, 'expected remaining redundant peer to become SPOF when sibling is down');
    assert.equal(vmSpof.downCount, 1);
    assert.equal(vmSpof.affectedEntities[0]?.id, 'app-worker');
  });

  test('detectCriticalPaths builds deterministic shortest BFS paths and enforces maxPaths cap', () => {
    const topology = makeSampleTopology();
    const exposed = detectInternetExposure(topology);
    const spofs = detectSinglePointsOfFailure(topology);
    const paths = detectCriticalPaths(topology, exposed, spofs);

    assert.ok(paths.length > 0);
    const edgeToDb = paths.find((p) => p.entrypointId === 'ing-edge' && p.targetId === 'db-orders');
    assert.ok(edgeToDb, 'expected critical path from Edge Ingress to Orders Postgres');
    assert.equal(edgeToDb.hops, 2);
    assert.deepEqual(
      edgeToDb.path.map((n) => n.id),
      ['ing-edge', 'app-orders', 'db-orders'],
    );
    assert.deepEqual(edgeToDb.relations, ['routes_to', 'depends_on']);
    assert.deepEqual(edgeToDb.targetReasons, ['spof', 'database']);

    const dnsToStorage = paths.find(
      (p) => p.entrypointId === 'dns-public' && p.targetId === 'store-blobs',
    );
    assert.ok(dnsToStorage);
    assert.equal(dnsToStorage.hops, 3);
    assert.deepEqual(dnsToStorage.targetReasons, ['spof', 'storage']);

    // Verify deduplication and upper bound of 25 paths on a large fan-out graph
    const fanoutEntities: Entity[] = [];
    const fanoutLinks: Link[] = [];
    for (let i = 0; i < 6; i++) {
      fanoutEntities.push(makeEntity({ id: `ing-${i}`, kind: 'ingress', name: `Ingress ${i}` }));
    }
    for (let j = 0; j < 6; j++) {
      fanoutEntities.push(makeEntity({ id: `db-${j}`, kind: 'database', name: `DB ${j}` }));
    }
    for (let i = 0; i < 6; i++) {
      for (let j = 0; j < 6; j++) {
        fanoutLinks.push(
          makeLink({ id: `fl-${i}-${j}`, from: `ing-${i}`, to: `db-${j}`, relation: 'depends_on' }),
        );
      }
    }
    const fanoutTopology: Topology = { entities: fanoutEntities, links: fanoutLinks };
    const fanoutExposed = detectInternetExposure(fanoutTopology);
    const fanoutSpofs = detectSinglePointsOfFailure(fanoutTopology);
    const capped = detectCriticalPaths(fanoutTopology, fanoutExposed, fanoutSpofs);
    assert.equal(capped.length, 25);
    const uniquePairs = new Set(capped.map((p) => `${p.entrypointId}->${p.targetId}`));
    assert.equal(uniquePairs.size, 25);
  });

  test('buildAccessAuditSummary computes severity totals, wide scopes, external principals, and sorted excessive grants', () => {
    const topology = makeSampleTopology();
    const access = makeSampleAccess();
    const summary = buildAccessAuditSummary(access, topology);

    assert.equal(summary.wideScopes.length, 1);
    assert.equal(summary.wideScopes[0]?.id, 'scope-prod-account');
    assert.equal(summary.wideScopes[0]?.containsCount, 3);

    assert.deepEqual(
      summary.guestAndExternalPrincipals.map((p) => p.id).sort(),
      ['id-anyone', 'id-contractor', 'id-external-role'],
    );

    // Metrics Reader has read on non-wide namespace -> 0 findings -> excluded from excessiveGrants
    assert.equal(
      summary.excessiveGrants.some((g) => g.identityId === 'id-readonly'),
      false,
    );

    // Alice inherits Platform Ops admin grant -> both Alice and Platform Ops appear as high severity
    const aliceGrant = summary.excessiveGrants.find((g) => g.identityId === 'id-alice');
    assert.ok(aliceGrant);
    assert.equal(aliceGrant.worstSeverity, 'high');
    assert.deepEqual(aliceGrant.via, ['Platform Ops']);
    assert.deepEqual(aliceGrant.targets, ['Production AWS Account']);

    // Check sorting: worstSeverity asc (high before medium before low), then identityName asc
    for (let i = 1; i < summary.excessiveGrants.length; i++) {
      const prev = summary.excessiveGrants[i - 1]!;
      const curr = summary.excessiveGrants[i]!;
      const rank = { high: 0, medium: 1, low: 2 } as const;
      assert.ok(
        rank[prev.worstSeverity] < rank[curr.worstSeverity] ||
          (rank[prev.worstSeverity] === rank[curr.worstSeverity] &&
            prev.identityName.localeCompare(curr.identityName) <= 0),
        `expected sorted order at index ${i}: ${prev.identityName} (${prev.worstSeverity}) before ${curr.identityName} (${curr.worstSeverity})`,
      );
    }

    assert.equal(
      summary.severitySummary.high + summary.severitySummary.medium + summary.severitySummary.low,
      summary.severitySummary.total,
    );
    assert.ok(summary.severitySummary.high >= 2);
    assert.ok(summary.severitySummary.medium >= 3);
  });
});

describe('ee/compliance bundle builder', () => {
  test('preserves v1 backward-compatible fields, adds new sections, and excludes raw attributes/secrets', () => {
    const topology = makeSampleTopology();
    const access = makeSampleAccess();
    const posture: CompliancePosture = {
      enterpriseMode: true,
      authMode: 'proxy',
      encryptionAtRest: true,
      auditHmacKeyed: true,
      demoMode: false,
      connectorCount: 2,
      accessCoverageCount: 2,
    };

    const bundle = buildComplianceExport({
      generatedAt: '2027-01-01T12:00:00.000Z',
      license: makeLicense(),
      topology,
      access,
      auditIntegrity: {
        valid: true,
        checked: 42,
        keyed: true,
        denialsValid: true,
        denialsChecked: 3,
      },
      posture,
    });

    // Backward-compatible v1 fields
    assert.equal(bundle.schemaVersion, 'pv-compliance-export/v1');
    assert.equal(bundle.generatedAt, '2027-01-01T12:00:00.000Z');
    assert.equal(bundle.organization, 'Northwind Cloud Ltd');
    assert.equal(bundle.licenseId, 'lic_comp_001');
    assert.equal(bundle.tier, 'enterprise');
    assert.equal(bundle.summary.entities, topology.entities.length);
    assert.equal(bundle.summary.links, topology.links.length);
    assert.equal(bundle.summary.identities, access.identities.length);
    assert.equal(bundle.summary.scopes, access.scopes.length);
    assert.equal(bundle.summary.grants, access.grants.length);
    assert.equal(bundle.summary.auditIntegrityValid, true);
    assert.equal(bundle.summary.auditEntriesChecked, 42);
    assert.equal(bundle.summary.auditHmacKeyed, true);
    assert.equal(bundle.auditIntegrity.denialsChecked, 3);

    // New summary counters & sections
    assert.equal(bundle.framework, 'all');
    assert.equal(bundle.disclaimer, COMPLIANCE_EVIDENCE_DISCLAIMER);
    assert.match(bundle.disclaimer, /not a legal compliance certification/i);
    assert.equal(bundle.summary.internetExposedEntities, 2);
    assert.equal(bundle.summary.spofCount, 4);
    assert.equal(bundle.summary.excessiveAccessFindings, bundle.accessAudit.severitySummary.total);
    assert.equal(bundle.summary.highSeverityAccessFindings, bundle.accessAudit.severitySummary.high);
    assert.equal(bundle.dependencies.totalLinks, topology.links.length);
    assert.equal(bundle.dependencies.singlePointsOfFailure.length, 4);
    assert.ok(bundle.dependencies.criticalPaths.length > 0);
    assert.deepEqual(
      bundle.frameworks.map((f) => f.framework),
      ['nis2', 'iso27001', 'soc2'],
    );

    // Secret safety: raw entity attributes, addresses, ports must never be exported
    const ordersAsset = bundle.assetInventory.find((a) => a.id === 'app-orders');
    assert.ok(ordersAsset);
    assert.equal('attributes' in ordersAsset, false);
    assert.equal('addresses' in ordersAsset, false);
    assert.equal('ports' in ordersAsset, false);
    assert.deepEqual(ordersAsset.sources, ['aws-eu', 'k8s-prod']);

    const serialized = JSON.stringify(bundle);
    assert.equal(serialized.includes('super-secret-db-password-999'), false);
    assert.equal(serialized.includes('tok_live_do_not_export_12345'), false);
    assert.equal(serialized.includes('DATABASE_PASSWORD'), false);
    assert.equal(serialized.includes('alice@example.test'), false);
  });

  test('filters frameworks accurately for all, nis2, iso27001, and soc2', () => {
    const baseInput: ComplianceExportInput = {
      generatedAt: '2027-01-01T12:00:00.000Z',
      license: makeLicense({ org: undefined, licenseId: undefined }),
      topology: makeSampleTopology(),
      access: makeSampleAccess(),
      auditIntegrity: {
        valid: true,
        checked: 10,
        keyed: true,
        denialsValid: true,
        denialsChecked: 0,
      },
    };

    assert.deepEqual(COMPLIANCE_FRAMEWORKS, ['all', 'nis2', 'iso27001', 'soc2']);

    const allBundle = buildComplianceExport({ ...baseInput, framework: 'all' });
    assert.deepEqual(
      allBundle.frameworks.map((f) => f.framework),
      ['nis2', 'iso27001', 'soc2'],
    );
    assert.equal(allBundle.organization, 'Unlicensed');
    assert.equal(allBundle.licenseId, 'none');

    for (const fw of ['nis2', 'iso27001', 'soc2'] as const) {
      const single = buildComplianceExport({ ...baseInput, framework: fw });
      assert.equal(single.framework, fw);
      assert.deepEqual(
        single.frameworks.map((f) => f.framework),
        [fw],
      );
      assert.ok(single.frameworks[0]!.controls.length >= 5);
    }
  });

  test('transitions framework controls honestly between not_configured, attention_needed, and observed', () => {
    // 1. Empty / unconfigured platform -> controls report not_configured
    const unconfigured = buildComplianceExport({
      generatedAt: '2027-01-01T12:00:00.000Z',
      framework: 'all',
      license: makeLicense(),
      topology: { entities: [], links: [] },
      access: { identities: [], scopes: [], grants: [], sources: [] },
      auditIntegrity: {
        valid: true,
        checked: 0,
        keyed: false,
        denialsValid: true,
        denialsChecked: 0,
      },
      posture: {
        enterpriseMode: false,
        authMode: 'none',
        encryptionAtRest: false,
        auditHmacKeyed: false,
        demoMode: false,
        connectorCount: 0,
        accessCoverageCount: 0,
      },
    });

    for (const fw of unconfigured.frameworks) {
      assert.equal(fw.summary.observed, 0, `expected 0 observed for unconfigured ${fw.framework}`);
      assert.equal(fw.summary.notConfigured, fw.summary.total);
      for (const control of fw.controls) {
        assert.equal(control.status, 'not_configured');
        assert.ok(control.gap && control.gap.length > 0);
      }
    }

    // 2. Risky / partially configured platform -> controls report attention_needed with gaps
    const risky = buildComplianceExport({
      generatedAt: '2027-01-01T12:00:00.000Z',
      framework: 'all',
      license: makeLicense(),
      topology: makeSampleTopology(),
      access: makeSampleAccess(),
      auditIntegrity: {
        valid: false,
        checked: 15,
        keyed: false,
        denialsValid: true,
        denialsChecked: 2,
      },
      posture: {
        enterpriseMode: false,
        authMode: 'password',
        encryptionAtRest: true,
        auditHmacKeyed: false,
        demoMode: true,
        connectorCount: 2,
        accessCoverageCount: 2,
      },
    });

    assert.equal(risky.summary.auditIntegrityValid, false);
    const nis2Risky = risky.frameworks.find((f) => f.framework === 'nis2')!;
    assert.equal(nis2Risky.controls.find((c) => c.id === 'NIS2-Art21-2b')?.status, 'attention_needed');
    assert.equal(nis2Risky.controls.find((c) => c.id === 'NIS2-Art21-2c')?.status, 'attention_needed');
    assert.equal(nis2Risky.controls.find((c) => c.id === 'NIS2-Art21-2h')?.status, 'attention_needed');
    assert.equal(nis2Risky.controls.find((c) => c.id === 'NIS2-Art21-2i')?.status, 'attention_needed');
    const isoRisky = risky.frameworks.find((f) => f.framework === 'iso27001')!;
    assert.equal(isoRisky.controls.find((c) => c.id === 'ISO27001-A.5.9')?.status, 'attention_needed');
    const soc2Risky = risky.frameworks.find((f) => f.framework === 'soc2')!;
    assert.equal(soc2Risky.controls.find((c) => c.id === 'SOC2-CC6.1')?.status, 'not_configured');

    // 3. Hardened, redundant, least-privilege platform -> all controls observed with no gaps
    const healthyTopology: Topology = {
      entities: [
        makeEntity({ id: 'app-web', kind: 'app', name: 'Web App', group: 'prod' }),
        makeEntity({ id: 'vm-1', kind: 'vm', name: 'VM 1', group: 'prod' }),
        makeEntity({ id: 'vm-2', kind: 'vm', name: 'VM 2', group: 'prod' }),
      ],
      links: [
        makeLink({ id: 'hl1', from: 'app-web', to: 'vm-1', relation: 'runs_on', redundant: 'cluster-a' }),
        makeLink({ id: 'hl2', from: 'app-web', to: 'vm-2', relation: 'runs_on', redundant: 'cluster-a' }),
      ],
    };
    const healthyAccess: Access = {
      sources: ['k8s-rbac'],
      identities: [
        {
          id: 'id-viewer',
          kind: 'service',
          name: 'App Reader',
          guest: false,
          memberOf: [],
          sources: ['k8s-rbac'],
        },
      ],
      scopes: [
        {
          id: 'ns-web',
          kind: 'namespace',
          name: 'web-ns',
          wide: false,
          contains: ['app-web'],
        },
      ],
      grants: [
        {
          id: 'g-read',
          identity: 'id-viewer',
          on: ['ns-web'],
          role: 'Viewer',
          level: 'read',
          secrets: false,
          source: 'k8s-rbac',
        },
      ],
    };

    const healthy = buildComplianceExport({
      generatedAt: '2027-01-01T12:00:00.000Z',
      framework: 'all',
      license: makeLicense(),
      topology: healthyTopology,
      access: healthyAccess,
      auditIntegrity: {
        valid: true,
        checked: 120,
        keyed: true,
        denialsValid: true,
        denialsChecked: 4,
      },
      posture: {
        enterpriseMode: true,
        authMode: 'proxy',
        encryptionAtRest: true,
        auditHmacKeyed: true,
        demoMode: false,
        connectorCount: 2,
        accessCoverageCount: 1,
      },
    });

    for (const fw of healthy.frameworks) {
      assert.equal(fw.summary.observed, fw.summary.total, `expected all observed for ${fw.framework}`);
      assert.equal(fw.summary.attentionNeeded, 0);
      assert.equal(fw.summary.notConfigured, 0);
      for (const control of fw.controls) {
        assert.equal(control.status, 'observed');
        assert.equal(control.gap, undefined);
      }
    }
  });
});

describe('ee/compliance honesty', () => {
  const hardened: CompliancePosture = {
    enterpriseMode: true,
    authMode: 'proxy',
    encryptionAtRest: true,
    auditHmacKeyed: true,
    demoMode: false,
    connectorCount: 2,
    accessCoverageCount: 1,
  };
  const intact = { valid: true, checked: 10, keyed: true, denialsValid: true, denialsChecked: 2 };
  const exportWith = (
    posture: Partial<CompliancePosture> = {},
    auditIntegrity: Partial<ComplianceExportInput['auditIntegrity']> = {},
  ) =>
    buildComplianceExport({
      generatedAt: '2027-01-01T12:00:00.000Z',
      license: makeLicense(),
      topology: {
        entities: [
          makeEntity({ id: 'app', kind: 'app', name: 'App' }),
          makeEntity({ id: 'vm-1', kind: 'vm', name: 'VM 1' }),
          makeEntity({ id: 'vm-2', kind: 'vm', name: 'VM 2' }),
        ],
        links: [
          makeLink({ id: 'l1', from: 'app', to: 'vm-1', relation: 'runs_on', redundant: 'pool' }),
          makeLink({ id: 'l2', from: 'app', to: 'vm-2', relation: 'runs_on', redundant: 'pool' }),
        ],
      },
      access: { sources: ['k8s'], identities: [], scopes: [], grants: [] },
      auditIntegrity: { ...intact, ...auditIntegrity },
      posture: { ...hardened, ...posture },
    });
  const controlsOf = (bundle: ReturnType<typeof exportWith>) => bundle.frameworks.flatMap((f) => f.controls);
  const control = (bundle: ReturnType<typeof exportWith>, id: string) => {
    const found = controlsOf(bundle).find((c) => c.id === id);
    assert.ok(found, id);
    return found;
  };
  const AUDIT_CONTROLS = ['NIS2-Art21-2b', 'ISO27001-A.8.15', 'SOC2-CC7.2'];
  const CRYPTO_CONTROLS = ['NIS2-Art21-2h', 'ISO27001-A.8.24'];

  test('a broken audit chain needs attention even when it holds zero entries', () => {
    for (const broken of [{ valid: false }, { denialsValid: false }]) {
      const bundle = exportWith({}, { checked: 0, denialsChecked: 0, ...broken });
      for (const id of AUDIT_CONTROLS) {
        assert.equal(control(bundle, id).status, 'attention_needed');
        assert.match(control(bundle, id).gap ?? '', /verification failed/);
      }
    }
    assert.equal(control(exportWith({}, { checked: 0, denialsChecked: 0 }), 'NIS2-Art21-2b').status, 'not_configured');
  });

  test('remediation names AUDIT_HMAC_KEY for HMAC chaining and PV_ENCRYPTION_KEY for encryption at rest', () => {
    const noHmac = exportWith({ auditHmacKeyed: false }, { keyed: false });
    for (const id of [...AUDIT_CONTROLS, ...CRYPTO_CONTROLS]) {
      assert.match(control(noHmac, id).gap ?? '', /AUDIT_HMAC_KEY/);
      assert.doesNotMatch(control(noHmac, id).gap ?? '', /PV_ENCRYPTION_KEY/);
    }
    const noEncryption = exportWith({ encryptionAtRest: false });
    for (const id of CRYPTO_CONTROLS) {
      assert.match(control(noEncryption, id).gap ?? '', /PV_ENCRYPTION_KEY for AES-256-GCM/);
      assert.doesNotMatch(control(noEncryption, id).gap ?? '', /AUDIT_HMAC_KEY/);
    }
    const neither = exportWith({ encryptionAtRest: false, auditHmacKeyed: false }, { keyed: false });
    assert.match(
      control(neither, 'NIS2-Art21-2h').gap ?? '',
      /PV_ENCRYPTION_KEY for AES-256-GCM encryption at rest and AUDIT_HMAC_KEY for tamper-evident HMAC/,
    );
  });

  test('only proxy and password authentication count as configured', () => {
    const authRow = (authMode: string) =>
      /<td>Authentication Mode<\/td>[\s\S]*?<\/tr>/.exec(renderComplianceReportHtml(exportWith({ authMode })))![0];
    for (const [authMode, label, tone] of [
      ['proxy', 'CONFIGURED', 'badge-ok'],
      ['password', 'CONFIGURED', 'badge-ok'],
      ['loopback', 'LOCAL ONLY', 'badge-warn'],
      ['demo', 'DEMO', 'badge-warn'],
      ['none', 'UNCONFIGURED', 'badge-warn'],
      ['something-new', 'UNCONFIGURED', 'badge-warn'],
    ] as const) {
      assert.ok(authRow(authMode).includes(`<span class="badge ${tone}">${label}</span>`), authMode);
    }

    assert.equal(control(exportWith({ authMode: 'proxy' }), 'SOC2-CC6.1').status, 'observed');
    const loopback = control(exportWith({ authMode: 'loopback' }), 'SOC2-CC6.1');
    assert.equal(loopback.status, 'attention_needed');
    assert.match(loopback.gap ?? '', /local-only/);
  });

  test('a database beyond the search depth never counts as an observed boundary', () => {
    // Observed connections do not make a hop a single point of failure, which would be a path itself.
    const exportChain = (hops: number) => {
      const chain = Array.from({ length: hops + 1 }, (_, i) =>
        makeEntity({ id: `c${i}`, kind: i === hops ? 'database' : 'service', name: `c${i}` }),
      );
      return buildComplianceExport({
        generatedAt: '2027-01-01T12:00:00.000Z',
        license: makeLicense(),
        topology: {
          entities: [makeEntity({ id: 'net', kind: 'internet', name: 'Internet' }), ...chain],
          links: [
            makeLink({ id: 'in', from: 'net', to: 'c0', relation: 'routes_to' }),
            ...chain.slice(1).map((e, i) =>
              makeLink({ id: `l${i}`, from: `c${i}`, to: e.id, relation: 'connects_to', evidence: 'observed' }),
            ),
          ],
        },
        access: { sources: ['k8s'], identities: [], scopes: [], grants: [] },
        auditIntegrity: intact,
        posture: hardened,
      });
    };
    const PATH_CONTROLS = ['SOC2-CC6.6', 'ISO27001-A.8.20', 'NIS2-Art21-2a'];

    const hidden = exportChain(26);
    assert.equal(hidden.dependencies.criticalPaths.length, 0);
    assert.equal(hidden.dependencies.criticalPathsTruncated, true);
    for (const id of PATH_CONTROLS) {
      assert.equal(control(hidden, id).status, 'attention_needed', id);
      assert.match(control(hidden, id).gap!, /critical-path search hit its depth, link, or path cap/);
    }
    assert.ok(renderComplianceReportHtml(hidden).includes('SEARCH INCOMPLETE'));

    const visible = exportChain(25);
    assert.equal(visible.dependencies.criticalPaths.length, 1);
    assert.equal(visible.dependencies.criticalPathsTruncated, false);
    assert.equal(renderComplianceReportHtml(visible).includes('SEARCH INCOMPLETE'), false);

    const clean = exportWith();
    assert.equal(clean.dependencies.criticalPathsTruncated, false);
    for (const id of PATH_CONTROLS) assert.equal(control(clean, id).status, 'observed', id);
  });

  test('demo mode never reports an observed control', () => {
    assert.ok(exportWith().frameworks.every((f) => f.summary.observed > 0), 'the same facts are observed outside demo mode');
    const demo = exportWith({ demoMode: true });
    for (const framework of demo.frameworks) assert.equal(framework.summary.observed, 0);
    assert.equal(control(demo, 'NIS2-Art21-2c').status, 'attention_needed');
    assert.match(control(demo, 'NIS2-Art21-2c').gap ?? '', /synthetic.*not production audit evidence/);
  });

  test('controls that only see Platform Visualizer say so in every status', () => {
    for (const bundle of [
      exportWith(),
      exportWith({ encryptionAtRest: false, auditHmacKeyed: false }, { keyed: false, checked: 0, denialsChecked: 0 }),
      exportWith({}, { valid: false }),
    ]) {
      for (const id of [...AUDIT_CONTROLS, ...CRYPTO_CONTROLS, 'SOC2-CC6.1']) {
        assert.match(control(bundle, id).evidence, /Platform Visualizer's own .* not organization-wide verification/, id);
      }
    }
  });
});

describe('ee/compliance-html renderer', () => {
  test('renders standalone print-ready HTML with strict CSP and zero external assets or scripts', () => {
    assert.equal(
      COMPLIANCE_HTML_CSP,
      "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
    );

    const bundle = buildComplianceExport({
      generatedAt: '2027-01-01T12:00:00.000Z',
      framework: 'all',
      license: makeLicense(),
      topology: makeSampleTopology(),
      access: makeSampleAccess(),
      auditIntegrity: {
        valid: true,
        checked: 50,
        keyed: true,
        denialsValid: true,
        denialsChecked: 1,
      },
      posture: {
        enterpriseMode: true,
        authMode: 'proxy',
        encryptionAtRest: true,
        auditHmacKeyed: true,
        demoMode: false,
        connectorCount: 2,
        accessCoverageCount: 2,
      },
    });

    const html = renderComplianceReportHtml(bundle);

    assert.ok(html.startsWith('<!DOCTYPE html>'));
    assert.ok(html.includes(escapeHtml(COMPLIANCE_HTML_CSP)));
    assert.ok(html.includes('@media print'));
    assert.ok(html.includes('@page'));
    assert.ok(html.includes('break-inside: avoid'));
    assert.ok(html.includes('display: table-header-group'));
    assert.ok(html.includes('Audit Chain Proof &amp; Security Posture'));
    assert.ok(html.includes('Framework Readiness Assessment'));
    assert.ok(html.includes('Single Points of Failure'));
    assert.ok(html.includes('Critical Dependency Paths'));
    assert.ok(html.includes('Excessive IAM Grants'));
    assert.ok(html.includes('Asset Inventory'));

    // Zero external URLs, scripts, images, links, iframes, or inline event handlers
    assert.equal(/https?:\/\//i.test(html), false, 'HTML report must not contain external http(s) URLs');
    assert.equal(/<script\b/i.test(html), false, 'HTML report must not contain <script> tags');
    assert.equal(/<link\b/i.test(html), false, 'HTML report must not contain <link> tags');
    assert.equal(/<img\b/i.test(html), false, 'HTML report must not contain <img> tags');
    assert.equal(/<iframe\b/i.test(html), false, 'HTML report must not contain <iframe> tags');
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, 'HTML report must not contain inline event handlers');
  });

  test('strictly escapes XSS payloads across organization, entities, SPOFs, paths, IAM roles, and findings', () => {
    const xssScript = '<script>alert(1)</script>';
    const xssImg = '"><img src=x onerror=alert(1)>';
    const xssAttr = "' onclick='alert(2)'";
    const xssTick = '`javascript:alert(3)`';
    const xssStyleBreak = '</style><script>evil()</script>';

    const xssTopology: Topology = {
      entities: [
        makeEntity({
          id: `ing-${xssImg}`,
          kind: 'ingress',
          name: `Ingress ${xssScript}`,
          group: `group-${xssAttr}`,
          sources: [`src-${xssTick}`],
        }),
        makeEntity({
          id: `db-${xssAttr}`,
          kind: 'database',
          name: `DB ${xssImg}`,
          group: `db-grp-${xssStyleBreak}`,
          sources: [`db-src-${xssScript}`],
        }),
      ],
      links: [
        makeLink({
          id: 'xl1',
          from: `ing-${xssImg}`,
          to: `db-${xssAttr}`,
          relation: 'depends_on',
        }),
      ],
    };

    const xssAccess: Access = {
      sources: [`iam-${xssScript}`],
      identities: [
        {
          id: `id-${xssImg}`,
          kind: 'user',
          name: `User ${xssScript} ${xssAttr}`,
          guest: true,
          memberOf: [],
          sources: [`iam-${xssTick}`],
        },
      ],
      scopes: [
        {
          id: `scope-${xssAttr}`,
          kind: `account-${xssImg}`,
          name: `Wide Scope ${xssScript} ${xssImg}`,
          wide: true,
          contains: [`db-${xssAttr}`],
        },
      ],
      grants: [
        {
          id: `grant-${xssTick}`,
          identity: `id-${xssImg}`,
          on: [`scope-${xssAttr}`],
          role: `AdminRole ${xssImg} ${xssStyleBreak}`,
          level: 'admin',
          secrets: true,
          limits: `cond ${xssAttr} ${xssTick}`,
          source: `src-${xssScript}`,
        },
      ],
    };

    const bundle = buildComplianceExport({
      generatedAt: `2027-01-01T12:00:00Z ${xssScript}`,
      framework: 'all',
      license: makeLicense({
        org: `Evil Org ${xssScript} ${xssImg}`,
        licenseId: `lic-${xssAttr}-${xssTick}`,
      }),
      topology: xssTopology,
      access: xssAccess,
      auditIntegrity: {
        valid: true,
        checked: 5,
        keyed: true,
        denialsValid: true,
        denialsChecked: 0,
      },
      posture: {
        enterpriseMode: true,
        authMode: `proxy ${xssImg}`,
        encryptionAtRest: true,
        auditHmacKeyed: true,
        demoMode: false,
        connectorCount: 1,
        accessCoverageCount: 1,
      },
    });

    const html = renderComplianceReportHtml(bundle);

    // Verify escapeHtml handles all 6 dangerous characters directly
    assert.equal(
      escapeHtml(`& < > " ' \``),
      '&amp; &lt; &gt; &quot; &#39; &#96;',
    );

    // Raw dangerous tags and inline event handlers must NEVER appear in any HTML tag
    assert.equal(/<script\b/i.test(html), false);
    assert.equal(/<img\b/i.test(html), false);
    assert.equal(/<link\b/i.test(html), false);
    assert.equal(/<iframe\b/i.test(html), false);
    assert.equal(html.includes('</style><script>'), false);
    assert.equal(/<[^>]*\son[a-z]+\s*=/i.test(html), false);
    assert.equal(/<[^>]*(?:onerror|onclick)\s*=/i.test(html), false);

    // Escaped equivalents MUST be present (data rendered safely, not dropped)
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.includes('&quot;&gt;&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(html.includes('&#39; onclick=&#39;alert(2)&#39;'));
    assert.ok(html.includes('&#96;javascript:alert(3)&#96;'));
    assert.ok(html.includes('&lt;/style&gt;&lt;script&gt;evil()&lt;/script&gt;'));
  });
});
