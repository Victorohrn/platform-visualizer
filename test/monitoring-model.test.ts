import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, test } from 'node:test';
import { IncidentConflictError, Store } from '../src/server/store.ts';
import { type Entity, type Topology } from '../src/shared/model.ts';
import {
  BUILTIN_PLAYBOOKS,
  DEFAULT_MONITORING_CONFIG,
  INCIDENT_STATUSES,
  INCIDENT_TRANSITIONS,
  PLAYBOOK_STEP_ACTIONS,
  RCA_CATEGORIES,
  RCA_CATEGORY_LABELS,
  REMEDIATION_STATUSES,
  STEP_ACTION_META,
  approveRemediationSchema,
  auditEventSchema,
  canTransitionIncident,
  diffTopologyStates,
  entityChangeSchema,
  executionPlanSchema,
  hasMonitoringRole,
  incidentSchema,
  isActiveIncidentStatus,
  isModeEscalation,
  isNamespaceAllowed,
  matchPlaybook,
  mergePlaybooks,
  monitoringConfigInputSchema,
  playbookInputSchema,
  playbookSchema,
  remediationLedgerEntrySchema,
  scanResponseSchema,
  triggerTroubleshootingSchema,
  validateStepParams,
  type EntityChange,
  type Incident,
  type Playbook,
} from '../src/shared/monitoring.ts';

function makeEntity(overrides: Partial<Entity> = {}): Entity {
  return {
    id: 'k8s:workload:prod/api',
    kind: 'workload',
    name: 'api',
    group: 'prod',
    status: 'down',
    addresses: [],
    ports: [],
    attributes: {},
    sources: ['k8s-1'],
    ...overrides,
  };
}

function makeIncident(overrides: Partial<Incident> = {}): Incident {
  return {
    id: 'inc-1',
    version: 1,
    entityId: 'k8s:workload:prod/api',
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    group: 'prod',
    connectorId: 'k8s-1',
    connectorType: 'kubernetes',
    playbookId: 'builtin-k8s-workload-recovery',
    playbookName: 'Kubernetes Workload Recovery',
    mode: 'approval_required',
    status: 'investigating',
    severity: 'high',
    triggerReason: 'Entity transitioned from up to down',
    attemptCount: 0,
    openedAt: '2026-01-01T10:00:00.000Z',
    updatedAt: '2026-01-01T10:01:00.000Z',
    restored: false,
    timeline: [
      {
        id: 'tl-1',
        timestamp: '2026-01-01T10:00:00.000Z',
        phase: 'detection',
        status: 'warning',
        title: 'Outage detected',
        detail: 'Workload api went down',
      },
    ],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'New rollout revision failed readiness probes',
        status: 'pending_approval',
      },
    ],
    ...overrides,
  };
}

test('built-in playbooks and metadata registries are valid and complete', () => {
  const ids = new Set<string>();
  for (const playbook of BUILTIN_PLAYBOOKS) {
    const parsed = playbookSchema.parse(playbook);
    assert.equal(parsed.builtin, true);
    assert.equal(parsed.enabled, true);
    assert.ok(!ids.has(parsed.id), `duplicate builtin id ${parsed.id}`);
    ids.add(parsed.id);
  }
  assert.deepEqual([...ids], [
    'builtin-k8s-workload-recovery',
    'builtin-k8s-service-outage',
    'builtin-k8s-node-triage',
    'builtin-generic-outage-rca',
  ]);

  const byId = new Map(BUILTIN_PLAYBOOKS.map((p) => [p.id, p]));
  assert.deepEqual(
    byId.get('builtin-k8s-workload-recovery')!.steps.map((s) => s.action),
    [
      'k8s_inspect_workload',
      'k8s_collect_events',
      'k8s_collect_logs',
      'topology_check_dependencies',
      'correlate_changes',
      'k8s_rollback_deployment',
      'k8s_restart_workload',
      'k8s_verify_health',
      'generate_rca',
    ],
  );
  assert.deepEqual(
    byId.get('builtin-k8s-service-outage')!.steps.map((s) => s.action),
    [
      'topology_check_dependencies',
      'k8s_inspect_workload',
      'k8s_collect_events',
      'k8s_collect_logs',
      'correlate_changes',
      'k8s_rollback_deployment',
      'k8s_restart_workload',
      'k8s_verify_health',
      'generate_rca',
    ],
  );
  assert.deepEqual(
    byId.get('builtin-k8s-node-triage')!.steps.map((s) => s.action),
    [
      'k8s_inspect_node',
      'k8s_collect_events',
      'topology_check_dependencies',
      'correlate_changes',
      'k8s_cordon_node',
      'generate_rca',
    ],
  );
  assert.equal(byId.get('builtin-generic-outage-rca')!.mode, 'autonomous');
  assert.deepEqual(
    byId.get('builtin-generic-outage-rca')!.steps.map((s) => s.action),
    ['topology_check_dependencies', 'correlate_changes', 'generate_rca'],
  );

  for (const action of PLAYBOOK_STEP_ACTIONS) {
    assert.ok(STEP_ACTION_META[action].label.length > 0);
    assert.ok(STEP_ACTION_META[action].description.length > 0);
  }
  assert.equal(STEP_ACTION_META.k8s_rollback_deployment.mutating, true);
  assert.equal(STEP_ACTION_META.k8s_restart_workload.mutating, true);
  assert.equal(STEP_ACTION_META.k8s_scale_replicas.mutating, true);
  assert.equal(STEP_ACTION_META.k8s_cordon_node.mutating, true);
  assert.equal(STEP_ACTION_META.k8s_uncordon_node.mutating, true);
  assert.equal(STEP_ACTION_META.k8s_uncordon_node.phase, 'remediation');
  assert.deepEqual(STEP_ACTION_META.k8s_uncordon_node.connectors, ['kubernetes']);
  assert.equal(STEP_ACTION_META.k8s_inspect_workload.mutating, false);
  assert.equal(STEP_ACTION_META.generate_rca.mutating, false);
  assert.ok(REMEDIATION_STATUSES.includes('executing'));
  assert.ok(REMEDIATION_STATUSES.includes('expired'));
  assert.ok(REMEDIATION_STATUSES.includes('stale'));

  for (const category of RCA_CATEGORIES) {
    assert.ok(RCA_CATEGORY_LABELS[category].length > 0);
  }
});

test('input schemas enforce strictObject and normalize optional step ids', () => {
  const parsed = playbookInputSchema.parse({
    name: 'Payments Recovery',
    mode: 'dry_run',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['workload'],
      triggerStatus: ['down'],
      groupPattern: '   ',
      namePattern: 'payments-*',
    },
    steps: [
      { action: 'k8s_inspect_workload', title: 'Inspect' },
      { id: 'step-1', action: 'generate_rca', title: 'RCA' },
    ],
  });
  assert.equal(parsed.enabled, true);
  assert.equal(parsed.description, '');
  assert.equal(parsed.match.groupPattern, undefined);
  assert.equal(parsed.match.namePattern, 'payments-*');
  assert.deepEqual(
    parsed.steps.map((s) => s.id),
    ['step-1', 'step-1-2'],
  );
  assert.equal(parsed.steps[0]!.continueOnError, true);

  assert.throws(() =>
    playbookInputSchema.parse({
      name: 'Extra field',
      mode: 'autonomous',
      extra: true,
      match: { triggerStatus: ['down'] },
      steps: [{ action: 'generate_rca', title: 'RCA' }],
    }),
  );

  assert.throws(() =>
    monitoringConfigInputSchema.parse({
      enabled: true,
      cooldownMinutes: 10,
      autoResolveOnRecovery: true,
      unknownField: 1,
    }),
  );

  assert.deepEqual(triggerTroubleshootingSchema.parse({ entityId: ' e-1 ', mode: 'dry_run' }), {
    entityId: 'e-1',
    mode: 'dry_run',
  });
  assert.deepEqual(approveRemediationSchema.parse({ decision: 'approve', note: 'Proceed' }), {
    decision: 'approve',
    note: 'Proceed',
  });
});

test('mergePlaybooks overrides built-ins while preserving builtin flag and appends custom playbooks', () => {
  const overriddenBuiltin: Playbook = {
    ...BUILTIN_PLAYBOOKS[0]!,
    builtin: false,
    mode: 'autonomous',
    enabled: false,
  };
  const custom: Playbook = {
    id: 'custom-payments',
    name: 'Custom Payments',
    description: '',
    instructions: '',
    enabled: true,
    builtin: true,
    mode: 'dry_run',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['workload'],
      triggerStatus: ['down'],
      namePattern: 'payments-*',
    },
    steps: [{ id: 's1', action: 'generate_rca', title: 'RCA', continueOnError: true }],
  };

  const merged = mergePlaybooks([overriddenBuiltin, custom]);
  assert.equal(merged.length, BUILTIN_PLAYBOOKS.length + 1);
  const first = merged.find((p) => p.id === 'builtin-k8s-workload-recovery')!;
  assert.equal(first.builtin, true);
  assert.equal(first.mode, 'autonomous');
  assert.equal(first.enabled, false);

  const appended = merged.find((p) => p.id === 'custom-payments')!;
  assert.equal(appended.builtin, false);
});

test('matchPlaybook respects enabled, triggerStatus, wildcards, and specificity ranking', () => {
  const k8sWorkload = makeEntity({ kind: 'workload', name: 'payments-api', group: 'prod-eu', status: 'down' });
  const k8sService = makeEntity({ kind: 'service', name: 'payments-svc', group: 'prod-eu', status: 'down' });
  const k8sNode = makeEntity({ kind: 'server', name: 'worker-01', status: 'down' });
  const proxmoxVm = makeEntity({ kind: 'vm', name: 'db-01', status: 'down' });
  const healthy = makeEntity({ status: 'up' });
  const unknown = makeEntity({ status: 'unknown' });

  assert.equal(matchPlaybook(BUILTIN_PLAYBOOKS, healthy, ['kubernetes']), undefined);
  assert.equal(matchPlaybook(BUILTIN_PLAYBOOKS, unknown, ['kubernetes']), undefined);
  assert.equal(matchPlaybook(BUILTIN_PLAYBOOKS, k8sWorkload, ['kubernetes'])?.id, 'builtin-k8s-workload-recovery');
  assert.equal(matchPlaybook(BUILTIN_PLAYBOOKS, k8sService, ['kubernetes'])?.id, 'builtin-k8s-service-outage');
  assert.equal(matchPlaybook(BUILTIN_PLAYBOOKS, k8sNode, ['kubernetes'])?.id, 'builtin-k8s-node-triage');
  assert.equal(matchPlaybook(BUILTIN_PLAYBOOKS, proxmoxVm, ['proxmox'])?.id, 'builtin-generic-outage-rca');

  const wildcardCustom: Playbook = {
    id: 'custom-wildcard',
    name: 'Wildcard Custom',
    description: '',
    instructions: '',
    enabled: true,
    builtin: false,
    mode: 'dry_run',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['workload'],
      triggerStatus: ['down', 'unknown'],
      groupPattern: 'PROD-*',
      namePattern: 'payments-*',
    },
    steps: [{ id: 's1', action: 'generate_rca', title: 'RCA', continueOnError: true }],
  };
  const exactCustom: Playbook = {
    ...wildcardCustom,
    id: 'custom-exact',
    name: 'Exact Custom',
    match: {
      ...wildcardCustom.match,
      namePattern: 'payments-api',
    },
  };
  const disabledCustom: Playbook = {
    ...exactCustom,
    id: 'custom-disabled',
    enabled: false,
  };
  const genericCustom: Playbook = {
    ...wildcardCustom,
    id: 'custom-generic',
    match: {
      connectorTypes: [],
      entityKinds: [],
      triggerStatus: ['down'],
    },
  };

  assert.equal(
    matchPlaybook([...BUILTIN_PLAYBOOKS, genericCustom], k8sWorkload, ['kubernetes'])?.id,
    'custom-generic',
  );
  assert.equal(
    matchPlaybook([...BUILTIN_PLAYBOOKS, wildcardCustom, exactCustom, disabledCustom], k8sWorkload, ['kubernetes'])?.id,
    'custom-exact',
  );
  assert.equal(
    matchPlaybook([...BUILTIN_PLAYBOOKS, wildcardCustom], makeEntity({ name: 'PAYMENTS-worker', group: 'prod-us', status: 'unknown' }), ['kubernetes'])?.id,
    'custom-wildcard',
  );
  assert.equal(
    matchPlaybook([...BUILTIN_PLAYBOOKS, disabledCustom], k8sWorkload, ['kubernetes'])?.id,
    'builtin-k8s-workload-recovery',
  );
});

test('incident state machine enforces valid and terminal transitions', () => {
  assert.equal(canTransitionIncident('open', 'investigating'), true);
  assert.equal(canTransitionIncident('investigating', 'awaiting_approval'), true);
  assert.equal(canTransitionIncident('awaiting_approval', 'remediating'), true);
  assert.equal(canTransitionIncident('remediating', 'verifying'), true);
  assert.equal(canTransitionIncident('verifying', 'resolved'), true);
  assert.equal(canTransitionIncident('verifying', 'failed'), true);

  assert.equal(canTransitionIncident('open', 'remediating'), false);
  assert.equal(canTransitionIncident('open', 'awaiting_approval'), false);

  for (const target of INCIDENT_STATUSES) {
    assert.equal(canTransitionIncident('resolved', target), false);
    assert.equal(canTransitionIncident('failed', target), false);
  }
  assert.equal(isActiveIncidentStatus('awaiting_approval'), true);
  assert.equal(isActiveIncidentStatus('resolved'), false);
  assert.equal(isActiveIncidentStatus('failed'), false);
  assert.deepEqual(Object.keys(INCIDENT_TRANSITIONS).sort(), [...INCIDENT_STATUSES].sort());
});

test('diffTopologyStates seeds baseline silently and detects subsequent diffs accurately', () => {
  const connectorTypes = new Map([
    ['k8s-1', 'kubernetes'],
    ['prom-1', 'linux'],
  ]);
  const initialTopology: Topology = {
    entities: [
      makeEntity({
        id: 'e1',
        name: 'api',
        status: 'up',
        attributes: { Image: 'app:v1', Replicas: 2 },
        sources: ['k8s-1'],
      }),
      makeEntity({
        id: 'e2',
        name: 'worker',
        status: 'up',
        attributes: { Replicas: 1 },
        sources: ['k8s-1', 'prom-1'],
      }),
    ],
    links: [],
  };

  const baseline = diffTopologyStates(undefined, initialTopology, connectorTypes, '2026-01-01T10:00:00.000Z');
  assert.deepEqual(baseline.changes, []);
  assert.deepEqual(baseline.next.e2!.connectorTypes, ['kubernetes', 'linux']);

  const unchanged = diffTopologyStates(baseline.next, initialTopology, connectorTypes, '2026-01-01T10:01:00.000Z');
  assert.deepEqual(unchanged.changes, []);

  const updatedTopology: Topology = {
    entities: [
      makeEntity({
        id: 'e1',
        name: 'api',
        status: 'down',
        attributes: { Image: 'app:v2', Replicas: 2, CrashLoop: true },
        sources: ['k8s-1'],
      }),
      makeEntity({
        id: 'e3',
        name: 'cron',
        status: 'up',
        attributes: { Schedule: '*/5 * * * *' },
        sources: ['k8s-1'],
      }),
    ],
    links: [],
  };

  const diff = diffTopologyStates(baseline.next, updatedTopology, connectorTypes, '2026-01-01T10:02:00.000Z');
  for (const change of diff.changes) {
    entityChangeSchema.parse(change);
  }
  const byType = new Map(diff.changes.map((c) => [c.changeType, c]));
  assert.equal(diff.changes.length, 4);

  const statusChange = byType.get('status_changed')!;
  assert.equal(statusChange.entityId, 'e1');
  assert.deepEqual(statusChange.before, { status: 'up' });
  assert.deepEqual(statusChange.after, { status: 'down' });

  const attrChange = byType.get('attributes_changed')!;
  assert.equal(attrChange.entityId, 'e1');
  assert.deepEqual(attrChange.before, { Image: 'app:v1' });
  assert.deepEqual(attrChange.after, { Image: 'app:v2', CrashLoop: true });

  const appeared = byType.get('appeared')!;
  assert.equal(appeared.entityId, 'e3');

  const disappeared = byType.get('disappeared')!;
  assert.equal(disappeared.entityId, 'e2');
});

let directory: string;
let store: Store;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'pv-monitoring-store-'));
  store = new Store(directory);
});

afterEach(() => {
  store.close();
  rmSync(directory, { recursive: true, force: true });
});

test('Store persists monitoring config, playbooks, incidents, entity states, and pruned entity changes', () => {
  assert.deepEqual(store.getMonitoringConfig(), DEFAULT_MONITORING_CONFIG);
  const updatedConfig = {
    ...DEFAULT_MONITORING_CONFIG,
    enabled: false,
    cooldownMinutes: 30,
    autoResolveOnRecovery: false,
    remediationEnabled: true,
  };
  store.saveMonitoringConfig(updatedConfig);
  assert.deepEqual(store.getMonitoringConfig(), updatedConfig);

  const customPlaybook: Playbook = {
    id: 'custom-1',
    name: 'Custom DB Check',
    description: 'Check database failures',
    instructions: '',
    enabled: true,
    builtin: false,
    mode: 'autonomous',
    match: { connectorTypes: [], entityKinds: ['database'], triggerStatus: ['down'] },
    steps: [{ id: 's1', action: 'generate_rca', title: 'Generate RCA', continueOnError: true }],
    updatedAt: '2026-01-01T10:00:00.000Z',
  };
  store.savePlaybook(customPlaybook);
  assert.deepEqual(store.getStoredPlaybook('custom-1'), customPlaybook);
  assert.deepEqual(store.listStoredPlaybooks(), [customPlaybook]);
  assert.equal(store.deletePlaybook('custom-1'), true);
  assert.equal(store.deletePlaybook('custom-1'), false);
  assert.equal(store.getStoredPlaybook('custom-1'), undefined);

  const resolvedIncident = makeIncident({
    id: 'inc-old',
    status: 'resolved',
    openedAt: '2026-01-01T09:00:00.000Z',
    updatedAt: '2026-01-01T09:10:00.000Z',
    resolvedAt: '2026-01-01T09:10:00.000Z',
    restored: true,
  });
  const activeIncident = makeIncident({
    id: 'inc-active',
    status: 'awaiting_approval',
    openedAt: '2026-01-01T10:00:00.000Z',
    updatedAt: '2026-01-01T10:05:00.000Z',
  });
  const failedIncident = makeIncident({
    id: 'inc-failed',
    entityId: 'other-entity',
    status: 'failed',
    openedAt: '2026-01-01T11:00:00.000Z',
    updatedAt: '2026-01-01T11:05:00.000Z',
    lastError: 'Cluster unreachable',
  });

  store.saveIncident(resolvedIncident);
  store.saveIncident(activeIncident);
  store.saveIncident(failedIncident);

  assert.deepEqual(incidentSchema.parse(store.getIncident('inc-active')), activeIncident);
  assert.deepEqual(
    store.listIncidents(2).map((i) => i.id),
    ['inc-failed', 'inc-active'],
  );
  assert.equal(store.getActiveIncidentForEntity('k8s:workload:prod/api')?.id, 'inc-active');
  assert.equal(store.getActiveIncidentForEntity('other-entity'), undefined);
  assert.equal(store.getLatestIncidentForEntity('k8s:workload:prod/api')?.id, 'inc-active');
  assert.equal(store.getLatestIncidentForEntity('other-entity')?.id, 'inc-failed');

  store.saveIncident({ ...activeIncident, status: 'resolved', updatedAt: '2026-01-01T10:06:00.000Z', restored: true });
  assert.equal(store.getActiveIncidentForEntity('k8s:workload:prod/api'), undefined);
  assert.equal(store.deleteIncident('inc-failed'), true);
  assert.equal(store.deleteIncident('inc-failed'), false);

  assert.equal(store.getEntityStates(), undefined);
  const seeded = diffTopologyStates(
    undefined,
    { entities: [makeEntity({ id: 'e1', status: 'up' })], links: [] },
    new Map([['k8s-1', 'kubernetes']]),
    '2026-01-01T10:00:00.000Z',
  );
  store.saveEntityStates(seeded.next);
  assert.deepEqual(store.getEntityStates(), seeded.next);

  const changes: EntityChange[] = [1, 2, 3, 4, 5].map((n) => ({
    id: `chg-${n}`,
    timestamp: `2026-01-01T10:0${n}:00.000Z`,
    entityId: n % 2 === 0 ? 'e-even' : 'e-odd',
    entityName: n % 2 === 0 ? 'even' : 'odd',
    entityKind: 'workload',
    connectorTypes: ['kubernetes'],
    changeType: 'status_changed',
    summary: `change ${n}`,
    before: { status: 'up' },
    after: { status: 'down' },
  }));

  store.recordEntityChanges(changes, 3);
  const remaining = store.listEntityChanges({ limit: 10 });
  assert.deepEqual(
    remaining.map((c) => c.id),
    ['chg-5', 'chg-4', 'chg-3'],
  );
  const onlyEven = store.listEntityChanges({ entityId: 'e-even', limit: 10 });
  assert.deepEqual(
    onlyEven.map((c) => c.id),
    ['chg-4'],
  );
});

test('step parameter validation rejects invalid numeric and type values', () => {
  assert.deepEqual(validateStepParams('k8s_scale_replicas', { replicas: 3 }), []);
  assert.ok(validateStepParams('k8s_scale_replicas', { replicas: 0 }).length > 0);
  assert.ok(validateStepParams('k8s_scale_replicas', { replicas: 1001 }).length > 0);
  assert.ok(validateStepParams('k8s_scale_replicas', { replicas: 2.5 }).length > 0);
  assert.ok(validateStepParams('k8s_scale_replicas', { replicas: Number.NaN }).length > 0);
  assert.ok(validateStepParams('k8s_scale_replicas', { replicas: '3' }).length > 0);

  assert.deepEqual(validateStepParams('k8s_rollback_deployment', { targetRevision: 2 }), []);
  assert.ok(validateStepParams('k8s_rollback_deployment', { targetRevision: 0 }).length > 0);
  assert.ok(validateStepParams('k8s_rollback_deployment', { targetRevision: 1.5 }).length > 0);

  assert.deepEqual(validateStepParams('k8s_collect_logs', { tailLines: 50 }), []);
  assert.ok(validateStepParams('k8s_collect_logs', { tailLines: 0 }).length > 0);
  assert.ok(validateStepParams('k8s_collect_logs', { tailLines: 201 }).length > 0);

  for (const badParams of [{ replicas: 0 }, { replicas: 10000 }, { replicas: Number.NaN }, { replicas: '5' }]) {
    assert.throws(() =>
      playbookInputSchema.parse({
        name: 'Bad scale',
        mode: 'dry_run',
        match: { triggerStatus: ['down'] },
        steps: [{ action: 'k8s_scale_replicas', title: 'Scale', params: badParams }],
      }),
    );
  }

  assert.throws(() =>
    monitoringConfigInputSchema.parse({
      enabled: true,
      cooldownMinutes: 0,
      autoResolveOnRecovery: true,
    }),
  );
});

test('mode escalation, namespace policy, roles, remediated_unverified, and enterprise schemas', () => {
  assert.equal(isModeEscalation('dry_run', 'approval_required'), true);
  assert.equal(isModeEscalation('dry_run', 'autonomous'), true);
  assert.equal(isModeEscalation('approval_required', 'autonomous'), true);
  assert.equal(isModeEscalation('approval_required', 'dry_run'), false);
  assert.equal(isModeEscalation('autonomous', 'autonomous'), false);

  assert.equal(isNamespaceAllowed('prod', DEFAULT_MONITORING_CONFIG), true);
  assert.equal(isNamespaceAllowed('kube-system', DEFAULT_MONITORING_CONFIG), false);
  assert.equal(isNamespaceAllowed('kube-public', DEFAULT_MONITORING_CONFIG), false);
  assert.equal(isNamespaceAllowed('kube-node-lease', DEFAULT_MONITORING_CONFIG), false);
  assert.equal(
    isNamespaceAllowed('staging', { allowedNamespaces: ['prod'], deniedNamespaces: ['kube-system'] }),
    false,
  );
  assert.equal(
    isNamespaceAllowed('prod', { allowedNamespaces: ['prod'], deniedNamespaces: ['kube-system'] }),
    true,
  );
  assert.equal(
    isNamespaceAllowed('kube-system', { allowedNamespaces: ['kube-system'], deniedNamespaces: ['kube-system'] }),
    true,
  );

  assert.equal(hasMonitoringRole('admin', 'approver'), true);
  assert.equal(hasMonitoringRole('approver', 'operator'), true);
  assert.equal(hasMonitoringRole('operator', 'approver'), false);
  assert.equal(hasMonitoringRole('viewer', 'operator'), false);

  assert.equal(canTransitionIncident('verifying', 'remediated_unverified'), true);
  assert.equal(canTransitionIncident('remediating', 'remediated_unverified'), true);
  assert.equal(canTransitionIncident('remediated_unverified', 'resolved'), true);
  assert.equal(canTransitionIncident('remediated_unverified', 'investigating'), true);
  assert.equal(canTransitionIncident('remediated_unverified', 'failed'), true);
  assert.equal(isActiveIncidentStatus('remediated_unverified'), true);

  const plan = executionPlanSchema.parse({
    operationId: 'op-1',
    clusterName: 'prod-eu',
    connectorId: 'k8s-1',
    namespace: 'prod',
    resourceKind: 'Deployment',
    resourceName: 'api',
    resourceUid: 'uid-123',
    expectedGeneration: 5,
    expectedResourceVersion: '42',
    currentRevision: 4,
    targetRevision: 3,
    capturedAt: '2026-01-01T10:00:00.000Z',
    expiresAt: '2026-01-01T11:00:00.000Z',
    playbookId: 'builtin-k8s-workload-recovery',
  });
  assert.deepEqual(plan.restoredImages, []);
  assert.deepEqual(plan.diffSummary, []);

  const scan = scanResponseSchema.parse({
    scanned: 10,
    changesDetected: 0,
    incidentsOpened: 0,
    incidentsResolved: 0,
    changes: [],
    opened: [],
    resolved: [],
  });
  assert.equal(scan.scanned, 10);
});

test('Store enforces optimistic concurrency, quarantines corrupt rows, commits atomically, and persists audit/ledger', () => {
  const inc = makeIncident({
    id: 'inc-ver',
    version: 1,
    canonicalTargetKey: 'k8s-1:prod:Deployment:api',
  });
  store.saveIncident(inc);
  assert.equal(store.getActiveIncidentByTargetKey('k8s-1:prod:Deployment:api')?.id, 'inc-ver');

  const updated = store.saveIncident({ ...inc, status: 'awaiting_approval', updatedAt: '2026-01-01T10:02:00.000Z' }, 1);
  assert.equal(updated.version, 2);
  assert.equal(store.getIncident('inc-ver')?.version, 2);

  assert.throws(
    () => store.saveIncident({ ...inc, status: 'failed' }, 1),
    IncidentConflictError,
  );

  // Corrupt-row quarantine: corrupt DB rows must be skipped with warning, never crash reads.
  const rawDb = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    const versionRow = rawDb.prepare('PRAGMA user_version').get() as { user_version: number };
    assert.equal(versionRow.user_version, 2);
    rawDb
      .prepare(
        "INSERT INTO incidents (id, entity_id, status, opened_at, updated_at, version, incident) VALUES ('inc-corrupt-json', 'e1', 'open', '2026-01-01T10:00:00Z', '2026-01-01T10:03:00Z', 1, '{not-json')",
      )
      .run();
    rawDb
      .prepare(
        "INSERT INTO incidents (id, entity_id, status, opened_at, updated_at, version, incident) VALUES ('inc-corrupt-schema', 'e1', 'open', '2026-01-01T10:00:00Z', '2026-01-01T10:04:00Z', 1, '{\"id\":\"inc-corrupt-schema\"}')",
      )
      .run();
  } finally {
    rawDb.close();
  }

  const listed = store.listIncidents(50);
  assert.deepEqual(listed.map((i) => i.id), ['inc-ver']);
  const active = store.listActiveIncidents();
  assert.deepEqual(active.map((i) => i.id), ['inc-ver']);

  // Atomic commitTopologyObservation
  const seeded = diffTopologyStates(
    undefined,
    { entities: [makeEntity({ id: 'e-atomic', status: 'down' })], links: [] },
    new Map([['k8s-1', 'kubernetes']]),
    '2026-01-01T10:00:00.000Z',
  );
  const change: EntityChange = {
    id: 'chg-atomic',
    timestamp: '2026-01-01T10:00:00.000Z',
    entityId: 'e-atomic',
    entityName: 'api',
    entityKind: 'workload',
    connectorTypes: ['kubernetes'],
    changeType: 'status_changed',
    summary: 'api down',
  };
  store.commitTopologyObservation(seeded.next, [change], { 'e-atomic': 2 });
  assert.deepEqual(store.getEntityStates(), seeded.next);
  assert.deepEqual(store.getFailureStreaks(), { 'e-atomic': 2 });
  assert.deepEqual(store.listEntityChanges({ entityId: 'e-atomic' }).map((c) => c.id), ['chg-atomic']);

  // Audit log (append-only)
  const auditEvent = auditEventSchema.parse({
    id: 'aud-1',
    timestamp: '2026-01-01T10:05:00.000Z',
    actor: 'alice',
    role: 'approver',
    action: 'approve_remediation',
    targetType: 'incident',
    targetId: 'inc-ver',
    outcome: 'allowed',
    detail: 'Approved rollback',
    metadata: { revision: 3 },
  });
  store.appendAuditEvent(auditEvent);
  assert.deepEqual(store.listAuditEvents(10), [auditEvent]);
  assert.equal('deleteAuditEvent' in store, false);

  // Remediation ledger
  const entry1 = remediationLedgerEntrySchema.parse({
    id: 'rem-1',
    timestamp: '2026-01-01T10:00:00.000Z',
    canonicalTargetKey: 'k8s-1:prod:Deployment:api',
    entityId: 'e1',
    incidentId: 'inc-ver',
    operationId: 'op-1',
    action: 'k8s_rollback_deployment',
    outcome: 'executed',
  });
  const entry2 = remediationLedgerEntrySchema.parse({
    id: 'rem-2',
    timestamp: '2026-01-01T10:30:00.000Z',
    canonicalTargetKey: 'k8s-1:prod:Deployment:api',
    entityId: 'e1',
    incidentId: 'inc-ver',
    operationId: 'op-2',
    action: 'k8s_restart_workload',
    outcome: 'skipped',
  });
  const entry3 = remediationLedgerEntrySchema.parse({
    id: 'rem-3',
    timestamp: '2026-01-01T10:45:00.000Z',
    canonicalTargetKey: 'k8s-1:prod:Deployment:worker',
    entityId: 'e2',
    incidentId: 'inc-other',
    operationId: 'op-3',
    action: 'k8s_restart_workload',
    outcome: 'failed',
  });
  store.recordRemediationAttempt(entry1);
  store.recordRemediationAttempt(entry2);
  store.recordRemediationAttempt(entry3);

  assert.equal(store.countRecentRemediations('2026-01-01T09:59:00.000Z'), 2);
  assert.equal(store.countRecentRemediations('2026-01-01T09:59:00.000Z', 'k8s-1:prod:Deployment:api'), 1);
  assert.deepEqual(
    store.listRemediationAttempts('k8s-1:prod:Deployment:api').map((r) => r.id),
    ['rem-2', 'rem-1'],
  );
});

test('Store migrates legacy incidents table lacking version and canonical_target_key columns', () => {
  const legacyDir = mkdtempSync(join(tmpdir(), 'pv-legacy-store-'));
  try {
    const dbPath = join(legacyDir, 'platform-visualizer.db');
    const legacyDb = new DatabaseSync(dbPath);
    legacyDb.exec(`
      CREATE TABLE incidents (
        id TEXT PRIMARY KEY,
        entity_id TEXT NOT NULL,
        status TEXT NOT NULL,
        opened_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        incident TEXT NOT NULL
      ) STRICT;
    `);
    legacyDb.close();

    const migrated = new Store(legacyDir);
    try {
      const inc = makeIncident({ id: 'inc-migrated', canonicalTargetKey: 'k8s:prod:Deployment:api' });
      migrated.saveIncident(inc);
      assert.equal(migrated.getActiveIncidentByTargetKey('k8s:prod:Deployment:api')?.id, 'inc-migrated');
      const bumped = migrated.saveIncident({ ...inc, status: 'resolved' }, 1);
      assert.equal(bumped.version, 2);
    } finally {
      migrated.close();
    }
  } finally {
    rmSync(legacyDir, { recursive: true, force: true });
  }
});
