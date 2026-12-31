import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, test } from 'node:test';
import { readKubeconfig } from '../src/server/connectors/kubernetes.ts';
import { connectionFromConnectorConfig } from '../src/server/monitoring/kubernetes.ts';
import { request } from '../src/server/io.ts';
import { IncidentConflictError, Store, hasProtectedRemediation } from '../src/server/store.ts';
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
  playbookMatchesTarget,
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
  // Protected system namespaces and deniedNamespaces ALWAYS take precedence over allowedNamespaces
  assert.equal(
    isNamespaceAllowed('kube-system', { allowedNamespaces: ['kube-system'], deniedNamespaces: ['kube-system'] }),
    false,
  );
  assert.equal(
    isNamespaceAllowed('platform-visualizer', { allowedNamespaces: ['platform-visualizer'], deniedNamespaces: [] }),
    false,
  );
  assert.equal(
    isNamespaceAllowed('payments', { allowedNamespaces: ['payments'], deniedNamespaces: ['payments'] }),
    false,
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
    assert.equal(versionRow.user_version, 8);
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
  const listedAudit = store.listAuditEvents(10);
  assert.equal(listedAudit.length, 1);
  assert.equal(listedAudit[0]!.prevHash, 'genesis');
  assert.match(listedAudit[0]!.entryHash ?? '', /^[0-9a-f]{64}$/);
  assert.deepEqual(
    { ...listedAudit[0], prevHash: undefined, entryHash: undefined },
    { ...auditEvent, prevHash: undefined, entryHash: undefined },
  );
  assert.deepEqual(store.verifyAuditLogChain(), { valid: true, checked: 1 });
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
      CREATE TABLE audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT NOT NULL,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        outcome TEXT NOT NULL,
        detail TEXT NOT NULL,
        metadata TEXT
      ) STRICT;
      INSERT INTO audit_log (id, timestamp, actor, role, action, target_type, target_id, outcome, detail, metadata)
      VALUES ('aud-legacy', '2026-01-01T00:00:00.000Z', 'alice', 'admin', 'legacy.action', 'incident', 'inc-0', 'succeeded', 'pre-hash row', NULL);
    `);
    legacyDb.close();

    const migrated = new Store(legacyDir);
    try {
      const inc = makeIncident({
        id: 'inc-migrated',
        canonicalTargetKey: 'k8s:prod:Deployment:api',
        reconciledBudgetKey: 'k8s:uid-mig:deployment:dep-1',
      });
      migrated.saveIncident(inc);
      assert.equal(migrated.getActiveIncidentByTargetKey('k8s:prod:Deployment:api')?.id, 'inc-migrated');
      assert.equal(migrated.getActiveIncidentByTargetKey('k8s:uid-mig:deployment:dep-1')?.id, 'inc-migrated');
      assert.equal(
        migrated.getActiveIncidentByTargetKey('k8s:other:key', 'k8s:uid-mig:deployment:dep-1')?.id,
        'inc-migrated',
      );
      const bumped = migrated.saveIncident({ ...inc, status: 'resolved' }, 1);
      assert.equal(bumped.version, 2);

      migrated.appendAuditEvent({
        id: 'aud-post-mig',
        timestamp: '2026-01-01T00:01:00.000Z',
        actor: 'alice',
        role: 'admin',
        action: 'post.migration',
        targetType: 'incident',
        targetId: 'inc-migrated',
        outcome: 'succeeded',
        detail: 'post-hash row',
      });
      assert.deepEqual(migrated.verifyAuditLogChain(), { valid: true, checked: 1 });
      const listed = migrated.listAuditEvents(10);
      assert.equal(listed[0]?.id, 'aud-post-mig');
      assert.equal(listed[0]?.prevHash, 'genesis');
      assert.equal(listed[1]?.id, 'aud-legacy');
    } finally {
      migrated.close();
    }
  } finally {
    rmSync(legacyDir, { recursive: true, force: true });
  }
});

test('investigated status, uncertain remediation, extended schemas, and playbookMatchesTarget', () => {
  assert.ok(INCIDENT_STATUSES.includes('investigated'));
  assert.equal(isActiveIncidentStatus('investigated'), true);
  assert.equal(canTransitionIncident('investigating', 'investigated'), true);
  assert.equal(canTransitionIncident('awaiting_approval', 'investigated'), true);
  assert.equal(canTransitionIncident('investigated', 'investigating'), true);
  assert.equal(canTransitionIncident('investigated', 'resolved'), true);
  assert.equal(canTransitionIncident('investigated', 'failed'), true);
  assert.equal(canTransitionIncident('investigated', 'remediating'), false);

  assert.ok(REMEDIATION_STATUSES.includes('uncertain'));
  assert.equal(DEFAULT_MONITORING_CONFIG.verifyTimeoutSeconds, 120);
  assert.equal(
    monitoringConfigInputSchema.parse({
      enabled: true,
      cooldownMinutes: 10,
      autoResolveOnRecovery: true,
      verifyTimeoutSeconds: 45,
    }).verifyTimeoutSeconds,
    45,
  );
  assert.throws(() =>
    monitoringConfigInputSchema.parse({
      enabled: true,
      cooldownMinutes: 10,
      autoResolveOnRecovery: true,
      verifyTimeoutSeconds: 2,
    }),
  );

  const plan = executionPlanSchema.parse({
    operationId: 'op-ext',
    clusterName: 'prod',
    clusterKey: 'k8s-cluster:uid-1',
    connectorId: 'k8s-1',
    namespace: 'prod',
    resourceKind: 'Deployment',
    resourceName: 'api',
    resourceUid: 'uid-dep',
    sourceEntityId: 'k8s:service:prod/api-svc',
    expectedGeneration: 3,
    expectedResourceVersion: '99',
    expectedReplicas: 2,
    targetReplicaSetUid: 'uid-rs-prev',
    capturedAt: '2026-01-01T10:00:00.000Z',
    expiresAt: '2026-01-01T11:00:00.000Z',
    playbookId: 'builtin-k8s-workload-recovery',
  });
  assert.equal(plan.targetReplicaSetUid, 'uid-rs-prev');
  assert.equal(plan.sourceEntityId, 'k8s:service:prod/api-svc');
  assert.equal(plan.expectedReplicas, 2);
  assert.equal(plan.clusterKey, 'k8s-cluster:uid-1');

  const inc = incidentSchema.parse(
    makeIncident({
      id: 'inc-inv',
      status: 'investigated',
      includeRca: true,
      cancelled: false,
      plannedRemediations: [
        {
          stepId: 's1',
          action: 'k8s_restart_workload',
          title: 'Restart',
          target: 'prod/api',
          rationale: 'Network dropped mid-request',
          status: 'uncertain',
        },
      ],
    }),
  );
  assert.equal(inc.includeRca, true);
  assert.equal(inc.cancelled, false);
  assert.equal(hasProtectedRemediation(inc), 1);

  store.createIncident(inc);
  assert.deepEqual(
    store.listActiveIncidents().map((i) => i.id),
    ['inc-inv'],
  );

  // playbookMatchesTarget enforces connectorTypes, entityKinds, groupPattern, namePattern, and optional status
  const k8sWorkloadPb = BUILTIN_PLAYBOOKS.find((p) => p.id === 'builtin-k8s-workload-recovery')!;
  const upWorkload = makeEntity({ kind: 'workload', name: 'api', group: 'prod', status: 'up' });
  const downNode = makeEntity({ kind: 'server', name: 'node-1', status: 'down' });
  assert.equal(playbookMatchesTarget(k8sWorkloadPb, upWorkload, ['kubernetes']), false);
  assert.equal(playbookMatchesTarget(k8sWorkloadPb, upWorkload, ['kubernetes'], { ignoreStatus: true }), true);
  assert.equal(playbookMatchesTarget(k8sWorkloadPb, upWorkload, ['proxmox'], { ignoreStatus: true }), false);
  assert.equal(playbookMatchesTarget(k8sWorkloadPb, downNode, ['kubernetes'], { ignoreStatus: true }), false);

  const scopedPb: Playbook = {
    ...k8sWorkloadPb,
    id: 'scoped-pb',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['workload'],
      triggerStatus: ['down'],
      groupPattern: 'prod-*',
      namePattern: 'pay-*',
    },
  };
  assert.equal(
    playbookMatchesTarget(scopedPb, makeEntity({ group: 'prod-eu', name: 'pay-api', status: 'up' }), ['kubernetes'], {
      ignoreStatus: true,
    }),
    true,
  );
  assert.equal(
    playbookMatchesTarget(scopedPb, makeEntity({ group: 'staging', name: 'pay-api', status: 'down' }), ['kubernetes'], {
      ignoreStatus: true,
    }),
    false,
  );
  assert.equal(
    playbookMatchesTarget(scopedPb, makeEntity({ group: 'prod-eu', name: 'billing-api', status: 'down' }), ['kubernetes'], {
      ignoreStatus: true,
    }),
    false,
  );
});

test('Store enforces insert-only createIncident/createPlaybook, SQL protected pruning, ledger updates, bounded retention, and commitDetectionAtomic', () => {
  const inc1 = makeIncident({ id: 'inc-unique', status: 'open' });
  store.createIncident(inc1);
  assert.throws(() => store.createIncident(inc1), IncidentConflictError);

  const pb: Playbook = {
    id: 'pb-unique',
    name: 'Unique Playbook',
    description: '',
    instructions: '',
    enabled: true,
    builtin: false,
    mode: 'dry_run',
    match: { connectorTypes: [], entityKinds: [], triggerStatus: ['down'] },
    steps: [{ id: 's1', action: 'generate_rca', title: 'RCA', continueOnError: true }],
  };
  store.createPlaybook(pb);
  assert.throws(() => store.createPlaybook(pb));

  // Ledger outcome update & uncertain counting
  store.recordRemediationAttempt({
    id: 'led-1',
    timestamp: '2026-01-01T10:00:00.000Z',
    canonicalTargetKey: 'k8s-1:prod:Deployment:api',
    entityId: 'e1',
    incidentId: 'inc-unique',
    operationId: 'op-uncertain',
    action: 'k8s_restart_workload',
    outcome: 'executing',
  });
  store.updateRemediationLedgerOutcome('op-uncertain', 'uncertain');
  const attempts = store.listRemediationAttempts('k8s-1:prod:Deployment:api');
  assert.equal(attempts[0]?.outcome, 'uncertain');
  assert.equal(store.countRecentRemediations('2026-01-01T09:00:00.000Z', 'k8s-1:prod:Deployment:api'), 1);

  // Bounded retention on audit_log and remediation_ledger
  for (let i = 0; i < 5; i++) {
    store.appendAuditEvent(
      {
        id: `aud-b-${i}`,
        timestamp: `2026-01-01T10:0${i}:00.000Z`,
        actor: 'alice',
        role: 'admin',
        action: 'test.action',
        targetType: 'incident',
        targetId: `inc-${i}`,
        outcome: 'succeeded',
        detail: `detail ${i}`,
      },
      3,
    );
  }
  assert.deepEqual(
    store.listAuditEvents(10).map((e) => e.id),
    ['aud-b-4', 'aud-b-3', 'aud-b-2'],
  );

  for (let i = 0; i < 5; i++) {
    store.recordRemediationAttempt(
      {
        id: `rem-b-${i}`,
        timestamp: `2026-01-01T11:0${i}:00.000Z`,
        canonicalTargetKey: 'k8s-1:prod:Deployment:bounded',
        entityId: 'e-bounded',
        incidentId: 'inc-unique',
        operationId: `op-b-${i}`,
        action: 'k8s_restart_workload',
        outcome: 'executed',
      },
      3,
    );
  }
  assert.equal(store.listRemediationAttempts('k8s-1:prod:Deployment:bounded', 10).length, 3);

  // Structured failure streaks & commitDetectionAtomic (both success and rollback)
  const seeded = diffTopologyStates(
    undefined,
    { entities: [makeEntity({ id: 'e-det', status: 'down' })], links: [] },
    new Map([['k8s-1', 'kubernetes']]),
    '2026-01-01T12:00:00.000Z',
  );
  const detInc = makeIncident({ id: 'inc-det-new', entityId: 'e-det', status: 'open', version: 1 });
  const updatedExisting = { ...inc1, status: 'investigating' as const, updatedAt: '2026-01-01T12:00:00.000Z' };
  const result = store.commitDetectionAtomic(
    seeded.next,
    [
      {
        id: 'chg-det',
        timestamp: '2026-01-01T12:00:00.000Z',
        entityId: 'e-det',
        entityName: 'api',
        entityKind: 'workload',
        connectorTypes: ['kubernetes'],
        changeType: 'status_changed',
        summary: 'api down',
      },
    ],
    {
      'e-det': {
        count: 2,
        lastObservationAt: '2026-01-01T12:00:00.000Z',
        incidentOpened: true,
        lastStatus: 'down',
      },
    },
    [detInc],
    [updatedExisting],
  );
  assert.equal(result.created.length, 1);
  assert.equal(result.updated[0]?.version, 2);
  assert.deepEqual(store.getFailureStreakEntries()['e-det'], {
    count: 2,
    lastObservationAt: '2026-01-01T12:00:00.000Z',
    incidentOpened: true,
    lastStatus: 'down',
  });
  assert.equal(store.getIncident('inc-det-new')?.id, 'inc-det-new');
  assert.equal(store.getIncident('inc-unique')?.version, 2);

  // Duplicate newIncident inside commitDetectionAtomic rolls back streak & change writes!
  assert.throws(
    () =>
      store.commitDetectionAtomic(
        seeded.next,
        [
          {
            id: 'chg-rollback',
            timestamp: '2026-01-01T12:05:00.000Z',
            entityId: 'e-det',
            entityName: 'api',
            entityKind: 'workload',
            connectorTypes: ['kubernetes'],
            changeType: 'status_changed',
            summary: 'should rollback',
          },
        ],
        { 'e-det': { count: 99, lastObservationAt: '2026-01-01T12:05:00.000Z' } },
        [detInc],
        [],
      ),
    IncidentConflictError,
  );
  assert.equal(store.getFailureStreakEntries()['e-det']?.count, 2);
  assert.equal(
    store.listEntityChanges({ entityId: 'e-det' }).some((c) => c.id === 'chg-rollback'),
    false,
  );

  // SQL-only protected incident pruning preserves executed/executing/uncertain terminal incidents beyond 500 cap
  const protectedExecuted = makeIncident({
    id: 'inc-prot-exec',
    status: 'resolved',
    openedAt: '2025-01-01T00:00:00.000Z',
    updatedAt: '2025-01-01T00:00:00.000Z',
    plannedRemediations: [
      {
        stepId: 's1',
        action: 'k8s_rollback_deployment',
        title: 'Rollback',
        target: 'prod/api',
        rationale: 'Rolled back',
        status: 'executed',
      },
    ],
  });
  const protectedUncertain = makeIncident({
    id: 'inc-prot-uncertain',
    status: 'failed',
    openedAt: '2025-01-01T00:00:01.000Z',
    updatedAt: '2025-01-01T00:00:01.000Z',
    plannedRemediations: [
      {
        stepId: 's1',
        action: 'k8s_restart_workload',
        title: 'Restart',
        target: 'prod/api',
        rationale: 'Timeout',
        status: 'uncertain',
      },
    ],
  });
  store.createIncident(protectedExecuted);
  store.createIncident(protectedUncertain);

  const rawDb = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    const insert = rawDb.prepare(
      'INSERT INTO incidents (id, entity_id, canonical_target_key, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    );
    rawDb.exec('BEGIN IMMEDIATE');
    for (let i = 0; i < 504; i++) {
      const ts = new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString();
      const inc = makeIncident({
        id: `inc-unprot-${String(i).padStart(4, '0')}`,
        status: 'resolved',
        openedAt: ts,
        updatedAt: ts,
        plannedRemediations: [],
      });
      insert.run(inc.id, inc.entityId, null, inc.status, inc.openedAt, inc.updatedAt, 1, 0, JSON.stringify(inc));
    }
    rawDb.exec('COMMIT');
  } finally {
    rawDb.close();
  }

  // Trigger pure-SQL prune via one more saveIncident
  store.createIncident(
    makeIncident({
      id: 'inc-unprot-trigger',
      status: 'resolved',
      openedAt: '2026-06-01T00:00:00.000Z',
      updatedAt: '2026-06-01T00:00:00.000Z',
      plannedRemediations: [],
    }),
  );

  assert.equal(store.getIncident('inc-prot-exec')?.id, 'inc-prot-exec');
  assert.equal(store.getIncident('inc-prot-uncertain')?.id, 'inc-prot-uncertain');
  assert.equal(store.getIncident('inc-unprot-0000'), undefined);
  assert.equal(store.getIncident('inc-unprot-0004'), undefined);
  assert.equal(store.getIncident('inc-unprot-0005')?.id, 'inc-unprot-0005');
  assert.equal(store.getIncident('inc-unprot-trigger')?.id, 'inc-unprot-trigger');
});

test('Store migration v2 -> v3 backfills has_protected_remediation on existing rows', () => {
  const migDir = mkdtempSync(join(tmpdir(), 'pv-v2-store-'));
  try {
    const dbPath = join(migDir, 'platform-visualizer.db');
    const v2Db = new DatabaseSync(dbPath);
    const execInc = makeIncident({
      id: 'inc-v2-exec',
      status: 'resolved',
      plannedRemediations: [
        {
          stepId: 's1',
          action: 'k8s_rollback_deployment',
          title: 'Rollback',
          target: 'prod/api',
          rationale: 'Done',
          status: 'executed',
        },
      ],
    });
    v2Db.exec(`
      CREATE TABLE incidents (
        id TEXT PRIMARY KEY,
        entity_id TEXT NOT NULL,
        canonical_target_key TEXT,
        status TEXT NOT NULL,
        opened_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        incident TEXT NOT NULL
      ) STRICT;
    `);
    v2Db
      .prepare(
        'INSERT INTO incidents (id, entity_id, canonical_target_key, status, opened_at, updated_at, version, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .run(execInc.id, execInc.entityId, null, execInc.status, execInc.openedAt, execInc.updatedAt, 1, JSON.stringify(execInc));
    v2Db.close();

    const migrated = new Store(migDir);
    migrated.close();

    const verifyDb = new DatabaseSync(dbPath);
    try {
      const row = verifyDb
        .prepare('SELECT has_protected_remediation FROM incidents WHERE id = ?')
        .get('inc-v2-exec') as { has_protected_remediation: number };
      assert.equal(row.has_protected_remediation, 1);
    } finally {
      verifyDb.close();
    }
  } finally {
    rmSync(migDir, { recursive: true, force: true });
  }
});

test('readKubeconfig and connectionFromConnectorConfig deny inline user.exec by default, honor KUBECONFIG_ALLOW_EXEC and MONITORING_DISALLOW_EXEC_KUBECONFIG, and block file refs on inline kubeconfigs', async () => {
  const secretFile = join(directory, 'secret.txt');
  writeFileSync(secretFile, 'top-secret-file-contents', 'utf8');

  const execConfig = `
current-context: ctx-exec
contexts: [{ name: ctx-exec, context: { cluster: c1, user: u1 } }]
clusters: [{ name: c1, cluster: { server: "https://k8s.local:6443" } }]
users: [{ name: u1, user: { exec: { apiVersion: client.authentication.k8s.io/v1, command: echo, args: ['{"status":{"token":"tok"}}'] } } }]
`;
  const prevExecFlag = process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG;
  const prevAllowExec = process.env.KUBECONFIG_ALLOW_EXEC;
  const prevFileRefFlag = process.env.KUBECONFIG_DISALLOW_FILE_REFS;
  const prevLocalHost = process.env.PV_ALLOW_LOCAL_HOST_ACCESS;
  delete process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG;
  delete process.env.KUBECONFIG_ALLOW_EXEC;
  delete process.env.KUBECONFIG_DISALLOW_FILE_REFS;
  delete process.env.PV_ALLOW_LOCAL_HOST_ACCESS;
  try {
    // Exec credential plugins are disabled by default (both inline and file-based)
    await assert.rejects(
      readKubeconfig(execConfig, '', directory, undefined, { inlineSource: true }),
      /exec credential plugins are disabled/,
    );
    await assert.rejects(
      connectionFromConnectorConfig({ kubeconfig: execConfig }, undefined, 'read'),
      /exec credential plugins are disabled/,
    );
    await assert.rejects(
      connectionFromConnectorConfig({ remediationKubeconfig: execConfig }, undefined, 'write'),
      /exec credential plugins are disabled/,
    );

    // Even when MONITORING_DISALLOW_EXEC_KUBECONFIG=false, inline user.exec still requires KUBECONFIG_ALLOW_EXEC=true
    process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG = 'false';
    await assert.rejects(
      readKubeconfig(execConfig, '', directory, undefined, { inlineSource: true }),
      /KUBECONFIG_ALLOW_EXEC=true/,
    );

    // Explicitly setting MONITORING_DISALLOW_EXEC_KUBECONFIG=false + KUBECONFIG_ALLOW_EXEC=true allows inline user.exec
    process.env.KUBECONFIG_ALLOW_EXEC = 'true';
    const allowedInline = await readKubeconfig(execConfig, '', directory, undefined, { inlineSource: true });
    assert.equal(allowedInline.headers.authorization, 'Bearer tok');
    const allowedConn = await connectionFromConnectorConfig({ kubeconfig: execConfig }, undefined, 'read');
    assert.equal(allowedConn.headers.authorization, 'Bearer tok');

    // MONITORING_DISALLOW_EXEC_KUBECONFIG=true overrides KUBECONFIG_ALLOW_EXEC=true and blocks both inline and file-based exec
    process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG = 'true';
    await assert.rejects(
      readKubeconfig(execConfig, '', directory),
      /MONITORING_DISALLOW_EXEC_KUBECONFIG/,
    );
    await assert.rejects(
      readKubeconfig(execConfig, '', directory, undefined, { inlineSource: true }),
      /MONITORING_DISALLOW_EXEC_KUBECONFIG/,
    );
    await assert.rejects(
      connectionFromConnectorConfig({ remediationKubeconfig: execConfig }, undefined, 'write'),
      /MONITORING_DISALLOW_EXEC_KUBECONFIG/,
    );
  } finally {
    if (prevExecFlag === undefined) delete process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG;
    else process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG = prevExecFlag;
    if (prevAllowExec === undefined) delete process.env.KUBECONFIG_ALLOW_EXEC;
    else process.env.KUBECONFIG_ALLOW_EXEC = prevAllowExec;
    if (prevFileRefFlag === undefined) delete process.env.KUBECONFIG_DISALLOW_FILE_REFS;
    else process.env.KUBECONFIG_DISALLOW_FILE_REFS = prevFileRefFlag;
    if (prevLocalHost === undefined) delete process.env.PV_ALLOW_LOCAL_HOST_ACCESS;
    else process.env.PV_ALLOW_LOCAL_HOST_ACCESS = prevLocalHost;
  }

  const fileRefTokenConfig = `
current-context: ctx-file
contexts: [{ name: ctx-file, context: { cluster: c1, user: u1 } }]
clusters: [{ name: c1, cluster: { server: "https://k8s.local:6443" } }]
users: [{ name: u1, user: { tokenFile: "${secretFile}" } }]
`;
  const fileRefCaConfig = `
current-context: ctx-ca
contexts: [{ name: ctx-ca, context: { cluster: c1, user: u1 } }]
clusters: [{ name: c1, cluster: { server: "https://k8s.local:6443", certificate-authority: "${secretFile}" } }]
users: [{ name: u1, user: { token: "inline-tok" } }]
`;
  const inlineDataConfig = `
current-context: ctx-inline
contexts: [{ name: ctx-inline, context: { cluster: c1, user: u1 } }]
clusters: [{ name: c1, cluster: { server: "https://k8s.local:6443", certificate-authority-data: "${Buffer.from('INLINE-CA').toString('base64')}" } }]
users: [{ name: u1, user: { token: "inline-tok" } }]
`;

  // File refs are blocked by default even on file-based kubeconfigs; explicit opt-in allows local tokenFile
  await assert.rejects(
    readKubeconfig(fileRefTokenConfig, '', directory),
    /KUBECONFIG_DISALLOW_FILE_REFS/,
  );

  process.env.KUBECONFIG_DISALLOW_FILE_REFS = 'false';
  process.env.PV_ALLOW_LOCAL_HOST_ACCESS = 'true';
  try {
    const diskConn = await readKubeconfig(fileRefTokenConfig, '', directory);
    assert.equal(diskConn.headers.authorization, 'Bearer top-secret-file-contents');

    // Inline pasted kubeconfig STILL rejects tokenFile and certificate-authority file references
    await assert.rejects(
      readKubeconfig(fileRefTokenConfig, '', directory, undefined, { inlineSource: true }),
      /tokenFile.*not allowed/i,
    );
    await assert.rejects(
      readKubeconfig(fileRefCaConfig, '', directory, undefined, { inlineSource: true }),
      /certificate-authority.*not allowed/i,
    );

    // KUBECONFIG_DISALLOW_FILE_REFS=true rejects file references even without inlineSource
    process.env.KUBECONFIG_DISALLOW_FILE_REFS = 'true';
    await assert.rejects(
      readKubeconfig(fileRefTokenConfig, '', directory),
      /KUBECONFIG_DISALLOW_FILE_REFS/,
    );
  } finally {
    if (prevFileRefFlag === undefined) delete process.env.KUBECONFIG_DISALLOW_FILE_REFS;
    else process.env.KUBECONFIG_DISALLOW_FILE_REFS = prevFileRefFlag;
    if (prevLocalHost === undefined) delete process.env.PV_ALLOW_LOCAL_HOST_ACCESS;
    else process.env.PV_ALLOW_LOCAL_HOST_ACCESS = prevLocalHost;
  }

  // Inline base64 *-data and inline token remain allowed with inlineSource: true
  const inlineConn = await readKubeconfig(inlineDataConfig, '', directory, undefined, { inlineSource: true });
  assert.equal(inlineConn.tls?.ca, 'INLINE-CA');
  assert.equal(inlineConn.headers.authorization, 'Bearer inline-tok');
});

test('io.request enforces maxBytes limit on incoming responses', async () => {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('x'.repeat(2048));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const url = `http://127.0.0.1:${address.port}/big`;
  const prevLoopback = process.env.PV_ALLOW_LOOPBACK_EGRESS;
  const prevInsecure = process.env.PV_ALLOW_INSECURE_TLS;
  process.env.PV_ALLOW_LOOPBACK_EGRESS = 'true';
  process.env.PV_ALLOW_INSECURE_TLS = 'true';
  try {
    await assert.rejects(request(url, { maxBytes: 512 }), /exceeded the 512 byte limit/);
    const ok = await request(url, { maxBytes: 4096 });
    assert.equal(ok.body.byteLength, 2048);
  } finally {
    if (prevLoopback === undefined) delete process.env.PV_ALLOW_LOOPBACK_EGRESS;
    else process.env.PV_ALLOW_LOOPBACK_EGRESS = prevLoopback;
    if (prevInsecure === undefined) delete process.env.PV_ALLOW_INSECURE_TLS;
    else process.env.PV_ALLOW_INSECURE_TLS = prevInsecure;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Round 6 / Astra P0-1 & P1-4: atomic UID claim in reserveRemediationBudget, atomic commitRemediationOutcome with idempotent audit & rollback, and orphaned ledger reconciliation', () => {
  // 1. Atomic cross-alias active-incident UID claim in reserveRemediationBudget
  const incA = makeIncident({
    id: 'inc-claim-a',
    entityId: 'connA:dep-1',
    canonicalTargetKey: 'k8s:api:https://alias-a:prod:Deployment:api',
    status: 'remediating',
    version: 1,
  });
  const incB = makeIncident({
    id: 'inc-claim-b',
    entityId: 'connB:dep-1',
    canonicalTargetKey: 'k8s:api:https://alias-b:prod:Deployment:api',
    status: 'awaiting_approval',
    version: 1,
  });
  store.createIncident(incA);
  store.createIncident(incB);

  const claimKey = 'k8s:uid-1:deployment:dep-1';
  const rA = store.reserveRemediationBudget(
    {
      id: 'led-claim-a',
      timestamp: '2026-12-30T18:00:00.000Z',
      canonicalTargetKey: claimKey,
      entityId: incA.entityId,
      incidentId: incA.id,
      operationId: 'op-claim-a',
      action: 'k8s_rollback_deployment',
      outcome: 'executing',
    },
    {
      sinceIso: '2026-12-30T17:00:00.000Z',
      maxAttemptsPerEntity: 5,
      maxMutationsPerHour: 20,
      claimTarget: { incidentId: incA.id, reconciledBudgetKey: claimKey },
    },
  );
  assert.deepEqual(rA, { ok: true });
  assert.equal(store.getIncident(incA.id)?.reconciledBudgetKey, claimKey);
  assert.equal(store.getRemediationLedgerOutcome('op-claim-a'), 'executing');

  // Move incA to remediated_unverified via commitRemediationOutcome (atomic incident + ledger + chained audit)
  const commitA = store.commitRemediationOutcome({
    incident: {
      ...store.getIncident(incA.id)!,
      status: 'remediated_unverified',
      updatedAt: '2026-12-30T18:01:00.000Z',
    },
    expectedVersion: 1,
    operationId: 'op-claim-a',
    ledgerOutcome: 'executed',
    auditEvent: {
      id: 'aud-op-claim-a-1',
      timestamp: '2026-12-30T18:01:00.000Z',
      actor: 'alice',
      role: 'approver',
      action: 'monitoring.remediation.outcome',
      targetType: 'deployment',
      targetId: 'prod/api',
      outcome: 'succeeded',
      detail: 'Rolled back api',
      metadata: { operationId: 'op-claim-a', incidentId: incA.id, remediationStatus: 'executed' },
    },
  });
  assert.equal(commitA.incident.version, 2);
  assert.equal(commitA.incident.status, 'remediated_unverified');
  assert.equal(commitA.auditRecorded, true);
  assert.equal(store.getRemediationLedgerOutcome('op-claim-a'), 'executed');
  assert.equal(store.verifyAuditLogChain().valid, true);

  // Idempotency: committing another outcome audit for the same operationId does NOT write a duplicate audit row
  const commitADup = store.commitRemediationOutcome({
    incident: {
      ...commitA.incident,
      updatedAt: '2026-12-30T18:01:05.000Z',
    },
    expectedVersion: 2,
    operationId: 'op-claim-a',
    ledgerOutcome: 'executed',
    auditEvent: {
      id: 'aud-op-claim-a-dup',
      timestamp: '2026-12-30T18:01:05.000Z',
      actor: 'alice',
      role: 'approver',
      action: 'monitoring.remediation.outcome',
      targetType: 'deployment',
      targetId: 'prod/api',
      outcome: 'failed',
      detail: 'Duplicate outcome should be suppressed',
      metadata: { operationId: 'op-claim-a', incidentId: incA.id, remediationStatus: 'uncertain' },
    },
  });
  assert.equal(commitADup.auditRecorded, false);
  const opAAudits = store
    .listAuditEvents(50)
    .filter((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === 'op-claim-a');
  assert.equal(opAAudits.length, 1, 'terminal outcome audit must be idempotent per operationId');
  assert.equal(opAAudits[0]?.id, 'aud-op-claim-a-1');

  // Connector B attempting to claim the same live UID while incA is active (remediated_unverified) -> blocked atomically!
  const rB = store.reserveRemediationBudget(
    {
      id: 'led-claim-b',
      timestamp: '2026-12-30T18:02:00.000Z',
      canonicalTargetKey: claimKey,
      entityId: incB.entityId,
      incidentId: incB.id,
      operationId: 'op-claim-b',
      action: 'k8s_rollback_deployment',
      outcome: 'executing',
    },
    {
      sinceIso: '2026-12-30T17:00:00.000Z',
      maxAttemptsPerEntity: 5,
      maxMutationsPerHour: 20,
      claimTarget: { incidentId: incB.id, reconciledBudgetKey: claimKey },
    },
  );
  assert.deepEqual(rB, {
    ok: false,
    reason: 'active_incident_conflict',
    conflictingIncidentId: incA.id,
    conflictingStatus: 'remediated_unverified',
  });
  assert.equal(store.getRemediationLedgerOutcome('op-claim-b'), undefined, 'conflict must not insert a ledger row');
  assert.equal(store.getIncident(incB.id)?.reconciledBudgetKey, undefined, 'conflict must not mutate incB claim');

  // 2. Atomic rollback on IncidentConflictError: stale expectedVersion rolls back incident, ledger, AND audit!
  const incC = makeIncident({
    id: 'inc-atomic-rollback',
    entityId: 'connA:dep-c',
    status: 'remediating',
    version: 3,
  });
  store.createIncident(incC);
  store.recordRemediationAttempt({
    id: 'led-rollback-c',
    timestamp: '2026-12-30T18:03:00.000Z',
    canonicalTargetKey: 'k8s:uid-1:deployment:dep-c',
    entityId: incC.entityId,
    incidentId: incC.id,
    operationId: 'op-rollback-c',
    action: 'k8s_restart_workload',
    outcome: 'executing',
  });

  assert.throws(
    () =>
      store.commitRemediationOutcome({
        incident: { ...incC, status: 'failed' },
        expectedVersion: 1, // stale (DB has version 3)
        operationId: 'op-rollback-c',
        ledgerOutcome: 'failed',
        auditEvent: {
          id: 'aud-rollback-c',
          timestamp: '2026-12-30T18:03:05.000Z',
          actor: 'alice',
          role: 'admin',
          action: 'monitoring.remediation.outcome',
          targetType: 'deployment',
          targetId: 'prod/c',
          outcome: 'failed',
          detail: 'Should roll back',
          metadata: { operationId: 'op-rollback-c', incidentId: incC.id },
        },
      }),
    IncidentConflictError,
  );
  assert.equal(store.getIncident(incC.id)?.status, 'remediating', 'stale commit must roll back incident');
  assert.equal(store.getRemediationLedgerOutcome('op-rollback-c'), 'executing', 'stale commit must roll back ledger');
  assert.equal(
    store.listAuditEvents(50).some((e) => e.metadata?.operationId === 'op-rollback-c'),
    false,
    'stale commit must roll back audit_log insert',
  );

  // 3. reconcileOrphanedExecutingLedgerEntries updates remaining 'executing' rows to 'uncertain' and writes idempotent chained audits
  const reconciled = store.reconcileOrphanedExecutingLedgerEntries((row) => ({
    id: `aud-orphan-${row.operationId}`,
    timestamp: '2026-12-30T18:05:00.000Z',
    actor: 'system-monitor',
    role: 'admin',
    action: 'monitoring.remediation.outcome',
    targetType: 'remediation',
    targetId: row.canonicalTargetKey,
    outcome: 'failed',
    detail: `Orphaned ${row.operationId}`,
    metadata: { operationId: row.operationId, incidentId: row.incidentId, remediationStatus: 'uncertain' },
  }));
  assert.equal(reconciled, 1);
  assert.equal(store.getRemediationLedgerOutcome('op-rollback-c'), 'uncertain');
  const orphanAudits = store
    .listAuditEvents(50)
    .filter((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === 'op-rollback-c');
  assert.equal(orphanAudits.length, 1);
  assert.equal(store.verifyAuditLogChain().valid, true);
});

test('Round 7 / Astra P1-1, P1-2 & Fable P3: atomic beginRemediationExecution with rollback, unique operation_id & legacy migration dedupe, and atomic claimReconciledTargetOnIncident', () => {
  // 1. claimReconciledTargetOnIncident atomically claims live UID and blocks second active incident
  const claimKey = 'k8s:uid-r7:deployment:dep-r7';
  const incA = makeIncident({
    id: 'inc-r7-a',
    entityId: 'connA:dep-r7',
    canonicalTargetKey: 'k8s:api:https://alias-a:prod:Deployment:api',
    status: 'investigating',
    version: 1,
  });
  const incB = makeIncident({
    id: 'inc-r7-b',
    entityId: 'connB:dep-r7',
    canonicalTargetKey: 'k8s:api:https://alias-b:prod:Deployment:api',
    status: 'investigating',
    version: 1,
  });
  store.createIncident(incA);
  store.createIncident(incB);

  const claimOk = store.claimReconciledTargetOnIncident(
    { ...incA, status: 'awaiting_approval', updatedAt: '2026-12-30T19:01:00.000Z' },
    1,
    claimKey,
  );
  assert.equal(claimOk.ok, true);
  if (claimOk.ok) {
    assert.equal(claimOk.incident.version, 2);
    assert.equal(claimOk.incident.status, 'awaiting_approval');
    assert.equal(claimOk.incident.reconciledBudgetKey, claimKey);
  }

  const claimConflict = store.claimReconciledTargetOnIncident(
    { ...incB, status: 'awaiting_approval', updatedAt: '2026-12-30T19:01:05.000Z' },
    1,
    claimKey,
  );
  assert.deepEqual(claimConflict, {
    ok: false,
    conflictingIncidentId: 'inc-r7-a',
    conflictingStatus: 'awaiting_approval',
  });
  assert.equal(store.getIncident('inc-r7-b')?.status, 'investigating');
  assert.equal(store.getIncident('inc-r7-b')?.reconciledBudgetKey, undefined);

  // 2. beginRemediationExecution rolls back ALL (ledger + incident + reconciledBudgetKey) on stale expectedVersion
  const staleExecInc: Incident = {
    ...store.getIncident('inc-r7-a')!,
    status: 'remediating',
    attemptCount: 1,
    updatedAt: '2026-12-30T19:02:00.000Z',
  };
  assert.throws(
    () =>
      store.beginRemediationExecution({
        incident: staleExecInc,
        expectedVersion: 1, // stale (DB has version 2)
        reconciledBudgetKey: claimKey,
        ledgerEntries: [
          {
            id: 'led-r7-stale',
            timestamp: '2026-12-30T19:02:00.000Z',
            canonicalTargetKey: claimKey,
            entityId: incA.entityId,
            incidentId: incA.id,
            operationId: 'op-r7-stale',
            action: 'k8s_rollback_deployment',
            outcome: 'executing',
          },
        ],
        budgetOptions: {
          sinceIso: '2026-12-30T18:00:00.000Z',
          maxAttemptsPerEntity: 5,
          maxMutationsPerHour: 20,
        },
      }),
    IncidentConflictError,
  );
  assert.equal(store.getIncident('inc-r7-a')?.status, 'awaiting_approval', 'stale beginRemediationExecution must roll back incident status');
  assert.equal(store.getIncident('inc-r7-a')?.attemptCount, 0, 'stale beginRemediationExecution must roll back attemptCount');
  assert.equal(store.getRemediationLedgerOutcome('op-r7-stale'), undefined, 'stale beginRemediationExecution must roll back ledger insert');

  // 3. beginRemediationExecution commits ledger + remediating + executing + reconciledBudgetKey atomically
  const beginOk = store.beginRemediationExecution({
    incident: {
      ...store.getIncident('inc-r7-a')!,
      status: 'remediating',
      attemptCount: 1,
      updatedAt: '2026-12-30T19:02:10.000Z',
      plannedRemediations: [
        {
          stepId: 's1',
          action: 'k8s_rollback_deployment',
          title: 'Rollback',
          target: 'prod/api',
          rationale: 'Bad rollout',
          status: 'executing',
        },
      ],
    },
    expectedVersion: 2,
    reconciledBudgetKey: claimKey,
    ledgerEntries: [
      {
        id: 'led-r7-ok',
        timestamp: '2026-12-30T19:02:10.000Z',
        canonicalTargetKey: claimKey,
        entityId: incA.entityId,
        incidentId: incA.id,
        operationId: 'op-r7-unique',
        action: 'k8s_rollback_deployment',
        outcome: 'executing',
      },
    ],
    budgetOptions: {
      sinceIso: '2026-12-30T18:00:00.000Z',
      maxAttemptsPerEntity: 5,
      maxMutationsPerHour: 20,
    },
  });
  assert.equal(beginOk.ok, true);
  if (beginOk.ok) {
    assert.equal(beginOk.incident.version, 3);
    assert.equal(beginOk.incident.status, 'remediating');
    assert.equal(beginOk.incident.attemptCount, 1);
    assert.equal(beginOk.incident.plannedRemediations[0]?.status, 'executing');
  }
  assert.equal(store.getRemediationLedgerOutcome('op-r7-unique'), 'executing');

  // 4. Duplicate operation_id is cleanly rejected in both beginRemediationExecution and reserveRemediationBudget
  const dupBegin = store.beginRemediationExecution({
    incident: { ...store.getIncident('inc-r7-a')!, status: 'remediating' },
    expectedVersion: 3,
    reconciledBudgetKey: claimKey,
    ledgerEntries: [
      {
        id: 'led-r7-dup',
        timestamp: '2026-12-30T19:02:20.000Z',
        canonicalTargetKey: claimKey,
        entityId: incA.entityId,
        incidentId: incA.id,
        operationId: 'op-r7-unique',
        action: 'k8s_rollback_deployment',
        outcome: 'executing',
      },
    ],
    budgetOptions: {
      sinceIso: '2026-12-30T18:00:00.000Z',
      maxAttemptsPerEntity: 5,
      maxMutationsPerHour: 20,
    },
  });
  assert.deepEqual(dupBegin, {
    ok: false,
    reason: 'duplicate_operation_id',
    operationId: 'op-r7-unique',
    existingOutcome: 'executing',
  });
  assert.equal(store.listRemediationAttempts(claimKey, 10).length, 1, 'duplicate operation_id must not create a second ledger row');

  const dupReserve = store.reserveRemediationBudget(
    {
      id: 'led-r7-dup-2',
      timestamp: '2026-12-30T19:02:25.000Z',
      canonicalTargetKey: claimKey,
      entityId: incA.entityId,
      incidentId: incA.id,
      operationId: 'op-r7-unique',
      action: 'k8s_rollback_deployment',
      outcome: 'executing',
    },
    {
      sinceIso: '2026-12-30T18:00:00.000Z',
      maxAttemptsPerEntity: 5,
      maxMutationsPerHour: 20,
    },
  );
  assert.deepEqual(dupReserve, {
    ok: false,
    reason: 'duplicate_operation_id',
    operationId: 'op-r7-unique',
    existingOutcome: 'executing',
  });

  // 5. Legacy DB migration deduplicates older duplicate operation_id rows keeping highest seq and enforces unique index
  const legacyDir = mkdtempSync(join(tmpdir(), 'pv-mon-legacy-v6-'));
  try {
    const legacyDb = new DatabaseSync(join(legacyDir, 'platform-visualizer.db'));
    legacyDb.exec(`
      CREATE TABLE remediation_ledger (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        canonical_target_key TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        incident_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        action TEXT NOT NULL,
        outcome TEXT NOT NULL
      ) STRICT;
      INSERT INTO remediation_ledger (id, timestamp, canonical_target_key, entity_id, incident_id, operation_id, action, outcome)
      VALUES
        ('l1', '2026-12-30T18:00:00Z', 'k8s:u:deployment:d', 'e1', 'i1', 'op-legacy-dup', 'k8s_rollback_deployment', 'executing'),
        ('l2', '2026-12-30T18:01:00Z', 'k8s:u:deployment:d', 'e1', 'i1', 'op-legacy-dup', 'k8s_rollback_deployment', 'executed');
      PRAGMA user_version = 5;
    `);
    legacyDb.close();

    const migrated = new Store(legacyDir);
    try {
      const rows = migrated.listRemediationAttempts('k8s:u:deployment:d', 10);
      assert.equal(rows.length, 1, 'migration must deduplicate legacy operation_id rows');
      assert.equal(rows[0]!.id, 'l2', 'migration must keep highest seq row');
      assert.equal(rows[0]!.outcome, 'executed');
    } finally {
      migrated.close();
    }
  } finally {
    rmSync(legacyDir, { recursive: true, force: true });
  }
});

test('Round 8 / Astra P1-4: schema v6 -> v7 migration scrubs secrets across incident fields and saveIncident/commitRemediationOutcome redact rem.result', () => {
  const v6Dir = mkdtempSync(join(tmpdir(), 'pv-mon-v6-model-'));
  try {
    const seed = new Store(v6Dir);
    seed.close();

    const secretA = 'legacy-secret-alpha';
    const secretB = 'legacy-secret-beta';
    const legacyIncident = makeIncident({
      id: 'inc-v6-full',
      triggerReason: `Crash DB_PASSWORD=${secretA}`,
      lastError: `API_TOKEN=${secretB}`,
      timeline: [
        {
          id: 'tl-1',
          timestamp: '2026-12-30T18:01:00.000Z',
          phase: 'decision',
          status: 'info',
          title: 'Note',
          detail: `Skipped by bob: DB_PASSWORD=${secretA}`,
        },
      ],
      plannedRemediations: [
        {
          stepId: 'rollback-deployment',
          action: 'k8s_rollback_deployment',
          title: 'Rollback',
          target: 'prod/api',
          rationale: `Secret DB_PASSWORD=${secretA}`,
          status: 'skipped',
          result: `Skipped by bob: DB_PASSWORD=${secretA}`,
        },
      ],
      rca: {
        summary: `Summary API_TOKEN=${secretB}`,
        rootCauseCategory: 'deployment_change',
        rootCause: `Root DB_PASSWORD=${secretA}`,
        confidence: 'high',
        generatedBy: 'heuristic',
        changeCorrelation: { changeDetected: false, summary: 'No changes' },
        impact: { entityId: 'e1', entityName: 'api', downstreamDown: [], downstreamAtRisk: [] },
        evidence: [`Pod env DB_PASSWORD=${secretA}`],
        restorationActions: [`Rotate API_TOKEN=${secretB}`],
        preventiveActions: ['Use secrets manager'],
        generatedAt: '2026-12-30T18:02:00.000Z',
      },
    });

    const rawDb = new DatabaseSync(join(v6Dir, 'platform-visualizer.db'));
    try {
      rawDb
        .prepare(
          'INSERT INTO incidents (id, entity_id, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .run(
          legacyIncident.id,
          legacyIncident.entityId,
          legacyIncident.status,
          legacyIncident.openedAt,
          legacyIncident.updatedAt,
          legacyIncident.version,
          0,
          JSON.stringify(legacyIncident),
        );
      rawDb.exec('PRAGMA user_version = 6;');
    } finally {
      rawDb.close();
    }

    const migrated = new Store(v6Dir);
    try {
      const inc = migrated.getIncident('inc-v6-full')!;
      assert.equal(inc.triggerReason, 'Crash DB_PASSWORD=[REDACTED]');
      assert.equal(inc.lastError, 'API_TOKEN=[REDACTED]');
      assert.equal(inc.timeline[0]!.detail, 'Skipped by bob: DB_PASSWORD=[REDACTED]');
      assert.equal(inc.plannedRemediations[0]!.rationale, 'Secret DB_PASSWORD=[REDACTED]');
      assert.equal(inc.plannedRemediations[0]!.result, 'Skipped by bob: DB_PASSWORD=[REDACTED]');
      assert.equal(inc.rca!.summary, 'Summary API_TOKEN=[REDACTED]');
      assert.equal(inc.rca!.rootCause, 'Root DB_PASSWORD=[REDACTED]');
      assert.equal(inc.rca!.evidence[0], 'Pod env DB_PASSWORD=[REDACTED]');
      assert.equal(inc.rca!.restorationActions[0], 'Rotate API_TOKEN=[REDACTED]');

      // Defense-in-depth: saveIncident redacts rem.result
      const saved = migrated.saveIncident(
        makeIncident({
          id: 'inc-save-redact',
          plannedRemediations: [
            {
              stepId: 's1',
              action: 'k8s_rollback_deployment',
              title: 'Rollback',
              target: 'prod/api',
              rationale: 'Rollback',
              status: 'skipped',
              result: 'Operator note: DB_PASSWORD=save-secret-123',
            },
          ],
        }),
      );
      assert.equal(saved.plannedRemediations[0]!.result, 'Operator note: DB_PASSWORD=[REDACTED]');
      assert.equal(
        migrated.getIncident('inc-save-redact')!.plannedRemediations[0]!.result,
        'Operator note: DB_PASSWORD=[REDACTED]',
      );

      // Defense-in-depth: commitRemediationOutcome redacts rem.result
      const committed = migrated.commitRemediationOutcome({
        incident: {
          ...saved,
          plannedRemediations: [
            {
              ...saved.plannedRemediations[0]!,
              status: 'failed',
              result: 'Failed executing with API_TOKEN=commit-secret-456',
            },
          ],
        },
        expectedVersion: saved.version,
        operationId: 'op-commit-redact',
        ledgerOutcome: 'failed',
      });
      assert.equal(committed.incident.plannedRemediations[0]!.result, 'Failed executing with API_TOKEN=[REDACTED]');
      assert.equal(
        migrated.getIncident('inc-save-redact')!.plannedRemediations[0]!.result,
        'Failed executing with API_TOKEN=[REDACTED]',
      );
    } finally {
      migrated.close();
    }
  } finally {
    rmSync(v6Dir, { recursive: true, force: true });
  }
});

test('Round 9 / Astra R8 P1-3: v6 -> v7 migration paginates >250 incidents via bounded rowid batches and scrubs secrets in first, middle, and last batches', () => {
  const batchDir = mkdtempSync(join(tmpdir(), 'pv-mon-v7-batch-'));
  try {
    const initStore = new Store(batchDir);
    initStore.close();

    const totalIncidents = 255;
    const rawDb = new DatabaseSync(join(batchDir, 'platform-visualizer.db'));
    try {
      const insert = rawDb.prepare(
        'INSERT INTO incidents (id, entity_id, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      );
      rawDb.exec('BEGIN IMMEDIATE');
      for (let i = 1; i <= totalIncidents; i++) {
        const id = `inc-batch-${String(i).padStart(4, '0')}`;
        const secret = `batch-secret-${i}`;
        const inc = makeIncident({
          id,
          status: 'investigated',
          triggerReason: `Crash DB_PASSWORD=${secret}`,
          plannedRemediations: [
            {
              stepId: 's1',
              action: 'k8s_rollback_deployment',
              title: 'Rollback',
              target: 'prod/api',
              rationale: `Secret API_TOKEN=${secret}`,
              status: 'skipped',
              result: `Skipped: DB_PASSWORD=${secret}`,
            },
          ],
        });
        insert.run(id, inc.entityId, inc.status, inc.openedAt, inc.updatedAt, inc.version, 0, JSON.stringify(inc));
      }
      rawDb.exec('PRAGMA user_version = 6;');
      rawDb.exec('COMMIT');
    } finally {
      rawDb.close();
    }

    const migrated = new Store(batchDir);
    try {
      const checkDb = new DatabaseSync(join(batchDir, 'platform-visualizer.db'));
      try {
        const ver = checkDb.prepare('PRAGMA user_version').get() as { user_version: number };
        assert.equal(ver.user_version, 8, 'schema must migrate to latest version 8');
        const count = checkDb.prepare('SELECT COUNT(*) AS n FROM incidents').get() as { n: number };
        assert.equal(count.n, totalIncidents);
        const leaked = checkDb
          .prepare("SELECT COUNT(*) AS n FROM incidents WHERE incident LIKE '%batch-secret-%'")
          .get() as { n: number };
        assert.equal(leaked.n, 0, 'zero raw secrets may remain across all 255 incidents');
      } finally {
        checkDb.close();
      }

      // Spot-check first batch (#1), middle batch (#135), and final batch (#255)
      for (const idx of [1, 100, 101, 135, 200, 201, 255]) {
        const id = `inc-batch-${String(idx).padStart(4, '0')}`;
        const inc = migrated.getIncident(id)!;
        assert.equal(inc.triggerReason, 'Crash DB_PASSWORD=[REDACTED]', `incident ${id} triggerReason must be redacted`);
        assert.equal(
          inc.plannedRemediations[0]!.rationale,
          'Secret API_TOKEN=[REDACTED]',
          `incident ${id} rationale must be redacted`,
        );
        assert.equal(
          inc.plannedRemediations[0]!.result,
          'Skipped: DB_PASSWORD=[REDACTED]',
          `incident ${id} result must be redacted`,
        );
      }
    } finally {
      migrated.close();
    }
  } finally {
    rmSync(batchDir, { recursive: true, force: true });
  }
});
