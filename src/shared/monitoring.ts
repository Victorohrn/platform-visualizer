import { z } from 'zod';
import { SEVERITIES } from './access.ts';
import { KIND_NAMES, type Entity, type Topology } from './model.ts';
import { wildcardMatches } from './wildcard.ts';

export const PLAYBOOK_MODES = ['autonomous', 'approval_required', 'dry_run'] as const;
export type PlaybookMode = (typeof PLAYBOOK_MODES)[number];

export const PLAYBOOK_MODE_RANK: Record<PlaybookMode, number> = {
  dry_run: 0,
  approval_required: 1,
  autonomous: 2,
};

export function isModeEscalation(base: PlaybookMode, requested: PlaybookMode): boolean {
  return PLAYBOOK_MODE_RANK[requested] > PLAYBOOK_MODE_RANK[base];
}

export const MONITORING_ROLES = ['none', 'viewer', 'auditor', 'operator', 'approver', 'admin'] as const;
export type MonitoringRole = (typeof MONITORING_ROLES)[number];

const MONITORING_ROLE_CAPABILITIES: Record<MonitoringRole, ReadonlySet<MonitoringRole>> = {
  none: new Set<MonitoringRole>(),
  viewer: new Set<MonitoringRole>(['viewer']),
  auditor: new Set<MonitoringRole>(['viewer', 'auditor']),
  operator: new Set<MonitoringRole>(['viewer', 'operator']),
  approver: new Set<MonitoringRole>(['viewer', 'operator', 'approver']),
  admin: new Set<MonitoringRole>(['viewer', 'auditor', 'operator', 'approver', 'admin']),
};

export const MONITORING_ROLE_PRECEDENCE: Record<MonitoringRole, number> = {
  none: 0,
  viewer: 1,
  auditor: 2,
  operator: 3,
  approver: 4,
  admin: 5,
};

export function hasMonitoringRole(actual: MonitoringRole, required: MonitoringRole): boolean {
  if (required === 'none') return true;
  return MONITORING_ROLE_CAPABILITIES[actual].has(required);
}

export const PLAYBOOK_STEP_ACTIONS = [
  'k8s_inspect_workload',
  'k8s_collect_events',
  'k8s_collect_logs',
  'k8s_rollback_deployment',
  'k8s_restart_workload',
  'k8s_scale_replicas',
  'k8s_inspect_node',
  'k8s_cordon_node',
  'k8s_uncordon_node',
  'k8s_verify_health',
  'topology_check_dependencies',
  'correlate_changes',
  'generate_rca',
] as const;
export type PlaybookStepAction = (typeof PLAYBOOK_STEP_ACTIONS)[number];

export type StepActionPhase = 'diagnostic' | 'remediation' | 'verification' | 'rca';

export interface StepActionMeta {
  readonly label: string;
  readonly phase: StepActionPhase;
  readonly mutating: boolean;
  readonly description: string;
  readonly connectors: readonly string[];
}

export const STEP_ACTION_META = {
  k8s_inspect_workload: {
    label: 'Inspect Kubernetes workload',
    phase: 'diagnostic',
    mutating: false,
    description: 'Read workload replica status, rollout revisions, pod conditions, and container states.',
    connectors: ['kubernetes'],
  },
  k8s_collect_events: {
    label: 'Collect Kubernetes events',
    phase: 'diagnostic',
    mutating: false,
    description: 'Fetch recent warning and normal Kubernetes events for the target namespace or object.',
    connectors: ['kubernetes'],
  },
  k8s_collect_logs: {
    label: 'Collect pod logs',
    phase: 'diagnostic',
    mutating: false,
    description: 'Read recent container logs from unhealthy or restarting pods.',
    connectors: ['kubernetes'],
  },
  k8s_rollback_deployment: {
    label: 'Rollback deployment',
    phase: 'remediation',
    mutating: true,
    description: 'Roll back a Kubernetes Deployment to its previous ReplicaSet revision.',
    connectors: ['kubernetes'],
  },
  k8s_restart_workload: {
    label: 'Restart workload',
    phase: 'remediation',
    mutating: true,
    description: 'Trigger a rolling restart of the Kubernetes workload by updating its pod template annotation.',
    connectors: ['kubernetes'],
  },
  k8s_scale_replicas: {
    label: 'Scale workload replicas',
    phase: 'remediation',
    mutating: true,
    description: 'Adjust the desired replica count of a Kubernetes workload.',
    connectors: ['kubernetes'],
  },
  k8s_inspect_node: {
    label: 'Inspect Kubernetes node',
    phase: 'diagnostic',
    mutating: false,
    description: 'Read node conditions, pressure signals, capacity, and scheduled pods.',
    connectors: ['kubernetes'],
  },
  k8s_cordon_node: {
    label: 'Cordon Kubernetes node',
    phase: 'remediation',
    mutating: true,
    description: 'Mark an unhealthy Kubernetes node unschedulable so new pods are placed elsewhere.',
    connectors: ['kubernetes'],
  },
  k8s_uncordon_node: {
    label: 'Uncordon Kubernetes node',
    phase: 'remediation',
    mutating: true,
    description: 'Mark a cordoned Kubernetes node schedulable again once health is restored.',
    connectors: ['kubernetes'],
  },
  k8s_verify_health: {
    label: 'Verify Kubernetes health',
    phase: 'verification',
    mutating: false,
    description: 'Re-check workload or node readiness after remediation steps complete.',
    connectors: ['kubernetes'],
  },
  topology_check_dependencies: {
    label: 'Check topology dependencies',
    phase: 'diagnostic',
    mutating: false,
    description: 'Inspect upstream dependencies and downstream blast radius in the platform topology.',
    connectors: [],
  },
  correlate_changes: {
    label: 'Correlate recent changes',
    phase: 'diagnostic',
    mutating: false,
    description: 'Correlate recent topology diffs, rollout revisions, and events leading up to the outage.',
    connectors: [],
  },
  generate_rca: {
    label: 'Generate root cause analysis',
    phase: 'rca',
    mutating: false,
    description: 'Synthesize collected evidence into a structured root cause analysis report.',
    connectors: [],
  },
} as const satisfies Record<PlaybookStepAction, StepActionMeta>;

export const INCIDENT_STATUSES = [
  'open',
  'investigating',
  'investigated',
  'awaiting_approval',
  'remediating',
  'verifying',
  'remediated_unverified',
  'resolved',
  'failed',
] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const INCIDENT_TRANSITIONS: Record<IncidentStatus, readonly IncidentStatus[]> = {
  open: ['investigating', 'resolved', 'failed'],
  investigating: ['investigated', 'awaiting_approval', 'remediating', 'verifying', 'resolved', 'failed'],
  investigated: ['investigating', 'resolved', 'failed'],
  awaiting_approval: ['remediating', 'verifying', 'investigated', 'resolved', 'failed'],
  remediating: ['verifying', 'remediated_unverified', 'awaiting_approval', 'resolved', 'failed'],
  verifying: ['resolved', 'remediated_unverified', 'failed', 'awaiting_approval', 'remediating'],
  remediated_unverified: ['resolved', 'investigating', 'failed'],
  resolved: [],
  failed: [],
};

export const ACTIVE_INCIDENT_STATUSES = INCIDENT_STATUSES.filter(
  (status) => INCIDENT_TRANSITIONS[status].length > 0,
);

export function canTransitionIncident(from: IncidentStatus, to: IncidentStatus): boolean {
  return INCIDENT_TRANSITIONS[from].includes(to);
}

export function isActiveIncidentStatus(status: IncidentStatus): boolean {
  return INCIDENT_TRANSITIONS[status].length > 0;
}

export const RCA_CATEGORIES = [
  'deployment_change',
  'config_change',
  'resource_exhaustion',
  'dependency_outage',
  'image_pull',
  'node_failure',
  'network_issue',
  'transient_failure',
  'unknown',
] as const;
export type RcaCategory = (typeof RCA_CATEGORIES)[number];

export const RCA_CATEGORY_LABELS: Record<RcaCategory, string> = {
  deployment_change: 'Deployment change',
  config_change: 'Configuration change',
  resource_exhaustion: 'Resource exhaustion',
  dependency_outage: 'Dependency outage',
  image_pull: 'Image pull failure',
  node_failure: 'Node failure',
  network_issue: 'Network issue',
  transient_failure: 'Transient failure',
  unknown: 'Unknown',
};

export const TRIGGER_STATUSES = ['down', 'unknown'] as const;
export type TriggerStatus = (typeof TRIGGER_STATUSES)[number];

const ENTITY_STATUSES = ['up', 'down', 'unknown'] as const;

const attributeValueSchema = z.union([z.string(), z.number().finite(), z.boolean()]);
const attributesSchema = z.record(z.string(), attributeValueSchema);

export function validateStepParams(
  action: PlaybookStepAction,
  params: Record<string, string | number | boolean> | undefined,
): string[] {
  if (!params) return [];
  const errors: string[] = [];

  for (const [key, value] of Object.entries(params)) {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      errors.push(`Step parameter "${key}" must be a finite number`);
    }
  }

  switch (action) {
    case 'k8s_scale_replicas': {
      if (params.replicas !== undefined) {
        const value = params.replicas;
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 1000) {
          errors.push('k8s_scale_replicas params.replicas must be an integer between 1 and 1000');
        }
      }
      break;
    }
    case 'k8s_rollback_deployment': {
      if (params.targetRevision !== undefined) {
        const value = params.targetRevision;
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
          errors.push('k8s_rollback_deployment params.targetRevision must be an integer >= 1');
        }
      }
      break;
    }
    case 'k8s_collect_logs': {
      if (params.tailLines !== undefined) {
        const value = params.tailLines;
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 200) {
          errors.push('k8s_collect_logs params.tailLines must be an integer between 1 and 200');
        }
      }
      break;
    }
    case 'k8s_inspect_workload':
    case 'k8s_collect_events':
    case 'k8s_restart_workload':
    case 'k8s_inspect_node':
    case 'k8s_cordon_node':
    case 'k8s_uncordon_node':
    case 'k8s_verify_health':
    case 'topology_check_dependencies':
    case 'correlate_changes':
    case 'generate_rca':
      break;
    default: {
      const _exhaustive: never = action;
      errors.push(`Unknown step action: ${String(_exhaustive)}`);
    }
  }

  return errors;
}

function refineStepParams(
  step: { action: PlaybookStepAction; params?: Record<string, string | number | boolean> },
  ctx: z.RefinementCtx,
): void {
  for (const message of validateStepParams(step.action, step.params)) {
    ctx.addIssue({ code: 'custom', path: ['params'], message });
  }
}

export const playbookStepSchema = z
  .object({
    id: z.string().trim().min(1),
    action: z.enum(PLAYBOOK_STEP_ACTIONS),
    title: z.string().trim().min(1).max(200),
    description: z.string().trim().max(1000).optional(),
    continueOnError: z.boolean().default(true),
    params: attributesSchema.optional(),
  })
  .superRefine(refineStepParams);
export type PlaybookStep = z.infer<typeof playbookStepSchema>;

const playbookStepInputSchema = z
  .strictObject({
    id: z.string().trim().min(1).max(100).optional(),
    action: z.enum(PLAYBOOK_STEP_ACTIONS),
    title: z.string().trim().min(1, 'Specify a step title').max(200),
    description: z.string().trim().max(1000).optional(),
    continueOnError: z.boolean().default(true),
    params: attributesSchema.optional(),
  })
  .superRefine(refineStepParams);

export const playbookMatchSchema = z.object({
  connectorTypes: z.array(z.string().trim().min(1)).default([]),
  entityKinds: z.array(z.enum(KIND_NAMES)).default([]),
  triggerStatus: z.array(z.enum(TRIGGER_STATUSES)).min(1).default(['down']),
  groupPattern: z.string().trim().max(200).optional(),
  namePattern: z.string().trim().max(200).optional(),
});
export type PlaybookMatch = z.infer<typeof playbookMatchSchema>;

const playbookMatchInputSchema = z.strictObject({
  connectorTypes: z.array(z.string().trim().min(1)).default([]),
  entityKinds: z.array(z.enum(KIND_NAMES)).default([]),
  triggerStatus: z.array(z.enum(TRIGGER_STATUSES)).min(1).default(['down']),
  groupPattern: z.string().trim().max(200).optional(),
  namePattern: z.string().trim().max(200).optional(),
});

export const playbookSchema = z.object({
  id: z.string().trim().min(1),
  name: z.string().trim().min(1).max(200),
  description: z.string().trim().max(1000).default(''),
  instructions: z.string().trim().max(4000).default(''),
  enabled: z.boolean(),
  builtin: z.boolean().default(false),
  mode: z.enum(PLAYBOOK_MODES),
  match: playbookMatchSchema,
  steps: z.array(playbookStepSchema).min(1),
  updatedAt: z.string().optional(),
  updatedBy: z.string().optional(),
});
export type Playbook = z.infer<typeof playbookSchema>;

export const playbookInputSchema = z
  .strictObject({
    name: z.string().trim().min(1, 'Specify a playbook name').max(200),
    description: z.string().trim().max(1000).default(''),
    instructions: z.string().trim().max(4000).default(''),
    enabled: z.boolean().default(true),
    mode: z.enum(PLAYBOOK_MODES),
    match: playbookMatchInputSchema,
    steps: z.array(playbookStepInputSchema).min(1, 'Add at least one step'),
  })
  .transform((input) => {
    const usedIds = new Set<string>();
    const steps: PlaybookStep[] = input.steps.map((step, index) => {
      const baseId = step.id ?? `step-${index + 1}`;
      let id = baseId;
      let suffix = 2;
      while (usedIds.has(id)) {
        id = `${baseId}-${suffix++}`;
      }
      usedIds.add(id);
      return {
        id,
        action: step.action,
        title: step.title,
        ...(step.description ? { description: step.description } : {}),
        continueOnError: step.continueOnError,
        ...(step.params ? { params: step.params } : {}),
      };
    });
    const groupPattern = input.match.groupPattern || undefined;
    const namePattern = input.match.namePattern || undefined;
    return {
      name: input.name,
      description: input.description,
      instructions: input.instructions,
      enabled: input.enabled,
      mode: input.mode,
      match: {
        connectorTypes: input.match.connectorTypes,
        entityKinds: input.match.entityKinds,
        triggerStatus: input.match.triggerStatus,
        ...(groupPattern ? { groupPattern } : {}),
        ...(namePattern ? { namePattern } : {}),
      },
      steps,
    };
  });
export type PlaybookInput = z.input<typeof playbookInputSchema>;
export type NormalizedPlaybookInput = z.infer<typeof playbookInputSchema>;

function builtinStep(id: string, action: PlaybookStepAction, title = STEP_ACTION_META[action].label): PlaybookStep {
  return { id, action, title, continueOnError: true };
}

export const BUILTIN_PLAYBOOKS: readonly Playbook[] = [
  {
    id: 'builtin-k8s-workload-recovery',
    name: 'Kubernetes Workload Recovery',
    description: 'Diagnose an unhealthy Kubernetes workload, correlate changes, propose rollback or restart, verify health, and generate an RCA.',
    instructions: 'Inspect pods, events, logs, and ReplicaSet revisions first. If a recent rollout introduced image pull failures, bad config, or crash loops compared to a previous healthy revision, roll back the Deployment. Otherwise perform a rolling restart only if upstream dependencies are healthy. Verify readiness before concluding RCA.',
    enabled: true,
    builtin: true,
    mode: 'approval_required',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['workload'],
      triggerStatus: ['down'],
    },
    steps: [
      builtinStep('inspect-workload', 'k8s_inspect_workload'),
      builtinStep('collect-events', 'k8s_collect_events'),
      builtinStep('collect-logs', 'k8s_collect_logs'),
      builtinStep('check-dependencies', 'topology_check_dependencies'),
      builtinStep('correlate-changes', 'correlate_changes'),
      builtinStep('rollback-deployment', 'k8s_rollback_deployment'),
      builtinStep('restart-workload', 'k8s_restart_workload'),
      builtinStep('verify-health', 'k8s_verify_health'),
      builtinStep('generate-rca', 'generate_rca'),
    ],
  },
  {
    id: 'builtin-k8s-service-outage',
    name: 'Kubernetes Service & Ingress Outage',
    description: 'Trace downstream and backing workload failures for a Kubernetes service or ingress, remediate with approval, verify health, and generate an RCA.',
    instructions: 'Follow topology routes_to links from the failing Ingress or Service to its backing Kubernetes workload, diagnose and restore that workload, then trace whether a rollout or upstream dependency caused the outage.',
    enabled: true,
    builtin: true,
    mode: 'approval_required',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['service', 'ingress'],
      triggerStatus: ['down'],
    },
    steps: [
      builtinStep('check-dependencies', 'topology_check_dependencies'),
      builtinStep('inspect-workload', 'k8s_inspect_workload'),
      builtinStep('collect-events', 'k8s_collect_events'),
      builtinStep('collect-logs', 'k8s_collect_logs'),
      builtinStep('correlate-changes', 'correlate_changes'),
      builtinStep('rollback-deployment', 'k8s_rollback_deployment'),
      builtinStep('restart-workload', 'k8s_restart_workload'),
      builtinStep('verify-health', 'k8s_verify_health'),
      builtinStep('generate-rca', 'generate_rca'),
    ],
  },
  {
    id: 'builtin-k8s-node-triage',
    name: 'Kubernetes Node Triage',
    description: 'Inspect an unhealthy Kubernetes node, gather events and workload impact, propose cordoning with approval, and produce an RCA.',
    instructions: 'Inspect Node conditions (Ready, MemoryPressure, DiskPressure, PIDPressure, NetworkUnavailable) and node events, calculate workload blast radius, cordon the node to prevent new scheduling if NotReady persists, and summarize root cause.',
    enabled: true,
    builtin: true,
    mode: 'approval_required',
    match: {
      connectorTypes: ['kubernetes'],
      entityKinds: ['server'],
      triggerStatus: ['down'],
    },
    steps: [
      builtinStep('inspect-node', 'k8s_inspect_node'),
      builtinStep('collect-events', 'k8s_collect_events'),
      builtinStep('check-dependencies', 'topology_check_dependencies'),
      builtinStep('correlate-changes', 'correlate_changes'),
      builtinStep('cordon-node', 'k8s_cordon_node'),
      builtinStep('generate-rca', 'generate_rca'),
    ],
  },
  {
    id: 'builtin-generic-outage-rca',
    name: 'Generic Outage Investigation & RCA',
    description: 'Automatically check topology dependencies, correlate recent changes, and produce a root cause analysis for any down entity.',
    instructions: 'Trace upstream dependencies to determine whether this outage is primary or cascading, correlate recent topology state and attribute changes, and produce a clear root cause analysis.',
    enabled: true,
    builtin: true,
    mode: 'autonomous',
    match: {
      connectorTypes: [],
      entityKinds: [],
      triggerStatus: ['down'],
    },
    steps: [
      builtinStep('check-dependencies', 'topology_check_dependencies'),
      builtinStep('correlate-changes', 'correlate_changes'),
      builtinStep('generate-rca', 'generate_rca'),
    ],
  },
];

export const observedEntityStateSchema = z.object({
  id: z.string().min(1),
  kind: z.enum(KIND_NAMES),
  name: z.string(),
  group: z.string().optional(),
  status: z.enum(ENTITY_STATUSES),
  attributes: attributesSchema,
  connectorTypes: z.array(z.string()),
  lastSeenAt: z.string().min(1),
  lastChangedAt: z.string().min(1).optional(),
});
export type ObservedEntityState = z.infer<typeof observedEntityStateSchema>;

export const observedEntityStatesSchema = z.record(z.string(), observedEntityStateSchema);

export const ENTITY_CHANGE_TYPES = ['status_changed', 'attributes_changed', 'appeared', 'disappeared'] as const;
export type EntityChangeType = (typeof ENTITY_CHANGE_TYPES)[number];

export const entityChangeSchema = z.object({
  id: z.string().min(1),
  timestamp: z.string().min(1),
  entityId: z.string().min(1),
  entityName: z.string(),
  entityKind: z.enum(KIND_NAMES),
  group: z.string().optional(),
  connectorTypes: z.array(z.string()),
  changeType: z.enum(ENTITY_CHANGE_TYPES),
  summary: z.string().min(1),
  before: z.record(z.string(), z.unknown()).optional(),
  after: z.record(z.string(), z.unknown()).optional(),
});
export type EntityChange = z.infer<typeof entityChangeSchema>;

export const TIMELINE_PHASES = [
  'detection',
  'diagnostic',
  'decision',
  'approval',
  'remediation',
  'verification',
  'rca',
  'resolution',
] as const;
export type TimelinePhase = (typeof TIMELINE_PHASES)[number];

export const TIMELINE_STATUSES = ['info', 'ok', 'warning', 'error'] as const;
export type TimelineStatus = (typeof TIMELINE_STATUSES)[number];

export const timelineEntrySchema = z.object({
  id: z.string().min(1),
  timestamp: z.string().min(1),
  stepId: z.string().optional(),
  action: z.enum(PLAYBOOK_STEP_ACTIONS).optional(),
  phase: z.enum(TIMELINE_PHASES),
  status: z.enum(TIMELINE_STATUSES),
  title: z.string().min(1),
  detail: z.string(),
  data: z.record(z.string(), z.unknown()).optional(),
});
export type TimelineEntry = z.infer<typeof timelineEntrySchema>;

export const REMEDIATION_STATUSES = [
  'pending_approval',
  'approved',
  'executing',
  'executed',
  'uncertain',
  'skipped',
  'failed',
  'expired',
  'stale',
] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

export const executionPlanSchema = z.object({
  operationId: z.string().min(1),
  clusterName: z.string().min(1),
  clusterKey: z.string().min(1).optional(),
  clusterUid: z.string().min(1).optional(),
  connectorId: z.string().min(1),
  namespace: z.string().optional(),
  resourceKind: z.enum(['Deployment', 'StatefulSet', 'DaemonSet', 'Node']),
  resourceName: z.string().min(1),
  resourceUid: z.string().min(1),
  targetEntityId: z.string().min(1).optional(),
  sourceEntityId: z.string().min(1).optional(),
  expectedGeneration: z.number().int().nonnegative().optional(),
  expectedResourceVersion: z.string().min(1),
  expectedReplicas: z.number().int().nonnegative().optional(),
  currentRevision: z.number().int().positive().optional(),
  targetRevision: z.number().int().positive().optional(),
  targetReplicaSet: z.string().optional(),
  targetReplicaSetUid: z.string().min(1).optional(),
  currentTemplateHash: z.string().optional(),
  targetTemplateHash: z.string().optional(),
  targetSubmittedPayloadHash: z.string().optional(),
  restoredImages: z.array(z.string()).default([]),
  diffSummary: z.array(z.string()).default([]),
  capturedAt: z.string().min(1),
  expiresAt: z.string().min(1),
  playbookId: z.string().min(1),
  playbookUpdatedAt: z.string().optional(),
  connectorConfigHash: z.string().optional(),
  playbookFingerprint: z.string().optional(),
});
export type ExecutionPlan = z.infer<typeof executionPlanSchema>;

export const plannedRemediationSchema = z.object({
  stepId: z.string().min(1),
  action: z.enum(PLAYBOOK_STEP_ACTIONS),
  title: z.string().min(1),
  target: z.string().min(1),
  rationale: z.string(),
  params: attributesSchema.optional(),
  status: z.enum(REMEDIATION_STATUSES),
  result: z.string().optional(),
  executionPlan: executionPlanSchema.optional(),
});
export type PlannedRemediation = z.infer<typeof plannedRemediationSchema>;

export const SUSPECTED_CHANGE_SOURCES = [
  'kubernetes_revision',
  'kubernetes_event',
  'topology_history',
  'dependency',
] as const;
export type SuspectedChangeSource = (typeof SUSPECTED_CHANGE_SOURCES)[number];

export const changeCorrelationSchema = z.object({
  changeDetected: z.boolean(),
  summary: z.string().min(1),
  suspectedChange: z
    .object({
      source: z.enum(SUSPECTED_CHANGE_SOURCES),
      description: z.string().min(1),
      changedAt: z.string().optional(),
      actor: z.string().optional(),
      diff: z.array(z.string()).optional(),
    })
    .optional(),
});
export type ChangeCorrelation = z.infer<typeof changeCorrelationSchema>;

export const RCA_CONFIDENCE_LEVELS = ['high', 'medium', 'low'] as const;
export type RcaConfidence = (typeof RCA_CONFIDENCE_LEVELS)[number];

export const rcaHypothesisSchema = z.object({
  category: z.enum(RCA_CATEGORIES),
  summary: z.string().min(1),
  confidence: z.enum(RCA_CONFIDENCE_LEVELS),
  supportingEvidence: z.array(z.string()),
});
export type RcaHypothesis = z.infer<typeof rcaHypothesisSchema>;

export const rcaReportSchema = z.object({
  summary: z.string().min(1),
  rootCauseCategory: z.enum(RCA_CATEGORIES),
  rootCause: z.string().min(1),
  confidence: z.enum(RCA_CONFIDENCE_LEVELS),
  generatedBy: z.enum(['ai', 'heuristic']),
  changeCorrelation: changeCorrelationSchema,
  impact: z.object({
    entityId: z.string().min(1),
    entityName: z.string(),
    downstreamDown: z.array(z.string()),
    downstreamAtRisk: z.array(z.string()),
    observedDown: z.array(z.string()).optional(),
    durationSeconds: z.number().nonnegative().optional(),
  }),
  evidence: z.array(z.string()),
  hypotheses: z.array(rcaHypothesisSchema).optional(),
  restorationActions: z.array(z.string()),
  preventiveActions: z.array(z.string()),
  generatedAt: z.string().min(1),
});
export type RcaReport = z.infer<typeof rcaReportSchema>;

export const inspectedTargetSchema = z.object({
  entityId: z.string().min(1),
  sourceEntityId: z.string().min(1).optional(),
  connectorId: z.string().min(1).optional(),
  connectorConfigHash: z.string().min(1).optional(),
  clusterUid: z.string().min(1).optional(),
  clusterUidUnverifiedAtOpen: z.boolean().optional(),
  resourceKind: z.enum(['Deployment', 'StatefulSet', 'DaemonSet', 'Node']).optional(),
  namespace: z.string().min(1).optional(),
  resourceName: z.string().min(1).optional(),
  resourceUid: z.string().min(1).optional(),
  pinnedNodeIdentityKeys: z.array(z.string().min(1)).optional(),
  nodeIdentityUnverifiedAtOpen: z.boolean().optional(),
  pinnedRawIds: z.array(z.string().min(1)).optional(),
});
export type InspectedTarget = z.infer<typeof inspectedTargetSchema>;

export const incidentSchema = z.object({
  id: z.string().min(1),
  version: z.number().int().nonnegative().default(1),
  entityId: z.string().min(1),
  canonicalTargetKey: z.string().optional(),
  reconciledBudgetKey: z.string().min(1).optional(),
  inspectedTarget: inspectedTargetSchema.optional(),
  correlatedEntityIds: z.array(z.string()).default([]),
  entityName: z.string(),
  entityKind: z.enum(KIND_NAMES),
  group: z.string().optional(),
  connectorId: z.string().optional(),
  connectorType: z.string().optional(),
  playbookId: z.string().min(1),
  playbookName: z.string().min(1),
  mode: z.enum(PLAYBOOK_MODES),
  status: z.enum(INCIDENT_STATUSES),
  severity: z.enum(SEVERITIES),
  triggerReason: z.string().min(1),
  triggeredBy: z.string().optional(),
  playbookUpdatedBy: z.string().optional(),
  configUpdatedBy: z.string().optional(),
  approvedBy: z.string().optional(),
  resolvedBy: z.string().optional(),
  attemptCount: z.number().int().nonnegative().default(0),
  openedAt: z.string().min(1),
  updatedAt: z.string().min(1),
  resolvedAt: z.string().optional(),
  evidenceCapturedAt: z.string().optional(),
  approvalExpiresAt: z.string().optional(),
  failureObservedAt: z.string().optional(),
  recoveredAt: z.string().optional(),
  includeRca: z.boolean().optional(),
  cancelled: z.boolean().optional(),
  restored: z.boolean(),
  timeline: z.array(timelineEntrySchema),
  plannedRemediations: z.array(plannedRemediationSchema),
  rca: rcaReportSchema.optional(),
  lastError: z.string().optional(),
});
export type Incident = z.infer<typeof incidentSchema>;

const namespaceListSchema = z.array(z.string().trim().min(1).max(128)).max(200);

export const monitoringConfigSchema = z.object({
  enabled: z.boolean().default(true),
  remediationEnabled: z.boolean().default(false),
  emergencyStop: z.boolean().default(false),
  allowedNamespaces: namespaceListSchema.default([]),
  deniedNamespaces: namespaceListSchema.default(['kube-system', 'kube-public', 'kube-node-lease', 'platform-visualizer']),
  sendTelemetryToAi: z.boolean().default(false),
  collectPodLogs: z.boolean().default(false),
  cooldownMinutes: z.number().int().min(1).max(1440).default(15),
  consecutiveFailuresBeforeOpen: z.number().int().min(1).max(10).default(2),
  maxAttemptsPerEntity: z.number().int().min(1).max(10).default(3),
  maxMutationsPerHour: z.number().int().min(1).max(100).default(10),
  maxConcurrentRuns: z.number().int().min(1).max(20).default(4),
  massOutageThreshold: z.number().int().min(2).max(100).default(5),
  maxCordonedNodePercent: z.number().int().min(1).max(50).default(25),
  rolloutRecencyWindowMinutes: z.number().int().min(5).max(1440).default(120),
  approvalTtlMinutes: z.number().int().min(5).max(1440).default(60),
  verifyTimeoutSeconds: z.number().int().min(5).max(600).default(120),
  autoResolveOnRecovery: z.boolean().default(true),
  updatedBy: z.string().optional(),
});
export type MonitoringConfig = z.infer<typeof monitoringConfigSchema>;

export const monitoringConfigInputSchema = z.strictObject({
  enabled: z.boolean(),
  remediationEnabled: z.boolean().optional(),
  emergencyStop: z.boolean().optional(),
  allowedNamespaces: namespaceListSchema.optional(),
  deniedNamespaces: namespaceListSchema.optional(),
  sendTelemetryToAi: z.boolean().optional(),
  collectPodLogs: z.boolean().optional(),
  cooldownMinutes: z.number().int().min(1).max(1440),
  consecutiveFailuresBeforeOpen: z.number().int().min(1).max(10).optional(),
  maxAttemptsPerEntity: z.number().int().min(1).max(10).optional(),
  maxMutationsPerHour: z.number().int().min(1).max(100).optional(),
  maxConcurrentRuns: z.number().int().min(1).max(20).optional(),
  massOutageThreshold: z.number().int().min(2).max(100).optional(),
  maxCordonedNodePercent: z.number().int().min(1).max(50).optional(),
  rolloutRecencyWindowMinutes: z.number().int().min(5).max(1440).optional(),
  approvalTtlMinutes: z.number().int().min(5).max(1440).optional(),
  verifyTimeoutSeconds: z.number().int().min(5).max(600).optional(),
  autoResolveOnRecovery: z.boolean(),
});
export type MonitoringConfigInput = z.infer<typeof monitoringConfigInputSchema>;

export const DEFAULT_MONITORING_CONFIG: MonitoringConfig = monitoringConfigSchema.parse({});

export const SYSTEM_PROTECTED_NAMESPACES: readonly string[] = [
  'kube-system',
  'kube-public',
  'kube-node-lease',
  'platform-visualizer',
];

export function isNamespaceAllowed(
  namespace: string,
  config: Pick<MonitoringConfig, 'allowedNamespaces' | 'deniedNamespaces'>,
  extraProtected: readonly string[] = [],
): boolean {
  const normalized = namespace.trim().toLowerCase();
  if (!normalized) return false;
  for (const protectedNs of SYSTEM_PROTECTED_NAMESPACES) {
    if (normalized === protectedNs) return false;
  }
  for (const protectedNs of extraProtected) {
    if (normalized === protectedNs.trim().toLowerCase()) return false;
  }
  const denied = config.deniedNamespaces.map((item) => item.trim().toLowerCase()).filter(Boolean);
  if (denied.includes(normalized)) {
    return false;
  }
  const allowed = config.allowedNamespaces.map((item) => item.trim().toLowerCase()).filter(Boolean);
  if (allowed.length > 0) {
    return allowed.includes(normalized);
  }
  return true;
}

export const AUDIT_OUTCOMES = ['allowed', 'denied', 'succeeded', 'failed'] as const;
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];
export const auditOutcomeSchema = z.enum(AUDIT_OUTCOMES);

export const auditEventSchema = z.object({
  id: z.string().min(1),
  timestamp: z.string().min(1),
  actor: z.string().min(1),
  role: z.enum(MONITORING_ROLES),
  authMode: z.enum(['loopback', 'password', 'proxy', 'demo', 'token', 'system']).optional(),
  clientIp: z.string().optional(),
  requestId: z.string().optional(),
  userAgent: z.string().optional(),
  action: z.string().min(1),
  targetType: z.string().min(1),
  targetId: z.string().min(1),
  outcome: auditOutcomeSchema,
  detail: z.string(),
  metadata: z.record(z.string(), z.unknown()).optional(),
  prevHash: z.string().optional(),
  entryHash: z.string().optional(),
});
export type AuditEvent = z.infer<typeof auditEventSchema>;

export const remediationLedgerEntrySchema = z.object({
  id: z.string().min(1),
  timestamp: z.string().min(1),
  canonicalTargetKey: z.string().min(1),
  entityId: z.string().min(1),
  incidentId: z.string().min(1),
  operationId: z.string().min(1),
  action: z.enum(PLAYBOOK_STEP_ACTIONS),
  outcome: z.enum(['executing', 'executed', 'failed', 'uncertain', 'skipped', 'stale', 'expired']),
});
export type RemediationLedgerEntry = z.infer<typeof remediationLedgerEntrySchema>;

export const scanResponseSchema = z.object({
  scanned: z.number().int().nonnegative(),
  changesDetected: z.number().int().nonnegative(),
  incidentsOpened: z.number().int().nonnegative(),
  incidentsResolved: z.number().int().nonnegative(),
  changes: z.array(entityChangeSchema),
  opened: z.array(incidentSchema),
  resolved: z.array(incidentSchema),
});
export type ScanResponse = z.infer<typeof scanResponseSchema>;

export const triggerTroubleshootingSchema = z.strictObject({
  entityId: z.string().trim().min(1, 'Specify an entity ID'),
  playbookId: z.string().trim().min(1).optional(),
  mode: z.enum(PLAYBOOK_MODES).optional(),
});
export type TriggerTroubleshootingInput = z.infer<typeof triggerTroubleshootingSchema>;

export const approveRemediationSchema = z.strictObject({
  decision: z.enum(['approve', 'skip']),
  note: z.string().trim().max(500).optional(),
});
export type ApproveRemediationInput = z.infer<typeof approveRemediationSchema>;

export function mergePlaybooks(overrides: readonly Playbook[]): Playbook[] {
  const overrideById = new Map(overrides.map((playbook) => [playbook.id, playbook]));
  const builtinIds = new Set<string>();
  const merged: Playbook[] = [];

  for (const builtin of BUILTIN_PLAYBOOKS) {
    builtinIds.add(builtin.id);
    const override = overrideById.get(builtin.id);
    merged.push(override ? { ...override, id: builtin.id, builtin: true } : builtin);
  }

  for (const playbook of overrides) {
    if (!builtinIds.has(playbook.id)) {
      merged.push({ ...playbook, builtin: false });
    }
  }

  return merged;
}

function matchesWildcard(value: string, pattern: string): boolean {
  return wildcardMatches(pattern, value, { caseInsensitive: true, matchQuestionMark: false });
}

function patternSpecificity(pattern: string): number {
  const literalLength = pattern.replace(/\*/g, '').length;
  const exactBonus = pattern.includes('*') ? 0 : 5;
  return exactBonus + Math.min(literalLength, 100) / 100;
}

function matchSpecificity(match: PlaybookMatch): number {
  let score = 0;
  if (match.namePattern) score += 40 + patternSpecificity(match.namePattern);
  if (match.groupPattern) score += 30 + patternSpecificity(match.groupPattern);
  if (match.entityKinds.length > 0) score += 20 + 1 / match.entityKinds.length;
  if (match.connectorTypes.length > 0) score += 10 + 1 / match.connectorTypes.length;
  return score;
}

function isTriggerStatus(status: Entity['status']): status is TriggerStatus {
  return status === 'down' || status === 'unknown';
}

export function playbookMatchesTarget(
  playbook: Playbook,
  entity: Entity,
  connectorTypes: readonly string[],
  options?: { ignoreStatus?: boolean },
): boolean {
  const { match } = playbook;
  if (!options?.ignoreStatus) {
    if (!isTriggerStatus(entity.status) || !match.triggerStatus.includes(entity.status)) {
      return false;
    }
  }
  if (match.connectorTypes.length > 0) {
    const normalizedTypes = new Set(connectorTypes.map((type) => type.toLowerCase()));
    if (!match.connectorTypes.some((type) => normalizedTypes.has(type.toLowerCase()))) {
      return false;
    }
  }
  if (match.entityKinds.length > 0 && !match.entityKinds.includes(entity.kind)) {
    return false;
  }
  if (match.groupPattern) {
    if (!entity.group || !matchesWildcard(entity.group, match.groupPattern)) {
      return false;
    }
  }
  if (match.namePattern && !matchesWildcard(entity.name, match.namePattern)) {
    return false;
  }
  return true;
}

export function matchPlaybook(
  playbooks: readonly Playbook[],
  entity: Entity,
  connectorTypes: readonly string[],
): Playbook | undefined {
  if (!isTriggerStatus(entity.status)) return undefined;

  const candidates = playbooks.filter(
    (playbook) => playbook.enabled && playbookMatchesTarget(playbook, entity, connectorTypes),
  );

  if (candidates.length === 0) return undefined;

  candidates.sort(
    (a, b) =>
      Number(a.builtin) - Number(b.builtin) ||
      matchSpecificity(b.match) - matchSpecificity(a.match) ||
      a.id.localeCompare(b.id),
  );
  return candidates[0];
}

function formatKeyList(keys: string[]): string {
  if (keys.length <= 5) return keys.join(', ');
  return `${keys.slice(0, 5).join(', ')} and ${keys.length - 5} more`;
}

export function diffTopologyStates(
  previous: Record<string, ObservedEntityState> | undefined,
  topology: Topology,
  connectorTypeById: ReadonlyMap<string, string>,
  now: string,
): { next: Record<string, ObservedEntityState>; changes: EntityChange[] } {
  const next: Record<string, ObservedEntityState> = {};

  for (const entity of topology.entities) {
    const connectorTypes = [
      ...new Set(
        entity.sources
          .map((sourceId) => connectorTypeById.get(sourceId))
          .filter((type): type is string => Boolean(type)),
      ),
    ].sort();
    const prior = previous?.[entity.id];
    const lastChangedAt =
      prior && prior.status === entity.status ? (prior.lastChangedAt ?? prior.lastSeenAt) : now;
    next[entity.id] = {
      id: entity.id,
      kind: entity.kind,
      name: entity.name,
      ...(entity.group !== undefined ? { group: entity.group } : {}),
      status: entity.status,
      attributes: { ...entity.attributes },
      connectorTypes,
      lastSeenAt: now,
      lastChangedAt,
    };
  }

  if (previous === undefined) {
    return { next, changes: [] };
  }

  const changes: EntityChange[] = [];

  for (const [id, current] of Object.entries(next)) {
    const prior = previous[id];
    if (!prior) {
      changes.push({
        id: crypto.randomUUID(),
        timestamp: now,
        entityId: current.id,
        entityName: current.name,
        entityKind: current.kind,
        ...(current.group !== undefined ? { group: current.group } : {}),
        connectorTypes: current.connectorTypes,
        changeType: 'appeared',
        summary: `${current.name} appeared (${current.status})`,
        after: { status: current.status, attributes: current.attributes },
      });
      continue;
    }

    if (prior.status !== current.status) {
      changes.push({
        id: crypto.randomUUID(),
        timestamp: now,
        entityId: current.id,
        entityName: current.name,
        entityKind: current.kind,
        ...(current.group !== undefined ? { group: current.group } : {}),
        connectorTypes: current.connectorTypes,
        changeType: 'status_changed',
        summary: `${current.name} status changed from ${prior.status} to ${current.status}`,
        before: { status: prior.status },
        after: { status: current.status },
      });
    }

    const allKeys = new Set([...Object.keys(prior.attributes), ...Object.keys(current.attributes)]);
    const changedKeys: string[] = [];
    const beforeAttrs: Record<string, unknown> = {};
    const afterAttrs: Record<string, unknown> = {};

    for (const key of [...allKeys].sort()) {
      const beforeVal = prior.attributes[key];
      const afterVal = current.attributes[key];
      if (beforeVal !== afterVal) {
        changedKeys.push(key);
        if (beforeVal !== undefined) beforeAttrs[key] = beforeVal;
        if (afterVal !== undefined) afterAttrs[key] = afterVal;
      }
    }

    if (changedKeys.length > 0) {
      changes.push({
        id: crypto.randomUUID(),
        timestamp: now,
        entityId: current.id,
        entityName: current.name,
        entityKind: current.kind,
        ...(current.group !== undefined ? { group: current.group } : {}),
        connectorTypes: current.connectorTypes,
        changeType: 'attributes_changed',
        summary: `${current.name} attributes changed: ${formatKeyList(changedKeys)}`,
        before: beforeAttrs,
        after: afterAttrs,
      });
    }
  }

  for (const [id, prior] of Object.entries(previous)) {
    if (id in next) continue;
    changes.push({
      id: crypto.randomUUID(),
      timestamp: now,
      entityId: prior.id,
      entityName: prior.name,
      entityKind: prior.kind,
      ...(prior.group !== undefined ? { group: prior.group } : {}),
      connectorTypes: prior.connectorTypes,
      changeType: 'disappeared',
      summary: `${prior.name} disappeared from topology (was ${prior.status})`,
      before: { status: prior.status, attributes: prior.attributes },
    });
  }

  return { next, changes };
}
