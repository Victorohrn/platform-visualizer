import { z } from 'zod';
import {
  auditAccess,
  LEVELS,
  SEVERITIES,
  worst,
  type Access,
  type IdentityKind,
  type Level,
  type Scope,
  type Severity,
} from './access.ts';
import { indexLinks, simulateFailure } from './analysis.ts';
import { KINDS, layerOf, type ConnectorInfo, type Entity, type Kind, type Status, type Topology } from './model.ts';

export interface AiProviderMeta {
  readonly id: string;
  readonly label: string;
  readonly defaultModel: string;
  readonly defaultBaseUrl: string;
  readonly envKey: string;
  readonly needsBaseUrl: boolean;
  readonly needsDeployment: boolean;
  readonly needsApiKey: boolean;
}

export const AI_PROVIDERS = {
  openai: {
    id: 'openai',
    label: 'OpenAI',
    defaultModel: 'gpt-6.2-sol',
    defaultBaseUrl: 'https://api.openai.com/v1',
    envKey: 'OPENAI_API_KEY',
    needsBaseUrl: false,
    needsDeployment: false,
    needsApiKey: true,
  },
  anthropic: {
    id: 'anthropic',
    label: 'Anthropic (Claude)',
    defaultModel: 'claude-sonnet-5-6',
    defaultBaseUrl: 'https://api.anthropic.com',
    envKey: 'ANTHROPIC_API_KEY',
    needsBaseUrl: false,
    needsDeployment: false,
    needsApiKey: true,
  },
  azure_openai: {
    id: 'azure_openai',
    label: 'Azure OpenAI',
    defaultModel: 'gpt-6.2-sol',
    defaultBaseUrl: '',
    envKey: 'AZURE_OPENAI_API_KEY',
    needsBaseUrl: true,
    needsDeployment: true,
    needsApiKey: true,
  },
  gemini: {
    id: 'gemini',
    label: 'Google Gemini',
    defaultModel: 'gemini-helium',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    envKey: 'GEMINI_API_KEY',
    needsBaseUrl: false,
    needsDeployment: false,
    needsApiKey: true,
  },
  openai_compatible: {
    id: 'openai_compatible',
    label: 'OpenAI-compatible (Ollama, vLLM, LiteLLM)',
    defaultModel: 'gemma4',
    defaultBaseUrl: 'http://localhost:11434/v1',
    envKey: 'OPENAI_COMPATIBLE_API_KEY',
    needsBaseUrl: true,
    needsDeployment: false,
    needsApiKey: false,
  },
} as const satisfies Record<string, AiProviderMeta>;

export type AiProviderId = keyof typeof AI_PROVIDERS;
export const AI_PROVIDER_IDS = Object.keys(AI_PROVIDERS) as [AiProviderId, ...AiProviderId[]];

export interface PillarMeta {
  readonly id: string;
  readonly label: string;
  readonly description: string;
}

export const PILLARS = {
  iam: {
    id: 'iam',
    label: 'Identity & Access (IAM)',
    description: 'Least privilege, role scoping, external/guest access, secret permissions, and identity governance.',
  },
  security: {
    id: 'security',
    label: 'Platform Security',
    description: 'Network segmentation, perimeter exposure, encryption, workload hardening, and Zero Trust controls.',
  },
  scalability: {
    id: 'scalability',
    label: 'Scalability & Resilience',
    description: 'Single points of failure, redundancy, availability zones, fault isolation, and horizontal scaling.',
  },
} as const satisfies Record<string, PillarMeta>;

export type Pillar = keyof typeof PILLARS;
export const PILLAR_IDS = Object.keys(PILLARS) as [Pillar, ...Pillar[]];

export const EFFORTS = ['low', 'medium', 'high'] as const;
export type Effort = (typeof EFFORTS)[number];
export const EFFORT_LABELS: Record<Effort, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
};

const AZURE_ENTITY_TEXT =
  /\b(azure|azurerm|aks|entra|app service|container apps?|cosmos ?db|key vault|application gateway|azure firewall|virtual network gateway|storage account)\b|microsoft\./i;
const AZURE_ADDRESS =
  /\.(azure|azurewebsites|azurecr|azurecontainerapps|azmk8s|vault\.azure|database\.windows|blob\.core\.windows|servicebus\.windows)\.(com|net|io)$/i;

const AWS_ENTITY_TEXT = /\b(aws|ec2|rds|eks|elasticache|cloudfront)\b|amazonaws\.com/i;
const AWS_ADDRESS = /\.amazonaws\.com$/i;

const GCP_ENTITY_TEXT = /\b(gcp|gke|google cloud|cloud run|cloud sql|compute engine|memorystore|cloud storage)\b|googleapis\.com/i;
const GCP_ADDRESS = /\.(googleapis\.com|run\.app)$/i;

const HYBRID_ENTITY_TEXT = /\b(proxmox|vsphere|esxi|unifi|tailscale|fortigate|pfsense|opnsense)\b/i;

function isAzureEntity(entity: Entity): boolean {
  const idLower = entity.id.toLowerCase();
  if (idLower.includes('/subscriptions/') || idLower.includes('microsoft.') || /\bazure\b/i.test(entity.id)) return true;
  if (entity.group && (/\bazure\b/i.test(entity.group) || /^rg[-_][a-z0-9]/i.test(entity.group))) return true;
  if (/\bazure\b/i.test(entity.name)) return true;
  if (entity.addresses.some((address) => AZURE_ADDRESS.test(address))) return true;
  return Object.entries(entity.attributes).some(
    ([key, value]) =>
      /azure|subscription|resource\s*group/i.test(key) ||
      (typeof value === 'string' && AZURE_ENTITY_TEXT.test(value)),
  );
}

function isAwsEntity(entity: Entity): boolean {
  if (entity.id.includes('arn:aws:')) return true;
  if (entity.group && /\baws\b/i.test(entity.group)) return true;
  if (entity.addresses.some((address) => AWS_ADDRESS.test(address))) return true;
  return Object.entries(entity.attributes).some(
    ([key, value]) =>
      /\baws\b/i.test(key) ||
      (typeof value === 'string' && (AWS_ENTITY_TEXT.test(value) || value.startsWith('aws_'))),
  );
}

function isGcpEntity(entity: Entity): boolean {
  if (GCP_ADDRESS.test(entity.id) || /(?:^|[:/.])googleapis\.com(?:$|[/:])/i.test(entity.id)) return true;
  if (entity.group && /\bgcp\b/i.test(entity.group)) return true;
  if (entity.addresses.some((address) => GCP_ADDRESS.test(address))) return true;
  return Object.entries(entity.attributes).some(
    ([key, value]) =>
      /\bgcp\b/i.test(key) ||
      (typeof value === 'string' && (GCP_ENTITY_TEXT.test(value) || value.startsWith('google_'))),
  );
}

function isKubernetesEntity(entity: Entity): boolean {
  if ('Kubelet' in entity.attributes || 'Pods ready' in entity.attributes) return true;
  if (entity.addresses.some((address) => /\.svc\.cluster\.local$/i.test(address))) return true;
  return Object.values(entity.attributes).some(
    (value) => typeof value === 'string' && (/^(kubernetes|helm)_/i.test(value) || /\bkubernetes\b/i.test(value)),
  );
}

function isHybridEntity(entity: Entity): boolean {
  if (entity.kind === 'hypervisor') return true;
  return Object.values(entity.attributes).some((value) => typeof value === 'string' && HYBRID_ENTITY_TEXT.test(value));
}

export interface FrameworkMeta {
  readonly id: string;
  readonly label: string;
  readonly shortLabel: string;
  readonly platformLabel?: string;
  readonly description: string;
  readonly guidance: string;
  readonly connectorTypes: readonly string[];
  readonly alwaysRecommended: boolean;
  readonly detectEntity?: (entity: Entity) => boolean;
}

export const FRAMEWORKS = {
  azure_caf_lz: {
    id: 'azure_caf_lz',
    label: 'Microsoft CAF & Azure Landing Zones',
    shortLabel: 'Azure CAF & LZ',
    platformLabel: 'Microsoft Azure',
    description:
      'Microsoft Cloud Adoption Framework and Azure Landing Zone design areas: management groups, subscription democratization, hub-spoke/vWAN networking, Entra ID & PIM, Azure Policy guardrails, and Well-Architected resilience.',
    guidance:
      'Reference Azure Landing Zone design areas (Entra ID, RBAC/PIM, management group hierarchy, hub-spoke/Azure Firewall/Private Endpoints, subscription isolation, availability zones, Key Vault RBAC).',
    connectorTypes: ['azure'],
    alwaysRecommended: false,
    detectEntity: isAzureEntity,
  },
  aws_caf: {
    id: 'aws_caf',
    label: 'AWS Cloud Adoption Framework & Well-Architected',
    shortLabel: 'AWS CAF & WA',
    platformLabel: 'Amazon Web Services',
    description:
      'AWS CAF and Well-Architected pillars: multi-account landing zone (Organizations/SCPs), IAM least privilege and federation, VPC segmentation, Multi-AZ resilience, and operational excellence.',
    guidance:
      'Reference AWS CAF perspectives and Well-Architected pillars (IAM roles/Identity Center, SCPs, VPC/Security Groups/PrivateLink, Multi-AZ RDS/ALB/EC2, KMS/Secrets Manager).',
    connectorTypes: ['aws'],
    alwaysRecommended: false,
    detectEntity: isAwsEntity,
  },
  gcp_caf: {
    id: 'gcp_caf',
    label: 'Google Cloud Adoption & Architecture Framework',
    shortLabel: 'GCP CAF',
    platformLabel: 'Google Cloud',
    description:
      'Google Cloud Adoption Framework and Architecture Framework: folder/project hierarchy, VPC Service Controls, Workload Identity Federation, least-privilege IAM, and regional redundancy.',
    guidance:
      'Reference Google Cloud Architecture Framework pillars (IAM conditions & Workload Identity, removing basic roles like Owner/Editor, VPC Service Controls, Cloud Armor, regional HA).',
    connectorTypes: ['gcp'],
    alwaysRecommended: false,
    detectEntity: isGcpEntity,
  },
  cncf_k8s: {
    id: 'cncf_k8s',
    label: 'CNCF Cloud Native Security & Kubernetes Best Practices',
    shortLabel: 'CNCF / K8s',
    platformLabel: 'Kubernetes',
    description:
      'CNCF Cloud Native Security Whitepaper and Kubernetes hardening: RBAC least privilege, namespace isolation, NetworkPolicies, Pod Security Standards, Ingress TLS, and multi-node scheduling.',
    guidance:
      'Reference CNCF Cloud Native Security and Kubernetes controls (ClusterRole vs Role scoping, ServiceAccount token minimization, NetworkPolicies, PodDisruptionBudgets, multi-replica scheduling).',
    connectorTypes: ['kubernetes'],
    alwaysRecommended: false,
    detectEntity: isKubernetesEntity,
  },
  hybrid_platform: {
    id: 'hybrid_platform',
    label: 'Hybrid & On-Premises Resilience Framework',
    shortLabel: 'Hybrid & On-Prem',
    platformLabel: 'Hybrid / On-Premises',
    description:
      'Resilience and security architecture for on-premises, edge, and hybrid estates: VLAN/DMZ segmentation, hypervisor clustering, redundant uplinks and gateways, and Infrastructure-as-Code drift control.',
    guidance:
      'Reference hybrid/on-premises best practices (DMZ/VLAN micro-segmentation, hypervisor N+1 redundancy, dual WAN/firewall HA, encrypted overlays/VPNs, out-of-band management isolation).',
    connectorTypes: [
      'proxmox',
      'vsphere',
      'linux',
      'docker',
      'unifi',
      'tailscale',
      'cloudflare',
      'terraform',
      'inventory',
      'push',
    ],
    alwaysRecommended: false,
    detectEntity: isHybridEntity,
  },
  zero_trust: {
    id: 'zero_trust',
    label: 'Zero Trust Architecture (NIST SP 800-207 / Microsoft Zero Trust)',
    shortLabel: 'Zero Trust',
    description:
      'Never trust, always verify: explicit identity verification, least-privilege just-in-time access, assume-breach micro-segmentation, strong encryption in transit, and elimination of implicit network trust.',
    guidance:
      'Reference NIST SP 800-207 tenets and Microsoft Zero Trust pillars (Identities, Endpoints, Data, Apps, Infrastructure, Network) with explicit verification and blast-radius reduction.',
    connectorTypes: [],
    alwaysRecommended: true,
  },
  iso_27001: {
    id: 'iso_27001',
    label: 'ISO/IEC 27001:2022 & ISO/IEC 27017',
    shortLabel: 'ISO 27001 / 27017',
    description:
      'Information security management and cloud-specific controls: Annex A access control (A.5.15, A.8.2, A.8.3), network segregation (A.8.20, A.8.22), cryptography and secrets (A.8.24), redundancy (A.8.14), and shared responsibility (ISO 27017 CLD).',
    guidance:
      'Cite concrete ISO/IEC 27001:2022 Annex A controls (e.g. A.5.15, A.5.18, A.8.2, A.8.14, A.8.20, A.8.22, A.8.24) and ISO/IEC 27017 cloud controls (CLD.6.3.1, CLD.9.5.1, CLD.13.1.4).',
    connectorTypes: [],
    alwaysRecommended: true,
  },
} as const satisfies Record<string, FrameworkMeta>;

export type FrameworkId = keyof typeof FRAMEWORKS;
export const FRAMEWORK_IDS = Object.keys(FRAMEWORKS) as [FrameworkId, ...FrameworkId[]];

export const advisorConfigInputSchema = z
  .strictObject({
    provider: z.enum(AI_PROVIDER_IDS),
    model: z.string().trim().min(1, 'Specify a model name').max(200),
    baseUrl: z.string().trim().max(500).optional(),
    deployment: z.string().trim().max(200).optional(),
    apiVersion: z.string().trim().max(64).optional(),
    apiKey: z.string().trim().max(1000).optional(),
  })
  .superRefine((data, ctx) => {
    const meta = AI_PROVIDERS[data.provider];
    if (data.baseUrl && !(URL.canParse(data.baseUrl) && /^https?:\/\//i.test(data.baseUrl))) {
      ctx.addIssue({ code: 'custom', path: ['baseUrl'], message: 'Base URL must be a valid http(s) URL' });
    }
    if (meta.needsBaseUrl && !meta.defaultBaseUrl && !data.baseUrl) {
      ctx.addIssue({ code: 'custom', path: ['baseUrl'], message: `Base URL is required for ${meta.label}` });
    }
    if (meta.needsDeployment && !data.deployment) {
      ctx.addIssue({ code: 'custom', path: ['deployment'], message: `Deployment name is required for ${meta.label}` });
    }
  });

export type AdvisorConfigInput = z.infer<typeof advisorConfigInputSchema>;

export const storedAdvisorConfigSchema = z.object({
  provider: z.enum(AI_PROVIDER_IDS),
  model: z.string(),
  baseUrl: z.string(),
  deployment: z.string(),
  apiVersion: z.string(),
  apiKey: z.string(),
});

export type StoredAdvisorConfig = z.infer<typeof storedAdvisorConfigSchema>;

export interface AdvisorConfigInfo {
  provider: AiProviderId;
  model: string;
  baseUrl: string;
  deployment: string;
  apiVersion: string;
  apiKeySet: boolean;
  configured: boolean;
}

export function sanitizeAdvisorConfig(config: StoredAdvisorConfig | undefined, envKeySet = false): AdvisorConfigInfo {
  if (!config) {
    return {
      provider: 'openai',
      model: AI_PROVIDERS.openai.defaultModel,
      baseUrl: '',
      deployment: '',
      apiVersion: '',
      apiKeySet: envKeySet,
      configured: false,
    };
  }
  const meta = AI_PROVIDERS[config.provider];
  const apiKeySet = config.apiKey.trim().length > 0 || envKeySet;
  const hasBaseUrl = config.baseUrl.trim().length > 0 || meta.defaultBaseUrl.length > 0;
  const hasDeployment = config.deployment.trim().length > 0;
  const configured =
    config.model.trim().length > 0 &&
    (!meta.needsApiKey || apiKeySet) &&
    (!meta.needsBaseUrl || hasBaseUrl) &&
    (!meta.needsDeployment || hasDeployment);
  return {
    provider: config.provider,
    model: config.model,
    baseUrl: config.baseUrl,
    deployment: config.deployment,
    apiVersion: config.apiVersion,
    apiKeySet,
    configured,
  };
}

export const analyzeRequestSchema = z.strictObject({
  frameworks: z.array(z.enum(FRAMEWORK_IDS)).optional(),
  pillars: z.array(z.enum(PILLAR_IDS)).optional(),
  focus: z.string().trim().max(1000, 'Focus must be 1000 characters or fewer').optional(),
});

export type AnalyzeRequest = z.infer<typeof analyzeRequestSchema>;

export const recommendationSchema = z.object({
  id: z.string().trim().min(1),
  title: z.string().trim().min(1),
  severity: z.enum(SEVERITIES),
  pillar: z.enum(PILLAR_IDS),
  framework: z.enum(FRAMEWORK_IDS),
  controlRef: z.string().trim().optional(),
  summary: z.string().trim().min(1),
  rationale: z.string().trim().min(1),
  steps: z.array(z.string().trim().min(1)).min(1),
  effort: z.enum(EFFORTS),
  affectedEntities: z.array(z.string()).default([]),
  affectedIdentities: z.array(z.string()).default([]),
});

export type Recommendation = z.infer<typeof recommendationSchema>;

export const aiResponseSchema = z.object({
  executiveSummary: z.string().trim().min(1),
  recommendations: z.array(recommendationSchema),
});

export type AiResponse = z.infer<typeof aiResponseSchema>;

export const contextStatsSchema = z.object({
  entities: z.number().int().nonnegative(),
  links: z.number().int().nonnegative(),
  identities: z.number().int().nonnegative(),
  grants: z.number().int().nonnegative(),
  accessFindings: z.number().int().nonnegative(),
  singlePointsOfFailure: z.number().int().nonnegative(),
});

export type PlatformContextStats = z.infer<typeof contextStatsSchema>;

export const advisorReportSchema = z.object({
  id: z.string().min(1),
  generatedAt: z.string().min(1),
  provider: z.enum(AI_PROVIDER_IDS),
  model: z.string().min(1),
  detectedPlatforms: z.array(z.string()),
  frameworks: z.array(z.enum(FRAMEWORK_IDS)),
  pillars: z.array(z.enum(PILLAR_IDS)),
  focus: z.string().optional(),
  executiveSummary: z.string().min(1),
  recommendations: z.array(recommendationSchema),
  contextStats: contextStatsSchema,
});

export type AdvisorReport = z.infer<typeof advisorReportSchema>;

export interface PlatformDetection {
  platforms: string[];
  recommendedFrameworks: FrameworkId[];
}

export function detectPlatforms(
  connectors: Pick<ConnectorInfo, 'type' | 'enabled'>[],
  topology: Topology,
): PlatformDetection {
  const activeTypes = new Set(connectors.filter((c) => c.enabled).map((c) => c.type.toLowerCase()));
  const platforms: string[] = [];
  const recommendedFrameworks: FrameworkId[] = [];

  for (const id of FRAMEWORK_IDS) {
    const framework: FrameworkMeta = FRAMEWORKS[id];
    const matchedConnector = framework.connectorTypes.some((type) => activeTypes.has(type));
    const matchedEntity = !matchedConnector && framework.detectEntity ? topology.entities.some(framework.detectEntity) : false;
    const detected = matchedConnector || matchedEntity;

    if (detected || framework.alwaysRecommended) {
      recommendedFrameworks.push(id);
    }
    if (detected && framework.platformLabel) {
      platforms.push(framework.platformLabel);
    }
  }

  return { platforms, recommendedFrameworks };
}

export interface ConnectorSummary {
  name: string;
  type: string;
}

export interface SinglePointOfFailure {
  id: string;
  name: string;
  kind: Kind;
  downCount: number;
  atRiskCount: number;
}

export interface ExposedEntitySummary {
  id: string;
  name: string;
  kind: Kind;
  group?: string;
  status: Status;
  addresses: string[];
  ports: string[];
  exposureReason: 'perimeter_kind' | 'external_link' | 'both';
}

export interface UnhealthyEntitySummary {
  id: string;
  name: string;
  kind: Kind;
  group?: string;
  status: 'down' | 'unknown';
}

export interface AccessFindingSummary {
  identityId: string;
  identityName: string;
  identityKind: IdentityKind;
  guest: boolean;
  role: string;
  level: Level;
  secrets: boolean;
  scopeNames: string[];
  findingTitle: string;
  severity: Severity;
}

export interface AccessSummary {
  sources: string[];
  identityCount: number;
  scopeCount: number;
  grantCount: number;
  wideScopes: Scope[];
  topFindings: AccessFindingSummary[];
}

export interface SampleEntity {
  id: string;
  kind: Kind;
  name: string;
  group?: string;
  status: Status;
}

export interface PlatformContext {
  stats: PlatformContextStats;
  detection: PlatformDetection;
  connectors: ConnectorSummary[];
  entitiesByKind: Partial<Record<Kind, number>>;
  singlePointsOfFailure: SinglePointOfFailure[];
  internetExposed: ExposedEntitySummary[];
  unhealthyEntities: UnhealthyEntitySummary[];
  accessSummary: AccessSummary;
  sampleEntities: SampleEntity[];
}

export interface BuildPlatformContextInput {
  topology: Topology;
  access: Access;
  connectors: Pick<ConnectorInfo, 'id' | 'type' | 'name' | 'enabled'>[];
}

const MAX_SPOFS = 20;
const MAX_EXPOSED = 25;
const MAX_UNHEALTHY = 20;
const MAX_FINDINGS = 35;
const MAX_WIDE_SCOPES = 30;
const MAX_SAMPLE_ENTITIES = 60;

const PERIMETER_KINDS: ReadonlySet<Kind> = new Set(['ingress', 'load_balancer', 'tunnel', 'dns_record']);
const OUTSIDE_KINDS: ReadonlySet<Kind> = new Set(['internet', 'external']);
const EXPOSURE_PRIORITY: Record<ExposedEntitySummary['exposureReason'], number> = {
  both: 0,
  perimeter_kind: 1,
  external_link: 2,
};

export function buildPlatformContext({ topology, access, connectors }: BuildPlatformContextInput): PlatformContext {
  const detection = detectPlatforms(connectors, topology);
  const activeConnectors = connectors
    .filter((c) => c.enabled)
    .map(({ name, type }): ConnectorSummary => ({ name, type }));

  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));
  const entitiesByKind: Partial<Record<Kind, number>> = {};
  for (const entity of topology.entities) {
    entitiesByKind[entity.kind] = (entitiesByKind[entity.kind] ?? 0) + 1;
  }

  const graphIndex = indexLinks(topology.links);
  const alreadyDown = new Set(topology.entities.filter((e) => e.status === 'down').map((e) => e.id));
  const allSpofs: SinglePointOfFailure[] = [];
  for (const entity of topology.entities) {
    if ((graphIndex.dependents.get(entity.id)?.length ?? 0) === 0) continue;
    const impact = simulateFailure(graphIndex, entity.id, alreadyDown);
    let downCount = 0;
    let atRiskCount = 0;
    for (const [affectedId, outcome] of impact) {
      const affected = entityById.get(affectedId);
      if (affected && OUTSIDE_KINDS.has(affected.kind)) continue;
      if (outcome === 'down') downCount++;
      else atRiskCount++;
    }
    if (downCount >= 1) {
      allSpofs.push({ id: entity.id, name: entity.name, kind: entity.kind, downCount, atRiskCount });
    }
  }
  allSpofs.sort(
    (a, b) =>
      b.downCount - a.downCount ||
      b.atRiskCount - a.atRiskCount ||
      a.name.localeCompare(b.name),
  );
  const singlePointsOfFailure = allSpofs.slice(0, MAX_SPOFS);

  const externallyLinked = new Set<string>();
  for (const link of topology.links) {
    const fromEntity = entityById.get(link.from);
    const toEntity = entityById.get(link.to);
    if (!fromEntity || !toEntity) continue;
    if (OUTSIDE_KINDS.has(toEntity.kind) && !OUTSIDE_KINDS.has(fromEntity.kind)) {
      externallyLinked.add(fromEntity.id);
    }
    if (OUTSIDE_KINDS.has(fromEntity.kind) && !OUTSIDE_KINDS.has(toEntity.kind)) {
      externallyLinked.add(toEntity.id);
    }
  }

  const internetExposed: ExposedEntitySummary[] = [];
  for (const entity of topology.entities) {
    if (OUTSIDE_KINDS.has(entity.kind)) continue;
    const isPerimeter = PERIMETER_KINDS.has(entity.kind);
    const isExternal = externallyLinked.has(entity.id);
    if (!isPerimeter && !isExternal) continue;
    const exposureReason: ExposedEntitySummary['exposureReason'] =
      isPerimeter && isExternal ? 'both' : isPerimeter ? 'perimeter_kind' : 'external_link';
    internetExposed.push({
      id: entity.id,
      name: entity.name,
      kind: entity.kind,
      ...(entity.group !== undefined ? { group: entity.group } : {}),
      status: entity.status,
      addresses: entity.addresses.slice(0, 5),
      ports: entity.ports.slice(0, 10),
      exposureReason,
    });
  }
  internetExposed.sort(
    (a, b) =>
      EXPOSURE_PRIORITY[a.exposureReason] - EXPOSURE_PRIORITY[b.exposureReason] ||
      a.name.localeCompare(b.name),
  );
  const cappedExposed = internetExposed.slice(0, MAX_EXPOSED);

  const unhealthyEntities = topology.entities
    .filter((entity): entity is Entity & { status: 'down' | 'unknown' } => entity.status === 'down' || entity.status === 'unknown')
    .sort((a, b) => {
      const aScore = (a.status === 'down' ? 0 : 2) + (layerOf(a.kind) === 'external' ? 1 : 0);
      const bScore = (b.status === 'down' ? 0 : 2) + (layerOf(b.kind) === 'external' ? 1 : 0);
      return aScore - bScore || a.name.localeCompare(b.name);
    })
    .slice(0, MAX_UNHEALTHY)
    .map((entity): UnhealthyEntitySummary => ({
      id: entity.id,
      name: entity.name,
      kind: entity.kind,
      ...(entity.group !== undefined ? { group: entity.group } : {}),
      status: entity.status,
    }));

  const audit = auditAccess(access);
  const scopeById = new Map(access.scopes.map((scope) => [scope.id, scope]));
  const placeName = (id: string): string => entityById.get(id)?.name ?? scopeById.get(id)?.name ?? id;

  const allFindings: AccessFindingSummary[] = [];
  for (const { direct, members } of audit.byGrant.values()) {
    const scopeNames = direct.grant.on.map(placeName);
    const directTitles = new Set<string>();
    if (worst(direct.findings)) {
      for (const finding of direct.findings) {
        directTitles.add(finding.title);
        allFindings.push({
          identityId: direct.holder.id,
          identityName: direct.holder.name,
          identityKind: direct.holder.kind,
          guest: direct.holder.guest,
          role: direct.grant.role,
          level: direct.grant.level,
          secrets: direct.grant.secrets,
          scopeNames,
          findingTitle: finding.title,
          severity: finding.severity,
        });
      }
    }
    for (const member of members) {
      const ownFindings = member.findings.filter((f) => !directTitles.has(f.title));
      if (!worst(ownFindings)) continue;
      for (const finding of ownFindings) {
        allFindings.push({
          identityId: member.holder.id,
          identityName: member.holder.name,
          identityKind: member.holder.kind,
          guest: member.holder.guest,
          role: member.grant.role,
          level: member.grant.level,
          secrets: member.grant.secrets,
          scopeNames,
          findingTitle: finding.title,
          severity: finding.severity,
        });
      }
    }
  }

  allFindings.sort(
    (a, b) =>
      SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
      LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) ||
      Number(b.secrets) - Number(a.secrets) ||
      Number(b.guest) - Number(a.guest) ||
      a.identityName.localeCompare(b.identityName) ||
      a.findingTitle.localeCompare(b.findingTitle),
  );

  const accessSummary: AccessSummary = {
    sources: [...access.sources],
    identityCount: access.identities.length,
    scopeCount: access.scopes.length,
    grantCount: access.grants.length,
    wideScopes: access.scopes.filter((scope) => scope.wide).slice(0, MAX_WIDE_SCOPES),
    topFindings: allFindings.slice(0, MAX_FINDINGS),
  };

  const spofIds = new Set(singlePointsOfFailure.map((s) => s.id));
  const exposedIds = new Set(cappedExposed.map((e) => e.id));
  const entityPriority = (entity: Entity): number => {
    if (OUTSIDE_KINDS.has(entity.kind)) return 100;
    let score = 50 - KINDS[entity.kind].specificity;
    if (spofIds.has(entity.id)) score -= 30;
    if (exposedIds.has(entity.id)) score -= 20;
    if (entity.status === 'down') score -= 15;
    return score;
  };

  const sampleEntities = [...topology.entities]
    .sort((a, b) => entityPriority(a) - entityPriority(b) || a.name.localeCompare(b.name))
    .slice(0, MAX_SAMPLE_ENTITIES)
    .map((entity): SampleEntity => ({
      id: entity.id,
      kind: entity.kind,
      name: entity.name,
      ...(entity.group !== undefined ? { group: entity.group } : {}),
      status: entity.status,
    }));

  return {
    stats: {
      entities: topology.entities.length,
      links: topology.links.length,
      identities: access.identities.length,
      grants: access.grants.length,
      accessFindings: allFindings.length,
      singlePointsOfFailure: allSpofs.length,
    },
    detection,
    connectors: activeConnectors,
    entitiesByKind,
    singlePointsOfFailure,
    internetExposed: cappedExposed,
    unhealthyEntities,
    accessSummary,
    sampleEntities,
  };
}
