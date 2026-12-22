export const LAYERS = ['application', 'server', 'network', 'external'] as const;
export type Layer = (typeof LAYERS)[number];
export const LAYER_NAMES: Record<Layer, string> = { application: 'Applications', server: 'Servers', network: 'Networks', external: 'Outside' };

export const KINDS = {
  dns_record: { layer: 'application', label: 'DNS record', specificity: 5 },
  load_balancer: { layer: 'application', label: 'Load balancer', specificity: 5 },
  ingress: { layer: 'application', label: 'Ingress', specificity: 5 },
  tunnel: { layer: 'application', label: 'Tunnel', specificity: 5 },
  service: { layer: 'application', label: 'Service', specificity: 3 },
  app: { layer: 'application', label: 'Application', specificity: 6 },
  workload: { layer: 'application', label: 'Workload', specificity: 5 },
  container: { layer: 'application', label: 'Container', specificity: 5 },
  function: { layer: 'application', label: 'Function', specificity: 5 },
  database: { layer: 'application', label: 'Database', specificity: 6 },
  storage: { layer: 'application', label: 'Storage', specificity: 5 },
  resource: { layer: 'application', label: 'Resource', specificity: 1 },
  process: { layer: 'application', label: 'Process', specificity: 2 },
  cluster: { layer: 'server', label: 'Cluster', specificity: 6 },
  hypervisor: { layer: 'server', label: 'Hypervisor', specificity: 6 },
  vm: { layer: 'server', label: 'Virtual machine', specificity: 5 },
  server: { layer: 'server', label: 'Server', specificity: 4 },
  device: { layer: 'server', label: 'Device', specificity: 2 },
  firewall: { layer: 'network', label: 'Firewall', specificity: 5 },
  router: { layer: 'network', label: 'Router', specificity: 4 },
  switch: { layer: 'network', label: 'Switch', specificity: 5 },
  access_point: { layer: 'network', label: 'Access point', specificity: 5 },
  vpn: { layer: 'network', label: 'VPN', specificity: 5 },
  subnet: { layer: 'network', label: 'Subnet', specificity: 4 },
  vpc: { layer: 'network', label: 'Virtual network', specificity: 5 },
  network: { layer: 'network', label: 'Network', specificity: 2 },
  external: { layer: 'external', label: 'External host', specificity: 0 },
  internet: { layer: 'external', label: 'Internet', specificity: 0 },
} as const satisfies Record<string, { layer: Layer; label: string; specificity: number }>;
export type Kind = keyof typeof KINDS;
export const KIND_NAMES = Object.keys(KINDS) as [Kind, ...Kind[]];

export const layerOf = (kind: Kind): Layer => KINDS[kind].layer;

/** Every relation reads "from <relation> to", and always means from needs to. */
export const RELATIONS = {
  runs_on: 'runs on',
  attached_to: 'attached to',
  part_of: 'part of',
  routes_to: 'routes to',
  depends_on: 'depends on',
  connects_to: 'connects to',
} as const;
export type Relation = keyof typeof RELATIONS;
export const RELATION_NAMES = Object.keys(RELATIONS) as [Relation, ...Relation[]];

/**
 * How we know a link exists.
 * - declared: the platform states it (a VM is on this host, compose says depends_on)
 * - configured: inferred from configuration (DATABASE_URL points at that database)
 * - observed: a live connection was seen at sync time
 */
export const EVIDENCE = ['declared', 'configured', 'observed'] as const;
export type Evidence = (typeof EVIDENCE)[number];

export type Status = 'up' | 'down' | 'unknown';
export type Attributes = Record<string, string | number | boolean>;

export interface Entity {
  id: string;
  kind: Kind;
  name: string;
  group?: string;
  status: Status;
  addresses: string[];
  ports: string[];
  attributes: Attributes;
  sources: string[];
}

export interface Link {
  id: string;
  from: string;
  to: string;
  relation: Relation;
  evidence: Evidence;
  redundant: boolean | string;
  detail?: string;
  sources: string[];
}

export interface Topology {
  entities: Entity[];
  links: Link[];
}

export type SyncState = 'never' | 'running' | 'ok' | 'error';

export interface ConnectorField {
  key: string;
  label: string;
  type: 'text' | 'secret' | 'textarea' | 'boolean' | 'select';
  required?: boolean;
  help?: string;
  placeholder?: string;
  default?: string | boolean;
  options?: { value: string; label: string }[];
  /** Offer to fill in a random value, for tokens that are made here rather than elsewhere. */
  generate?: boolean;
}

export type ConnectorCategory =
  | 'Servers and containers'
  | 'Networks'
  | 'Clouds'
  | 'Everything else';

export interface ConnectorTypeInfo {
  type: string;
  name: string;
  category: ConnectorCategory;
  summary: string;
  /** What access the connector needs, in words an admin can act on. */
  access: string;
  fields: ConnectorField[];
}

export interface ConnectorInfo {
  id: string;
  type: string;
  name: string;
  enabled: boolean;
  intervalMinutes: number;
  config: Record<string, string | boolean>;
  secretsSet: string[];
  state: SyncState;
  lastError?: string;
  lastSuccessAt?: string;
  warnings: string[];
  entityCount: number;
  linkCount: number;
}

export interface ConnectorSuggestion {
  type: string;
  name: string;
  reason: string;
  config: Record<string, string | boolean>;
}
