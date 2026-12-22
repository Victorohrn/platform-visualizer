import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { layerOf, type Kind, type Relation } from '../../shared/model.ts';
import { request } from '../io.ts';
import { parseJson } from '../parse.ts';
import { facts, text, type ConnectorDefinition, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

interface State {
  version: number;
  resources?: { mode: string; module?: string; type: string; name: string; instances: { index_key?: string | number; attributes?: Record<string, any>; dependencies?: string[] }[] }[];
}

/** First match wins. Anything that matches nothing is plumbing, and is only drawn on request. */
const KIND_BY_TYPE: [RegExp, Kind][] = [
  [/policy|attachment|association|_rule$|_iam_|_role|parameter_group|subnet_group|_acl|_grant|_permission|_option_group|key_pair|_snapshot|_record_set_policy|_version$|firewall_rule|_user$|_password$/, 'resource'],
  [/^(aws_vpc|azurerm_virtual_network|google_compute_network|openstack_networking_network_v2|hcloud_network|digitalocean_vpc)$/, 'vpc'],
  [/subnet(work|_v2)?$/, 'subnet'],
  [/^docker_network$/, 'network'],
  [/^docker_container$/, 'container'],
  [/firewall$/, 'firewall'],
  [/^aws_instance$|_virtual_machine$|^google_compute_instance$|_vm(_qemu)?$|_instance_v2$|^hcloud_server$|_droplet$|_lxc$/, 'vm'],
  [/_(eks|kubernetes|container|ecs)_cluster$|_node_pool$/, 'cluster'],
  [/_service_plan$/, 'server'],
  [/^aws_(db_instance|rds_cluster|dynamodb_table|elasticache_(cluster|replication_group)|redshift_cluster)$|_(sql|postgresql|mysql|mssql|mariadb|cosmosdb|redis|database)\w*?(_instance|_server|_database|_account|_cluster|_cache)?$/, 'database'],
  [/_(lb|alb|elb|load_balancer|application_gateway|loadbalancer_v2)$/, 'load_balancer'],
  [/_lambda_function$|_function_app$|cloudfunctions\d?_function$/, 'function'],
  [/_(web_app|app_service|container_app|cloud_run_service|cloud_run_v2_service|ecs_service|app)$|^helm_release$/, 'app'],
  [/^kubernetes_(deployment|stateful_set|daemon_?set)/, 'workload'],
  [/^kubernetes_service/, 'service'],
  [/^kubernetes_ingress/, 'ingress'],
  [/_(s3_bucket|storage_account|storage_bucket)$/, 'storage'],
  [/_route53_record$|_dns_\w*record(_set)?$|^cloudflare_(dns_)?record$/, 'dns_record'],
];

const kindOf = (type: string): Kind => KIND_BY_TYPE.find(([pattern]) => pattern.test(type))?.[1] ?? 'resource';

/** Terraform only knows "depends on". What the two ends are says which kind of dependency it is. */
function relationBetween(from: Kind, to: Kind): Relation {
  if (layerOf(to) !== 'network') return 'depends_on';
  return layerOf(from) === 'network' ? 'part_of' : 'attached_to';
}

/** The same keys the cloud connectors use, so a resource and its Terraform definition become one. */
function cloudKeys(type: string, attributes: Record<string, any>): string[] {
  const id = typeof attributes.id === 'string' ? attributes.id : undefined;
  if (type.startsWith('aws_')) return [attributes.arn, id].filter((v) => typeof v === 'string' && /^(arn:|i-|vpc-|subnet-)/.test(v)).map((v) => `aws:${v}`);
  if (type.startsWith('azurerm_') && id) return [`azure:${id.toLowerCase()}`];
  if (type === 'docker_container' && id) return [`container:${id}`];
  if (type === 'docker_network' && id) return [`docker-network:${id}`];
  const link = attributes.self_link;
  return type.startsWith('google_compute_') && typeof link === 'string' ? [`gcp://compute.googleapis.com/${link.replace(/^.*?(?=projects\/)/, '')}`] : [];
}

export function terraformSnapshot(state: State, group: string, everything: boolean): Snapshot {
  if (state.version !== 4) throw new Error(`Terraform state version ${state.version} is not supported. Version 4 (Terraform 0.12 and later, OpenTofu) is.`);
  const resources = new Map((state.resources ?? []).filter((r) => r.mode === 'managed').map((r) => [[r.module, r.type, r.name].filter(Boolean).join('.'), r]));
  const drawn = (address: string) => {
    const resource = resources.get(address);
    return resource !== undefined && (everything || kindOf(resource.type) !== 'resource');
  };
  const direct = (address: string): string[] => [...new Set((resources.get(address)?.instances ?? []).flatMap((i) => i.dependencies ?? []))].filter((d) => d !== address && resources.has(d));

  /** Nearest drawn dependencies, looking through the ones that are left out. */
  const nearest = (address: string) => {
    const result = new Set<string>();
    const seen = new Set([address]);
    const visit = (current: string) => {
      for (const next of direct(current)) {
        if (seen.has(next)) continue;
        seen.add(next);
        if (drawn(next)) result.add(next);
        else visit(next);
      }
    };
    visit(address);
    return result;
  };
  const reaches = (from: string, to: string, seen = new Set<string>()): boolean =>
    direct(from).some((next) => next === to || (!seen.has(next) && (seen.add(next), reaches(next, to, seen))));

  const entities: FoundEntity[] = [];
  const links: FoundLink[] = [];
  for (const [address, resource] of resources) {
    if (!drawn(address)) continue;
    const instances = resource.instances.map((i) => i.attributes ?? {});
    const first = instances[0] ?? {};
    const name = first.tags?.Name ?? first.name ?? first.identifier ?? first.function_name ?? first.bucket;
    // Instances made with count or for_each share one definition and one set of dependencies.
    resource.instances.forEach((instance, index) => {
      const attributes = instances[index]!;
      const own = attributes.tags?.Name ?? attributes.name ?? name;
      entities.push({
        id: `${address}#${index}`, kind: kindOf(resource.type), group, status: 'unknown',
        name: typeof own === 'string' && own ? own : instance.index_key === undefined ? resource.name : `${resource.name}[${instance.index_key}]`,
        keys: cloudKeys(resource.type, attributes),
        addresses: ['private_ip', 'public_ip', 'ipv4_address', 'dns_name', 'address', 'fqdn'].flatMap((k) => (typeof attributes[k] === 'string' && attributes[k] ? [attributes[k]] : [])),
        attributes: facts({ 'Terraform resource': address }),
      });
    });
    const dependencies = nearest(address);
    for (const dependency of dependencies) {
      // State lists indirect dependencies too. Keep only the ones no other dependency explains.
      if ([...dependencies].some((other) => other !== dependency && reaches(other, dependency) && !reaches(dependency, other))) continue;
      const target = resources.get(dependency)!;
      const targets = target.instances;
      const relation = relationBetween(kindOf(resource.type), kindOf(target.type));
      resource.instances.forEach((_, i) => targets.forEach((__, j) => links.push({ from: `${address}#${i}`, to: `${dependency}#${j}`, relation, evidence: 'configured', redundant: targets.length > 1 || undefined, detail: 'Terraform' })));
    }
  }
  return { entities, links };
}

export const terraform: ConnectorDefinition = {
  type: 'terraform',
  name: 'Terraform or OpenTofu',
  category: 'Everything else',
  summary: 'Resources and dependencies from a state file, for any provider. Matches up with the cloud connectors.',
  access: 'Read access to the state. State files hold secrets, but only names, addresses and dependencies are kept.',
  fields: [
    { key: 'location', label: 'State file', type: 'text', required: true, placeholder: '/srv/infra/terraform.tfstate', help: 'A path on this machine or an http(s) address. For other backends, save the output of "terraform state pull".' },
    { key: 'username', label: 'User name', type: 'text', help: 'For http backends that ask for one.' },
    { key: 'password', label: 'Password', type: 'secret' },
    { key: 'everything', label: 'Include supporting resources', type: 'boolean', default: false, help: 'Policies, attachments, rules and other types that are normally left out.' },
  ],
  async collect({ config, signal }) {
    const location = text(config, 'location');
    let content: string;
    if (/^https?:\/\//.test(location)) {
      const user = text(config, 'username');
      const headers: Record<string, string> = user ? { authorization: `Basic ${Buffer.from(`${user}:${text(config, 'password')}`).toString('base64')}` } : {};
      content = (await request(location, { headers, signal })).body.toString('utf8');
    } else content = await readFile(location.replace(/^~(?=\/)/, homedir()), 'utf8');
    return terraformSnapshot(parseJson('The state', content), location.split(/[\\/]/).at(-2) || 'terraform', config.everything === true);
  },
};
