import { DescribeSubnetsCommand, DescribeVpcsCommand, EC2Client, paginateDescribeInstances, type Tag } from '@aws-sdk/client-ec2';
import { DescribeListenersCommand, DescribeTargetGroupsCommand, DescribeTargetHealthCommand, ElasticLoadBalancingV2Client, paginateDescribeLoadBalancers } from '@aws-sdk/client-elastic-load-balancing-v2';
import { IAMClient, paginateGetAccountAuthorizationDetails } from '@aws-sdk/client-iam';
import { LambdaClient, paginateListFunctions } from '@aws-sdk/client-lambda';
import { paginateDescribeDBInstances, RDSClient } from '@aws-sdk/client-rds';
import { fromNodeProviderChain, fromTemporaryCredentials } from '@aws-sdk/credential-providers';
import { assertLocalHostAccessAllowed } from '../egress.ts';
import { hostsInEnvironment, macKey } from '../net.ts';
import { awsAccess, type AccountDetails } from './aws-access.ts';
import { facts, list, optional, text, type CollectContext, type Config, type ConnectorDefinition, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

const tagName = (tags: Tag[] | undefined, fallback: string) => tags?.find((t) => t.Key === 'Name')?.Value || fallback;
const defined = <T>(values: (T | undefined)[]): T[] => values.filter((v): v is T => v !== undefined);

function credentials(config: Config) {
  const accessKeyId = text(config, 'accessKeyId');
  const secretAccessKey = text(config, 'secretAccessKey');
  const roleArn = text(config, 'roleArn');
  if (!accessKeyId) {
    assertLocalHostAccessAllowed('Ambient AWS host/profile credentials');
  }
  const base = accessKeyId ? { accessKeyId, secretAccessKey } : fromNodeProviderChain({ profile: text(config, 'profile') || undefined });
  return roleArn ? fromTemporaryCredentials({ masterCredentials: base, params: { RoleArn: roleArn, RoleSessionName: 'platform-visualizer', ExternalId: text(config, 'externalId') || undefined } }) : base;
}

async function pages<P, T>(paginator: AsyncIterable<P>, pick: (page: P) => T[] | undefined): Promise<T[]> {
  const items: T[] = [];
  for await (const page of paginator) items.push(...(pick(page) ?? []));
  return items;
}

async function collectRegion(context: CollectContext, region: string, provider: ReturnType<typeof credentials>): Promise<Snapshot> {
  const settings = { region, credentials: provider };
  const abort = { abortSignal: context.signal };
  const ec2 = new EC2Client(settings);
  const entities: FoundEntity[] = [];
  const links: FoundLink[] = [];

  const { Vpcs = [] } = await ec2.send(new DescribeVpcsCommand({}), abort);
  for (const vpc of Vpcs) entities.push({ id: vpc.VpcId!, kind: 'vpc', name: tagName(vpc.Tags, vpc.VpcId!), group: region, status: 'up', keys: [`aws:${vpc.VpcId}`], attributes: facts({ ID: vpc.VpcId, Range: vpc.CidrBlock, Region: region }) });
  const { Subnets = [] } = await ec2.send(new DescribeSubnetsCommand({}), abort);
  for (const subnet of Subnets) {
    entities.push({ id: subnet.SubnetId!, kind: 'subnet', name: tagName(subnet.Tags, subnet.SubnetId!), group: region, status: 'up', cidr: subnet.CidrBlock, keys: [`aws:${subnet.SubnetId}`], attributes: facts({ ID: subnet.SubnetId, Range: subnet.CidrBlock, Zone: subnet.AvailabilityZone }) });
    links.push({ from: subnet.SubnetId!, to: subnet.VpcId!, relation: 'part_of' });
  }

  const instances = await pages(paginateDescribeInstances({ client: ec2 }, {}, abort), (page) => page.Reservations?.flatMap((r) => r.Instances ?? []));
  for (const instance of instances) {
    if (instance.State?.Name === 'terminated') continue;
    const nics = instance.NetworkInterfaces ?? [];
    entities.push({
      id: instance.InstanceId!, kind: 'vm', name: tagName(instance.Tags, instance.InstanceId!), group: region, status: instance.State?.Name === 'running' ? 'up' : 'down',
      keys: [`aws:${instance.InstanceId}`, ...nics.flatMap((n) => macKey(n.MacAddress))],
      addresses: defined([instance.PrivateIpAddress, instance.PublicIpAddress, instance.PrivateDnsName || undefined, instance.PublicDnsName || undefined]),
      attributes: facts({ ID: instance.InstanceId, Type: instance.InstanceType, State: instance.State?.Name, Zone: instance.Placement?.AvailabilityZone }),
    });
    const subnets = new Set(defined([instance.SubnetId, ...nics.map((n) => n.SubnetId)]));
    for (const subnet of subnets) links.push({ from: instance.InstanceId!, to: subnet, relation: 'attached_to' });
  }

  const databases = await optional(context, `RDS in ${region}`, [], () => pages(paginateDescribeDBInstances({ client: new RDSClient(settings) }, {}, abort), (p) => p.DBInstances));
  for (const db of databases) {
    const id = db.DBInstanceArn!;
    entities.push({
      id, kind: 'database', name: db.DBInstanceIdentifier!, group: region, status: db.DBInstanceStatus === 'available' ? 'up' : 'down', keys: [`aws:${id}`],
      addresses: defined([db.Endpoint?.Address]), listens: db.Endpoint?.Port ? [{ port: db.Endpoint.Port }] : [],
      attributes: facts({ Engine: `${db.Engine} ${db.EngineVersion ?? ''}`.trim(), Class: db.DBInstanceClass, 'Multi-AZ': db.MultiAZ, State: db.DBInstanceStatus }),
    });
    for (const subnet of db.DBSubnetGroup?.Subnets ?? []) if (subnet.SubnetIdentifier) links.push({ from: id, to: subnet.SubnetIdentifier, relation: 'attached_to' });
    if (db.ReadReplicaSourceDBInstanceIdentifier) {
      const source = databases.find((d) => [d.DBInstanceIdentifier, d.DBInstanceArn].includes(db.ReadReplicaSourceDBInstanceIdentifier));
      if (source) links.push({ from: id, to: source.DBInstanceArn!, relation: 'depends_on', detail: 'replica of' });
    }
  }

  await optional(context, `load balancers in ${region}`, undefined, async () => {
    const elb = new ElasticLoadBalancingV2Client(settings);
    for (const lb of await pages(paginateDescribeLoadBalancers({ client: elb }, {}, abort), (p) => p.LoadBalancers)) {
      const id = lb.LoadBalancerArn!;
      const { Listeners = [] } = await elb.send(new DescribeListenersCommand({ LoadBalancerArn: id }), abort);
      entities.push({ id, kind: 'load_balancer', name: lb.LoadBalancerName!, group: region, status: lb.State?.Code === 'active' ? 'up' : 'unknown', keys: [`aws:${id}`], addresses: defined([lb.DNSName]), listens: defined(Listeners.map((l) => l.Port)).map((port) => ({ port })), attributes: facts({ Type: lb.Type, Scheme: lb.Scheme }) });
      for (const zone of lb.AvailabilityZones ?? []) if (zone.SubnetId) links.push({ from: id, to: zone.SubnetId, relation: 'attached_to' });
      const { TargetGroups = [] } = await elb.send(new DescribeTargetGroupsCommand({ LoadBalancerArn: id }), abort);
      for (const group of TargetGroups) {
        const { TargetHealthDescriptions = [] } = await elb.send(new DescribeTargetHealthCommand({ TargetGroupArn: group.TargetGroupArn }), abort);
        for (const { Target } of TargetHealthDescriptions) {
          if (!Target?.Id) continue;
          links.push({ from: id, to: group.TargetType === 'ip' ? { address: Target.Id, port: Target.Port } : Target.Id, relation: 'routes_to', redundant: true, detail: group.TargetGroupName });
        }
      }
    }
  });

  await optional(context, `Lambda in ${region}`, undefined, async () => {
    for (const fn of await pages(paginateListFunctions({ client: new LambdaClient(settings) }, {}, abort), (p) => p.Functions)) {
      const id = fn.FunctionArn!;
      entities.push({ id, kind: 'function', name: fn.FunctionName!, group: region, status: 'up', keys: [`aws:${id}`], attributes: facts({ Runtime: fn.Runtime, Memory: fn.MemorySize && `${fn.MemorySize} MB` }) });
      for (const subnet of fn.VpcConfig?.SubnetIds ?? []) links.push({ from: id, to: subnet, relation: 'attached_to' });
      for (const { variable, address, port, redundant } of hostsInEnvironment(Object.entries(fn.Environment?.Variables ?? {}))) {
        if (address.includes('.') || address.includes(':')) links.push({ from: id, to: { address, port }, relation: 'connects_to', evidence: 'configured', redundant, detail: variable });
      }
    }
  });
  return { entities, links };
}

async function accountDetails({ signal }: CollectContext, region: string, provider: ReturnType<typeof credentials>): Promise<AccountDetails> {
  const pages: AccountDetails[] = [];
  for await (const page of paginateGetAccountAuthorizationDetails({ client: new IAMClient({ region, credentials: provider }), pageSize: 1000 }, {}, { abortSignal: signal })) pages.push(page);
  return {
    UserDetailList: pages.flatMap((p) => p.UserDetailList ?? []),
    GroupDetailList: pages.flatMap((p) => p.GroupDetailList ?? []),
    RoleDetailList: pages.flatMap((p) => p.RoleDetailList ?? []),
    Policies: pages.flatMap((p) => p.Policies ?? []),
  };
}

export const aws: ConnectorDefinition = {
  type: 'aws',
  name: 'Amazon Web Services',
  category: 'Clouds',
  summary: 'VPCs, subnets, EC2, RDS, load balancers and Lambda functions, and who has access in IAM.',
  access: 'The AWS managed policy SecurityAudit on a user or role. ViewOnlyAccess is enough for the map, but needs iam:GetAccountAuthorizationDetails as well to show who has access. Identity Center assignments, organisation policies and policies on buckets, keys and other resources are not included.',
  fields: [
    { key: 'regions', label: 'Regions', type: 'text', required: true, placeholder: 'eu-north-1 eu-west-1' },
    { key: 'accessKeyId', label: 'Access key ID', type: 'text', help: 'Leave empty to use the AWS configuration of the machine Platform Visualizer runs on.' },
    { key: 'secretAccessKey', label: 'Secret access key', type: 'secret' },
    { key: 'profile', label: 'Profile', type: 'text', help: 'From ~/.aws/config, when no access key is given.' },
    { key: 'roleArn', label: 'Role to assume', type: 'text', placeholder: 'arn:aws:iam::123456789012:role/visualizer' },
    { key: 'externalId', label: 'External ID', type: 'text', help: 'If the role requires one.' },
  ],
  async collect(context) {
    const provider = credentials(context.config);
    const regions = list(context.config, 'regions');
    const found = await Promise.all(regions.map((region) => collectRegion(context, region, provider)));
    const entities = found.flatMap((f) => f.entities);
    const access = await optional(context, 'who has access', undefined, async () => awsAccess(await accountDetails(context, regions[0]!, provider), entities, context.warn));
    return { entities, links: found.flatMap((f) => f.links), access };
  },
};
