import type { AttachedPolicy, GetAccountAuthorizationDetailsResponse, PolicyDetail } from '@aws-sdk/client-iam';
import { LEVELS, nameSome, type Level } from '../../shared/access.ts';
import { globMatches } from '../glob.ts';
import type { FoundAccess, FoundEntity } from './contract.ts';

export type AccountDetails = Pick<GetAccountAuthorizationDetailsResponse, 'UserDetailList' | 'GroupDetailList' | 'RoleDetailList' | 'Policies'>;

type OneOrMany<T> = T | T[];
interface Statement {
  Effect: 'Allow' | 'Deny';
  Action?: OneOrMany<string>;
  NotAction?: OneOrMany<string>;
  Resource?: OneOrMany<string>;
  NotResource?: OneOrMany<string>;
  Principal?: '*' | Record<string, OneOrMany<string>>;
  NotPrincipal?: unknown;
  Condition?: Record<string, Record<string, OneOrMany<string | boolean>>>;
}
type FoundIdentity = FoundAccess['identities'][number];
type FoundScope = FoundAccess['scopes'][number];
interface Policy { name: string; onlyReads: boolean; statements: Statement[] }
interface Holder { identity: FoundIdentity & { memberOf: string[] }; policies: Policy[]; boundary?: string; trust: Statement[] }
interface Reach { on: string; level: Level; secrets: boolean; statement: Statement }

const SERVICE_NAMES: Record<string, string> = {
  apigateway: 'API Gateway', autoscaling: 'Auto Scaling', cloudformation: 'CloudFormation', cloudfront: 'CloudFront', cloudtrail: 'CloudTrail', cloudwatch: 'CloudWatch', dynamodb: 'DynamoDB', ec2: 'EC2',
  ecr: 'ECR', ecs: 'ECS', eks: 'EKS', elasticache: 'ElastiCache', elasticfilesystem: 'EFS', elasticloadbalancing: 'Load balancing', events: 'EventBridge', iam: 'IAM', kms: 'KMS', lambda: 'Lambda',
  logs: 'CloudWatch Logs', organizations: 'Organizations', rds: 'RDS', route53: 'Route 53', s3: 'S3', secretsmanager: 'Secrets Manager', sns: 'SNS', sqs: 'SQS', ssm: 'Systems Manager', sso: 'Identity Center', states: 'Step Functions', sts: 'STS',
};
const READS = /^(Get|List|Describe|Batch(Get|Describe|Check|Read)|Search|Query|Scan|Select|View|Lookup|Read|Preview|Simulate|Estimate|Head|Count|Filter|Detect|Validate|Download|Generate(Credential|ServiceLast)|(Start|Stop)(Query$|LiveTail))/i;
const AWS_READ_ONLY_POLICY = /^arn:[^:]+:iam::aws:policy\/.*(ReadOnly|ViewOnly|SecurityAudit)/;
const SECRET_ACTIONS = ['secretsmanager:GetSecretValue', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath', 'ssm:GetParameterHistory'];
const SHELL_ACTIONS = ['ssm:StartSession', 'ssm:SendCommand', 'ec2-instance-connect:SendSSHPublicKey'];
const ASSUME_ACTIONS = ['sts:AssumeRole', 'sts:AssumeRoleWithSAML', 'sts:AssumeRoleWithWebIdentity'];
/** With any of these one can get every permission in the account, by the type of resource it is done to. */
const HANDS_OUT_ACCESS: Record<string, string[]> = {
  user: ['iam:AttachUserPolicy', 'iam:PutUserPolicy', 'iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile'],
  group: ['iam:AttachGroupPolicy', 'iam:PutGroupPolicy', 'iam:AddUserToGroup'],
  role: ['iam:AttachRolePolicy', 'iam:PutRolePolicy', 'iam:UpdateAssumeRolePolicy'],
  policy: ['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'],
  'saml-provider': ['iam:UpdateSAMLProvider'],
};
/** Services with actions that are done to the resources of another one. */
const ACTS_ON: Record<string, string[]> = { ec2: ['ssm', 'ec2-instance-connect', 'ebs'], iam: ['sts'], rds: ['rds-data'], elasticloadbalancing: ['wafv2', 'waf-regional'] };
/** Anyone can get an account there, so signing in through one says nothing about who it is. */
const PUBLIC_ISSUERS = ['token.actions.githubusercontent.com', 'gitlab.com', 'app.terraform.io', 'accounts.google.com', 'www.amazon.com', 'graph.facebook.com'];
const EC2_TYPES: Partial<Record<FoundEntity['kind'], string>> = { vm: 'instance', vpc: 'vpc', subnet: 'subnet' };
const EMAIL = /^[^\s@:]+@[^\s@]+\.[^\s@]+$/;
const ACCOUNT = 'account';

const many = <T>(value: OneOrMany<T> | undefined): T[] => (value === undefined ? [] : Array.isArray(value) ? value : [value]);
const unique = <T>(values: T[]): T[] => [...new Set(values)];
const isWild = (segment: string) => /^[^a-z0-9$]*[*?][^a-z0-9$]*$/i.test(segment);
/** A variable such as ${aws:PrincipalTag/team} can turn out to be anything. */
const withoutVariables = (pattern: string) => pattern.replace(/\$\{[^}]*\}/g, '*');
const serviceOf = (action: string) => action.split(':')[0]!.toLowerCase();
const conditionKeys = ({ Condition = {} }: Statement) => Object.values(Condition).flatMap((tests) => Object.keys(tests));
/** What a condition asks these keys to be, leaving out what it asks them not to be. */
const conditionValues = ({ Condition = {} }: Statement, wanted: (key: string) => boolean) =>
  Object.entries(Condition).flatMap(([operator, tests]) => (/Not|Null/.test(operator) ? [] : Object.entries(tests).flatMap(([key, value]) => (wanted(key) ? many(value).map(String) : []))));

/** AWS writes policies with thousands of actions and they are asked about for everyone who has them. */
const listedActions = new WeakMap<Statement, Map<string, string[]>>();

function allows(statement: Statement): (action: string) => boolean {
  const byService = listedActions.get(statement) ?? Map.groupBy(many(statement.Action ?? statement.NotAction), (p) => (isWild(serviceOf(p)) ? '*' : serviceOf(p)));
  listedActions.set(statement, byService);
  return (action) => ['*', serviceOf(action)].some((service) => byService.get(service)?.some((pattern) => globMatches(pattern, action))) === (statement.Action !== undefined);
}

function parsePolicy(document = ''): Statement[] | undefined {
  try {
    const { Statement } = JSON.parse(document.trimStart().startsWith('{') ? document : decodeURIComponent(document)) as { Statement?: OneOrMany<Statement> };
    return many(Statement);
  } catch {
    return undefined;
  }
}

export function awsAccess(details: AccountDetails, entities: FoundEntity[], warn: (message: string) => void): FoundAccess {
  const { UserDetailList: users = [], GroupDetailList: groups = [], RoleDetailList: allRoles = [], Policies = [] } = details;
  const roles = allRoles.filter((r) => !r.Path?.startsWith('/aws-service-role/'));
  const [, partition, , , account] = ([...users, ...groups, ...allRoles].find((i) => i.Arn)?.Arn ?? '').split(':');
  if (!partition || !account) throw new Error('AWS shows no users or roles, not even the one this connection uses');

  const unread = new Map<string, string[]>();
  const known = (name: string, holder: string, statements: Statement[] | undefined): Statement[] => {
    if (!statements) unread.set(name, [...(unread.get(name) ?? []), holder]);
    return statements ?? [];
  };
  const managed = new Map(Policies.map((p) => [p.Arn!, parsePolicy(p.PolicyVersionList?.find((v) => v.IsDefaultVersion)?.Document)]));
  const policiesOf = (holder: string, inline: PolicyDetail[] = [], attached: AttachedPolicy[] = []): Policy[] => [
    ...inline.map((p) => ({ name: p.PolicyName!, onlyReads: false, statements: known(p.PolicyName!, holder, parsePolicy(p.PolicyDocument)) })),
    ...attached.map((p) => ({ name: p.PolicyName!, onlyReads: AWS_READ_ONLY_POLICY.test(p.PolicyArn!), statements: known(p.PolicyName!, holder, managed.get(p.PolicyArn!)) })),
  ];
  const groupArns = new Map(groups.map((g) => [g.GroupName, g.Arn!]));
  const holders = new Map<string, Holder>([
    ...groups.map((g): Holder => ({ identity: { id: g.Arn!, kind: 'group', name: g.GroupName!, memberOf: [] }, policies: policiesOf(g.GroupName!, g.GroupPolicyList, g.AttachedManagedPolicies), trust: [] })),
    ...users.map((u): Holder => ({
      identity: { id: u.Arn!, kind: 'user', name: u.UserName!, email: EMAIL.test(u.UserName!) ? u.UserName : undefined, memberOf: (u.GroupList ?? []).flatMap((name) => groupArns.get(name) ?? []) },
      policies: policiesOf(u.UserName!, u.UserPolicyList, u.AttachedManagedPolicies), boundary: u.PermissionsBoundary?.PermissionsBoundaryArn, trust: [],
    })),
    ...roles.map((r): Holder => ({
      identity: { id: r.Arn!, kind: 'role', name: r.RoleName!, memberOf: [] },
      policies: policiesOf(r.RoleName!, r.RolePolicyList, r.AttachedManagedPolicies), boundary: r.PermissionsBoundary?.PermissionsBoundaryArn,
      trust: known(`the trust policy of ${r.RoleName}`, r.RoleName!, parsePolicy(r.AssumeRolePolicyDocument)).filter((s) => s.Effect === 'Allow' && ASSUME_ACTIONS.some(allows(s))),
    })),
  ].map((holder) => [holder.identity.id, holder]));
  for (const [policy, names] of unread) warn(`Could not read what ${policy} allows, so ${nameSome(unique(names))} may have more access than shown`);

  const places = placesIn(partition, account, entities);
  const grants: FoundAccess['grants'] = [];
  const admins = new Set<string>();
  for (const { identity, policies, boundary, trust } of holders.values()) {
    const denies = [...policies, ...identity.memberOf.flatMap((id) => holders.get(id)!.policies)].flatMap((p) => p.statements.filter((s) => s.Effect === 'Deny').map((statement) => ({ policy: p.name, statement })));
    for (const policy of policies) {
      const reaches = policy.statements.filter((s) => s.Effect === 'Allow').flatMap((s) => reachOf(s, policy, identity, places));
      const kept = withoutCovered(reaches, places.around);
      for (const group of Map.groupBy(kept, (r) => `${r.level} ${r.secrets}`).values()) {
        const { level, secrets } = group[0]!;
        const statements = unique(group.map((r) => r.statement));
        const deniedBy = unique(denies.filter((d) => statements.some((s) => mayBlock(d.statement, s))).map((d) => d.policy));
        const unsure = [
          ...conditionLimit(statements),
          ...unique(statements.flatMap((s) => [...many(s.NotAction).filter((a) => !/^(iam|organizations|account):/.test(a)), ...many(s.NotResource)])).map((left) => `Not ${left}`),
          ...(deniedBy.length > 0 ? [`${deniedBy.join(' and ')} may deny part of it`] : []),
          ...(boundary ? [`Capped by the permissions boundary ${boundary.replace(/^.*?\//, '')}`] : []),
        ];
        const limits = [...unsure, ...trustLimit(trust)].join('. ');
        const on = unique(group.map((r) => r.on));
        grants.push({ identity: identity.id, on, role: policy.name, level, ...(secrets && { secrets }), ...(limits && { limits }) });
        if (level === 'admin' && on.includes(ACCOUNT) && unsure.length === 0) admins.add(identity.id);
      }
    }
  }

  const outsiders = trustRoles(holders, account, admins);
  return { identities: [...[...holders.values()].map((h) => h.identity), ...outsiders], scopes: places.scopes(new Set(grants.flatMap((g) => g.on))), grants };
}

type Places = ReturnType<typeof placesIn>;

function placesIn(partition: string, account: string, entities: FoundEntity[]) {
  const arns = new Map(entities.map((e) => [EC2_TYPES[e.kind] ? `arn:${partition}:ec2:${e.group}:${account}:${EC2_TYPES[e.kind]}/${e.id}` : e.id, e.id]));
  const named = new Map<string, { id: string; name: string; wide: boolean; service: string | undefined }>();
  const nameOf = (service: string) => SERVICE_NAMES[service] ?? service;
  const service = (name: string) => `service:${name}`;
  const around = new Map([...arns].map(([arn, id]) => [id, [service(arn.split(':')[2]!), ACCOUNT]]));

  return {
    service,
    around: (id: string): string[] => around.get(id) ?? (id === ACCOUNT ? [] : [ACCOUNT]),
    /** The place an ARN or a pattern of ARNs stands for, and whether it is not about particular resources. */
    resource(pattern: string): { id: string; wide: boolean } {
      const id = wholeResource(pattern);
      const known = arns.get(id);
      if (known) return { id: known, wide: false };
      const [, , owner = '', region = '', where = '', ...rest] = id.split(':');
      const name = rest.join(':');
      const elsewhere = /^\d{12}$/.test(where) && where !== account;
      const inRegion = region !== '' && !isWild(region);
      const segments = name.split(/[/:]/).filter(Boolean);
      if (!elsewhere && !inRegion && segments.every(isWild)) return { id: service(owner), wide: true };
      const wide = segments.length === 0 || isWild(segments[0]!) || (owner === 'iam' && segments.length === 1) || (owner !== 's3' && segments.length > 1 && isWild(segments[1]!) && isWild(segments.at(-1)!));
      named.set(id, { id, wide, service: elsewhere ? undefined : owner, name: `${nameOf(owner)} ${owner === 's3' ? name : name.replace(/[/:]/, ' ')}${inRegion ? ` in ${region}` : ''}${elsewhere ? ` in AWS account ${where}` : ''}` });
      around.set(id, elsewhere ? [] : [service(owner), ACCOUNT]);
      return { id, wide };
    },
    /** The account, its services and the named resources that access is given on, each holding what is inside it. */
    scopes(used: Set<string>): FoundScope[] {
      const patterns = [...named.values()].filter((p) => used.has(p.id));
      const members = Map.groupBy([...arns.keys(), ...patterns.filter((p) => p.service).map((p) => p.id)], (arn) => arn.split(':')[2]!);
      const services = unique([...members.keys(), ...[...used].flatMap((id) => (id.startsWith('service:') ? [id.slice('service:'.length)] : []))]);
      const idOf = (arn: string) => arns.get(arn) ?? arn;
      return [
        { id: ACCOUNT, kind: 'Account', name: `AWS account ${account}`, wide: true, contains: services.map(service) },
        ...services.map((name) => ({ id: service(name), kind: 'AWS service', name: `${nameOf(name)} in ${account}`, wide: true, contains: (members.get(name) ?? []).map(idOf) })),
        ...patterns.map(({ id, name, wide, service: owner }) => {
          const pattern = withoutVariables(id);
          const pieces = pattern.toLowerCase().split(/[*?]/);
          // Comparing thousands of names with thousands of patterns is slow without a quick look first.
          const holds = (arn: string) => arn !== id && pieces.every((piece) => arn.toLowerCase().includes(piece)) && (globMatches(pattern, arn) || (owner === 's3' && globMatches(`${pattern}/*`, arn)));
          return { id, kind: 'AWS resource', name, wide, contains: owner ? members.get(owner)!.filter(holds).map(idOf) : [] };
        }),
      ];
    },
  };
}

/** Objects belong to their bucket, versions to their function, indexes to their table and streams to their log group. */
function wholeResource(arn: string): string {
  return arn.replace(/^(arn:[^:]*:(?:s3:::[^/]+(?=\/\*$)|lambda:[^:]*:[^:]*:function:[^:]+(?=:)|dynamodb:[^:]*:[^:]*:table\/[^/]+(?=\/)|logs:[^:]*:[^:]*:log-group:[^:]+(?=:))).*$/, '$1');
}

function reachOf(statement: Statement, { onlyReads }: Policy, identity: FoundIdentity, places: Places): Reach[] {
  const allowed = allows(statement);
  const patterns = many(statement.Action);
  const rate = (service: string, relevant: string[], strongest: string[]): Pick<Reach, 'level' | 'secrets' | 'statement'> => {
    const reaches = (action: string) => (service === '*' || serviceOf(action) === service) && allowed(action);
    const names = relevant.map((p) => p.slice(p.indexOf(':') + 1));
    const level = onlyReads ? 'read' : strongest.some(reaches) ? 'admin' : statement.NotAction || names.some(isWild) ? 'full' : names.every((n) => READS.test(n)) ? 'read' : 'write';
    return { level, secrets: SECRET_ACTIONS.some(reaches), statement };
  };
  const handsOut = (done: (kind: string) => boolean) => Object.entries(HANDS_OUT_ACCESS).flatMap(([kind, actions]) => (done(kind) ? actions : []));
  const all = handsOut(() => true);

  const onEverything = (): Reach[] => {
    const services = Map.groupBy(patterns, serviceOf);
    if (statement.NotAction || [...services.keys()].some(isWild)) return [{ on: ACCOUNT, ...rate('*', patterns, all) }];
    const found = [...services].map(([service, relevant]): Reach => {
      const rated = rate(service, relevant, all);
      return { on: rated.level === 'admin' ? ACCOUNT : places.service(service), ...rated };
    });
    if (!onlyReads && SHELL_ACTIONS.some(allowed)) found.push({ on: places.service('ec2'), level: 'write', secrets: false, statement });
    return found;
  };

  const resources = statement.NotResource ? ['*'] : many(statement.Resource);
  const owners = resources.map((r) => r.split(':')[2] ?? '*');
  return resources.flatMap((resource, index): Reach[] => {
    const owner = owners[index]!;
    if (resource.split(':').length < 6 || /[*?]/.test(owner)) return onEverything();
    // An action whose service has resources of its own in the statement is not meant for this one.
    const meant = patterns.filter((p) => isWild(serviceOf(p)) || serviceOf(p) === owner || ACTS_ON[owner]?.includes(serviceOf(p)) || !owners.includes(serviceOf(p)));
    const type = resource.split(':').slice(5).join(':').split('/')[0]!;
    const rated = rate(owner, meant.length > 0 ? meant : patterns, owner === 'iam' ? handsOut((kind) => globMatches(type, kind)) : []);
    const { id, wide } = places.resource(resource);
    if (rated.level !== 'admin') return [{ on: id, ...rated }];

    const onlyItself = resource.includes('${aws:username}') || resource === identity.id;
    const canRaiseItself = (onlyItself || globMatches(resource, identity.id)) && [`iam:Attach${type}Policy`, `iam:Put${type}Policy`].some(allowed);
    if (wide || canRaiseItself) return [{ on: ACCOUNT, ...rated }];
    return [{ on: id, ...rated, level: onlyItself ? 'write' : 'admin' }];
  });
}

/** Leaves out what the same policy already allows, at least as strongly, on the same place or a wider one. */
function withoutCovered(reaches: Reach[], around: (id: string) => string[]): Reach[] {
  const kept: Reach[] = [];
  const free = (r: Reach) => !r.statement.Condition && !r.statement.NotResource;
  for (const reach of reaches.toSorted((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || Number(b.secrets) - Number(a.secrets) || Number(free(b)) - Number(free(a)))) {
    const places = [reach.on, ...around(reach.on)];
    if (!kept.some((k) => places.includes(k.on) && (k.secrets || !reach.secrets) && (free(k) || k.statement === reach.statement))) kept.push(reach);
  }
  return kept;
}

function conditionLimit(statements: Statement[]): string[] {
  const keys = unique(statements.flatMap(conditionKeys));
  if (keys.length === 0) return [];
  return [`${statements.every((s) => s.Condition) ? 'Depends' : 'Part of it depends'} on ${keys.join(', ')}`];
}

function trustLimit(trust: Statement[]): string[] {
  const keys = trust.map((s) => conditionKeys(s).filter((k) => !/^SAML:|:(aud|sub|amr)$/i.test(k)));
  return keys.length > 0 && keys.every((k) => k.length > 0) ? [`Taking on this role depends on ${unique(keys.flat()).join(', ')}`] : [];
}

function mayBlock(deny: Statement, allow: Statement): boolean {
  if (allow.NotAction) return true;
  if (deny.NotAction) return many(allow.Action).some((a) => !many(deny.NotAction).some((pattern) => globMatches(pattern, a)));
  const start = (pattern: string) => pattern.toLowerCase().split(/[*?]/)[0]!;
  return many(allow.Action).some((a) => many(deny.Action).some((d) => globMatches(a, d) || globMatches(d, a) || (/[*?]/.test(a) && /[*?]/.test(d) && (start(a).startsWith(start(d)) || start(d).startsWith(start(a))))));
}

/** Makes whoever a role trusts a member of it, and returns those that are not from this account. */
function trustRoles(holders: Map<string, Holder>, account: string, admins: Set<string>): FoundIdentity[] {
  const outsiders = new Map<string, Holder['identity']>();
  const all = [...holders.values()];
  const assuming = all.filter(({ identity }) => ![identity.id, ...identity.memberOf].some((id) => admins.has(id))).map(({ identity, policies }) => ({
    identity,
    statements: policies.flatMap((p) => p.statements).filter((s) => s.Effect === 'Allow' && allows(s)('sts:AssumeRole')),
  }));

  for (const { identity: role, trust } of all) {
    const join = (identity: Holder['identity']) => {
      if (identity.id !== role.id && !identity.memberOf.includes(role.id)) identity.memberOf.push(role.id);
    };
    const outsider = (kind: FoundIdentity['kind'], name: string) => {
      const id = `${kind}:${name}`;
      if (!outsiders.has(id)) outsiders.set(id, { id, kind, name, memberOf: [] });
      join(outsiders.get(id)!);
    };
    const trustAws = (principal: string, statement: Statement) => {
      if (principal === '*') {
        const from = conditionValues(statement, (key) => /^aws:Principal(OrgID|OrgPaths|Account|Arn)$/i.test(key));
        return from.length > 0 ? outsider('outside', `Anyone from ${from.join(', ')}`) : outsider('anyone', 'Anyone with an AWS account');
      }
      const [owner = '', ...rest] = principal.includes(':') ? principal.split(':').slice(4) : [principal];
      const name = rest.join(':').replace(/^assumed-role\/([^/]+).*$/, 'role/$1');
      // IAM leaves the bare id of a deleted user or role behind, which no longer lets anyone in.
      if (!/^\d{12}$/.test(owner)) return;
      const whole = name === '' || name === 'root';
      if (owner !== account) return outsider('outside', whole ? `AWS account ${owner}` : `${name} in AWS account ${owner}`);
      if (whole) return assuming.filter((h) => h.statements.some((s) => reachesRole(s, role.id))).forEach((h) => join(h.identity));
      const known = holders.get(principal) ?? all.find(({ identity }) => identity.kind === 'role' && principal.includes(':assumed-role/') && `role/${identity.name}` === name);
      if (known) join(known.identity);
      else if (!name.startsWith('role/aws-service-role/')) outsider('outside', name);
    };

    for (const statement of trust) {
      const principals = statement.NotPrincipal || statement.Principal === '*' ? { AWS: '*' } : (statement.Principal ?? {});
      for (const [type, values] of Object.entries(principals)) {
        if (type === 'AWS') many(values).forEach((principal) => trustAws(principal, statement));
        if (type === 'Federated') many(values).flatMap((provider) => federated(provider, statement)).forEach(({ kind, name }) => outsider(kind, name));
      }
    }
  }
  return [...outsiders.values()];
}

function reachesRole({ Resource, NotResource }: Statement, role: string): boolean {
  const matches = (pattern: string) => globMatches(withoutVariables(pattern), role);
  return NotResource ? !many(NotResource).some(matches) : many(Resource).some(matches);
}

function federated(provider: string, statement: Statement): Pick<FoundIdentity, 'kind' | 'name'>[] {
  const [, type, issuer = provider] = provider.match(/:(saml|oidc)-provider\/(.+)$/) ?? [];
  if (type === 'saml') return [{ kind: 'group', name: issuer.startsWith('AWSSSO_') ? 'IAM Identity Center users' : `Everyone signed in through ${issuer}` }];
  const claim = (matches: (name: string) => boolean) => conditionValues(statement, (key) => key.startsWith(`${issuer}:`) && matches(key.slice(issuer.length + 1)));
  const subjects = claim((name) => name === 'sub');
  const wanted = subjects.length > 0 ? subjects : claim((name) => !['aud', 'oaud', 'amr'].includes(name));
  if (wanted.length > 0 && !wanted.some((subject) => /^(repo:)?\*/.test(subject))) return unique(wanted).map((subject) => ({ kind: 'service', name: `${subject.replace(/^system:serviceaccount:/, '')} (${issuer})` }));
  const open = PUBLIC_ISSUERS.includes(issuer) || claim((name) => name === 'amr').includes('unauthenticated');
  return [{ kind: open ? 'anyone' : 'outside', name: `Anyone signed in through ${issuer}` }];
}
