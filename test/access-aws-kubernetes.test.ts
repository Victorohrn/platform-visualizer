import assert from 'node:assert/strict';
import { before, describe, mock, test } from 'node:test';
import { EC2Client } from '@aws-sdk/client-ec2';
import { ElasticLoadBalancingV2Client } from '@aws-sdk/client-elastic-load-balancing-v2';
import { IAMClient } from '@aws-sdk/client-iam';
import { LambdaClient } from '@aws-sdk/client-lambda';
import { RDSClient } from '@aws-sdk/client-rds';
import { awsAccess, type AccountDetails } from '../src/server/connectors/aws-access.ts';
import { aws } from '../src/server/connectors/aws.ts';
import { snapshotSchema, type FoundEntity, type Snapshot } from '../src/server/connectors/contract.ts';
import { kubernetes } from '../src/server/connectors/kubernetes.ts';
import { resolveSources } from '../src/server/resolve.ts';
import { auditAccess, type Holding } from '../src/shared/access.ts';
import { collect, serveHttps } from './helpers.ts';

/** What an admin sees when searching for somebody or something. */
function audit(snapshot: Snapshot) {
  const { topology, access } = resolveSources([{ connectorId: 'c', snapshot: snapshotSchema.parse(snapshot) }]);
  const { byIdentity, around, grantsOn } = auditAccess(access);
  const places = new Map([...topology.entities, ...access.scopes].map((p) => [p.name, p.id]));
  const names = new Map([...places].map(([name, id]) => [id, name]));
  const one = (name: string) => {
    const found = access.identities.filter((i) => i.name === name);
    assert.equal(found.length, 1, `"${name}" among ${access.identities.map((i) => i.name).join(', ')}`);
    return found[0]!;
  };
  const held = (name: string): Holding[] => byIdentity.get(one(name).id)!;
  return {
    access, one, held,
    has: (name: string) => held(name).map(({ grant, via }) => `${[...via.map((v) => v.name), grant.role].join(' > ')}: ${grant.level}${grant.secrets ? ' and secrets' : ''} on ${grant.on.map((id) => names.get(id)).join(', ')}`),
    findings: (name: string) => [...new Set(held(name).flatMap((h) => h.findings.map((f) => `${f.severity}: ${f.title}`)))],
    limits: (name: string) => held(name).map((h) => h.grant.limits),
    /** Who the grants are given to that reach this place, by name. */
    reaching: (place: string) => {
      assert.ok(places.has(place), `"${place}" among ${[...places.keys()].join(', ')}`);
      const grants = around(places.get(place)!).flatMap((id) => grantsOn.get(id) ?? []);
      return [...new Set(grants.map((g) => access.identities.find((i) => i.id === g.identity)!.name))].sort();
    },
  };
}

const ACCOUNT = 'AWS account 111122223333';
const arn = (path: string, account = '111122223333') => `arn:aws:iam::${account}:${path}`;
const allow = (Action: string | string[], Resource: string | string[] = '*', more = {}) => ({ Effect: 'Allow', Action, Resource, ...more });
const document = (...Statement: object[]) => encodeURIComponent(JSON.stringify({ Version: '2012-10-17', Statement }));
const inline = (...statements: object[]) => [{ PolicyName: 'custom', PolicyDocument: document(...statements) }];
const attached = (...names: string[]) => names.map((name) => ({ PolicyName: name, PolicyArn: `arn:aws:iam::aws:policy/${name}` }));
const user = (UserName: string, more = {}) => ({ UserName, Arn: arn(`user/${UserName}`), Path: '/', ...more });
const group = (GroupName: string, more = {}) => ({ GroupName, Arn: arn(`group/${GroupName}`), Path: '/', ...more });
const role = (RoleName: string, trust: object | object[], more = {}) =>
  ({ RoleName, Arn: arn(`role/${RoleName}`), Path: '/', AssumeRolePolicyDocument: document(...[trust].flat().map((t) => ({ Effect: 'Allow', Action: 'sts:AssumeRole', ...t }))), ...more });
const lambdaService = { Principal: { Service: 'lambda.amazonaws.com' } };

/** Taken from the current versions in the AWS managed policy reference. */
const Policies = Object.entries({
  AdministratorAccess: [allow('*')],
  PowerUserAccess: [{ Effect: 'Allow', NotAction: ['iam:*', 'organizations:*', 'account:*'], Resource: '*' }, allow(['account:ListRegions', 'iam:CreateServiceLinkedRole', 'iam:ListRoles', 'organizations:DescribeOrganization'])],
  ReadOnlyAccess: [allow(['ec2:Describe*', 'iam:Generate*', 'iam:Get*', 'iam:List*', 'logs:StartQuery', 'logs:TestMetricFilter', 's3:Get*', 's3:List*', 'secretsmanager:Describe*', 'secretsmanager:List*', 'sqs:Receive*', 'ssm:Describe*', 'ssm:Get*', 'ssm:List*'])],
  SecurityAudit: [allow(['ec2:Describe*', 'iam:GenerateCredentialReport', 'iam:Get*', 'iam:List*', 's3:GetBucketPolicy', 'secretsmanager:DescribeSecret', 'ssm:Describe*', 'ssm:ListDocuments'])],
}).map(([name, statements]) => ({
  PolicyName: name, Arn: `arn:aws:iam::aws:policy/${name}`, DefaultVersionId: 'v2',
  PolicyVersionList: [{ VersionId: 'v1', IsDefaultVersion: false, Document: document(allow('*')) }, { VersionId: 'v2', IsDefaultVersion: true, Document: document(...statements) }],
}));

describe('AWS', () => {
  const lambdaArn = (name: string) => `arn:aws:lambda:eu-north-1:111122223333:function:${name}`;
  const entities: FoundEntity[] = [
    { id: 'i-0abc', kind: 'vm', name: 'web-1', group: 'eu-north-1' }, { id: 'vpc-1', kind: 'vpc', name: 'main', group: 'eu-north-1' },
    { id: lambdaArn('shop-api'), kind: 'function', name: 'shop-api', group: 'eu-north-1' }, { id: lambdaArn('billing'), kind: 'function', name: 'billing', group: 'eu-north-1' },
  ];
  const auditAccount = (details: AccountDetails) => {
    const warnings: string[] = [];
    return { ...audit({ entities, links: [], access: awsAccess({ Policies, ...details }, entities, (w) => warnings.push(w)) }), warnings };
  };
  const allowed = (...statements: object[]) => auditAccount({ UserDetailList: [user('bo', { UserPolicyList: inline(...statements) })] });

  describe('collecting', () => {
    const settings = { regions: 'eu-north-1', accessKeyId: 'a', secretAccessKey: 'b' };
    let iam: (input: { Marker?: string }) => object;
    before(() => {
      const answers: Record<string, object> = {
        DescribeVpcsCommand: { Vpcs: [{ VpcId: 'vpc-1' }] },
        DescribeInstancesCommand: { Reservations: [{ Instances: [{ InstanceId: 'i-0abc', State: { Name: 'running' }, Tags: [{ Key: 'Name', Value: 'web-1' }] }] }] },
      };
      for (const { prototype } of [EC2Client, RDSClient, ElasticLoadBalancingV2Client, LambdaClient, IAMClient]) {
        mock.method(prototype, 'send', async (command: { constructor: { name: string }; input: object }) => (command.constructor.name === 'GetAccountAuthorizationDetailsCommand' ? iam(command.input) : (answers[command.constructor.name] ?? {})));
      }
    });

    test('an administrator through a group is found on the person and on every machine, over several pages', async () => {
      iam = ({ Marker }) => (Marker
        ? { IsTruncated: false, GroupDetailList: [group('admins', { AttachedManagedPolicies: attached('AdministratorAccess') })], Policies }
        : { IsTruncated: true, Marker: 'next', UserDetailList: [user('anna@example.com', { GroupList: ['admins'] })] });
      const { snapshot, warnings } = await collect(aws, settings, () => undefined);
      const seen = audit(snapshot);
      assert.deepEqual(warnings, []);
      assert.deepEqual(seen.has('anna@example.com'), [`admins > AdministratorAccess: admin and secrets on ${ACCOUNT}`]);
      assert.deepEqual(seen.findings('anna@example.com'), [`high: Full control of all of ${ACCOUNT}`]);
      assert.deepEqual(seen.reaching('web-1'), ['admins']);
      assert.equal(seen.one('anna@example.com').email, 'anna@example.com', 'the same person as in other clouds');
    });

    test('an account without a single user or role was not really read', () => {
      assert.throws(() => awsAccess({}, [], () => {}), /no users or roles/);
    });

    test('when IAM refuses, the map stays and says that access is not covered', async () => {
      iam = () => { throw new Error('User is not authorized to perform: iam:GetAccountAuthorizationDetails'); };
      const { snapshot, warnings, topology, access } = await collect(aws, settings, () => undefined);
      assert.deepEqual(topology.entities.map((e) => e.name).sort(), ['vpc-1', 'web-1']);
      assert.equal(snapshot.access, undefined);
      assert.deepEqual(access.sources, []);
      assert.deepEqual(warnings, ['Could not read who has access: User is not authorized to perform: iam:GetAccountAuthorizationDetails']);
    });
  });

  test('all of one service is not all of another', () => {
    const seen = auditAccount({ UserDetailList: [user('storage', { UserPolicyList: inline(allow('s3:*')) }), user('machines', { UserPolicyList: inline(allow('ec2:*')) })] });
    assert.deepEqual(seen.reaching('web-1'), ['machines']);
    assert.deepEqual(seen.reaching('shop-api'), []);
    assert.deepEqual(seen.findings('storage'), ['medium: Can change everything in S3 in 111122223333']);
  });

  test('a pattern reaches the buckets, functions and machines it matches, and no others', () => {
    const seen = auditAccount({
      UserDetailList: [
        user('logger', { UserPolicyList: inline(allow('s3:PutObject', ['arn:aws:s3:::logs-*', 'arn:aws:s3:::logs-*/*'])) }),
        user('reader', { UserPolicyList: inline(allow('s3:GetObject', ['arn:aws:s3:::logs-shop/*', 'arn:aws:s3:::invoices/2026/*'])) }),
        user('shop', { UserPolicyList: inline(allow('lambda:*', [lambdaArn('shop-*'), `${lambdaArn('billing')}:live`])) }),
        user('operator', { UserPolicyList: inline(allow('ec2:RebootInstances', 'arn:aws:ec2:*:*:instance/i-0abc')) }),
      ],
    });
    assert.deepEqual(seen.has('logger'), ['custom: write on S3 logs-*'], 'a bucket and its objects are one place');
    assert.deepEqual(seen.reaching('S3 logs-shop'), ['logger', 'reader']);
    assert.deepEqual(seen.reaching('S3 invoices/2026/*'), ['reader']);
    assert.deepEqual(seen.reaching('shop-api'), ['shop']);
    assert.deepEqual(seen.reaching('billing'), ['shop'], 'a version of a function is that function');
    assert.deepEqual(seen.reaching('web-1'), ['operator']);
    assert.deepEqual(seen.reaching('main'), []);
    assert.deepEqual(['logger', 'reader', 'shop', 'operator'].flatMap(seen.findings), []);
  });

  test('a pattern for everything of a kind is as wide as the service', () => {
    assert.deepEqual(allowed(allow('secretsmanager:GetSecretValue', 'arn:aws:secretsmanager:*:*:secret:*')).findings('bo'), ['medium: Can read every secret in Secrets Manager secret *']);
    assert.deepEqual(allowed(allow('secretsmanager:GetSecretValue', 'arn:aws:secretsmanager:*:*:secret:shop/*')).findings('bo'), []);
    assert.deepEqual(allowed(allow('s3:*', ['arn:aws:s3:::*', 'arn:aws:s3:::*/*'])).findings('bo'), ['medium: Can change everything in S3 in 111122223333']);
    assert.deepEqual(allowed(allow('logs:DeleteLogStream', 'arn:aws:logs:*:*:log-group:*:log-stream:*')).findings('bo'), ['low: Can make changes across CloudWatch Logs log-group *']);
  });

  test('looking around is fine, and reading everything counts only for the secrets in it', () => {
    const seen = auditAccount({ UserDetailList: [user('auditor', { AttachedManagedPolicies: attached('SecurityAudit') }), user('viewer', { AttachedManagedPolicies: attached('ReadOnlyAccess') })] });
    assert.deepEqual(seen.findings('auditor'), []);
    assert.equal(seen.held('auditor').length, 1, 'one row, however many services');
    assert.ok(seen.held('viewer').every((h) => h.grant.level === 'read'));
    assert.deepEqual(seen.findings('viewer'), ['medium: Can read every secret in Systems Manager in 111122223333']);
  });

  test('an action list with exceptions allows all the rest', () => {
    const seen = auditAccount({ UserDetailList: [user('power', { AttachedManagedPolicies: attached('PowerUserAccess') })] });
    assert.deepEqual(seen.has('power'), [`PowerUserAccess: full and secrets on ${ACCOUNT}`]);
    const except = (rest: object) => allowed({ Effect: 'Allow', ...rest });
    assert.deepEqual(except({ NotAction: 'iam:DeleteUser', Resource: '*' }).findings('bo'), [`high: Full control of all of ${ACCOUNT}`]);
    const outside = except({ Action: '*', NotResource: 'arn:aws:s3:::payroll' });
    assert.deepEqual(outside.findings('bo'), [`high: Full control of all of ${ACCOUNT}`], 'it can give itself the rest');
    assert.deepEqual(outside.limits('bo'), ['Not arn:aws:s3:::payroll']);
  });

  test('whoever can hand out access can get all of it', () => {
    const everything = [`high: Full control of all of ${ACCOUNT}`];
    for (const action of ['iam:*', 'iam:Attach*', 'iam:PutRolePolicy', 'iam:CreatePolicyVersion', 'iam:UpdateAssumeRolePolicy', 'iam:CreateAccessKey', 'IAM:addUserToGroup']) assert.deepEqual(allowed(allow(action)).findings('bo'), everything, action);
    assert.deepEqual(allowed(allow('iam:CreateAccessKey', arn('user/*'))).findings('bo'), everything);
    assert.deepEqual(allowed(allow('iam:PutUserPolicy', arn('user*'))).findings('bo'), everything);
    assert.deepEqual(allowed(allow('iam:PutRolePolicy', arn('role/shop-*'))).findings('bo'), ['low: Decides who has access here']);
    assert.deepEqual(allowed(allow('iam:CreateServiceLinkedRole')).findings('bo'), ['low: Can make changes across IAM in 111122223333']);
  });

  test('looking after your own account is not handing out access, unless it is your own permissions', () => {
    const own = 'arn:aws:iam::*:user/${aws:username}';
    const everyone = (...statements: object[]) => auditAccount({ GroupDetailList: [group('staff', { GroupPolicyList: inline(...statements) })], UserDetailList: [user('bo', { GroupList: ['staff'] })] });
    assert.deepEqual(everyone(allow(['iam:ChangePassword', 'iam:CreateAccessKey', 'iam:UpdateLoginProfile'], own), allow('iam:CreateVirtualMFADevice', 'arn:aws:iam::*:mfa/${aws:username}')).findings('bo'), []);
    assert.deepEqual(everyone(allow('iam:*', own)).findings('bo'), [`high: Full control of all of ${ACCOUNT}`]);
    assert.deepEqual(allowed(allow('iam:AttachUserPolicy', arn('user/bo'))).findings('bo'), [`high: Full control of all of ${ACCOUNT}`]);
  });

  test('a shell on a machine counts as access to it', () => {
    assert.deepEqual(allowed(allow('ssm:StartSession')).reaching('web-1'), ['bo']);
    assert.deepEqual(allowed(allow(['ssm:StartSession', 'ec2:DescribeInstances'], ['arn:aws:ec2:eu-north-1:111122223333:instance/*', 'arn:aws:ssm:*:*:document/SSM-SessionManagerRunShell'])).has('bo'),
      ['custom: write on EC2 instance * in eu-north-1, Systems Manager document SSM-SessionManagerRunShell']);
  });

  test('what may hold access back is named instead of being weighed', () => {
    const { limits } = auditAccount({
      GroupDetailList: [group('staff', { GroupPolicyList: [{ PolicyName: 'no-deletes', PolicyDocument: document({ Effect: 'Deny', Action: 's3:Delete*', Resource: '*' }) }] })],
      UserDetailList: [
        user('bo', { UserPolicyList: inline(allow('s3:*', '*', { Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'true' } } }), allow('sqs:*')), GroupList: ['staff'] }),
        user('cy', { UserPolicyList: inline(allow('ec2:*')), GroupList: ['staff'], PermissionsBoundary: { PermissionsBoundaryArn: arn('policy/developers') } }),
        user('di', { UserPolicyList: inline(allow('ec2:*')), GroupList: ['staff'] }),
      ],
    });
    assert.deepEqual(limits('bo'), ['Part of it depends on aws:MultiFactorAuthPresent. no-deletes may deny part of it']);
    assert.deepEqual(limits('cy'), ['Capped by the permissions boundary developers']);
    assert.deepEqual(limits('di'), [undefined]);
  });

  test('a policy that cannot be read is named, with whoever has it, and the rest still counts', () => {
    const { warnings, findings } = auditAccount({ UserDetailList: [user('bo', { AttachedManagedPolicies: attached('Unlisted', 'AdministratorAccess') }), user('cy', { UserPolicyList: [{ PolicyName: 'broken', PolicyDocument: '%7Boops' }] })] });
    assert.deepEqual(warnings.toSorted(), ['Could not read what Unlisted allows, so bo may have more access than shown', 'Could not read what broken allows, so cy may have more access than shown']);
    assert.deepEqual(findings('bo'), [`high: Full control of all of ${ACCOUNT}`]);
  });

  describe('roles', () => {
    const admin = { AttachedManagedPolicies: attached('AdministratorAccess') };
    const trusting = (...trust: object[]) => auditAccount({ RoleDetailList: [role('ops', trust, admin)] });
    const others = (seen: ReturnType<typeof trusting>) => seen.access.identities.filter((i) => i.name !== 'ops').map((i) => `${i.kind}: ${i.name}`);

    test('another account that can take on a role is visible with everything the role can do', () => {
      const seen = trusting({ Principal: { AWS: [arn('root', '999900001111'), arn('role/deploy', '888800001111')] }, Condition: { StringEquals: { 'sts:ExternalId': 'x' } } });
      assert.deepEqual(others(seen), ['outside: AWS account 999900001111', 'outside: role/deploy in AWS account 888800001111']);
      assert.deepEqual(seen.findings('AWS account 999900001111'), ['high: Someone from outside decides who has access', `high: Full control of all of ${ACCOUNT}`]);
      assert.deepEqual(seen.limits('AWS account 999900001111'), ['Taking on this role depends on sts:ExternalId']);
      assert.deepEqual(others(trusting({ Principal: { AWS: '999900001111' } })), ['outside: AWS account 999900001111']);
    });

    test('a role for everybody is open to anyone, unless it is kept to an organisation', () => {
      assert.deepEqual(others(trusting({ Principal: '*' })), ['anyone: Anyone with an AWS account']);
      assert.deepEqual(others(trusting({ Principal: { AWS: '*' }, Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-acme' } } })), ['outside: Anyone from o-acme']);
    });

    test('sign-in from elsewhere says who can come in', () => {
      const github = 'token.actions.githubusercontent.com';
      const web = (issuer: string, Condition: object) => others(trusting({ Action: 'sts:AssumeRoleWithWebIdentity', Principal: { Federated: arn(`oidc-provider/${issuer}`) }, Condition }));
      assert.deepEqual(web(github, { StringLike: { [`${github}:sub`]: 'repo:acme/shop:*' }, StringEquals: { [`${github}:aud`]: 'sts.amazonaws.com' } }), [`service: repo:acme/shop:* (${github})`]);
      assert.deepEqual(web(github, { StringEquals: { [`${github}:aud`]: 'sts.amazonaws.com' } }), [`anyone: Anyone signed in through ${github}`]);
      assert.deepEqual(web(github, { StringLike: { [`${github}:sub`]: ['repo:acme/shop:*', 'repo:*'] } }), [`anyone: Anyone signed in through ${github}`]);
      assert.deepEqual(others(trusting({ Action: 'sts:AssumeRoleWithSAML', Principal: { Federated: arn('saml-provider/Okta') } })), ['group: Everyone signed in through Okta']);
    });

    test('services that use a role, and the roles AWS keeps for itself, are left out', () => {
      const seen = auditAccount({ RoleDetailList: [role('fn', lambdaService, admin), role('AWSServiceRoleForSupport', { Principal: { Service: 'support.amazonaws.com' } }, { Path: '/aws-service-role/support.amazonaws.com/', ...admin })] });
      assert.deepEqual(seen.access.identities.map((i) => i.name), ['fn']);
    });

    test('of the own account, those named or allowed to can take on a role', () => {
      const assume = (Resource: string) => ({ UserPolicyList: inline(allow('sts:AssumeRole', Resource)) });
      const seen = auditAccount({
        RoleDetailList: [role('ops', { Principal: { AWS: arn('root') } }, admin), role('audit', { Principal: { AWS: [arn('user/named'), 'AIDAEXAMPLEOFADELETED1'] } }, { AttachedManagedPolicies: attached('SecurityAudit') })],
        UserDetailList: [user('allowed', assume(arn('role/o*'))), user('other', assume(arn('role/audit'))), user('named'), user('boss', { ...assume('*'), ...admin }), user('power', { AttachedManagedPolicies: attached('PowerUserAccess') })],
      });
      const through = (name: string) => [...new Set(seen.held(name).flatMap((h) => h.via.map((v) => v.name)))];
      assert.deepEqual(Object.fromEntries(['allowed', 'other', 'named', 'boss', 'power'].map((n) => [n, through(n)])), { allowed: ['ops'], other: [], named: ['audit'], boss: [], power: ['ops'] });
      assert.ok(seen.findings('allowed').includes(`high: Full control of all of ${ACCOUNT}`));
      assert.equal(seen.access.identities.length, 7, 'a deleted user lets nobody in');
    });
  });
});

describe('Kubernetes', () => {
  before(serveHttps);
  const RBAC = 'rbac.authorization.k8s.io';
  const kubeconfig = '{ current-context: prod, contexts: [{ name: prod, context: { cluster: c, user: u } }], clusters: [{ name: c, cluster: { server: "https://k8s:6443" } }] }';
  const rule = (resources: string[], verbs: string[], more = {}) => ({ apiGroups: [''], resources, verbs, ...more });
  const clusterRole = (name: string, ...rules: object[]) => ({ metadata: { name }, rules });
  const binding = (name: string, roleName: string, subjects: object[], namespace?: string, more = {}) => ({ metadata: { name, namespace, ...more }, roleRef: { kind: 'ClusterRole', name: roleName }, subjects });
  const account = (name: string, namespace: string) => ({ kind: 'ServiceAccount', name, namespace });
  const person = (name: string) => ({ kind: 'User', name });
  const team = (name: string) => ({ kind: 'Group', name });
  const builtIn = { labels: { 'kubernetes.io/bootstrapping': 'rbac-defaults' } };
  const pod = (name: string, namespace: string) => ({ metadata: { name, namespace, uid: name }, spec: { nodeName: 'node-1', containers: [{ name, image: name }] }, status: { phase: 'Running', containerStatuses: [{ ready: true }] } });

  const roles = [
    clusterRole('cluster-admin', { apiGroups: ['*'], resources: ['*'], verbs: ['*'] }, { nonResourceURLs: ['*'], verbs: ['*'] }),
    clusterRole('view', rule(['pods', 'services', 'configmaps'], ['get', 'list', 'watch'])),
    clusterRole('edit', rule(['secrets'], ['get', 'list', 'watch']), rule(['serviceaccounts'], ['impersonate']), rule(['pods', 'pods/exec', 'services'], ['create', 'delete', 'patch', 'update'])),
  ];
  const answers = (rbac: { clusterroles?: object[]; roles?: object[]; clusterrolebindings?: object[]; rolebindings?: object[] }): Record<string, object[]> => ({
    '/api/v1/pods': [pod('api', 'shop'), pod('ledger', 'finance'), pod('coredns', 'kube-system')],
    '/api/v1/nodes': [{ metadata: { name: 'node-1', uid: 'n1' }, status: { conditions: [{ type: 'Ready', status: 'True' }], nodeInfo: {} } }],
    '/api/v1/services': [], '/apis/networking.k8s.io/v1/ingresses': [], '/apis/apps/v1/replicasets': [], '/apis/batch/v1/jobs': [],
    ...Object.fromEntries(Object.entries({ clusterroles: roles, roles: [], clusterrolebindings: [], rolebindings: [], ...rbac }).map(([name, items]) => [`/apis/${RBAC}/v1/${name}`, items])),
  });
  const read = async (served: Record<string, object[]>) => {
    const { snapshot, warnings } = await collect(kubernetes, { kubeconfig, exclude: 'kube-system' }, ({ url }) => {
      const items = served[url.split('?')[0]!];
      return url.startsWith('/api/v1/namespaces/') ? { metadata: { name: 'kube-system', uid: 'k' } } : items && { items, metadata: {} };
    });
    return { snapshot, warnings };
  };
  const auditCluster = async (rbac: Parameters<typeof answers>[0]) => audit((await read(answers(rbac))).snapshot);

  test('a service account that runs the whole cluster is found, from everything in it', async () => {
    const seen = await auditCluster({ clusterrolebindings: [binding('ci', 'cluster-admin', [account('deployer', 'shop')])] });
    assert.deepEqual(seen.has('shop/deployer'), ['cluster-admin: admin and secrets on prod']);
    assert.deepEqual(seen.findings('shop/deployer'), ['high: Full control of all of prod']);
    for (const place of ['api', 'ledger', 'node-1', 'prod']) assert.deepEqual(seen.reaching(place), ['shop/deployer'], place);
  });

  test('when roles are refused, the map stays and says that access is not covered', async () => {
    const { [`/apis/${RBAC}/v1/clusterroles`]: _, ...refused } = answers({ clusterrolebindings: [binding('ci', 'cluster-admin', [person('anna')])] });
    const { snapshot, warnings } = await read(refused);
    assert.deepEqual(snapshot.entities.map((e) => e.name).sort(), ['api', 'ledger', 'node-1', 'prod']);
    assert.equal(snapshot.access, undefined);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /^Could not read who has access: .*clusterroles answered 404/);
  });

  test('a role in a namespace stays there, also when the map leaves that namespace out', async () => {
    const seen = await auditCluster({ rolebindings: [binding('devs', 'edit', [team('devs')], 'shop'), binding('devs', 'edit', [team('devs')], 'staging'), binding('dns', 'edit', [person('bo')], 'kube-system')] });
    assert.deepEqual(seen.reaching('api'), ['devs']);
    assert.deepEqual(seen.reaching('ledger'), []);
    assert.deepEqual(seen.reaching('node-1'), []);
    assert.deepEqual(seen.has('devs'), ['edit: full and secrets on shop, staging']);
    assert.deepEqual(seen.has('bo'), ['edit: full and secrets on kube-system']);
    assert.deepEqual(seen.findings('devs'), []);
  });

  test('a role is as strong as the most it leads to', async () => {
    const all = ['get', 'list', 'watch'];
    const level = async (namespace: string | undefined, ...rules: object[]) => {
      const bound = [binding('b', 'tested', [person('bo')], namespace)];
      return (await auditCluster({ clusterroles: [clusterRole('tested', ...rules)], ...(namespace ? { rolebindings: bound } : { clusterrolebindings: bound }) })).held('bo')[0]!.grant.level;
    };
    const rbac = (resources: string[], verbs: string[]) => ({ apiGroups: [RBAC], resources, verbs });
    assert.equal(await level(undefined, rule(['pods', 'pods/log'], all)), 'read');
    assert.equal(await level(undefined, { apiGroups: ['authorization.k8s.io'], resources: ['subjectaccessreviews'], verbs: ['create'] }), 'read');
    assert.equal(await level(undefined, rule(['configmaps'], ['patch'])), 'write');
    assert.equal(await level(undefined, { apiGroups: ['example.com'], resources: ['*'], verbs: ['*'] }), 'write');
    assert.equal(await level('shop', rule(['pods'], ['create'])), 'full');
    assert.equal(await level('shop', { apiGroups: ['apps'], resources: ['deployments'], verbs: ['patch'] }), 'full');
    assert.equal(await level('shop', rule(['pods/exec'], ['get'])), 'full');
    assert.equal(await level(undefined, rule(['nodes/proxy'], ['get'])), 'full');
    assert.equal(await level('shop', rule(['nodes/proxy'], ['get'])), 'read', 'nodes are not in a namespace');
    assert.equal(await level('shop', rbac(['rolebindings'], ['create'])), 'admin');
    assert.equal(await level('shop', rbac(['clusterroles'], ['bind'])), 'admin');
    assert.equal(await level(undefined, rbac(['clusterroles'], ['escalate'])), 'admin');
    assert.equal(await level(undefined, rule(['groups'], ['impersonate'])), 'admin');
    assert.equal(await level(undefined, rule(['configmaps'], ['get']), rbac(['*'], ['*'])), 'admin', 'the strongest rule counts');
  });

  test('a rule about certain names says so', async () => {
    const named = { metadata: { name: 'named', namespace: 'shop' }, rules: [rule(['secrets'], ['get'], { resourceNames: ['db'] }), rule(['configmaps'], ['get'])] };
    const own = (name: string) => ({ ...binding(name, name, [person('bo')], 'shop'), roleRef: { kind: 'Role', name } });
    const seen = await auditCluster({ roles: [named], rolebindings: [own('named')] });
    assert.deepEqual(seen.has('bo'), ['named: read and secrets on shop']);
    assert.deepEqual(seen.limits('bo'), ['Of the secrets only db']);
    const restart = { metadata: { name: 'restart', namespace: 'shop' }, rules: [{ apiGroups: ['apps'], resources: ['deployments'], verbs: ['patch'], resourceNames: ['api'] }] };
    assert.deepEqual((await auditCluster({ roles: [restart], rolebindings: [own('restart')] })).limits('bo'), ['Only on api']);
  });

  test('of what Kubernetes sets up itself, only what gives somebody power is shown', async () => {
    const component = clusterRole('system:kube-scheduler', rule(['pods/binding'], ['create']));
    const seen = await auditCluster({
      clusterroles: [...roles, component],
      clusterrolebindings: [
        binding('cluster-admin', 'cluster-admin', [team('system:masters')], undefined, builtIn),
        binding('system:discovery', 'view', [team('system:authenticated')], undefined, builtIn),
        binding('system:kube-scheduler', 'system:kube-scheduler', [person('system:kube-scheduler'), person('mallory')], undefined, builtIn),
        binding('system:controller:job-controller', 'edit', [account('job-controller', 'kube-system')], undefined, builtIn),
      ],
    });
    assert.deepEqual(seen.access.identities.map((i) => i.name), ['system:masters', 'mallory']);
  });

  test('people, groups and service accounts are recognised for who they are', async () => {
    const seen = await auditCluster({
      clusterrolebindings: [binding('open', 'view', [team('system:unauthenticated'), team('system:authenticated')]), binding('people', 'view', [person('anna@example.com'), person('system:serviceaccount:shop:api')])],
      rolebindings: [binding('all-of-shop', 'edit', [team('system:serviceaccounts:shop')], 'shop'), binding('worker', 'view', [account('worker', 'finance')], 'finance')],
    });
    assert.deepEqual(Object.fromEntries(seen.access.identities.map((i) => [i.name, i.kind])), {
      'Anyone who reaches the API (system:unauthenticated)': 'anyone', 'Anyone who can sign in (system:authenticated)': 'anyone',
      'anna@example.com': 'user', 'shop/api': 'service', 'finance/worker': 'service', 'system:serviceaccounts:shop': 'group',
    });
    assert.deepEqual(seen.findings('Anyone who reaches the API (system:unauthenticated)'), ['medium: Anyone can read this']);
    assert.equal(seen.one('anna@example.com').email, 'anna@example.com');
    assert.deepEqual(seen.has('shop/api'), ['view: read on prod', 'system:serviceaccounts:shop > edit: full and secrets on shop']);
    assert.deepEqual(seen.has('finance/worker'), ['view: read on finance']);
  });
});
