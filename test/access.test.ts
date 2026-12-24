import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';
import { parse } from 'yaml';
import type { Snapshot } from '../src/server/connectors/contract.ts';
import { snapshotSchema } from '../src/server/connectors/contract.ts';
import { inventorySnapshot } from '../src/server/connectors/inventory.ts';
import { resolveSources } from '../src/server/resolve.ts';
import { auditAccess, type Audit } from '../src/shared/access.ts';

type FoundAccess = NonNullable<Snapshot['access']>;

const resolve = (...snapshots: Snapshot[]) => resolveSources(snapshots.map((snapshot, i) => ({ connectorId: `c${i}`, snapshot })));
const audited = (access: Partial<FoundAccess>, entities: Snapshot['entities'] = []): Audit =>
  auditAccess(resolve({ entities, links: [], access: { identities: [], scopes: [], grants: [], ...access } }).access);
const findings = (audit: Audit, id: string) =>
  audit.byIdentity.get(id)!.flatMap((h) => h.findings.map((f) => `${f.severity}: ${f.title}`));

const account = { id: 'account', kind: 'Account', name: 'Production', wide: true, contains: ['shop'] };
const shop = { id: 'shop', kind: 'Project', name: 'Shop', contains: ['db'] };
const db = { id: 'db', kind: 'database', name: 'orders' } as const;
const anna = { id: 'anna', kind: 'user', name: 'Anna' } as const;
const team = { id: 'team', kind: 'group', name: 'Team' } as const;

describe('what counts as excessive', () => {
  const one = (grant: Partial<FoundAccess['grants'][number]>, identity: Partial<FoundAccess['identities'][number]> = {}) =>
    findings(audited({ identities: [{ ...anna, ...identity }], scopes: [account, shop], grants: [{ identity: 'anna', on: ['shop'], role: 'R', level: 'read', ...grant }] }, [db]), 'c0:anna');

  test('the wider and stronger a grant is, the worse', () => {
    assert.deepEqual(one({ on: ['account'], level: 'admin' }), ['high: Full control of all of Production']);
    assert.deepEqual(one({ on: ['account'], level: 'full' }), ['medium: Can change everything in Production']);
    assert.deepEqual(one({ on: ['account'], level: 'write' }), ['low: Can make changes across Production']);
    assert.deepEqual(one({ on: ['account'], level: 'read' }), []);
    assert.deepEqual(one({ on: ['shop'], level: 'admin' }), ['low: Decides who has access here']);
    assert.deepEqual(one({ on: ['shop'], level: 'full' }), []);
  });

  test('reading every secret of an account is excessive, reading those of one project is not', () => {
    assert.deepEqual(one({ on: ['account'], secrets: true }), ['medium: Can read every secret in Production']);
    assert.deepEqual(one({ on: ['shop'], secrets: true }), []);
  });

  test('changes by outsiders and anything open to anyone stand out, even on one project', () => {
    assert.deepEqual(one({ level: 'write' }, { guest: true }), ['medium: Someone from outside can make changes']);
    assert.deepEqual(one({ level: 'read' }, { guest: true }), []);
    assert.deepEqual(one({ level: 'read' }, { kind: 'anyone' }), ['medium: Anyone can read this']);
    assert.deepEqual(one({ level: 'write' }, { kind: 'anyone' }), ['high: Anyone can change this']);
  });
});

describe('grants that change nothing', () => {
  const both = (first: object, second: object) =>
    findings(audited({
      identities: [{ ...anna, memberOf: ['team'] }, team], scopes: [account, shop],
      grants: [{ identity: 'anna', on: ['db'], role: 'Editor', level: 'write', ...first }, { identity: 'anna', on: ['shop'], role: 'Editor', level: 'write', ...second }],
    }, [db]), 'c0:anna');

  test('the same role on something wider makes the narrow one redundant', () => {
    assert.deepEqual(both({}, {}), ['low: Already has Editor from a wider grant']);
    assert.deepEqual(both({}, { identity: 'team' }), ['low: Already has Editor through Team']);
  });

  test('of two identical grants only one is redundant', () => {
    assert.equal(both({ on: ['shop'] }, {}).length, 1);
    assert.deepEqual(both({ on: ['shop'] }, { identity: 'team' }), ['low: Already has Editor through Team']);
  });

  test('another role, or one that only applies sometimes, does not replace it', () => {
    assert.deepEqual(both({}, { role: 'Blob editor' }), []);
    assert.deepEqual(both({}, { limits: 'Only during office hours' }), []);
  });
});

test('access through nested groups is found, and groups inside each other do not loop', () => {
  const audit = audited({
    identities: [{ ...anna, memberOf: ['team'] }, { ...team, memberOf: ['all'] }, { id: 'all', kind: 'group', name: 'All', memberOf: ['team'] }],
    scopes: [account, shop], grants: [{ identity: 'all', on: ['account'], role: 'Owner', level: 'admin' }],
  }, [db]);
  const [holding] = audit.byIdentity.get('c0:anna')!;
  assert.deepEqual(holding!.via.map((i) => i.name), ['Team', 'All']);
  const { direct, members } = audit.byGrant.get(holding!.grant.id)!;
  assert.deepEqual([direct, ...members].map((h) => h.holder.name), ['All', 'Anna', 'Team']);
  assert.deepEqual(audit.selfAndSurroundings('c0:db'), ['c0:db', 'c0:shop', 'c0:account']);
});

test('one person in two systems is one identity, matched by e-mail address', () => {
  const report = (email: string, role: string): Snapshot => ({ entities: [], links: [], access: { identities: [{ ...anna, email }], scopes: [account].map((s) => ({ ...s, contains: [] })), grants: [{ identity: 'anna', on: ['account'], role, level: 'read' }] } });
  const { access } = resolve(report('Anna@example.com', 'Reader'), report('anna@example.com', 'Viewer'));
  assert.deepEqual(access.identities.map((i) => i.sources), [['c0', 'c1']]);
  assert.deepEqual(access.grants.map((g) => [g.identity, g.role]), [['email:anna@example.com', 'Reader'], ['email:anna@example.com', 'Viewer']]);
  assert.equal(access.scopes.length, 2, 'accounts with the same name stay apart');
});

test('two accounts of one system that share an e-mail address stay apart', () => {
  const { access } = resolve({ entities: [], links: [], access: { identities: [{ ...anna, email: 'anna@example.com' }, { id: 'adm-anna', kind: 'user', name: 'adm-anna', email: 'Anna@example.com' }], scopes: [account].map((s) => ({ ...s, contains: [] })), grants: [{ identity: 'adm-anna', on: ['account'], role: 'Owner', level: 'admin' }] } });
  assert.deepEqual(access.identities.map((i) => i.name), ['Anna', 'adm-anna']);
  assert.equal(auditAccess(access).byIdentity.get(access.identities[0]!.id)!.length, 0);
});

test('access given on a machine is found on the entity it was merged into', () => {
  const { topology, access } = resolve(
    { entities: [{ id: 'host', kind: 'server', name: 'web', keys: ['mac:1'] }], links: [] },
    { entities: [{ id: 'vm', kind: 'vm', name: 'web-vm', keys: ['mac:1'] }], links: [], access: { identities: [anna], scopes: [], grants: [{ identity: 'anna', on: ['vm'], role: 'Operator', level: 'write' }] } },
  );
  assert.equal(topology.entities.length, 1);
  assert.deepEqual(access.grants[0]!.on, [topology.entities[0]!.id]);
  assert.deepEqual(access.sources, ['c1'], 'the other connector did not look at access');
});

test('a grant that points at nothing is refused instead of being left out', () => {
  const access = { identities: [anna], scopes: [], grants: [{ identity: 'anna', on: ['gone'], role: 'Owner', level: 'admin' as const }] };
  assert.match(snapshotSchema.safeParse({ entities: [], links: [], access }).error!.issues[0]!.message, /"Owner" is given on "gone"/);
  assert.throws(() => inventorySnapshot({ entities: [], access }), /Access: "Owner" is given on "gone"/);
});

test('the example company has something to find', () => {
  const { access } = resolve(inventorySnapshot(parse(readFileSync(new URL('../examples/company.yaml', import.meta.url), 'utf8'))));
  const audit = auditAccess(access);
  assert.deepEqual(findings(audit, 'email:robin@consultancy.example'), ['medium: Someone from outside can make changes']);
  assert.deepEqual(findings(audit, 'email:omar.haddad@example.com'), ['low: Already has Contributor through Shop developers']);
  assert.deepEqual(findings(audit, 'c0:monitoring'), []);
});
