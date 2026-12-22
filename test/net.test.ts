import assert from 'node:assert/strict';
import { test } from 'node:test';
import { classify, hostsInEnvironment, inRange, ipv4Cidr, macKey, splitHostPort, uuidKey } from '../src/server/net.ts';

test('addresses are classified by where they can be reached from', () => {
  const expected = { '127.0.0.53': 'loopback', localhost: 'loopback', '10.1.2.3': 'private', '172.31.0.1': 'private', '172.32.0.1': 'public', '100.100.1.1': 'tailnet', '224.0.0.251': 'meaningless', 'fe80::1': 'meaningless', 'fd00::1': 'private', '2606:4700::1': 'public', 'db.internal': 'hostname' };
  for (const [address, kind] of Object.entries(expected)) assert.equal(classify(address), kind, address);
});

test('ss output with zones, wildcards and mapped addresses is split', () => {
  assert.deepEqual(splitHostPort('127.0.0.53%lo:53'), { address: '127.0.0.53', port: 53 });
  assert.deepEqual(splitHostPort('[::ffff:10.0.0.4]:5432'), { address: '10.0.0.4', port: 5432 });
  assert.deepEqual(splitHostPort('*:443'), { address: '*', port: 443 });
});

test('network ranges, MACs and byte-swapped UUIDs are normalized', () => {
  assert.equal(ipv4Cidr('172.20.5.8', 20), '172.20.0.0/20');
  assert.equal(ipv4Cidr('192.168.1.200', 24), '192.168.1.0/24');
  assert.equal(ipv4Cidr('100.64.0.1', 32), undefined);
  assert.deepEqual(macKey('00-0D-3A-01-02-03'), ['mac:00:0d:3a:01:02:03']);
  assert.deepEqual(macKey('00:00:00:00:00:00'), []);
  for (const shared of ['00:00:5e:00:01:01', '00:00:0c:07:ac:0a', '12:34:56:78:9a:bc']) assert.deepEqual(macKey(shared), [], `${shared} is used by many machines`);
  assert.ok(inRange('10.0.3.7', '10.0.0.0/22'));
  assert.ok(!inRange('10.0.4.7', '10.0.0.0/22'));
  assert.ok(!inRange('fd00::1', '10.0.0.0/8'));
  assert.deepEqual(uuidKey('564D1234-ABCD-EF01-2345-6789abcdef01'), uuidKey('34124d56-cdab-01ef-2345-6789ABCDEF01'));
});

test('hosts are found in connection strings and host settings, and secrets are not returned', () => {
  const found = hostsInEnvironment(Object.entries({
    DATABASE_URL: 'postgresql+asyncpg://app:s3cr3t@db:6543/app', REDIS_URL: 'redis://:p%40ss@cache.internal/0', SMTP_HOST: 'mail.example.com', SMTP_PORT: '587',
    KAFKA_BROKERS: 'k1.internal:9092,k2.internal:9092', API_KEY: 'server.example.com', BIND_ADDRESS: '0.0.0.0', LOCAL_URL: 'http://localhost:3000', MAX_SERVERS: '4', PATH: '/usr/bin',
  }));
  assert.deepEqual(found, [
    { variable: 'DATABASE_URL', address: 'db', port: 6543 }, { variable: 'REDIS_URL', address: 'cache.internal', port: 6379 }, { variable: 'SMTP_HOST', address: 'mail.example.com', port: 587 },
    { variable: 'KAFKA_BROKERS', address: 'k1.internal', port: 9092 }, { variable: 'KAFKA_BROKERS', address: 'k2.internal', port: 9092 },
  ]);
  assert.doesNotMatch(JSON.stringify(found), /s3cr3t|p%40ss/);
});
