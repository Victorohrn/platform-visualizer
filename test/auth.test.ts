import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { isLoopbackHost, parseAuthConfig } from '../src/server/auth.ts';

describe('isLoopbackHost', () => {
  test('recognizes loopback host values', () => {
    assert.equal(isLoopbackHost('127.0.0.1'), true);
    assert.equal(isLoopbackHost('::1'), true);
    assert.equal(isLoopbackHost('localhost'), true);
    assert.equal(isLoopbackHost('0.0.0.0'), false);
    assert.equal(isLoopbackHost('::'), false);
    assert.equal(isLoopbackHost('192.168.1.10'), false);
  });
});

describe('parseAuthConfig', () => {
  test('defaults to loopback on loopback hosts when no auth env vars are set', () => {
    assert.deepEqual(parseAuthConfig({}, '127.0.0.1'), { mode: 'loopback' });
    assert.deepEqual(parseAuthConfig({}, '::1'), { mode: 'loopback' });
    assert.deepEqual(parseAuthConfig({}, 'localhost'), { mode: 'loopback' });
  });

  test('rejects loopback mode on non-loopback hosts', () => {
    assert.throws(
      () => parseAuthConfig({}, '0.0.0.0'),
      /PLATFORM_PASSWORD.*AUTH_MODE=proxy/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback' }, '0.0.0.0'),
      /PLATFORM_PASSWORD.*AUTH_MODE=proxy/,
    );
  });

  test('infers password or proxy mode when AUTH_MODE is unset', () => {
    assert.deepEqual(
      parseAuthConfig({ PLATFORM_PASSWORD: 'open sesame' }, '0.0.0.0'),
      { mode: 'password', password: 'open sesame' },
    );
    assert.deepEqual(
      parseAuthConfig({ AUTH_PROXY_HEADER: ' X-Forwarded-User ' }, '0.0.0.0'),
      { mode: 'proxy', userHeader: 'x-forwarded-user' },
    );
  });

  test('rejects combining PLATFORM_PASSWORD and AUTH_PROXY_HEADER when AUTH_MODE is unset', () => {
    assert.throws(
      () => parseAuthConfig({ PLATFORM_PASSWORD: 'secret', AUTH_PROXY_HEADER: 'X-Forwarded-User' }, '0.0.0.0'),
      /cannot be set together/,
    );
  });

  test('accepts explicit AUTH_MODE values regardless of case or surrounding whitespace', () => {
    assert.deepEqual(parseAuthConfig({ AUTH_MODE: '  Loopback ' }, '127.0.0.1'), { mode: 'loopback' });
    assert.deepEqual(
      parseAuthConfig({ AUTH_MODE: 'PASSWORD', PLATFORM_PASSWORD: 'secret' }, '0.0.0.0'),
      { mode: 'password', password: 'secret' },
    );
    assert.deepEqual(parseAuthConfig({ AUTH_MODE: ' Proxy ' }, '0.0.0.0'), { mode: 'proxy' });
    assert.deepEqual(
      parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-Auth-Request-User' }, '0.0.0.0'),
      { mode: 'proxy', userHeader: 'x-auth-request-user' },
    );
  });

  test('rejects unknown AUTH_MODE values with allowed modes', () => {
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'basic' }, '127.0.0.1'),
      /loopback, password, or proxy/,
    );
  });

  test('validates required and conflicting variables for explicit modes', () => {
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'password' }, '0.0.0.0'), /PLATFORM_PASSWORD/);
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'password', PLATFORM_PASSWORD: '' }, '0.0.0.0'), /PLATFORM_PASSWORD/);
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'password', PLATFORM_PASSWORD: 'secret', AUTH_PROXY_HEADER: 'X-User' }, '0.0.0.0'),
      /AUTH_PROXY_HEADER/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', PLATFORM_PASSWORD: 'secret' }, '0.0.0.0'),
      /PLATFORM_PASSWORD/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', PLATFORM_PASSWORD: 'secret' }, '127.0.0.1'),
      /AUTH_MODE=loopback/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', AUTH_PROXY_HEADER: 'X-User' }, '127.0.0.1'),
      /AUTH_MODE=loopback/,
    );
  });

  test('validates AUTH_PROXY_HEADER against HTTP header name syntax', () => {
    assert.deepEqual(
      parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'Cf-Access-Authenticated-User-Email' }, '0.0.0.0'),
      { mode: 'proxy', userHeader: 'cf-access-authenticated-user-email' },
    );
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'bad header' }, '0.0.0.0'), /valid HTTP header name/);
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User:foo' }, '0.0.0.0'), /valid HTTP header name/);
    assert.throws(() => parseAuthConfig({ AUTH_PROXY_HEADER: 'X-User\r\nInjected' }, '0.0.0.0'), /valid HTTP header name/);
  });
});
