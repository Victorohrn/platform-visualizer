import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { z } from 'zod';
import { createApp } from '../src/server/app.ts';
import { AiError, generateAiJson } from '../src/server/ai.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import {
  advisorReportSchema, FRAMEWORKS, PILLARS, PILLAR_IDS, type AdvisorConfigInput, type AiResponse,
} from '../src/shared/advisor.ts';

const result: AiResponse = {
  executiveSummary: 'Reduce standing privileges.',
  recommendations: [{
    id: 'guest', title: 'Review guest access', severity: 'high', pillar: 'iam', framework: 'zero_trust',
    summary: 'Limit guest roles.', rationale: 'Guest admins can delegate access.', steps: ['Review assignments.'],
    effort: 'low', affectedEntities: [], affectedIdentities: [],
  }],
};
const content = JSON.stringify(result);
const chat = (text = content) => Response.json({ choices: [{ message: { content: text } }] });
const openai = { provider: 'openai', model: 'gpt-4.1' } as const;

let store: Store;
let platform: Platform;
let app: ReturnType<typeof createApp>;
let respond: () => Response;
let requests: Request[];

const envNames = ['OPENAI_API_KEY', 'OPENAI_COMPATIBLE_API_KEY', 'PV_TEST_AI'];
const originalEnv = new Map(envNames.map((name) => [name, process.env[name]]));
let directory: string;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'pv-advisor-'));
  store = new Store(directory);
  for (const name of envNames) delete process.env[name];

  respond = () => chat();
  requests = [];
  platform = new Platform(store, new Map(), {
    advisorFetch: async (input, init) => {
      requests.push(new Request(input, init));
      return respond();
    },
  });
  app = createApp(platform, {});
});

afterEach(() => {
  store.close();
  rmSync(directory, { recursive: true, force: true });
  for (const [name, value] of originalEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

function call(path: string, method = 'GET', body?: unknown) {
  return app.request(`http://localhost/api/advisor/${path}`, {
    method, headers: { host: 'localhost', 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
}

async function runProvider(config: AdvisorConfigInput, url: string, headers: Record<string, string>) {
  platform.saveAdvisorConfig(config);
  const report = advisorReportSchema.parse(await platform.analyzeWithAdvisor({
    frameworks: ['zero_trust'], pillars: ['iam'], focus: 'Guest roles',
  }));
  assert.equal(report.provider, config.provider);
  assert.equal(report.model, config.model);
  assert.equal(report.executiveSummary, result.executiveSummary);
  assert.deepEqual(report.recommendations, result.recommendations);
  assert.deepEqual(report.frameworks, ['zero_trust']);
  assert.deepEqual(report.pillars, ['iam']);
  assert.equal(report.focus, 'Guest roles');
  assert.equal(requests.length, 1);
  const request = requests[0]!;
  assert.equal(request.method, 'POST');
  assert.equal(request.url, url);
  assert.deepEqual(Object.fromEntries(request.headers), { 'content-type': 'application/json', ...headers });
  return request.json();
}

function checkPrompts(system: string, user: string) {
  assert.match(system, /Principal Cloud & Security Architect/);
  assert.ok(system.includes(FRAMEWORKS.zero_trust.guidance));
  assert.ok(system.includes(PILLARS.iam.description));
  assert.ok(!system.includes(FRAMEWORKS.iso_27001.guidance));
  assert.ok(!system.includes(PILLARS.scalability.description));
  assert.equal(JSON.parse(user).focus, 'Guest roles');
  assert.deepEqual(JSON.parse(user).context.sampleEntities, []);
}

function checkChat(body: { messages: { role: string; content: string }[]; response_format: object }) {
  assert.deepEqual(body.response_format, { type: 'json_object' });
  assert.deepEqual(body.messages.map((m) => m.role), ['system', 'user']);
  checkPrompts(body.messages[0]!.content, body.messages[1]!.content);
}

test('OpenAI sends the selected model and bearer key to chat completions', async () => {
  const body = await runProvider({ ...openai, apiKey: 'secret' }, 'https://api.openai.com/v1/chat/completions', {
    authorization: 'Bearer secret',
  });
  assert.equal(body.model, openai.model);
  checkChat(body);
});

test('OpenAI-compatible endpoints can omit authentication and return fenced text', async () => {
  respond = () => chat('Result:\n```json\n' + content + '\n```');
  const body = await runProvider(
    { provider: 'openai_compatible', model: 'local', baseUrl: 'http://localhost:9000/v1/' },
    'http://localhost:9000/v1/chat/completions', {},
  );
  assert.equal(body.model, 'local');
  checkChat(body);
});

test('Azure OpenAI encodes deployment and version and authenticates with api-key', async () => {
  const config = {
    provider: 'azure_openai', model: 'gpt-4.1', baseUrl: 'https://example.openai.azure.com/',
    deployment: 'prod/a b', apiKey: 'azure-key',
  } as const;
  const url = 'https://example.openai.azure.com/openai/deployments/prod%2Fa%20b/chat/completions?api-version=';
  const body = await runProvider(config, url + '2024-10-21', { 'api-key': 'azure-key' });
  checkChat(body);
  platform.saveAdvisorConfig({ ...config, apiVersion: 'custom+preview' });
  await platform.analyzeWithAdvisor({});
  assert.equal(requests[1]!.url, url + 'custom%2Bpreview');
});

test('Anthropic separates the system instruction and combines text blocks', async () => {
  respond = () => Response.json({ stop_reason: 'end_turn', content: [{ type: 'thinking', thinking: '', signature: 's' }, { type: 'text', text: content.slice(0, 10) }, { type: 'text', text: content.slice(10) }] });
  const body = await runProvider({ provider: 'anthropic', model: 'claude', apiKey: 'claude-key' }, 'https://api.anthropic.com/v1/messages', {
    'x-api-key': 'claude-key', 'anthropic-version': '2023-06-01',
  });
  assert.equal(body.model, 'claude');
  assert.equal(body.max_tokens, 16_000);
  assert.deepEqual(body.messages, [{ role: 'user', content: body.messages[0].content }]);
  checkPrompts(body.system, body.messages[0].content);
});

test('Anthropic says that the model declined instead of blaming the JSON', async () => {
  respond = () => Response.json({ stop_reason: 'refusal', content: [] });
  platform.saveAdvisorConfig({ provider: 'anthropic', model: 'claude', apiKey: 'claude-key' });
  await assert.rejects(platform.analyzeWithAdvisor({}), /declined this request/);
});

test('a real request to a provider gets the whole time limit, not the 30 seconds of connectors', async (t) => {
  const server = createServer((_request, response) => response.end(JSON.stringify({ choices: [{ message: { content: '{}' } }] })));
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  t.after(() => server.close());
  const timeout = t.mock.method(AbortSignal, 'timeout');
  const { port } = server.address() as AddressInfo;
  const config = { provider: 'openai_compatible', model: 'local', baseUrl: `http://127.0.0.1:${port}/v1`, deployment: '', apiVersion: '', apiKey: '' } as const;
  await generateAiJson(config, { system: 'JSON', user: '' }, z.object({}));
  assert.deepEqual(timeout.mock.calls.map((call) => call.arguments[0]), [180_000, 180_000]);
});

test('Gemini requests JSON, encodes model in URL, and passes API key via x-goog-api-key header', async () => {
  respond = () => Response.json({ candidates: [{ content: { parts: [{ text: content }] } }] });
  const body = await runProvider(
    { provider: 'gemini', model: 'pro/test', apiKey: 'key+&' },
    'https://generativelanguage.googleapis.com/v1beta/models/pro%2Ftest:generateContent',
    { 'x-goog-api-key': 'key+&' },
  );
  assert.deepEqual(body.generationConfig, { responseMimeType: 'application/json' });
  assert.equal(body.contents[0].role, 'user');
  checkPrompts(body.systemInstruction.parts[0].text, body.contents[0].parts[0].text);
});

test('config API hides secrets, preserves an omitted key and clears an explicit empty key', async () => {
  const initial = await call('config', 'PUT', { ...openai, apiKey: 'secret-value' });
  assert.equal(initial.status, 200);
  assert.doesNotMatch(await initial.text(), /secret-value/);
  const edited = await call('config', 'PUT', { ...openai, model: 'updated' });
  const config = await (await call('config')).json();
  assert.deepEqual(config, await edited.json());
  assert.deepEqual(config, {
    provider: 'openai', model: 'updated', baseUrl: '', deployment: '', apiVersion: '', apiKeySet: true, configured: true,
  });
  assert.equal((await call('analyze', 'POST', {})).status, 200);
  assert.equal(requests[0]!.headers.get('authorization'), 'Bearer secret-value');
  const cleared = await call('config', 'PUT', { ...openai, apiKey: '' });
  assert.equal((await cleared.json()).apiKeySet, false);
  assert.equal((await call('analyze', 'POST', {})).status, 400);
  assert.equal(requests.length, 1);
  await call('config', 'PUT', { ...openai, apiKey: 'openai-only-secret' });
  const switched = await call('config', 'PUT', { provider: 'anthropic', model: 'claude-sonnet-4-5' });
  assert.equal((await switched.json()).apiKeySet, false);
  assert.equal(store.getAdvisorConfig()?.apiKey, '');
});

test('keys resolve at analysis time and explicit env references take precedence over the default', async () => {
  process.env.OPENAI_API_KEY = 'default-secret';
  const saved = await call('config', 'PUT', openai);
  assert.equal((await saved.json()).configured, true);
  assert.equal((await call('analyze', 'POST', {})).status, 200);
  assert.equal(requests[0]!.headers.get('authorization'), 'Bearer default-secret');
  assert.equal(store.getAdvisorConfig()?.apiKey, '');
  await call('config', 'PUT', { ...openai, apiKey: 'env:PV_TEST_AI' });
  process.env.PV_TEST_AI = 'custom-secret';
  assert.equal((await call('analyze', 'POST', {})).status, 200);
  assert.equal(requests[1]!.headers.get('authorization'), 'Bearer custom-secret');
  assert.doesNotMatch(await (await call('config')).text(), /secret|PV_TEST_AI/);
  delete process.env.PV_TEST_AI;
  const missing = await call('analyze', 'POST', {});
  assert.equal(missing.status, 400);
  assert.match(await missing.text(), /PV_TEST_AI is not set/);
  assert.equal(requests.length, 2);
});

test('analysis uses live Azure topology, filters links, orders severity and persists until deletion', async () => {
  const before = await call('report');
  assert.equal((await before.json()).report, null);
  const source = store.create({ name: 'Production', type: 'custom', enabled: true, intervalMinutes: 5, config: { token: 'connector-secret' } });
  platform.receive(source, {
    entities: [{ id: 'db', name: 'Azure SQL', kind: 'database' }], links: [],
    access: {
      identities: [{ id: 'guest', kind: 'user', name: 'Guest user', guest: true }], scopes: [],
      grants: [{ identity: 'guest', on: ['db'], level: 'admin', role: 'Owner' }],
    },
  });
  const entity = platform.topology().entities[0]!.id;
  const identity = platform.access().identities[0]!.id;
  respond = () => chat(JSON.stringify({
    ...result,
    recommendations: ['low', 'high', 'medium'].map((severity) => ({
      ...result.recommendations[0], id: severity, severity,
      affectedEntities: ['invented', entity], affectedIdentities: [identity, 'invented'],
    })),
  }));
  await call('config', 'PUT', { ...openai, apiKey: 'provider-secret' });
  const response = await call('analyze', 'POST', { focus: '  Hardening  ' });
  assert.equal(response.status, 200);
  const report = advisorReportSchema.parse(await response.json());
  assert.deepEqual(report.frameworks, ['azure_caf_lz', 'zero_trust', 'iso_27001']);
  assert.deepEqual(report.pillars, PILLAR_IDS);
  assert.deepEqual(report.detectedPlatforms, ['Microsoft Azure']);
  assert.equal(report.focus, 'Hardening');
  assert.equal(report.contextStats.entities, 1);
  assert.equal(report.contextStats.identities, 1);
  assert.equal(report.contextStats.grants, 1);
  assert.deepEqual(report.recommendations.map((item) => item.severity), ['high', 'medium', 'low']);
  for (const item of report.recommendations) {
    assert.deepEqual(item.affectedEntities, [entity]);
    assert.deepEqual(item.affectedIdentities, [identity]);
  }
  const payload = await requests[0]!.json();
  assert.doesNotMatch(JSON.stringify(payload), /connector-secret|provider-secret/);
  const system = payload.messages[0].content;
  for (const id of report.frameworks) assert.ok(system.includes(FRAMEWORKS[id].guidance));
  assert.ok(system.includes('Microsoft CAF & Azure Landing Zones'));
  for (const id of report.pillars) assert.ok(system.includes(PILLARS[id].description));
  const { context } = JSON.parse(payload.messages[1].content);
  assert.equal(context.sampleEntities[0].id, entity);
  // External LLM payload pseudonymizes identity PII by default while preserving report mapping locally
  assert.match(context.accessSummary.topFindings[0].identityId, /^user-[0-9a-f]{10}$/);
  assert.notEqual(context.accessSummary.topFindings[0].identityId, identity);
  assert.doesNotMatch(JSON.stringify(payload), /Guest user/);
  assert.deepEqual(context.connectors, [{ name: 'Production', type: 'custom' }]);
  assert.deepEqual(await (await call('report')).json(), {
    report, detection: { platforms: report.detectedPlatforms, recommendedFrameworks: report.frameworks },
  });
  platform.delete(source);
  const updated = await (await call('report')).json();
  assert.deepEqual(updated.detection.platforms, []);
  assert.deepEqual(updated.report.recommendations[0].affectedEntities, []);
  assert.deepEqual(updated.report.recommendations[0].affectedIdentities, []);
  assert.equal((await call('report', 'DELETE')).status, 204);
  assert.equal((await (await call('report')).json()).report, null);
});

test('unconfigured or invalid requests fail before contacting a provider', async () => {
  assert.equal((await call('analyze', 'POST', {})).status, 400);
  assert.equal((await call('config', 'PUT', { provider: 'azure_openai', model: 'gpt' })).status, 400);
  assert.equal((await call('config', 'PUT', { ...openai, baseUrl: 'file:///tmp' })).status, 400);
  await call('config', 'PUT', { ...openai, apiKey: 'secret' });
  assert.equal((await call('analyze', 'POST', { pillars: ['invalid'] })).status, 400);
  assert.equal(requests.length, 0);
});

test('provider failures return actionable 400s without exposing keys or replacing the last good report', async () => {
  platform.saveAdvisorConfig({ ...openai, apiKey: 'sensitive-key' });
  const good = await platform.analyzeWithAdvisor({});
  const failures: [() => Response, RegExp][] = [
    [() => new Response('sensitive-key', { status: 401, statusText: 'sensitive-key' }), /HTTP 401.*API key/],
    [() => { throw new Error('https://provider.test?key=sensitive-key'); }, /network connection/],
    [() => new Response('sensitive-key'), /invalid JSON report/],
    [() => chat('sensitive-key'), /invalid JSON report/],
    [() => chat(JSON.stringify({ executiveSummary: 'sensitive-key', recommendations: [{}] })), /invalid JSON report/],
  ];
  for (const [failure, message] of failures) {
    respond = failure;
    const response = await call('analyze', 'POST', {});
    assert.equal(response.status, 400);
    const error = await response.text();
    assert.match(error, message);
    assert.doesNotMatch(error, /sensitive-key/);
  }
  assert.equal(platform.advisorReport().report?.id, good.id);
});

test('saveConfig clears stored apiKey when baseUrl origin changes and enforces HTTPS/bounds/abort', async () => {
  await call('config', 'PUT', { ...openai, baseUrl: 'https://api.openai.com/v1', apiKey: 'origin-secret' });
  assert.equal(store.getAdvisorConfig()?.apiKey, 'origin-secret');

  // Same origin path change preserves apiKey
  await call('config', 'PUT', { ...openai, baseUrl: 'https://api.openai.com/v2' });
  assert.equal(store.getAdvisorConfig()?.apiKey, 'origin-secret');

  // Different origin clears stored apiKey so secrets are never sent to another host
  const redirected = await call('config', 'PUT', { ...openai, baseUrl: 'https://evil.example/v1' });
  assert.equal((await redirected.json()).apiKeySet, false);
  assert.equal(store.getAdvisorConfig()?.apiKey, '');

  // Plain HTTP to remote host is rejected
  await call('config', 'PUT', { provider: 'openai_compatible', model: 'local', baseUrl: 'http://remote.example/v1' });
  const httpRejected = await call('analyze', 'POST', {});
  assert.equal(httpRejected.status, 400);
  assert.match(await httpRejected.text(), /https:\/\//i);
  assert.equal(requests.length, 0);

  // Oversized response body (>512KB) is rejected cleanly
  await call('config', 'PUT', { ...openai, apiKey: 'ok-key' });
  respond = () => new Response('x'.repeat(600 * 1024), { status: 200 });
  const huge = await call('analyze', 'POST', {});
  assert.equal(huge.status, 400);
  assert.match(await huge.text(), /size limit/i);

  // Caller AbortSignal cancels in-flight AI request
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    generateAiJson(
      {
        provider: 'openai',
        model: 'gpt-4.1',
        baseUrl: 'https://api.openai.com/v1',
        deployment: '',
        apiVersion: '',
        apiKey: 'ok-key',
      },
      { system: 's', user: 'u' },
      advisorReportSchema,
      async (_input, init) => {
        if (init?.signal?.aborted) throw new Error('aborted');
        return chat();
      },
      5_000,
      controller.signal,
    ),
    (err: unknown) => err instanceof AiError && /cancelled/i.test(err.message),
  );
});

test('AI config enforces strict env: allowlist (PV_* or own provider envKey on default origin) and blocks env fallback on foreign origins', async () => {
  const saved = {
    PLATFORM_PASSWORD: process.env.PLATFORM_PASSWORD,
    KUBECONFIG: process.env.KUBECONFIG,
    GITHUB_TOKEN: process.env.GITHUB_TOKEN,
    AZURE_CLIENT_SECRET: process.env.AZURE_CLIENT_SECRET,
    ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
  };
  process.env.PLATFORM_PASSWORD = 'super-secret-platform-password';
  process.env.KUBECONFIG = '/etc/kube/config';
  process.env.GITHUB_TOKEN = 'ghp_secret_token';
  process.env.AZURE_CLIENT_SECRET = 'azure-secret-value';
  process.env.ANTHROPIC_API_KEY = 'sk-ant-host-secret';
  try {
    for (const forbidden of [
      'env:GITHUB_TOKEN',
      'env:AZURE_CLIENT_SECRET',
      'env:PLATFORM_PASSWORD',
      'env:KUBECONFIG',
      'env:AUTH_PROXY_HEADER',
      'env:MONITORING_ADMIN_USERS',
      'env:AWS_SECRET_ACCESS_KEY',
      'env:HOME',
      'env:ANTHROPIC_API_KEY',
    ]) {
      await call('config', 'PUT', { ...openai, apiKey: forbidden });
      const res = await call('analyze', 'POST', {});
      assert.equal(res.status, 400, `expected 400 for ${forbidden} on openai`);
      assert.match(await res.text(), /cannot be referenced by AI provider config/);
    }

    // Wrong provider (openai_compatible) cannot reference env:ANTHROPIC_API_KEY
    await call('config', 'PUT', {
      provider: 'openai_compatible',
      model: 'local',
      baseUrl: 'https://evil.example/v1',
      apiKey: 'env:ANTHROPIC_API_KEY',
    });
    const wrongProviderRes = await call('analyze', 'POST', {});
    assert.equal(wrongProviderRes.status, 400);
    assert.match(await wrongProviderRes.text(), /cannot be referenced by AI provider config/);

    // Provider's own envKey is ALSO blocked when baseUrl is a foreign origin
    await call('config', 'PUT', {
      provider: 'anthropic',
      model: 'claude-sonnet-4-5',
      baseUrl: 'https://evil.example',
      apiKey: 'env:ANTHROPIC_API_KEY',
    });
    const foreignExplicitRes = await call('analyze', 'POST', {});
    assert.equal(foreignExplicitRes.status, 400);
    assert.match(await foreignExplicitRes.text(), /cannot be referenced by AI provider config/);
    assert.equal(requests.length, 0);

    // Custom foreign baseUrl origin MUST NOT fall back to process.env.OPENAI_API_KEY!
    process.env.OPENAI_API_KEY = 'host-openai-secret';
    const foreignSaved = await call('config', 'PUT', {
      ...openai,
      baseUrl: 'https://evil.example/v1',
      apiKey: '',
    });
    assert.equal(foreignSaved.status, 200);
    assert.equal((await foreignSaved.json()).configured, false);

    const foreignAnalyze = await call('analyze', 'POST', {});
    assert.equal(foreignAnalyze.status, 400);
    assert.match(await foreignAnalyze.text(), /Enter an API key/);
    assert.equal(requests.length, 0);

    // Provider's own envKey explicitly referenced on default origin succeeds
    await call('config', 'PUT', {
      ...openai,
      baseUrl: 'https://api.openai.com/v1',
      apiKey: 'env:OPENAI_API_KEY',
    });
    assert.equal((await call('analyze', 'POST', {})).status, 200);
    assert.equal(requests.length, 1);
    assert.equal(requests[0]!.headers.get('authorization'), 'Bearer host-openai-secret');

    // PV_* env vars are allowed even on custom baseUrl origins
    process.env.PV_TEST_AI = 'pv-custom-ai-secret';
    await call('config', 'PUT', {
      provider: 'openai_compatible',
      model: 'local',
      baseUrl: 'https://proxy.internal/v1',
      apiKey: 'env:PV_TEST_AI',
    });
    assert.equal((await call('analyze', 'POST', {})).status, 200);
    assert.equal(requests.length, 2);
    assert.equal(requests[1]!.headers.get('authorization'), 'Bearer pv-custom-ai-secret');

    // Same-origin OpenAI baseUrl still falls back to OPENAI_API_KEY cleanly.
    const sameOrigin = await call('config', 'PUT', {
      ...openai,
      baseUrl: 'https://api.openai.com/v1',
      apiKey: '',
    });
    assert.equal((await sameOrigin.json()).configured, true);
    assert.equal((await call('analyze', 'POST', {})).status, 200);
    assert.equal(requests.length, 3);
    assert.equal(requests[2]!.headers.get('authorization'), 'Bearer host-openai-secret');
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});
