import { z } from 'zod';
import { AI_PROVIDERS, type AiProviderId, type StoredAdvisorConfig } from '../shared/advisor.ts';
import { assertAllowedEnvSecretRef, isDemoMode, isEnterpriseMode } from './crypto.ts';
import { assertSafeHostname } from './egress.ts';
import { HttpError, request } from './io.ts';

export class AiError extends Error {}

export interface AiPrompts {
  system: string;
  user: string;
}

interface ProviderRequest {
  url: string;
  headers: Record<string, string>;
  body: object;
}

interface Adapter {
  request(config: StoredAdvisorConfig, prompts: AiPrompts): ProviderRequest;
  extract(response: unknown): string;
}

const chatResponse = z.object({ choices: z.array(z.object({ message: z.object({ content: z.string() }) })).min(1) });
const textParts = z.array(z.object({ text: z.string().optional() }));
const anthropicResponse = z.object({ content: textParts, stop_reason: z.string().nullish() });
const geminiResponse = z.object({ candidates: z.array(z.object({ content: z.object({ parts: textParts }) })).min(1) });

function chatBody({ system, user }: AiPrompts) {
  return {
    response_format: { type: 'json_object' },
    messages: [
      { role: 'system', content: system },
      { role: 'user', content: user },
    ],
  };
}

const openai: Adapter = {
  request({ baseUrl, apiKey, model }, prompts) {
    const headers: Record<string, string> = {};
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    return { url: `${baseUrl}/chat/completions`, headers, body: { model, ...chatBody(prompts) } };
  },
  extract: (response) => chatResponse.parse(response).choices[0]!.message.content,
};

const adapters: Record<AiProviderId, Adapter> = {
  openai,
  openai_compatible: openai,
  azure_openai: {
    request({ baseUrl, deployment, apiVersion, apiKey }, prompts) {
      return {
        url: `${baseUrl}/openai/deployments/${encodeURIComponent(deployment)}/chat/completions?api-version=${encodeURIComponent(apiVersion || '2024-10-21')}`,
        headers: { 'api-key': apiKey },
        body: chatBody(prompts),
      };
    },
    extract: openai.extract,
  },
  anthropic: {
    request({ baseUrl, apiKey, model }, { system, user }) {
      return {
        url: `${baseUrl}/v1/messages`,
        headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' },
        // Current models always think first, and thinking counts toward this limit.
        body: { model, max_tokens: 16_000, system, messages: [{ role: 'user', content: user }] },
      };
    },
    extract(response) {
      const { content, stop_reason } = anthropicResponse.parse(response);
      if (stop_reason === 'refusal') {
        throw new AiError(`${AI_PROVIDERS.anthropic.label} declined this request. Change the focus or use another model.`);
      }
      return content.map((part) => part.text).join('');
    },
  },
  gemini: {
    request({ baseUrl, apiKey, model }, { system, user }) {
      const headers: Record<string, string> = {};
      if (apiKey) headers['x-goog-api-key'] = apiKey;
      return {
        url: `${baseUrl}/models/${encodeURIComponent(model)}:generateContent`,
        headers,
        body: {
          systemInstruction: { parts: [{ text: system }] },
          contents: [{ role: 'user', parts: [{ text: user }] }],
          generationConfig: { responseMimeType: 'application/json' },
        },
      };
    },
    extract: (response) => geminiResponse.parse(response).candidates[0]!.content.parts.map((part) => part.text).join(''),
  },
};

const ALLOWED_AI_ENV_VAR = /^PV_[A-Z0-9_]+$/;

export function usesDefaultProviderOrigin(baseUrl: string, defaultBaseUrl: string): boolean {
  const trimmed = baseUrl.trim();
  if (!trimmed) return true;
  if (!defaultBaseUrl.trim()) return false;
  try {
    return new URL(trimmed).origin === new URL(defaultBaseUrl).origin;
  } catch {
    return false;
  }
}

function isAllowedAiEnvVar(name: string, config: StoredAdvisorConfig): boolean {
  if (ALLOWED_AI_ENV_VAR.test(name)) return true;
  const meta = AI_PROVIDERS[config.provider];
  return name === meta.envKey && usesDefaultProviderOrigin(config.baseUrl, meta.defaultBaseUrl);
}

export function resolveAiKey(config: StoredAdvisorConfig): string {
  const meta = AI_PROVIDERS[config.provider];
  const effectiveBase = (config.baseUrl || meta.defaultBaseUrl).trim();
  let targetHost: string | undefined;
  try {
    if (effectiveBase) targetHost = new URL(effectiveBase).hostname.toLowerCase();
  } catch {
    targetHost = undefined;
  }
  const enterprise = isEnterpriseMode();
  const hasExplicitAllowlist = Boolean(process.env.PV_ALLOWED_ENV_REFS?.trim());

  const name = /^env:([A-Za-z_][A-Za-z0-9_]*)$/.exec(config.apiKey.trim())?.[1];
  if (name) {
    if (!isAllowedAiEnvVar(name, config)) {
      throw new AiError(
        `Environment variable ${name} cannot be referenced by AI provider config. Use a PV_* variable or ${meta.envKey} with the default provider origin.`,
      );
    }
    const isDefaultProviderVar =
      name === meta.envKey && usesDefaultProviderOrigin(config.baseUrl, meta.defaultBaseUrl);
    if (!isDefaultProviderVar || enterprise || hasExplicitAllowlist) {
      try {
        assertAllowedEnvSecretRef(name, { scope: 'ai', targetHost });
      } catch (error) {
        throw new AiError(error instanceof Error ? error.message : String(error));
      }
    }
    const value = process.env[name]?.trim();
    if (!value) throw new AiError(`The environment variable ${name} is not set`);
    return value;
  }
  if (config.apiKey) return config.apiKey;
  if (!usesDefaultProviderOrigin(config.baseUrl, meta.defaultBaseUrl)) {
    return '';
  }
  const implicitValue = process.env[meta.envKey]?.trim() || '';
  if (implicitValue && (enterprise || hasExplicitAllowlist)) {
    try {
      assertAllowedEnvSecretRef(meta.envKey, { scope: 'ai', targetHost });
    } catch (error) {
      throw new AiError(error instanceof Error ? error.message : String(error));
    }
  }
  return implicitValue;
}

const MAX_AI_RESPONSE_BYTES = 512 * 1024;
const LOOPBACK_AI_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

export function isAiDisabled(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env)) return true;
  return env.AI_DISABLED?.trim().toLowerCase() === 'true';
}

function parseAllowedAiOrigins(env: NodeJS.ProcessEnv = process.env): Set<string> | undefined {
  const raw = env.AI_ALLOWED_ORIGINS?.trim();
  if (!raw) return undefined;
  const origins = new Set<string>();
  for (const item of raw.split(',')) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    try {
      origins.add(new URL(trimmed).origin.toLowerCase());
    } catch {
      throw new AiError(`AI_ALLOWED_ORIGINS contains invalid origin "${trimmed}".`);
    }
  }
  return origins.size > 0 ? origins : undefined;
}

export function assertSafeAiUrl(rawUrl: string, env: NodeJS.ProcessEnv = process.env): void {
  if (isDemoMode(env)) {
    throw new AiError('External AI calls are disabled in PV_DEMO_MODE=true.');
  }
  if (isAiDisabled(env)) {
    throw new AiError('AI features are disabled by AI_DISABLED=true.');
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AiError('AI provider base URL is invalid.');
  }
  const enterprise = isEnterpriseMode(env);
  const isLoopback = LOOPBACK_AI_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol === 'https:') {
    // Allowed unless blocked by SSRF or origin allowlist below.
  } else if (parsed.protocol === 'http:') {
    if (enterprise) {
      throw new AiError('AI provider base URL must use https:// when PV_ENTERPRISE_MODE=true.');
    }
    if (!isLoopback && env.ALLOW_INSECURE_AI_HTTP !== 'true') {
      throw new AiError(
        'AI provider base URL must use https:// for non-loopback hosts (set ALLOW_INSECURE_AI_HTTP=true to allow plain HTTP).',
      );
    }
  } else {
    throw new AiError('AI provider base URL must use https:// (or http:// for localhost).');
  }

  try {
    assertSafeHostname(parsed.hostname, { allowLoopback: !enterprise && isLoopback, env });
  } catch (error) {
    throw new AiError(error instanceof Error ? error.message : String(error));
  }

  const allowedOrigins = parseAllowedAiOrigins(env);
  if (allowedOrigins && !allowedOrigins.has(parsed.origin.toLowerCase())) {
    throw new AiError(
      `AI provider origin "${parsed.origin}" is not permitted by AI_ALLOWED_ORIGINS.`,
    );
  }
  if (enterprise && !allowedOrigins) {
    throw new AiError(
      'PV_ENTERPRISE_MODE=true requires AI_ALLOWED_ORIGINS to explicitly allowlist approved AI provider origins (or set AI_DISABLED=true).',
    );
  }
}

export function prepareAiConfig(config: StoredAdvisorConfig): StoredAdvisorConfig {
  const meta = AI_PROVIDERS[config.provider];
  const apiKey = resolveAiKey(config);
  if (meta.needsApiKey && !apiKey) {
    throw new AiError(`Enter an API key for ${meta.label} or set ${meta.envKey}.`);
  }
  const baseUrl = (config.baseUrl || meta.defaultBaseUrl).replace(/\/+$/, '');
  assertSafeAiUrl(baseUrl);
  return { ...config, baseUrl, apiKey };
}

function httpAdvice(status: number): string {
  if (status === 401 || status === 403) return 'Check the API key and model permissions.';
  if (status === 429) return 'Check your quota and retry later.';
  if (status >= 500) return 'The provider is unavailable. Try again later.';
  return 'Check the base URL, model and deployment settings.';
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const contentLength = response.headers.get('content-length');
  if (contentLength) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new AiError(`AI provider response exceeded the ${maxBytes} byte size limit.`);
    }
  }
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new AiError(`AI provider response exceeded the ${maxBytes} byte size limit.`);
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new AiError(`AI provider response exceeded the ${maxBytes} byte size limit.`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

export async function generateAiJson<T>(
  config: StoredAdvisorConfig,
  prompts: AiPrompts,
  schema: z.ZodType<T>,
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 180_000,
  callerSignal?: AbortSignal,
): Promise<T> {
  const { label } = AI_PROVIDERS[config.provider];
  const adapter = adapters[config.provider];
  const timeoutSeconds = Math.round(timeoutMs / 1000);
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = callerSignal ? AbortSignal.any([callerSignal, timeoutSignal]) : timeoutSignal;
  // Provider errors can echo secrets, including the full Gemini request URL.
  const { url, headers, body } = adapter.request(config, prompts);
  assertSafeAiUrl(url);
  let rawBody: string;
  if (fetchImpl === fetch) {
    const parsedUrl = new URL(url);
    const enterprise = isEnterpriseMode();
    const isLoopback = LOOPBACK_AI_HOSTS.has(parsedUrl.hostname.toLowerCase());
    try {
      const reply = await request(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body,
        signal,
        timeoutMs,
        maxBytes: MAX_AI_RESPONSE_BYTES,
        allowLoopback: !enterprise && isLoopback,
        allowPlainHttp: !enterprise && (isLoopback || process.env.ALLOW_INSECURE_AI_HTTP === 'true'),
      });
      rawBody = reply.body.toString('utf8');
    } catch (error) {
      if (callerSignal?.aborted) throw new AiError(`${label} request was cancelled.`);
      if (timeoutSignal.aborted) throw new AiError(`${label} timed out after ${timeoutSeconds} seconds. Try again later.`);
      if (error instanceof HttpError) {
        throw new AiError(`${label} returned HTTP ${error.status}. ${httpAdvice(error.status)}`);
      }
      if (error instanceof Error && /byte limit/i.test(error.message)) {
        throw new AiError(`AI provider response exceeded the ${MAX_AI_RESPONSE_BYTES} byte size limit.`);
      }
      throw new AiError(`Could not reach ${label}. Check the base URL and network connection.`);
    }
  } else {
    let response: Response;
    try {
      response = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(body),
        signal,
        redirect: 'error',
      });
    } catch {
      if (callerSignal?.aborted) throw new AiError(`${label} request was cancelled.`);
      if (timeoutSignal.aborted) throw new AiError(`${label} timed out after ${timeoutSeconds} seconds. Try again later.`);
      throw new AiError(`Could not reach ${label}. Check the base URL and network connection.`);
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new AiError(`${label} returned HTTP ${response.status}. ${httpAdvice(response.status)}`);
    }
    try {
      rawBody = await readBoundedText(response, MAX_AI_RESPONSE_BYTES);
    } catch (error) {
      if (error instanceof AiError) throw error;
      if (callerSignal?.aborted) throw new AiError(`${label} request was cancelled.`);
      if (timeoutSignal.aborted) throw new AiError(`${label} timed out after ${timeoutSeconds} seconds. Try again later.`);
      throw new AiError(`${label} returned an invalid JSON report. Retry with a narrower focus or a model that supports JSON output.`);
    }
  }
  try {
    const text = adapter.extract(JSON.parse(rawBody)).trim();
    const json = text.startsWith('{') ? text : /```(?:json)?\s*([\s\S]*?)\s*```/i.exec(text)?.[1] ?? text;
    return schema.parse(JSON.parse(json));
  } catch (error) {
    if (error instanceof AiError) throw error;
    if (callerSignal?.aborted) throw new AiError(`${label} request was cancelled.`);
    if (timeoutSignal.aborted) throw new AiError(`${label} timed out after ${timeoutSeconds} seconds. Try again later.`);
    throw new AiError(`${label} returned an invalid JSON report. Retry with a narrower focus or a model that supports JSON output.`);
  }
}
