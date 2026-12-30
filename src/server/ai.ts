import { z } from 'zod';
import { AI_PROVIDERS, type AiProviderId, type StoredAdvisorConfig } from '../shared/advisor.ts';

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
const anthropicResponse = z.object({ content: textParts });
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
        body: { model, max_tokens: 4096, system, messages: [{ role: 'user', content: user }] },
      };
    },
    extract: (response) => anthropicResponse.parse(response).content.map((part) => part.text).join(''),
  },
  gemini: {
    request({ baseUrl, apiKey, model }, { system, user }) {
      return {
        url: `${baseUrl}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`,
        headers: {},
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
  const name = /^env:([A-Za-z_][A-Za-z0-9_]*)$/.exec(config.apiKey.trim())?.[1];
  if (name) {
    if (!isAllowedAiEnvVar(name, config)) {
      const meta = AI_PROVIDERS[config.provider];
      throw new AiError(
        `Environment variable ${name} cannot be referenced by AI provider config. Use a PV_* variable or ${meta.envKey} with the default provider origin.`,
      );
    }
    const value = process.env[name]?.trim();
    if (!value) throw new AiError(`The environment variable ${name} is not set`);
    return value;
  }
  if (config.apiKey) return config.apiKey;
  const meta = AI_PROVIDERS[config.provider];
  if (!usesDefaultProviderOrigin(config.baseUrl, meta.defaultBaseUrl)) {
    return '';
  }
  return process.env[meta.envKey]?.trim() || '';
}

const MAX_AI_RESPONSE_BYTES = 512 * 1024;
const LOOPBACK_AI_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

export function assertSafeAiUrl(rawUrl: string): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new AiError('AI provider base URL is invalid.');
  }
  if (parsed.protocol === 'https:') return;
  if (parsed.protocol !== 'http:') {
    throw new AiError('AI provider base URL must use https:// (or http:// for localhost).');
  }
  if (!LOOPBACK_AI_HOSTS.has(parsed.hostname.toLowerCase()) && process.env.ALLOW_INSECURE_AI_HTTP !== 'true') {
    throw new AiError(
      'AI provider base URL must use https:// for non-loopback hosts (set ALLOW_INSECURE_AI_HTTP=true to allow plain HTTP).',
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
  timeoutMs = 90_000,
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
    const rawBody = await readBoundedText(response, MAX_AI_RESPONSE_BYTES);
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
