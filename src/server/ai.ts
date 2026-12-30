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

export function resolveAiKey(config: StoredAdvisorConfig): string {
  const name = /^env:([A-Za-z_][A-Za-z0-9_]*)$/.exec(config.apiKey)?.[1];
  if (name) {
    const value = process.env[name]?.trim();
    if (!value) throw new AiError(`The environment variable ${name} is not set`);
    return value;
  }
  return config.apiKey || process.env[AI_PROVIDERS[config.provider].envKey]?.trim() || '';
}

export function prepareAiConfig(config: StoredAdvisorConfig): StoredAdvisorConfig {
  const meta = AI_PROVIDERS[config.provider];
  const apiKey = resolveAiKey(config);
  if (meta.needsApiKey && !apiKey) {
    throw new AiError(`Enter an API key for ${meta.label} or set ${meta.envKey}.`);
  }
  const baseUrl = (config.baseUrl || meta.defaultBaseUrl).replace(/\/+$/, '');
  return { ...config, baseUrl, apiKey };
}

function httpAdvice(status: number): string {
  if (status === 401 || status === 403) return 'Check the API key and model permissions.';
  if (status === 429) return 'Check your quota and retry later.';
  if (status >= 500) return 'The provider is unavailable. Try again later.';
  return 'Check the base URL, model and deployment settings.';
}

export async function generateAiJson<T>(
  config: StoredAdvisorConfig,
  prompts: AiPrompts,
  schema: z.ZodType<T>,
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 90_000,
): Promise<T> {
  const { label } = AI_PROVIDERS[config.provider];
  const adapter = adapters[config.provider];
  const timeoutSeconds = Math.round(timeoutMs / 1000);
  const signal = AbortSignal.timeout(timeoutMs);
  // Provider errors can echo secrets, including the full Gemini request URL.
  let response: Response;
  try {
    const { url, headers, body } = adapter.request(config, prompts);
    response = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
      signal,
      redirect: 'error',
    });
  } catch {
    if (signal.aborted) throw new AiError(`${label} timed out after ${timeoutSeconds} seconds. Try again later.`);
    throw new AiError(`Could not reach ${label}. Check the base URL and network connection.`);
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new AiError(`${label} returned HTTP ${response.status}. ${httpAdvice(response.status)}`);
  }
  try {
    const text = adapter.extract(await response.json()).trim();
    const json = text.startsWith('{') ? text : /```(?:json)?\s*([\s\S]*?)\s*```/i.exec(text)?.[1] ?? text;
    return schema.parse(JSON.parse(json));
  } catch {
    if (signal.aborted) throw new AiError(`${label} timed out after ${timeoutSeconds} seconds. Try again later.`);
    throw new AiError(`${label} returned an invalid JSON report. Retry with a narrower focus or a model that supports JSON output.`);
  }
}
