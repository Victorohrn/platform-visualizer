export type AuthConfig =
  | { mode: 'loopback' }
  | { mode: 'password'; password: string }
  | { mode: 'proxy'; userHeader?: string };

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host);
}

function parseHeaderName(value: string): string {
  if (!HEADER_NAME.test(value)) {
    throw new Error(`AUTH_PROXY_HEADER "${value}" is not a valid HTTP header name.`);
  }
  return value.toLowerCase();
}

export function parseAuthConfig(env: NodeJS.ProcessEnv, host: string): AuthConfig {
  const rawMode = env.AUTH_MODE?.trim().toLowerCase() || undefined;
  const password = env.PLATFORM_PASSWORD || undefined;
  const rawHeader = env.AUTH_PROXY_HEADER?.trim() || undefined;

  let config: AuthConfig;
  switch (rawMode) {
    case undefined:
      if (password && rawHeader) {
        throw new Error('PLATFORM_PASSWORD and AUTH_PROXY_HEADER cannot be set together. Choose one or set AUTH_MODE.');
      }
      if (password) {
        config = { mode: 'password', password };
      } else if (rawHeader) {
        config = { mode: 'proxy', userHeader: parseHeaderName(rawHeader) };
      } else {
        config = { mode: 'loopback' };
      }
      break;
    case 'password':
      if (!password) {
        throw new Error('AUTH_MODE=password requires PLATFORM_PASSWORD to be set.');
      }
      if (rawHeader) {
        throw new Error('AUTH_PROXY_HEADER cannot be set when AUTH_MODE=password.');
      }
      config = { mode: 'password', password };
      break;
    case 'proxy':
      if (password) {
        throw new Error('PLATFORM_PASSWORD cannot be set when AUTH_MODE=proxy.');
      }
      config = rawHeader ? { mode: 'proxy', userHeader: parseHeaderName(rawHeader) } : { mode: 'proxy' };
      break;
    case 'loopback':
      if (password || rawHeader) {
        throw new Error('AUTH_MODE=loopback cannot be combined with PLATFORM_PASSWORD or AUTH_PROXY_HEADER.');
      }
      config = { mode: 'loopback' };
      break;
    default:
      throw new Error(`AUTH_MODE "${env.AUTH_MODE}" is invalid. Use loopback, password, or proxy.`);
  }

  if (config.mode === 'loopback' && !isLoopbackHost(host)) {
    throw new Error(
      `HOST=${host} makes Platform Visualizer reachable from other machines. Set PLATFORM_PASSWORD, or set AUTH_MODE=proxy (and optionally AUTH_PROXY_HEADER) when running behind an auth proxy.`,
    );
  }

  return config;
}
