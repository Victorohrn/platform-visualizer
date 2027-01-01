import { spawn } from 'node:child_process';
import * as http from 'node:http';
import * as https from 'node:https';
import { isEnterpriseMode } from './crypto.ts';
import {
  assertSafeEgressUrl,
  assertSafeHostname,
  createSafeLookup,
  isInsecureTlsAllowed,
  isLocalHostAccessAllowed,
} from './egress.ts';
import { redactText } from './monitoring/redact.ts';
import { parseJson } from './parse.ts';

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  signal?: AbortSignal;
  socketPath?: string;
  maxBytes?: number;
  timeoutMs?: number;
  allowLoopback?: boolean;
  allowPlainHttp?: boolean;
  /** Leave the upstream response body out of the error message. */
  redactErrorBody?: boolean;
  tls?: { ca?: string; cert?: string; key?: string; insecure?: boolean };
}

export interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

export class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RESPONSE_BYTES = 20 * 1024 * 1024;
const DEFAULT_MAX_CHILD_OUTPUT_BYTES = 10 * 1024 * 1024;

/** `fetch` cannot use unix sockets or per-request certificates, and connectors need both. */
export async function request(url: string | URL, options: RequestOptions = {}): Promise<Reply> {
  const target = new URL(url);
  const enterprise = isEnterpriseMode();
  const allowLoopback = enterprise ? false : options.allowLoopback;
  const allowPlainHttp = enterprise ? false : options.allowPlainHttp;
  assertSafeEgressUrl(target, {
    socketPath: options.socketPath,
    allowLoopback,
    allowPlainHttp,
  });
  if (options.tls?.insecure && !isInsecureTlsAllowed()) {
    throw new Error(
      `Insecure TLS (disabled certificate verification) for "${target.host}" is blocked by default. Supply a CA certificate or set PV_ALLOW_INSECURE_TLS=true only in non-enterprise environments.`,
    );
  }

  const headers: Record<string, string> = { accept: 'application/json', ...options.headers };
  let payload: string | undefined;
  if (typeof options.body === 'string') payload = options.body;
  else if (options.body instanceof URLSearchParams) {
    payload = options.body.toString();
    headers['content-type'] ??= 'application/x-www-form-urlencoded';
  } else if (options.body !== undefined) {
    payload = JSON.stringify(options.body);
    headers['content-type'] ??= 'application/json';
  }
  if (payload !== undefined) headers['content-length'] = String(Buffer.byteLength(payload));

  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  const where = `${target.host || options.socketPath}${target.pathname}`;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const safeLookup = options.socketPath ? undefined : createSafeLookup({ allowLoopback });

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: Error) => {
      if (settled) return;
      settled = true;
      reject(timeout.aborted ? new Error(`No answer from ${where} within ${timeoutMs / 1000} seconds`) : error);
    };
    const send = target.protocol === 'https:' ? https.request : http.request;
    const outgoing = send(
      target,
      {
        method: options.method ?? 'GET',
        headers,
        signal,
        socketPath: options.socketPath,
        ...(safeLookup ? { lookup: safeLookup as unknown as http.RequestOptions['lookup'] } : {}),
        ca: options.tls?.ca,
        cert: options.tls?.cert,
        key: options.tls?.key,
        rejectUnauthorized: !options.tls?.insecure,
        minVersion: 'TLSv1.2',
      },
      (incoming) => {
        const declaredLength = Number(incoming.headers['content-length']);
        if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
          settled = true;
          incoming.destroy();
          outgoing.destroy();
          reject(new Error(`Response from ${where} exceeded the ${maxBytes} byte limit`));
          return;
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        incoming.on('data', (chunk: Buffer) => {
          if (settled) return;
          totalBytes += chunk.byteLength;
          if (totalBytes > maxBytes) {
            settled = true;
            incoming.destroy();
            outgoing.destroy();
            reject(new Error(`Response from ${where} exceeded the ${maxBytes} byte limit`));
            return;
          }
          chunks.push(chunk);
        });
        incoming.on('error', fail);
        incoming.on('end', () => {
          if (settled) return;
          settled = true;
          const body = Buffer.concat(chunks, totalBytes);
          const status = incoming.statusCode ?? 0;
          if (status >= 200 && status < 300) resolve({ status, headers: incoming.headers, body });
          else reject(new HttpError(status, `${where} answered ${status}${options.redactErrorBody ? '' : explain(body)}`));
        });
      },
    );
    outgoing.on('error', fail);
    outgoing.end(payload);
  });
}

function explain(body: Buffer): string {
  // Never reflect raw upstream response bodies in enterprise mode (prevents SSRF reflection & secret leaks).
  if (isEnterpriseMode() || process.env.PV_REDACT_UPSTREAM_ERRORS?.trim().toLowerCase() === 'true') {
    return '';
  }
  const text = body.toString('utf8', 0, 2000).trim();
  if (!text || text.startsWith('<')) return '';
  try {
    const json = JSON.parse(text);
    const message = json.message ?? json.error?.message ?? json.error_description ?? json.errors?.[0]?.message ?? json.error;
    if (typeof message === 'string') return `: ${redactText(message.slice(0, 200))}`;
  } catch {
  }
  return `: ${redactText(text.slice(0, 200))}`;
}

export async function requestJson<T>(url: string | URL, options?: RequestOptions): Promise<T> {
  const { body } = await request(url, options);
  return parseJson(`The answer from ${new URL(url).host}`, body.toString('utf8'));
}

const SAFE_CHILD_ENV_ALLOWLIST = [
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'LANG',
  'LC_ALL',
  'TZ',
  'TMPDIR',
  'TEMP',
  'TMP',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'NODE_EXTRA_CA_CERTS',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
];

const LOCAL_HOST_CHILD_ENV_ALLOWLIST = ['SSH_AUTH_SOCK', 'KUBECONFIG'];

function buildChildEnv(extra?: Record<string, string>): NodeJS.ProcessEnv {
  const base: NodeJS.ProcessEnv = {};
  for (const key of SAFE_CHILD_ENV_ALLOWLIST) {
    if (process.env[key] !== undefined) base[key] = process.env[key];
  }
  if (isLocalHostAccessAllowed()) {
    for (const key of LOCAL_HOST_CHILD_ENV_ALLOWLIST) {
      if (process.env[key] !== undefined) base[key] = process.env[key];
    }
  }
  return extra ? { ...base, ...extra } : base;
}

export function run(
  command: string,
  args: string[],
  options: { input?: string; signal?: AbortSignal; env?: Record<string, string>; timeoutMs?: number; maxBytes?: number } = {},
): Promise<string> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_CHILD_OUTPUT_BYTES;
  return new Promise((resolve, reject) => {
    let settled = false;
    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      signal: options.signal,
      timeout: options.timeoutMs ?? 60_000,
      env: buildChildEnv(options.env),
    });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const failOverflow = (streamName: string) => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(new Error(`"${command}" ${streamName} exceeded the ${maxBytes} byte output limit`));
    };
    child.stdout.on('data', (chunk: Buffer) => {
      if (settled) return;
      stdoutBytes += chunk.byteLength;
      if (stdoutBytes > maxBytes) {
        failOverflow('stdout');
        return;
      }
      stdoutChunks.push(chunk);
    });
    child.stderr.on('data', (chunk: Buffer) => {
      if (settled) return;
      stderrBytes += chunk.byteLength;
      if (stderrBytes > maxBytes) {
        failOverflow('stderr');
        return;
      }
      stderrChunks.push(chunk);
    });
    child.on('error', (error: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      reject(error.code === 'ENOENT' ? new Error(`"${command}" is not installed on the machine running Platform Visualizer`) : error);
    });
    child.on('close', (code, killedBy) => {
      if (settled) return;
      settled = true;
      if (code === 0) {
        resolve(Buffer.concat(stdoutChunks, stdoutBytes).toString('utf8'));
      } else {
        const stderr = Buffer.concat(stderrChunks, stderrBytes).toString('utf8');
        const tail = redactText(stderr.trim().split('\n').slice(-3).join(' '));
        reject(new Error(tail || `${command} stopped with ${killedBy ?? `exit code ${code}`}`));
      }
    });
    // A program that exits without reading its input closes the pipe; `close` reports why.
    child.stdin.on('error', () => {});
    child.stdin.end(options.input ?? '');
  });
}

const SSH_OPTIONS = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes'];

export function sshArgs(destination: string, identityFile?: string): string[] {
  const match = /^(?:ssh:\/\/)?([^\s:/-][^\s:/]*)(?::(\d+))?\/?$/.exec(destination);
  if (!match) throw new Error(`"${destination}" is not a valid SSH destination. Use host, user@host or user@host:port.`);
  const targetSpec = match[1]!;
  const hostPart = targetSpec.includes('@') ? targetSpec.slice(targetSpec.lastIndexOf('@') + 1) : targetSpec;
  assertSafeHostname(hostPart);
  return [
    ...SSH_OPTIONS,
    ...(match[2] ? ['-p', match[2]] : []),
    ...(identityFile ? ['-i', identityFile] : []),
    targetSpec,
  ];
}
