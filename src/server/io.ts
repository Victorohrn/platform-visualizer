import { spawn } from 'node:child_process';
import * as http from 'node:http';
import * as https from 'node:https';
import { parseJson } from './parse.ts';

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  signal?: AbortSignal;
  socketPath?: string;
  maxBytes?: number;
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

/** `fetch` cannot use unix sockets or per-request certificates, and connectors need both. */
export function request(url: string | URL, options: RequestOptions = {}): Promise<Reply> {
  const target = new URL(url);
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

  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  const where = `${target.host || options.socketPath}${target.pathname}`;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: Error) => {
      if (settled) return;
      settled = true;
      reject(timeout.aborted ? new Error(`No answer from ${where} within ${REQUEST_TIMEOUT_MS / 1000} seconds`) : error);
    };
    const send = target.protocol === 'https:' ? https.request : http.request;
    const outgoing = send(
      target,
      {
        method: options.method ?? 'GET',
        headers,
        signal,
        socketPath: options.socketPath,
        ca: options.tls?.ca,
        cert: options.tls?.cert,
        key: options.tls?.key,
        rejectUnauthorized: !options.tls?.insecure,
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
          else reject(new HttpError(status, `${where} answered ${status}${explain(body)}`));
        });
      },
    );
    outgoing.on('error', fail);
    outgoing.end(payload);
  });
}

function explain(body: Buffer): string {
  const text = body.toString('utf8', 0, 2000).trim();
  if (!text || text.startsWith('<')) return '';
  try {
    const json = JSON.parse(text);
    const message = json.message ?? json.error?.message ?? json.error_description ?? json.errors?.[0]?.message ?? json.error;
    if (typeof message === 'string') return `: ${message.slice(0, 300)}`;
  } catch {
  }
  return `: ${text.slice(0, 300)}`;
}

export async function requestJson<T>(url: string | URL, options?: RequestOptions): Promise<T> {
  const { body } = await request(url, options);
  return parseJson(`The answer from ${new URL(url).host}`, body.toString('utf8'));
}

export function run(
  command: string,
  args: string[],
  options: { input?: string; signal?: AbortSignal; env?: Record<string, string>; timeoutMs?: number } = {},
): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      signal: options.signal,
      timeout: options.timeoutMs ?? 60_000,
      env: options.env ? { ...process.env, ...options.env } : process.env,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk) => (stdout += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk) => (stderr += chunk));
    child.on('error', (error: NodeJS.ErrnoException) =>
      reject(error.code === 'ENOENT' ? new Error(`"${command}" is not installed on the machine running Platform Visualizer`) : error),
    );
    child.on('close', (code, killedBy) => {
      if (code === 0) resolve(stdout);
      else reject(new Error(stderr.trim().split('\n').slice(-3).join(' ') || `${command} stopped with ${killedBy ?? `exit code ${code}`}`));
    });
    // A program that exits without reading its input closes the pipe; `close` reports why.
    child.stdin.on('error', () => {});
    child.stdin.end(options.input ?? '');
  });
}

const SSH_OPTIONS = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10'];

export function sshArgs(destination: string, identityFile?: string): string[] {
  const match = /^(?:ssh:\/\/)?([^\s:/-][^\s:/]*)(?::(\d+))?\/?$/.exec(destination);
  if (!match) throw new Error(`"${destination}" is not a valid SSH destination. Use host, user@host or user@host:port.`);
  return [
    ...SSH_OPTIONS,
    ...(match[2] ? ['-p', match[2]] : []),
    ...(identityFile ? ['-i', identityFile] : []),
    match[1]!,
  ];
}
