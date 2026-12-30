import { createHash } from 'node:crypto';

const REDACTED = '[REDACTED]';
const REDACTED_PRIVATE_KEY = '[REDACTED_PRIVATE_KEY]';
const REDACTED_JWT = '[REDACTED_JWT]';
const REDACTED_AWS_KEY = '[REDACTED_AWS_KEY]';
const REDACTED_TOKEN = '[REDACTED_TOKEN]';

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g;

const URL_CREDENTIALS_RE =
  /\b([a-z][a-z0-9+.-]*:\/\/)([^\s/?#'"]*:[^\s/?#'"]+)@([^\s/?#'"]+)/gi;

const AUTH_HEADER_SCHEME_RE =
  /\b(Authorization\s*[:=]\s*(?:Bearer|Basic|Token|ApiKey|Digest)\s+)[^\s'",;]+/gi;

const BEARER_OR_BASIC_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi;

const JWT_RE =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g;

const AWS_ACCESS_KEY_RE =
  /(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Z0-9])/g;

const VENDOR_TOKEN_RE =
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])/g;

const JSON_KV_RE = /("(?:\\.|[^"\\]){1,128}")(\s*:\s*)"((?:\\.|[^"\\])*)"/g;

const ASSIGNMENT_KV_RE =
  /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{2,128})(\s*=\s*|:(?!\/\/)\s*)("(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;'"}\]]+)/g;

const SENSITIVE_KEY_RE =
  /(?:password|passwd|secret|token|api[_.-]?key|apikey|access[_.-]?key|private[_.-]?key|client[_.-]?secret|authorization|credential|cookie|session[_.-]?key|signing[_.-]?key|bearer|(?:^|[_.-])pwd(?:$|[_.-])|(?:^|[_.-])auth(?:$|[_.-](?:token|key|secret|pass|password|header|value|data|cred|credentials|string|code)))/i;

function normalizeKey(key: string): string {
  return key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
}

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_RE.test(normalizeKey(key));
}

function isAlreadyRedacted(value: string): boolean {
  const unquoted = value.replace(/^["']|["']$/g, '');
  return /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/.test(unquoted);
}

export function redactText(text: string): string {
  if (!text) return text;
  let result = text;

  result = result.replace(PEM_PRIVATE_KEY_RE, REDACTED_PRIVATE_KEY);
  result = result.replace(URL_CREDENTIALS_RE, `$1${REDACTED}@$3`);
  result = result.replace(AUTH_HEADER_SCHEME_RE, `$1${REDACTED}`);
  result = result.replace(BEARER_OR_BASIC_RE, `$1 ${REDACTED}`);
  result = result.replace(JWT_RE, REDACTED_JWT);
  result = result.replace(AWS_ACCESS_KEY_RE, REDACTED_AWS_KEY);
  result = result.replace(VENDOR_TOKEN_RE, REDACTED_TOKEN);

  result = result.replace(JSON_KV_RE, (full, quotedKey: string, sep: string, rawVal: string) => {
    const key = quotedKey.slice(1, -1);
    if (!isSensitiveKey(key) || rawVal.length === 0 || isAlreadyRedacted(rawVal)) {
      return full;
    }
    return `${quotedKey}${sep}"${REDACTED}"`;
  });

  result = result.replace(ASSIGNMENT_KV_RE, (full, key: string, sep: string, rawVal: string) => {
    if (!isSensitiveKey(key) || isAlreadyRedacted(rawVal)) {
      return full;
    }
    if (/^authorization$/i.test(key) && /^(?:bearer|basic|token|apikey|digest)$/i.test(rawVal)) {
      return full;
    }
    return `${key}${sep}${REDACTED}`;
  });

  return result;
}

function redactValue(value: unknown, seen: WeakSet<object>): unknown {
  if (typeof value === 'string') return redactText(value);
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, seen));
  }

  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (isSensitiveKey(key)) {
      if (entry === null || entry === undefined || entry === '') {
        out[key] = entry;
      } else if (typeof entry === 'object') {
        out[key] = redactValue(entry, seen);
      } else {
        out[key] = REDACTED;
      }
    } else {
      out[key] = redactValue(entry, seen);
    }
  }
  return out;
}

export function redactRecord(value: unknown): unknown {
  return redactValue(value, new WeakSet<object>());
}

export function truncateUtf8(text: string, maxBytes: number): { text: string; truncated: boolean } {
  if (maxBytes <= 0) {
    return { text: '', truncated: text.length > 0 };
  }
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  // Walk back to a valid UTF-8 character boundary so we never emit replacement chars.
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) {
    end--;
  }
  if (end > 0) {
    const lead = buf[end - 1]!;
    let expectedLen = 1;
    if ((lead & 0xe0) === 0xc0) expectedLen = 2;
    else if ((lead & 0xf0) === 0xe0) expectedLen = 3;
    else if ((lead & 0xf8) === 0xf0) expectedLen = 4;
    if (end - 1 + expectedLen > maxBytes) {
      end--;
    }
  }
  return { text: buf.subarray(0, end).toString('utf8'), truncated: true };
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}
