import { createHash } from 'node:crypto';

const REDACTED = '[REDACTED]';
const REDACTED_PRIVATE_KEY = '[REDACTED_PRIVATE_KEY]';
const REDACTED_JWT = '[REDACTED_JWT]';
const REDACTED_AWS_KEY = '[REDACTED_AWS_KEY]';
const REDACTED_TOKEN = '[REDACTED_TOKEN]';

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g;

const SLACK_WEBHOOK_RE = /\b(https?:\/\/hooks\.slack\.com\/services\/)[A-Za-z0-9/_-]+/gi;

const URL_CREDENTIALS_RE =
  /\b([a-z][a-z0-9+.-]*:\/\/)([^\s/?#'"]+)@([^\s/?#'"]+)/gi;

const AUTH_HEADER_SCHEME_RE =
  /\b(Authorization\s*[:=]\s*(?:Bearer|Basic|Token|ApiKey|Digest)\s+)[^\s'",;]+/gi;

const BEARER_OR_BASIC_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi;

const JWT_RE =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g;

const AWS_ACCESS_KEY_RE =
  /(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Z0-9])/g;

const VENDOR_TOKEN_RE =
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])/g;

const SET_COOKIE_HEADER_RE = /(?<![A-Za-z0-9-])(Set-Cookie\s*:\s*)([^=;\r\n]+)=([^;\r\n]+)/gi;

const COOKIE_HEADER_RE = /(?<![A-Za-z0-9-])(Cookie\s*:\s*)([^\r\n]+)/gi;

const QUERY_SENSITIVE_KEY_RE =
  /(?:^(?:sig|signature|key)$|x-amz-(?:signature|credential|security-token))/i;

const URL_QUERY_PARAM_RE =
  /([?&])([A-Za-z0-9_.-]{1,128})=(\[REDACTED(?:_[A-Z0-9_]+)?\]|[^&\s#'"}\]]+)/g;

const CLI_MYSQL_ATTACHED_RE =
  /\b((?:mysql|mysqldump|mysqladmin)\b[^\r\n]*?\s-p)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;'"}\]]+)/gi;

const CLI_MYSQL_SPACED_RE =
  /\b((?:mysql|mysqldump|mysqladmin)\b[^\r\n]*?\s-p\s+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s-,;'"}\]][^\s,;'"}\]]*)/gi;

const CLI_LONG_FLAG_RE =
  /(?<!\S)(--[A-Za-z0-9][A-Za-z0-9_-]{1,64})(?:(=)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;'"}\]]+)|(\s+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s-,;'"}\]][^\s,;'"}\]]*))/g;

const JSON_KV_RE =
  /("(?:\\.|[^"\\]){1,128}")(\s*:\s*)(?:"((?:\\.|[^"\\])*)"|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)|(\[REDACTED(?:_[A-Z0-9_]+)?\]|[^\s,}\][{"']+))/g;

const MULTIWORD_PASSWORD_RE =
  /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]*(?:password|passwd|passphrase)[A-Za-z0-9_.-]*)(\s*=\s*|:(?!\/\/)\s*)(\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:(?![\r\n;,&'"}\]]|\s+[A-Za-z0-9_.-]+(?:\s*=|:\s)).)+)/gi;

const ASSIGNMENT_KV_RE =
  /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{2,128})(\s*=\s*|:(?!\/\/)\s*)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|[^\s&,;'"}\]])+)/g;

const SPACE_ENV_RE =
  /(?<![A-Za-z0-9_.-])([A-Z][A-Z0-9_]{2,127})(\s+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|[^\s&,;'"}\]=])+)(?!\s*=)/g;

const ENV_ENGLISH_STOPWORDS = new Set([
  'is',
  'was',
  'are',
  'were',
  'not',
  'must',
  'cannot',
  'can',
  'has',
  'have',
  'missing',
  'unset',
  'empty',
  'required',
  'invalid',
  'failed',
  'set',
  'configured',
  'redacted',
  'provided',
]);

const SENSITIVE_KEY_RE =
  /(?:password|passwd|passphrase|secret|token|api[_.-]?key|apikey|access[_.-]?key|private[_.-]?key|client[_.-]?secret|authorization|credential|cookie|session[_.-]?key|signing[_.-]?key|bearer|webhook|(?:^|[_.-])(?:pwd|pin|dsn|private|cert|certificate|key[_.-]?id)(?:$|[_.-])|(?:^|[_.-])auth(?:$|[_.-](?:token|key|secret|pass|password|header|value|data|cred|credentials|string|code)))/i;

function normalizeKey(key: string): string {
  return key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
}

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_RE.test(normalizeKey(key));
}

function isAlreadyRedacted(value: string): boolean {
  const unquoted = value.replace(/^["']|["']$/g, '').trim();
  return /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/.test(unquoted);
}

export function redactText(text: string): string {
  if (!text) return text;
  let result = text;

  result = result.replace(PEM_PRIVATE_KEY_RE, REDACTED_PRIVATE_KEY);
  result = result.replace(SLACK_WEBHOOK_RE, `$1${REDACTED}`);
  result = result.replace(URL_CREDENTIALS_RE, `$1${REDACTED}@$3`);
  result = result.replace(AUTH_HEADER_SCHEME_RE, `$1${REDACTED}`);
  result = result.replace(BEARER_OR_BASIC_RE, `$1 ${REDACTED}`);
  result = result.replace(JWT_RE, REDACTED_JWT);
  result = result.replace(AWS_ACCESS_KEY_RE, REDACTED_AWS_KEY);
  result = result.replace(VENDOR_TOKEN_RE, REDACTED_TOKEN);

  result = result.replace(SET_COOKIE_HEADER_RE, (full, prefix: string, name: string, value: string) => {
    if (isAlreadyRedacted(value)) return full;
    return `${prefix}${name}=${REDACTED}`;
  });

  result = result.replace(COOKIE_HEADER_RE, (_full, prefix: string, body: string) => {
    if (!body.includes('=')) {
      return isAlreadyRedacted(body) ? `${prefix}${body}` : `${prefix}${REDACTED}`;
    }
    const redactedPairs = body
      .split(';')
      .map((segment) => {
        const eqIdx = segment.indexOf('=');
        if (eqIdx === -1) return segment;
        const namePart = segment.slice(0, eqIdx);
        const valPart = segment.slice(eqIdx + 1);
        if (isAlreadyRedacted(valPart)) return segment;
        return `${namePart}=${REDACTED}`;
      })
      .join(';');
    return `${prefix}${redactedPairs}`;
  });

  result = result.replace(URL_QUERY_PARAM_RE, (full, sep: string, key: string, rawVal: string) => {
    if ((!isSensitiveKey(key) && !QUERY_SENSITIVE_KEY_RE.test(key)) || isAlreadyRedacted(rawVal)) {
      return full;
    }
    return `${sep}${key}=${REDACTED}`;
  });

  result = result.replace(CLI_MYSQL_ATTACHED_RE, (full, prefix: string, rawVal: string) => {
    if (isAlreadyRedacted(rawVal)) return full;
    return `${prefix}${REDACTED}`;
  });
  result = result.replace(CLI_MYSQL_SPACED_RE, (full, prefix: string, rawVal: string) => {
    if (isAlreadyRedacted(rawVal)) return full;
    return `${prefix}${REDACTED}`;
  });
  result = result.replace(
    CLI_LONG_FLAG_RE,
    (
      full,
      flag: string,
      eqSep: string | undefined,
      eqVal: string | undefined,
      spSep: string | undefined,
      spVal: string | undefined,
    ) => {
      const flagName = flag.slice(2);
      const sep = eqSep ?? spSep ?? '=';
      const rawVal = eqVal ?? spVal ?? '';
      if (!isSensitiveKey(flagName) || !rawVal || isAlreadyRedacted(rawVal)) {
        return full;
      }
      return `${flag}${sep}${REDACTED}`;
    },
  );

  result = result.replace(
    JSON_KV_RE,
    (
      full,
      quotedKey: string,
      sep: string,
      rawStr: string | undefined,
      rawPrim: string | undefined,
      rawUnquoted: string | undefined,
    ) => {
      const key = quotedKey.slice(1, -1);
      if (!isSensitiveKey(key)) return full;
      if (rawStr !== undefined) {
        if (rawStr.length === 0 || isAlreadyRedacted(rawStr)) return full;
        return `${quotedKey}${sep}"${REDACTED}"`;
      }
      const rawVal = rawPrim ?? rawUnquoted ?? '';
      if (!rawVal || isAlreadyRedacted(rawVal)) return full;
      return `${quotedKey}${sep}"${REDACTED}"`;
    },
  );

  result = result.replace(MULTIWORD_PASSWORD_RE, (full, key: string, sep: string, rawVal: string) => {
    const trailing = /\s+$/.exec(rawVal)?.[0] ?? '';
    const core = rawVal.slice(0, rawVal.length - trailing.length);
    if (!core || isAlreadyRedacted(core)) {
      return full;
    }
    return `${key}${sep}${REDACTED}${trailing}`;
  });

  result = result.replace(ASSIGNMENT_KV_RE, (full, key: string, sep: string, rawVal: string) => {
    if (!isSensitiveKey(key) || isAlreadyRedacted(rawVal)) {
      return full;
    }
    if (/^authorization$/i.test(key) && /^(?:bearer|basic|token|apikey|digest)$/i.test(rawVal)) {
      return full;
    }
    if (/^(?:set-)?cookie$/i.test(key) && rawVal.includes(REDACTED)) {
      return full;
    }
    return `${key}${sep}${REDACTED}`;
  });

  result = result.replace(SPACE_ENV_RE, (full, key: string, sep: string, rawVal: string) => {
    if (!isSensitiveKey(key) || isAlreadyRedacted(rawVal) || rawVal.includes(REDACTED)) {
      return full;
    }
    if (ENV_ENGLISH_STOPWORDS.has(rawVal.toLowerCase()) || /^[a-z][a-z0-9+.-]*:\/\//i.test(rawVal)) {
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

  const record = value as Record<string, unknown>;
  const isSensitiveNamedValue =
    typeof record.name === 'string' && 'value' in record && isSensitiveKey(record.name);

  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(record)) {
    if (isSensitiveKey(key) || (isSensitiveNamedValue && key === 'value')) {
      out[key] = entry === undefined ? undefined : REDACTED;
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
