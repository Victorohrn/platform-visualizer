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
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gl(?:pat|rt|dt)-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])/g;

const AZURE_ACCOUNT_KEY_RE =
  /(?<![A-Za-z0-9_.-])((?:AccountKey|SharedAccessKey)\s*=\s*)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s&,;'"}\]]+)/gi;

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

const CLI_REDIS_ATTACHED_RE =
  /\b(redis-cli\b[^\r\n]*?\s-a)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;'"}\]]+)/gi;

const CLI_REDIS_SPACED_RE =
  /\b(redis-cli\b[^\r\n]*?\s-a\s+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s-,;'"}\]][^\s,;'"}\]]*)/gi;

const CLI_CURL_ATTACHED_RE =
  /\b(curl\b[^\r\n]*?\s(?:-u|--(?:proxy-)?user=))(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;'"}\]]+)/gi;

const CLI_CURL_SPACED_RE =
  /\b(curl\b[^\r\n]*?\s(?:-u|--(?:proxy-)?user)\s+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s-,;'"}\]][^\s,;'"}\]]*)/gi;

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
  /(?:password|passwd|passphrase|secret|token|api[_.-]?key|apikey|access[_.-]?key|account[_.-]?key|private[_.-]?key|client[_.-]?secret|authorization|credential|cookie|session[_.-]?key|signing[_.-]?key|bearer|webhook|(?:^|[_.-])(?:pass|pwd|pin|dsn|private|cert|certificate|key[_.-]?id)(?:$|[_.-])|(?:^|[_.-])auth(?:$|[_.-](?:token|key|secret|pass|password|header|value|data|cred|credentials|string|code)))/i;

const JSON_NUMBER_STICKY_RE = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const MAX_ENV_OBJECT_SCAN_CHARS = 8192;
const MAX_ENV_OBJECT_PROPS = 32;

function skipWs(text: string, index: number): number {
  let i = index;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
      i += 1;
    } else {
      break;
    }
  }
  return i;
}

function isJsonValueDelimiter(text: string, index: number): boolean {
  if (index >= text.length) return true;
  const ch = text.charCodeAt(index);
  return ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 44 || ch === 125 || ch === 93;
}

function readJsonString(
  text: string,
  index: number,
  escaped: boolean,
): { end: number; content: string } | undefined {
  const len = text.length;
  if (!escaped) {
    if (text.charCodeAt(index) !== 34) return undefined;
    let p = index + 1;
    while (p < len) {
      const ch = text.charCodeAt(p);
      if (ch === 92) {
        p += 2;
        continue;
      }
      if (ch === 34) {
        return { end: p + 1, content: text.slice(index + 1, p) };
      }
      p += 1;
    }
    return undefined;
  }

  if (index + 1 >= len || text.charCodeAt(index) !== 92 || text.charCodeAt(index + 1) !== 34) {
    return undefined;
  }
  let p = index + 2;
  while (p < len) {
    const ch = text.charCodeAt(p);
    if (ch === 34) return undefined;
    if (ch === 92) {
      if (p + 1 >= len) return undefined;
      const next = text.charCodeAt(p + 1);
      if (next === 34) {
        return { end: p + 2, content: text.slice(index + 2, p) };
      }
      if (
        next === 92 &&
        p + 3 < len &&
        text.charCodeAt(p + 2) === 92 &&
        (text.charCodeAt(p + 3) === 34 || text.charCodeAt(p + 3) === 92)
      ) {
        p += 4;
        continue;
      }
      p += 2;
      continue;
    }
    p += 1;
  }
  return undefined;
}

function readJsonValue(
  text: string,
  index: number,
  escaped: boolean,
  maxScanEnd: number,
): { end: number; isString: boolean; isPrimitive: boolean; strContent?: string } | undefined {
  if (index >= maxScanEnd) return undefined;

  const strToken = readJsonString(text, index, escaped);
  if (strToken) {
    return { end: strToken.end, isString: true, isPrimitive: true, strContent: strToken.content };
  }

  if (text.startsWith('true', index) && isJsonValueDelimiter(text, index + 4)) {
    return { end: index + 4, isString: false, isPrimitive: true };
  }
  if (text.startsWith('false', index) && isJsonValueDelimiter(text, index + 5)) {
    return { end: index + 5, isString: false, isPrimitive: true };
  }
  if (text.startsWith('null', index) && isJsonValueDelimiter(text, index + 4)) {
    return { end: index + 4, isString: false, isPrimitive: true };
  }

  const ch = text.charCodeAt(index);
  if (ch === 45 || (ch >= 48 && ch <= 57)) {
    JSON_NUMBER_STICKY_RE.lastIndex = index;
    const m = JSON_NUMBER_STICKY_RE.exec(text);
    if (m && isJsonValueDelimiter(text, index + m[0].length)) {
      return { end: index + m[0].length, isString: false, isPrimitive: true };
    }
    return undefined;
  }

  if (ch === 123 || ch === 91) {
    let depth = 0;
    let p = index;
    while (p < maxScanEnd) {
      const c = text.charCodeAt(p);
      if (c === 34 || (escaped && c === 92 && p + 1 < maxScanEnd && text.charCodeAt(p + 1) === 34)) {
        const inner = readJsonString(text, p, escaped);
        if (!inner) return undefined;
        p = inner.end;
        continue;
      }
      if (c === 123 || c === 91) {
        depth += 1;
      } else if (c === 125 || c === 93) {
        depth -= 1;
        if (depth === 0) {
          return { end: p + 1, isString: false, isPrimitive: false };
        }
      }
      p += 1;
    }
    return undefined;
  }

  return undefined;
}

function redactJsonEnvObjects(text: string, escaped: boolean): string {
  const replacements: { start: number; end: number; value: string }[] = [];
  let cursor = text.indexOf('{');

  while (cursor !== -1) {
    const startIdx = cursor;
    cursor = text.indexOf('{', startIdx + 1);

    let p = skipWs(text, startIdx + 1);
    if (escaped) {
      if (p + 1 >= text.length || text.charCodeAt(p) !== 92 || text.charCodeAt(p + 1) !== 34) {
        continue;
      }
    } else if (p >= text.length || text.charCodeAt(p) !== 34) {
      continue;
    }

    const maxScanEnd = Math.min(text.length, startIdx + MAX_ENV_OBJECT_SCAN_CHARS);
    let nameValue: string | undefined;
    let valueTarget: { start: number; end: number; isString: boolean; strContent?: string } | undefined;
    let validObject = false;

    for (let propCount = 0; propCount < MAX_ENV_OBJECT_PROPS && p < maxScanEnd; propCount += 1) {
      p = skipWs(text, p);
      const keyToken = readJsonString(text, p, escaped);
      if (!keyToken) break;
      p = skipWs(text, keyToken.end);
      if (p >= maxScanEnd || text.charCodeAt(p) !== 58) break;
      p = skipWs(text, p + 1);

      const valStart = p;
      const valToken = readJsonValue(text, p, escaped, maxScanEnd);
      if (!valToken) break;

      if (keyToken.content === 'name' && valToken.isString && valToken.strContent !== undefined) {
        nameValue = valToken.strContent;
      } else if (keyToken.content === 'value' && valToken.isPrimitive) {
        valueTarget = {
          start: valStart,
          end: valToken.end,
          isString: valToken.isString,
          ...(valToken.strContent !== undefined ? { strContent: valToken.strContent } : {}),
        };
      }

      p = skipWs(text, valToken.end);
      if (p >= maxScanEnd) break;
      const sep = text.charCodeAt(p);
      if (sep === 44) {
        p += 1;
        continue;
      }
      if (sep === 125) {
        validObject = true;
        break;
      }
      break;
    }

    if (validObject && nameValue !== undefined && valueTarget !== undefined && isSensitiveKey(nameValue)) {
      const skip =
        valueTarget.isString &&
        (valueTarget.strContent === '' || isAlreadyRedacted(valueTarget.strContent ?? ''));
      if (!skip) {
        const prev = replacements[replacements.length - 1];
        if (!prev || valueTarget.start >= prev.end) {
          replacements.push({
            start: valueTarget.start,
            end: valueTarget.end,
            value: escaped ? `\\"${REDACTED}\\"` : `"${REDACTED}"`,
          });
        }
      }
    }
  }

  if (replacements.length === 0) return text;

  let out = '';
  let last = 0;
  for (const rep of replacements) {
    out += text.slice(last, rep.start) + rep.value;
    last = rep.end;
  }
  out += text.slice(last);
  return out;
}

function redactSerializedJsonEnvPairs(text: string): string {
  if (!text.includes('{') || !text.includes('name') || !text.includes('value')) {
    return text;
  }
  const unescapedPass = redactJsonEnvObjects(text, false);
  return unescapedPass.includes('\\"') ? redactJsonEnvObjects(unescapedPass, true) : unescapedPass;
}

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
  result = result.replace(AZURE_ACCOUNT_KEY_RE, (full, prefix: string, rawVal: string) => {
    if (isAlreadyRedacted(rawVal)) return full;
    return `${prefix}${REDACTED}`;
  });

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
  result = result.replace(CLI_REDIS_ATTACHED_RE, (full, prefix: string, rawVal: string) => {
    if (isAlreadyRedacted(rawVal)) return full;
    return `${prefix}${REDACTED}`;
  });
  result = result.replace(CLI_REDIS_SPACED_RE, (full, prefix: string, rawVal: string) => {
    if (isAlreadyRedacted(rawVal)) return full;
    return `${prefix}${REDACTED}`;
  });
  result = result.replace(CLI_CURL_ATTACHED_RE, (full, prefix: string, rawVal: string) => {
    if (isAlreadyRedacted(rawVal)) return full;
    return `${prefix}${REDACTED}`;
  });
  result = result.replace(CLI_CURL_SPACED_RE, (full, prefix: string, rawVal: string) => {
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

  result = redactSerializedJsonEnvPairs(result);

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
