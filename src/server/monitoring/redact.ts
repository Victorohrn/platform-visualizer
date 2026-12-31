import { createHash } from 'node:crypto';

const REDACTED = '[REDACTED]';
const REDACTED_PRIVATE_KEY = '[REDACTED_PRIVATE_KEY]';
const REDACTED_JWT = '[REDACTED_JWT]';
const REDACTED_AWS_KEY = '[REDACTED_AWS_KEY]';
const REDACTED_TOKEN = '[REDACTED_TOKEN]';
const TRUNCATED_FOR_REDACTION = '...[TRUNCATED_FOR_REDACTION]';

export const MAX_REDACT_INPUT_CHARS = 65_536;

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)/g;

const SLACK_WEBHOOK_RE = /\b(https?:\/\/hooks\.slack\.com\/services\/)[A-Za-z0-9/_-]+/gi;

const URL_CREDENTIALS_RE =
  /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}:\/\/)([^\s/?#'"]+)@([^\s/?#'"@]+)/gi;

const AUTH_HEADER_SCHEME_RE =
  /\b(Authorization[ \t]*[:=][ \t]*(?:Bearer|Basic|Token|ApiKey|Digest)[ \t]+)[^\s'",;]+/gi;

const BEARER_OR_BASIC_RE = /\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{6,}/gi;

const JWT_RE =
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g;

const AWS_ACCESS_KEY_RE =
  /(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Z0-9])/g;

const VENDOR_TOKEN_RE =
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gl(?:pat|rt|dt)-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])/g;

const AZURE_ACCOUNT_KEY_RE =
  /(?<![A-Za-z0-9_.-])((?:AccountKey|SharedAccessKey)[ \t]*=[ \t]*)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*(?:"|\\?(?=\r|\n|$))|'(?:\\.|[^'\\\r\n])*(?:'|\\?(?=\r|\n|$))|[^\s&,;'"}\]]+)/gi;

const SET_COOKIE_HEADER_RE =
  /(?<![A-Za-z0-9-])(Set-Cookie[ \t]*:[ \t]*)([^=;\r\n \t][^=;\r\n]{0,255})=([^;\r\n]+)/gi;

const COOKIE_HEADER_RE = /(?<![A-Za-z0-9-])(Cookie[ \t]*:[ \t]*)([^\r\n]+)/gi;

const QUERY_SENSITIVE_KEY_RE =
  /(?:^(?:sig|signature|key)$|x-amz-(?:signature|credential|security-token))/i;

const URL_QUERY_PARAM_RE =
  /([?&])([A-Za-z0-9_.-]{1,128})=(\[REDACTED(?:_[A-Z0-9_]+)?\]|[^&\s#'"}\]]+)/g;

const CLI_TOOL_HINT_RE = /\b(?:mysql(?:dump|admin)?|redis-cli|curl)\b/i;

const REDACTED_TOKEN_STICKY_RE = /\[REDACTED(?:_[A-Z0-9_]+)?\]/y;

const CLI_LONG_FLAG_RE =
  /(?<!\S)(--[A-Za-z0-9][A-Za-z0-9_-]{1,64})(?:(=)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*(?:"|\\?(?=\r|\n|$))|'(?:\\.|[^'\\\r\n])*(?:'|\\?(?=\r|\n|$))|[^\s,;'"}\]]+)|([ \t]+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*(?:"|\\?(?=\r|\n|$))|'(?:\\.|[^'\\\r\n])*(?:'|\\?(?=\r|\n|$))|[^\s-,;'"}\]][^\s,;'"}\]]*))/g;

const JSON_KV_RE =
  /("(?:\\.|[^"\\\r\n]){1,128}")(\s*:\s*)(?:"((?:\\.|[^"\\\r\n])*(?:\\(?=\r|\n|$))?)(?:"|(?=\r|\n|$))|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)|(\[REDACTED(?:_[A-Z0-9_]+)?\]|[^\s,}\][{"']+))/g;

const PASSWORD_KEY_SEP_RE =
  /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,64}(?:password|passwd|passphrase)[A-Za-z0-9_.-]{0,64})([ \t]*=[ \t]*|:(?!\/\/)[ \t]*)/gi;

const ASSIGNMENT_KV_RE =
  /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{2,128})([ \t]*=[ \t]*|:(?!\/\/)[ \t]*)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*(?:"|\\?(?=\r|\n|$))|'(?:\\.|[^'\\\r\n])*(?:'|\\?(?=\r|\n|$))|(?:[^\s&,;'"}\]\[]|\[REDACTED(?:_[A-Z0-9_]+)?\]|\[(?!REDACTED(?:_[A-Z0-9_]+)?\]))+)/g;

const SPACE_ENV_RE =
  /(?<![A-Za-z0-9_.-])([A-Z][A-Z0-9_]{2,127})([ \t]+)(\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:\\.|[^"\\\r\n])*(?:"|\\?(?=\r|\n|$))|'(?:\\.|[^'\\\r\n])*(?:'|\\?(?=\r|\n|$))|[^\s&,;'"}\]=]+)(?=$|[\s&,;'"}\]])(?![ \t]*=)/g;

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
const MAX_ENV_OBJECT_PROPS = 32;
const MAX_ENV_NESTED_DEPTH = 8;
const MAX_ENV_NESTED_VALUE_CHARS = 2048;

function isHorizontalWs(ch: number): boolean {
  return ch === 32 || ch === 9;
}

function isWordChar(ch: number): boolean {
  return (
    (ch >= 65 && ch <= 90) ||
    (ch >= 97 && ch <= 122) ||
    (ch >= 48 && ch <= 57) ||
    ch === 95 ||
    ch === 45
  );
}

function isKeyChar(ch: number): boolean {
  return isWordChar(ch) || ch === 46;
}

function isMultiwordHardDelimiter(ch: number): boolean {
  return (
    ch === 10 ||
    ch === 13 ||
    ch === 59 ||
    ch === 38 ||
    ch === 44 ||
    ch === 39 ||
    ch === 34 ||
    ch === 125 ||
    ch === 93
  );
}

function isCliValueDelimiter(ch: number): boolean {
  return (
    ch === 32 ||
    ch === 9 ||
    ch === 10 ||
    ch === 13 ||
    ch === 44 ||
    ch === 59 ||
    ch === 39 ||
    ch === 34 ||
    ch === 125 ||
    ch === 93
  );
}

function readCliValueToken(
  line: string,
  pos: number,
  allowLeadingDash: boolean,
): { end: number; alreadyRedacted: boolean } | undefined {
  if (pos >= line.length) return undefined;

  REDACTED_TOKEN_STICKY_RE.lastIndex = pos;
  const redMatch = REDACTED_TOKEN_STICKY_RE.exec(line);
  if (redMatch) {
    return { end: pos + redMatch[0].length, alreadyRedacted: true };
  }

  const first = line.charCodeAt(pos);
  if (first === 34 || first === 39) {
    let p = pos + 1;
    while (p < line.length) {
      const ch = line.charCodeAt(p);
      if (ch === 92 && p + 1 < line.length) {
        p += 2;
        continue;
      }
      if (ch === first) {
        return { end: p + 1, alreadyRedacted: false };
      }
      p += 1;
    }
    return { end: line.length, alreadyRedacted: false };
  }

  if (!allowLeadingDash && first === 45) return undefined;

  let p = pos;
  while (p < line.length && !isCliValueDelimiter(line.charCodeAt(p))) {
    p += 1;
  }
  if (p === pos) return undefined;
  return { end: p, alreadyRedacted: false };
}

function matchCliTool(line: string, pos: number): { tool: 'mysql' | 'redis' | 'curl'; end: number } | undefined {
  const candidates: readonly { prefix: string; tool: 'mysql' | 'redis' | 'curl' }[] = [
    { prefix: 'mysqldump', tool: 'mysql' },
    { prefix: 'mysqladmin', tool: 'mysql' },
    { prefix: 'mysql', tool: 'mysql' },
    { prefix: 'redis-cli', tool: 'redis' },
    { prefix: 'curl', tool: 'curl' },
  ];
  for (const { prefix, tool } of candidates) {
    const end = pos + prefix.length;
    if (end > line.length) continue;
    if (line.slice(pos, end).toLowerCase() !== prefix) continue;
    if (end < line.length && isWordChar(line.charCodeAt(end))) continue;
    return { tool, end };
  }
  return undefined;
}

function redactCliLine(line: string): string {
  if (!CLI_TOOL_HINT_RE.test(line)) return line;

  const replacements: { start: number; end: number }[] = [];
  let activeTool: 'mysql' | 'redis' | 'curl' | null = null;
  let i = 0;

  while (i < line.length) {
    const ch = line.charCodeAt(i);
    if (isHorizontalWs(ch)) {
      i += 1;
      continue;
    }
    if (ch === 59 || ch === 124 || ch === 38) {
      activeTool = null;
      i += 1;
      continue;
    }

    if (i === 0 || !isWordChar(line.charCodeAt(i - 1))) {
      const matchedTool = matchCliTool(line, i);
      if (matchedTool) {
        activeTool = matchedTool.tool;
        i = matchedTool.end;
        continue;
      }
    }

    if (activeTool !== null && ch === 45 && (i === 0 || isHorizontalWs(line.charCodeAt(i - 1)))) {
      const rest2 = line.slice(i, i + 2).toLowerCase();
      if ((activeTool === 'mysql' && rest2 === '-p') || (activeTool === 'redis' && rest2 === '-a') || (activeTool === 'curl' && rest2 === '-u')) {
        if (i + 2 < line.length && isHorizontalWs(line.charCodeAt(i + 2))) {
          let valStart = i + 2;
          while (valStart < line.length && isHorizontalWs(line.charCodeAt(valStart))) {
            valStart += 1;
          }
          const token = readCliValueToken(line, valStart, false);
          if (token) {
            if (!token.alreadyRedacted) {
              replacements.push({ start: valStart, end: token.end });
            }
            i = token.end;
            continue;
          }
          i = valStart;
          continue;
        }
        if (i + 2 < line.length) {
          const token = readCliValueToken(line, i + 2, true);
          if (token) {
            if (!token.alreadyRedacted) {
              replacements.push({ start: i + 2, end: token.end });
            }
            i = token.end;
            continue;
          }
        }
      } else if (activeTool === 'curl') {
        let flagLen = 0;
        const lower12 = line.slice(i, i + 12).toLowerCase();
        if (lower12 === '--proxy-user') {
          flagLen = 12;
        } else if (lower12.startsWith('--user')) {
          flagLen = 6;
        }
        if (flagLen > 0) {
          const flagEnd = i + flagLen;
          if (flagEnd < line.length && line.charCodeAt(flagEnd) === 61) {
            const token = readCliValueToken(line, flagEnd + 1, true);
            if (token) {
              if (!token.alreadyRedacted) {
                replacements.push({ start: flagEnd + 1, end: token.end });
              }
              i = token.end;
              continue;
            }
          } else if (flagEnd < line.length && isHorizontalWs(line.charCodeAt(flagEnd))) {
            let valStart = flagEnd;
            while (valStart < line.length && isHorizontalWs(line.charCodeAt(valStart))) {
              valStart += 1;
            }
            const token = readCliValueToken(line, valStart, false);
            if (token) {
              if (!token.alreadyRedacted) {
                replacements.push({ start: valStart, end: token.end });
              }
              i = token.end;
              continue;
            }
            i = valStart;
            continue;
          }
        }
      }
    }

    if (isWordChar(ch)) {
      while (i < line.length && isWordChar(line.charCodeAt(i))) {
        i += 1;
      }
    } else {
      i += 1;
    }
  }

  if (replacements.length === 0) return line;
  let out = '';
  let last = 0;
  for (const rep of replacements) {
    out += line.slice(last, rep.start) + REDACTED;
    last = rep.end;
  }
  out += line.slice(last);
  return out;
}

function redactCliToolSecrets(text: string): string {
  if (!CLI_TOOL_HINT_RE.test(text)) return text;
  const lines = text.split('\n');
  let changed = false;
  for (let idx = 0; idx < lines.length; idx += 1) {
    const updated = redactCliLine(lines[idx]!);
    if (updated !== lines[idx]) {
      lines[idx] = updated;
      changed = true;
    }
  }
  return changed ? lines.join('\n') : text;
}

function redactMultiwordPasswords(text: string): string {
  PASSWORD_KEY_SEP_RE.lastIndex = 0;
  const replacements: { start: number; end: number }[] = [];
  let match: RegExpExecArray | null;

  while ((match = PASSWORD_KEY_SEP_RE.exec(text)) !== null) {
    const valStart = match.index + match[0].length;
    if (valStart >= text.length) break;

    if (isMultiwordHardDelimiter(text.charCodeAt(valStart))) {
      continue;
    }

    let p = valStart;
    let valEnd = valStart;
    let resumeAt = valStart;

    while (p < text.length) {
      const ch = text.charCodeAt(p);
      if (ch === 91) {
        REDACTED_TOKEN_STICKY_RE.lastIndex = p;
        const redMatch = REDACTED_TOKEN_STICKY_RE.exec(text);
        if (redMatch) {
          p += redMatch[0].length;
          valEnd = p;
          resumeAt = p;
          continue;
        }
      }
      if (isMultiwordHardDelimiter(ch)) {
        resumeAt = p;
        break;
      }

      if (isHorizontalWs(ch)) {
        const wsStart = p;
        let q = p;
        while (q < text.length && isHorizontalWs(text.charCodeAt(q))) {
          q += 1;
        }
        if (q >= text.length || isMultiwordHardDelimiter(text.charCodeAt(q))) {
          resumeAt = q;
          break;
        }

        let k = q;
        while (k < text.length && isKeyChar(text.charCodeAt(k))) {
          k += 1;
        }
        if (k > q) {
          let s = k;
          while (s < text.length && isHorizontalWs(text.charCodeAt(s))) {
            s += 1;
          }
          const isNextAssignment =
            (s < text.length && text.charCodeAt(s) === 61) ||
            (s === k &&
              k + 1 < text.length &&
              text.charCodeAt(k) === 58 &&
              isHorizontalWs(text.charCodeAt(k + 1)));
          if (isNextAssignment) {
            valEnd = wsStart;
            resumeAt = q;
            break;
          }
          p = k;
          valEnd = k;
          resumeAt = k;
          continue;
        }

        p = q + 1;
        valEnd = p;
        resumeAt = p;
        continue;
      }

      p += 1;
      valEnd = p;
      resumeAt = p;
    }

    const core = text.slice(valStart, valEnd);
    if (core.length > 0 && !isAlreadyRedacted(core)) {
      replacements.push({ start: valStart, end: valEnd });
    }
    if (resumeAt > PASSWORD_KEY_SEP_RE.lastIndex) {
      PASSWORD_KEY_SEP_RE.lastIndex = resumeAt;
    }
  }

  if (replacements.length === 0) return text;
  let out = '';
  let last = 0;
  for (const rep of replacements) {
    out += text.slice(last, rep.start) + REDACTED;
    last = rep.end;
  }
  out += text.slice(last);
  return out;
}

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
      if (ch === 10 || ch === 13) return undefined;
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
    if (ch === 34 || ch === 10 || ch === 13) return undefined;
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

function readTruncatedJsonString(
  text: string,
  index: number,
  escaped: boolean,
): { end: number; content: string } | undefined {
  const len = text.length;
  if (!escaped) {
    if (index >= len || text.charCodeAt(index) !== 34) return undefined;
    let p = index + 1;
    while (p < len) {
      const ch = text.charCodeAt(p);
      if (ch === 10 || ch === 13) break;
      p += 1;
    }
    return { end: p, content: text.slice(index + 1, p) };
  }

  if (index + 1 >= len || text.charCodeAt(index) !== 92 || text.charCodeAt(index + 1) !== 34) {
    return undefined;
  }
  let p = index + 2;
  while (p < len) {
    const ch = text.charCodeAt(p);
    if (ch === 34 || ch === 10 || ch === 13) break;
    if (ch === 92 && p + 1 < len) {
      const next = text.charCodeAt(p + 1);
      if (next !== 10 && next !== 13) {
        p += 2;
        continue;
      }
    }
    p += 1;
  }
  return { end: p, content: text.slice(index + 2, p) };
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
    const nestedLimit = Math.min(maxScanEnd, index + MAX_ENV_NESTED_VALUE_CHARS);
    while (p < nestedLimit) {
      const c = text.charCodeAt(p);
      if (c === 34 || (escaped && c === 92 && p + 1 < nestedLimit && text.charCodeAt(p + 1) === 34)) {
        const inner = readJsonString(text, p, escaped);
        if (!inner || inner.end > nestedLimit) return undefined;
        p = inner.end;
        continue;
      }
      if (c === 123 || c === 91) {
        depth += 1;
        if (depth > MAX_ENV_NESTED_DEPTH) return undefined;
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

    const maxScanEnd = text.length;
    let nameValue: string | undefined;
    let valueTarget: { start: number; end: number; isString: boolean; strContent?: string } | undefined;

    for (let propCount = 0; propCount < MAX_ENV_OBJECT_PROPS && p < maxScanEnd; propCount += 1) {
      p = skipWs(text, p);
      const keyToken = readJsonString(text, p, escaped);
      if (!keyToken) break;
      p = skipWs(text, keyToken.end);
      if (p >= maxScanEnd || text.charCodeAt(p) !== 58) break;
      p = skipWs(text, p + 1);

      const valStart = p;
      const valToken = readJsonValue(text, p, escaped, maxScanEnd);
      if (!valToken) {
        if (keyToken.content === 'value' && nameValue !== undefined && isSensitiveKey(nameValue)) {
          const truncatedStr = readTruncatedJsonString(text, p, escaped);
          if (truncatedStr) {
            valueTarget = {
              start: valStart,
              end: truncatedStr.end,
              isString: true,
              strContent: truncatedStr.content,
            };
          }
        }
        break;
      }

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
        break;
      }
      break;
    }

    if (nameValue !== undefined && valueTarget !== undefined && isSensitiveKey(nameValue)) {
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
          if (cursor !== -1 && cursor < valueTarget.end) {
            cursor = text.indexOf('{', valueTarget.end);
          }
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

const MAX_ESCAPED_JSON_KEY_CHARS = 128;
const MAX_ESCAPED_QUOTE_BACKSLASHES = 15;

function isEscapedJsonValueDelimiter(text: string, index: number): boolean {
  if (index >= text.length) return true;
  const ch = text.charCodeAt(index);
  return (
    ch === 32 ||
    ch === 9 ||
    ch === 10 ||
    ch === 13 ||
    ch === 44 ||
    ch === 125 ||
    ch === 93 ||
    ch === 34 ||
    ch === 92
  );
}

function isEscapedUnquotedStopChar(ch: number): boolean {
  return (
    ch === 32 ||
    ch === 9 ||
    ch === 10 ||
    ch === 13 ||
    ch === 44 ||
    ch === 125 ||
    ch === 93 ||
    ch === 91 ||
    ch === 123 ||
    ch === 34 ||
    ch === 39 ||
    ch === 92
  );
}

function readEscapedJsonKey(
  text: string,
  contentStart: number,
  bsCount: number,
): { end: number; content: string } | undefined {
  const len = text.length;
  const maxEnd = Math.min(len, contentStart + MAX_ESCAPED_JSON_KEY_CHARS + bsCount + 1);
  let p = contentStart;
  let backslashRun = 0;

  while (p < maxEnd) {
    const ch = text.charCodeAt(p);
    if (ch === 10 || ch === 13) return undefined;
    if (ch === 34) {
      const quoteBs = (backslashRun ^ (backslashRun + 1)) >>> 1;
      if (quoteBs === bsCount) {
        const contentEnd = p - bsCount;
        const contentLen = contentEnd - contentStart;
        if (contentLen < 1 || contentLen > MAX_ESCAPED_JSON_KEY_CHARS) return undefined;
        return { end: p + 1, content: text.slice(contentStart, contentEnd) };
      }
      if (quoteBs < bsCount) {
        return undefined;
      }
      backslashRun = 0;
      p += 1;
      continue;
    }
    if (ch === 92) {
      backslashRun += 1;
    } else {
      backslashRun = 0;
    }
    p += 1;
  }
  return undefined;
}

function readEscapedJsonStringValue(
  text: string,
  valStart: number,
  bsCount: number,
): { end: number; content: string } | undefined {
  const len = text.length;
  const openEnd = valStart + bsCount + 1;
  if (openEnd > len || text.charCodeAt(openEnd - 1) !== 34) return undefined;
  for (let i = valStart; i < valStart + bsCount; i += 1) {
    if (text.charCodeAt(i) !== 92) return undefined;
  }

  let p = openEnd;
  let backslashRun = 0;
  while (p < len) {
    const ch = text.charCodeAt(p);
    if (ch === 10 || ch === 13) {
      return { end: p, content: text.slice(openEnd, p) };
    }
    if (ch === 34) {
      const quoteBs = (backslashRun ^ (backslashRun + 1)) >>> 1;
      if (quoteBs === bsCount) {
        return { end: p + 1, content: text.slice(openEnd, p - bsCount) };
      }
      if (quoteBs < bsCount) {
        const truncEnd = p - quoteBs;
        return { end: truncEnd, content: text.slice(openEnd, truncEnd) };
      }
      backslashRun = 0;
      p += 1;
      continue;
    }
    if (ch === 92) {
      backslashRun += 1;
    } else {
      backslashRun = 0;
    }
    p += 1;
  }
  return { end: len, content: text.slice(openEnd, len) };
}

function redactEscapedJsonKvPairs(text: string): string {
  if (!text.includes('\\"') || !text.includes(':')) return text;

  const len = text.length;
  const replacements: { start: number; end: number; value: string }[] = [];
  let pos = 0;

  while (pos < len) {
    const idx = text.indexOf('\\"', pos);
    if (idx === -1) break;

    let bsStart = idx;
    while (bsStart > 0 && text.charCodeAt(bsStart - 1) === 92) {
      bsStart -= 1;
    }
    const quotePos = idx + 1;
    const bsCount = quotePos - bsStart;

    if (bsCount > MAX_ESCAPED_QUOTE_BACKSLASHES || (bsCount & (bsCount + 1)) !== 0) {
      pos = quotePos + 1;
      continue;
    }

    const keyToken = readEscapedJsonKey(text, quotePos + 1, bsCount);
    if (!keyToken || !isSensitiveKey(keyToken.content)) {
      pos = quotePos + 1;
      continue;
    }

    const colonPos = skipWs(text, keyToken.end);
    if (colonPos >= len || text.charCodeAt(colonPos) !== 58) {
      pos = quotePos + 1;
      continue;
    }

    const valStart = skipWs(text, colonPos + 1);
    if (valStart >= len) {
      break;
    }

    const quoteDelim = text.slice(bsStart, quotePos + 1);
    const replacement = `${quoteDelim}${REDACTED}${quoteDelim}`;

    const strVal = readEscapedJsonStringValue(text, valStart, bsCount);
    if (strVal) {
      if (strVal.content.length > 0 && !isAlreadyRedacted(strVal.content)) {
        replacements.push({ start: valStart, end: strVal.end, value: replacement });
      }
      pos = strVal.end;
      continue;
    }

    let primEnd = -1;
    if (text.startsWith('true', valStart) && isEscapedJsonValueDelimiter(text, valStart + 4)) {
      primEnd = valStart + 4;
    } else if (text.startsWith('false', valStart) && isEscapedJsonValueDelimiter(text, valStart + 5)) {
      primEnd = valStart + 5;
    } else if (text.startsWith('null', valStart) && isEscapedJsonValueDelimiter(text, valStart + 4)) {
      primEnd = valStart + 4;
    } else {
      const firstCh = text.charCodeAt(valStart);
      if (firstCh === 45 || (firstCh >= 48 && firstCh <= 57)) {
        JSON_NUMBER_STICKY_RE.lastIndex = valStart;
        const m = JSON_NUMBER_STICKY_RE.exec(text);
        if (m && isEscapedJsonValueDelimiter(text, valStart + m[0].length)) {
          primEnd = valStart + m[0].length;
        }
      }
    }

    if (primEnd !== -1) {
      replacements.push({ start: valStart, end: primEnd, value: replacement });
      pos = primEnd;
      continue;
    }

    REDACTED_TOKEN_STICKY_RE.lastIndex = valStart;
    const redMatch = REDACTED_TOKEN_STICKY_RE.exec(text);
    if (redMatch) {
      pos = valStart + redMatch[0].length;
      continue;
    }

    let unquotedEnd = valStart;
    while (unquotedEnd < len && !isEscapedUnquotedStopChar(text.charCodeAt(unquotedEnd))) {
      unquotedEnd += 1;
    }
    if (unquotedEnd > valStart) {
      replacements.push({ start: valStart, end: unquotedEnd, value: replacement });
      pos = unquotedEnd;
      continue;
    }

    pos = valStart;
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
  let truncated = false;
  let result = text;
  if (result.length > MAX_REDACT_INPUT_CHARS) {
    let end = MAX_REDACT_INPUT_CHARS - TRUNCATED_FOR_REDACTION.length;
    if (end > 0 && result.charCodeAt(end - 1) >= 0xd800 && result.charCodeAt(end - 1) <= 0xdbff) {
      end -= 1;
    }
    result = result.slice(0, end);
    truncated = true;
  }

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

  result = redactCliToolSecrets(result);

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

  if (result.includes('\\"')) {
    result = redactEscapedJsonKvPairs(result);
  }

  result = redactMultiwordPasswords(result);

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

  return truncated ? `${result}${TRUNCATED_FOR_REDACTION}` : result;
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
