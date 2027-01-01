import { createCipheriv, createDecipheriv, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';

const ENC_PREFIX = 'enc:v1:';
const SCRYPT_PREFIX = 'scrypt:v1:';
const AES_KEY_BYTES = 32;
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const SCRYPT_SALT_BYTES = 16;
const SCRYPT_KEY_BYTES = 32;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 } as const;

export type SecretStoragePolicy = 'managed_only' | 'encrypted_required' | 'optional';

export interface EncryptionKeyRing {
  primary: Buffer;
  previous?: Buffer;
}

export interface AuditHmacKeyRing {
  primary: Buffer;
  previous?: Buffer;
}

const RESERVED_INTERNAL_ENV_PREFIXES = [
  'PV_ENCRYPTION_KEY',
  'PV_ENTERPRISE_MODE',
  'PV_LICENSE_',
  'PV_DEMO_',
  'PV_REQUIRE_',
  'PV_ALLOW_',
  'PV_DISALLOW_',
  'PV_ALLOWED_',
  'PV_REDACT_',
  'PV_TRUSTED_',
];

export function isEnterpriseMode(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env.PV_ENTERPRISE_MODE?.trim();
  if (!raw) return false;
  const normalized = raw.toLowerCase();
  if (normalized === 'true') return true;
  if (normalized === 'false') return false;
  throw new Error(
    `PV_ENTERPRISE_MODE="${raw}" is invalid. Use "true" or "false" (never silently downgraded).`,
  );
}

export function isDemoMode(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = env.PV_DEMO_MODE?.trim();
  if (!raw) return false;
  const normalized = raw.toLowerCase();
  if (normalized === 'true') return true;
  if (normalized === 'false') return false;
  throw new Error(`PV_DEMO_MODE="${raw}" is invalid. Use "true" or "false".`);
}

export function assertStartupDemoPolicy(env: NodeJS.ProcessEnv = process.env): void {
  if (isDemoMode(env) && isEnterpriseMode(env)) {
    throw new Error('PV_DEMO_MODE=true cannot be combined with PV_ENTERPRISE_MODE=true.');
  }
}

export function secretStoragePolicy(env: NodeJS.ProcessEnv = process.env): SecretStoragePolicy {
  if (env.PV_REQUIRE_MANAGED_SECRETS?.trim().toLowerCase() === 'true') {
    return 'managed_only';
  }
  if (env.PV_REQUIRE_ENCRYPTION_AT_REST?.trim().toLowerCase() === 'true' || isEnterpriseMode(env)) {
    return 'encrypted_required';
  }
  return 'optional';
}

function readSecretFromEnvOrFile(
  env: NodeJS.ProcessEnv,
  valueVar: string,
  fileVar: string,
): string | undefined {
  const filePath = env[fileVar]?.trim();
  if (filePath) {
    const content = readFileSync(filePath, 'utf8').trim();
    if (!content) {
      throw new Error(`${fileVar} points to an empty file.`);
    }
    return content;
  }
  const direct = env[valueVar]?.trim();
  return direct || undefined;
}

export function parseAes256Key(raw: string, sourceName: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  const fromBase64 = Buffer.from(trimmed, 'base64');
  if (fromBase64.length === AES_KEY_BYTES && /^[A-Za-z0-9+/=-]+$/.test(trimmed)) {
    return fromBase64;
  }
  throw new Error(
    `${sourceName} must be a 32-byte key encoded as 64 hex characters or 44-character base64 (for example: openssl rand -hex 32).`,
  );
}

export function loadEncryptionKeys(env: NodeJS.ProcessEnv = process.env): EncryptionKeyRing | undefined {
  const rawPrimary = readSecretFromEnvOrFile(env, 'PV_ENCRYPTION_KEY', 'PV_ENCRYPTION_KEY_FILE');
  const rawPrevious = readSecretFromEnvOrFile(env, 'PV_ENCRYPTION_KEY_PREVIOUS', 'PV_ENCRYPTION_KEY_PREVIOUS_FILE');
  if (!rawPrimary) {
    if (rawPrevious) {
      throw new Error('PV_ENCRYPTION_KEY_PREVIOUS requires PV_ENCRYPTION_KEY (or PV_ENCRYPTION_KEY_FILE) to be set.');
    }
    return undefined;
  }
  const primary = parseAes256Key(rawPrimary, 'PV_ENCRYPTION_KEY');
  const previous = rawPrevious ? parseAes256Key(rawPrevious, 'PV_ENCRYPTION_KEY_PREVIOUS') : undefined;
  return { primary, ...(previous ? { previous } : {}) };
}

function parseHmacKey(raw: string, sourceName: string): Buffer {
  if (raw.length < 32) {
    throw new Error(`${sourceName} must be at least 32 characters (for example: openssl rand -hex 32).`);
  }
  return Buffer.from(raw, 'utf8');
}

export function loadAuditHmacKeys(env: NodeJS.ProcessEnv = process.env): AuditHmacKeyRing | undefined {
  const rawPrimary = readSecretFromEnvOrFile(env, 'AUDIT_HMAC_KEY', 'AUDIT_HMAC_KEY_FILE');
  const rawPrevious = readSecretFromEnvOrFile(env, 'AUDIT_HMAC_KEY_PREVIOUS', 'AUDIT_HMAC_KEY_PREVIOUS_FILE');
  if (!rawPrimary) {
    if (rawPrevious) {
      throw new Error('AUDIT_HMAC_KEY_PREVIOUS requires AUDIT_HMAC_KEY (or AUDIT_HMAC_KEY_FILE) to be set.');
    }
    return undefined;
  }
  const primary = parseHmacKey(rawPrimary, 'AUDIT_HMAC_KEY');
  const previous = rawPrevious ? parseHmacKey(rawPrevious, 'AUDIT_HMAC_KEY_PREVIOUS') : undefined;
  return { primary, ...(previous ? { previous } : {}) };
}

export function loadAuditHmacKey(env: NodeJS.ProcessEnv = process.env): Buffer | undefined {
  return loadAuditHmacKeys(env)?.primary;
}

export function assertStartupCryptoPolicy(env: NodeJS.ProcessEnv = process.env): void {
  assertStartupDemoPolicy(env);
  const keys = loadEncryptionKeys(env);
  const hmacKeys = loadAuditHmacKeys(env);
  if (isEnterpriseMode(env)) {
    const policy = secretStoragePolicy(env);
    if (policy !== 'managed_only' && !keys) {
      throw new Error(
        'PV_ENTERPRISE_MODE=true requires PV_ENCRYPTION_KEY (or PV_ENCRYPTION_KEY_FILE) for encryption at rest, or PV_REQUIRE_MANAGED_SECRETS=true.',
      );
    }
    if (!hmacKeys) {
      throw new Error(
        'PV_ENTERPRISE_MODE=true requires AUDIT_HMAC_KEY (or AUDIT_HMAC_KEY_FILE) for tamper-evident HMAC audit chaining.',
      );
    }
  }
}

export function assertAllowedEnvSecretRef(
  name: string,
  context: { scope: 'connector' | 'ai' | 'drift_alert'; connectorType?: string; targetHost?: string },
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (RESERVED_INTERNAL_ENV_PREFIXES.some((prefix) => name === prefix || name.startsWith(prefix))) {
    throw new Error(
      `Environment variable ${name} is reserved for Platform Visualizer internals and cannot be referenced in ${context.scope} configuration.`,
    );
  }

  const enterprise = isEnterpriseMode(env);
  const rawAllowlist = env.PV_ALLOWED_ENV_REFS?.trim();
  if (rawAllowlist) {
    const rules = rawAllowlist
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean);
    let matched = false;
    for (const rule of rules) {
      const eq = rule.indexOf('=');
      if (eq === -1) {
        if (!enterprise && rule === name) {
          matched = true;
          break;
        }
        continue;
      }
      const varName = rule.slice(0, eq).trim();
      const binding = rule.slice(eq + 1).trim();
      if (varName !== name) continue;
      if (binding.startsWith('type:') && context.connectorType && binding.slice(5).toLowerCase() === context.connectorType.toLowerCase()) {
        matched = true;
        break;
      }
      if (binding.startsWith('host:') && context.targetHost && binding.slice(5).toLowerCase() === context.targetHost.toLowerCase()) {
        matched = true;
        break;
      }
      if (binding === 'ai' && context.scope === 'ai') {
        matched = true;
        break;
      }
      if ((binding === 'drift_alert' || binding === 'drift') && context.scope === 'drift_alert') {
        matched = true;
        break;
      }
    }
    if (!matched) {
      throw new Error(
        `Environment variable ${name} is not permitted for this ${context.scope} target by PV_ALLOWED_ENV_REFS.`,
      );
    }
    return;
  }

  if (enterprise) {
    const exampleBinding =
      context.scope === 'drift_alert'
        ? `${name}=drift_alert or ${name}=host:hooks.slack.com`
        : `${name}=type:${context.connectorType ?? 'kubernetes'} or ${name}=host:api.corp.example or ${name}=ai`;
    throw new Error(
      `In PV_ENTERPRISE_MODE=true, env: references require an explicit target binding in PV_ALLOWED_ENV_REFS (for example ${exampleBinding}).`,
    );
  }
}

export function isEncryptedSecret(value: string): boolean {
  return value.startsWith(ENC_PREFIX);
}

export function encryptSecret(plaintext: string, key: Buffer, aad: string): string {
  const iv = randomBytes(GCM_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: GCM_TAG_BYTES });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${ciphertext.toString('base64url')}`;
}

function tryDecryptWithKey(
  iv: Buffer,
  tag: Buffer,
  ciphertext: Buffer,
  key: Buffer,
  aad: string,
): string | undefined {
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: GCM_TAG_BYTES });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return undefined;
  }
}

export function decryptSecret(
  stored: string,
  keys: EncryptionKeyRing | undefined,
  aad: string,
): { plaintext: string; needsReencrypt: boolean } {
  if (!isEncryptedSecret(stored)) {
    return { plaintext: stored, needsReencrypt: Boolean(keys && stored.length > 0) };
  }
  if (!keys) {
    throw new Error('Encrypted secret cannot be decrypted because PV_ENCRYPTION_KEY is not configured.');
  }
  const body = stored.slice(ENC_PREFIX.length);
  const parts = body.split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted secret envelope.');
  }
  const iv = Buffer.from(parts[0]!, 'base64url');
  const tag = Buffer.from(parts[1]!, 'base64url');
  const ciphertext = Buffer.from(parts[2]!, 'base64url');
  if (iv.length !== GCM_IV_BYTES || tag.length !== GCM_TAG_BYTES) {
    throw new Error('Malformed encrypted secret parameters.');
  }
  const primaryResult = tryDecryptWithKey(iv, tag, ciphertext, keys.primary, aad);
  if (primaryResult !== undefined) {
    return { plaintext: primaryResult, needsReencrypt: false };
  }
  if (keys.previous) {
    const prevResult = tryDecryptWithKey(iv, tag, ciphertext, keys.previous, aad);
    if (prevResult !== undefined) {
      return { plaintext: prevResult, needsReencrypt: true };
    }
  }
  throw new Error('Failed to decrypt stored secret with configured encryption key(s).');
}

export function isHashedPushToken(value: string): boolean {
  return value.startsWith(SCRYPT_PREFIX);
}

export function hashPushToken(token: string): string {
  const salt = randomBytes(SCRYPT_SALT_BYTES);
  const derived = scryptSync(token, salt, SCRYPT_KEY_BYTES, SCRYPT_PARAMS);
  return `${SCRYPT_PREFIX}${salt.toString('base64url')}:${derived.toString('base64url')}`;
}

export function verifyHashedPushToken(stored: string, candidate: string): boolean {
  if (!isHashedPushToken(stored)) return false;
  const parts = stored.slice(SCRYPT_PREFIX.length).split(':');
  if (parts.length !== 2) return false;
  const salt = Buffer.from(parts[0]!, 'base64url');
  const expected = Buffer.from(parts[1]!, 'base64url');
  if (salt.length !== SCRYPT_SALT_BYTES || expected.length !== SCRYPT_KEY_BYTES) return false;
  const actual = scryptSync(candidate, salt, SCRYPT_KEY_BYTES, SCRYPT_PARAMS);
  return timingSafeEqual(actual, expected);
}

export function isEnvReference(value: string): boolean {
  return /^env:[A-Za-z_][A-Za-z0-9_]*$/.test(value.trim());
}

export function redactUrlCredentials(value: string): string {
  return value.replace(
    /\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+)(?::([^/\s@]*))?@/gi,
    '$1[REDACTED]@',
  );
}
