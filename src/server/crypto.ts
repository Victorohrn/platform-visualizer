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

export function isEnterpriseMode(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.PV_ENTERPRISE_MODE?.trim().toLowerCase() === 'true';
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

export function loadAuditHmacKey(env: NodeJS.ProcessEnv = process.env): Buffer | undefined {
  const raw = readSecretFromEnvOrFile(env, 'AUDIT_HMAC_KEY', 'AUDIT_HMAC_KEY_FILE');
  if (!raw) return undefined;
  if (raw.length < 32) {
    throw new Error('AUDIT_HMAC_KEY must be at least 32 characters (for example: openssl rand -hex 32).');
  }
  return Buffer.from(raw, 'utf8');
}

export function assertStartupCryptoPolicy(env: NodeJS.ProcessEnv = process.env): void {
  const keys = loadEncryptionKeys(env);
  const hmacKey = loadAuditHmacKey(env);
  if (isEnterpriseMode(env)) {
    const policy = secretStoragePolicy(env);
    if (policy !== 'managed_only' && !keys) {
      throw new Error(
        'PV_ENTERPRISE_MODE=true requires PV_ENCRYPTION_KEY (or PV_ENCRYPTION_KEY_FILE) for encryption at rest, or PV_REQUIRE_MANAGED_SECRETS=true.',
      );
    }
    if (!hmacKey) {
      throw new Error(
        'PV_ENTERPRISE_MODE=true requires AUDIT_HMAC_KEY (or AUDIT_HMAC_KEY_FILE) for tamper-evident HMAC audit chaining.',
      );
    }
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
