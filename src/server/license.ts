import { createPublicKey, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import {
  COMMERCIAL_FEATURES,
  COMMERCIAL_FEATURE_CATALOG,
  DEFAULT_LICENSE_GRACE_DAYS,
  LICENSE_TIERS,
  LICENSE_TOKEN_PREFIX,
  MAX_LICENSE_GRACE_DAYS,
  isLicenseEntitlementActive,
  type CommercialFeature,
  type CommercialFeatureInfo,
  type LicenseEdition,
  type LicenseFeatureStatus,
  type LicensePayload,
  type LicenseState,
  type LicenseStatus,
} from '../shared/license.ts';
import { messageOf } from './connectors/contract.ts';
import { redactText } from './monitoring/redact.ts';

/**
 * Embedded Ed25519 public key (SPKI PEM) for offline license verification.
 * Private signing keys are never shipped in this repository or container image.
 */
export const EMBEDDED_LICENSE_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAe4W62955GVf9FLj/TwQUn3BMJBp0pcn2CtVcaxijGAw=
-----END PUBLIC KEY-----`;

const DAY_MS = 86_400_000;
const CLOCK_SKEW_TOLERANCE_MS = 5 * 60_000;
const MAX_TOKEN_BYTES = 16 * 1024;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const ED25519_SIGNATURE_BYTES = 64;

const isoTimestampSchema = z
  .string()
  .trim()
  .min(1)
  .refine((value) => Number.isFinite(Date.parse(value)), 'must be a valid ISO-8601 timestamp');

export const licensePayloadSchema = z
  .strictObject({
    licenseId: z.string().trim().min(1).max(128),
    org: z.string().trim().min(1).max(200),
    tier: z.enum(LICENSE_TIERS),
    features: z.array(z.string().trim().min(1).max(64)).max(64),
    maxWorkspaces: z.number().int().positive().max(100_000).optional(),
    issuedAt: isoTimestampSchema,
    expiresAt: isoTimestampSchema,
    graceDays: z.number().int().min(0).max(MAX_LICENSE_GRACE_DAYS).optional(),
  })
  .refine((payload) => Date.parse(payload.expiresAt) >= Date.parse(payload.issuedAt), {
    message: 'expiresAt must not be earlier than issuedAt',
    path: ['expiresAt'],
  });

export interface LoadedEeModule {
  readonly version: string;
  readonly features: readonly CommercialFeature[];
  readonly catalog: Readonly<Record<CommercialFeature, CommercialFeatureInfo>>;
  buildComplianceExport?: (input: unknown) => unknown;
  renderComplianceReportHtml?: (bundle: unknown) => { html: string; csp: string };
  createDriftAlertService?: (options: unknown) => unknown;
}

export class LicenseFeatureError extends Error {
  readonly feature: string;
  readonly licenseState: LicenseState;
  readonly tier: LicenseStatus['tier'];
  readonly edition: LicenseEdition;
  readonly eeModuleLoaded: boolean;

  constructor(
    message: string,
    details: {
      feature: string;
      licenseState: LicenseState;
      tier: LicenseStatus['tier'];
      edition: LicenseEdition;
      eeModuleLoaded: boolean;
    },
  ) {
    super(message);
    this.name = 'LicenseFeatureError';
    this.feature = details.feature;
    this.licenseState = details.licenseState;
    this.tier = details.tier;
    this.edition = details.edition;
    this.eeModuleLoaded = details.eeModuleLoaded;
  }
}

export interface VerifyLicenseOptions {
  publicKey?: string | KeyObject;
  now?: Date | (() => Date);
  eeModule?: LoadedEeModule | null;
  demoMode?: boolean;
}

export interface LoadLicenseOptions extends VerifyLicenseOptions {
  env?: NodeJS.ProcessEnv;
}

function resolveNow(now?: Date | (() => Date)): Date {
  if (typeof now === 'function') return now();
  return now ?? new Date();
}

function resolvePublicKey(publicKey?: string | KeyObject): KeyObject {
  if (publicKey && typeof publicKey !== 'string') {
    return publicKey;
  }
  return createPublicKey(publicKey ?? EMBEDDED_LICENSE_PUBLIC_KEY_PEM);
}

export function signLicensePayload(payload: LicensePayload, privateKey: string | KeyObject): string {
  const validated = licensePayloadSchema.parse(payload);
  const encodedPayload = Buffer.from(JSON.stringify(validated), 'utf8').toString('base64url');
  const signingInput = `${LICENSE_TOKEN_PREFIX}${encodedPayload}`;
  const signature = cryptoSign(null, Buffer.from(signingInput, 'ascii'), privateKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

function buildFeatureCatalog(
  activeFeatures: ReadonlySet<string>,
  eeModule: LoadedEeModule | null,
): LicenseFeatureStatus[] {
  const catalogSource = eeModule?.catalog ?? COMMERCIAL_FEATURE_CATALOG;
  const featureOrder = eeModule?.features ?? COMMERCIAL_FEATURES;
  return featureOrder.map((key) => {
    const info = catalogSource[key] ?? COMMERCIAL_FEATURE_CATALOG[key];
    return {
      key: info.key,
      label: info.label,
      description: info.description,
      minTier: info.minTier,
      enabled: activeFeatures.has(info.key),
    };
  });
}

function buildCommunityStatus(
  eeModule: LoadedEeModule | null,
  options?: { state?: 'community' | 'invalid'; reason?: string; demoMode?: boolean },
): LicenseStatus {
  const state = options?.state ?? 'community';
  return {
    edition: 'community',
    tier: 'community',
    state,
    eeModuleLoaded: eeModule !== null,
    ...(options?.demoMode ? { demoMode: true } : {}),
    features: [],
    licensedFeatures: [],
    catalog: buildFeatureCatalog(new Set(), eeModule),
    ...(options?.reason ? { reason: options.reason } : {}),
  };
}

export function verifyLicenseToken(token: string, options: VerifyLicenseOptions = {}): LicenseStatus {
  const eeModule = options.eeModule ?? null;
  const trimmed = token.trim();
  if (!trimmed) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License token is empty.',
      demoMode: options.demoMode,
    });
  }
  if (Buffer.byteLength(trimmed, 'utf8') > MAX_TOKEN_BYTES) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License token exceeds maximum allowed size.',
      demoMode: options.demoMode,
    });
  }
  if (!trimmed.startsWith(LICENSE_TOKEN_PREFIX)) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: `Malformed license token format (expected "${LICENSE_TOKEN_PREFIX}<payload>.<signature>").`,
      demoMode: options.demoMode,
    });
  }

  const body = trimmed.slice(LICENSE_TOKEN_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 2) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'Malformed license token segments.',
      demoMode: options.demoMode,
    });
  }
  const [payloadPart, signaturePart] = parts as [string, string];
  if (!payloadPart || !signaturePart || !BASE64URL_PATTERN.test(payloadPart) || !BASE64URL_PATTERN.test(signaturePart)) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License token contains invalid base64url encoding.',
      demoMode: options.demoMode,
    });
  }

  const signature = Buffer.from(signaturePart, 'base64url');
  if (signature.length !== ED25519_SIGNATURE_BYTES) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License signature has an invalid length.',
      demoMode: options.demoMode,
    });
  }

  let verified = false;
  try {
    const key = resolvePublicKey(options.publicKey);
    const signingInput = Buffer.from(`${LICENSE_TOKEN_PREFIX}${payloadPart}`, 'ascii');
    verified = cryptoVerify(null, signingInput, key, signature);
  } catch {
    verified = false;
  }

  if (!verified) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License signature verification failed.',
      demoMode: options.demoMode,
    });
  }

  let decodedJson: unknown;
  try {
    decodedJson = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
  } catch {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License payload is not valid JSON.',
      demoMode: options.demoMode,
    });
  }

  const parsed = licensePayloadSchema.safeParse(decodedJson);
  if (!parsed.success) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: `License payload is invalid: ${parsed.error.issues[0]?.message ?? 'schema mismatch'}.`,
      demoMode: options.demoMode,
    });
  }

  const payload = parsed.data;
  const nowMs = resolveNow(options.now).getTime();
  const issuedMs = Date.parse(payload.issuedAt);
  const expiresMs = Date.parse(payload.expiresAt);
  const graceDays = payload.graceDays ?? DEFAULT_LICENSE_GRACE_DAYS;
  const graceEndsMs = expiresMs + graceDays * DAY_MS;

  if (nowMs < issuedMs - CLOCK_SKEW_TOLERANCE_MS) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: 'License is not valid yet (issuedAt is in the future).',
      demoMode: options.demoMode,
    });
  }

  let state: LicenseState;
  let daysRemaining: number | undefined;
  let graceDaysRemaining: number | undefined;
  let reason: string | undefined;

  if (nowMs <= expiresMs) {
    state = 'active';
    daysRemaining = Math.max(0, Math.ceil((expiresMs - nowMs) / DAY_MS));
  } else if (graceDays > 0 && nowMs <= graceEndsMs) {
    state = 'grace';
    daysRemaining = 0;
    graceDaysRemaining = Math.max(1, Math.ceil((graceEndsMs - nowMs) / DAY_MS));
    reason = `License expired on ${payload.expiresAt}. Commercial features remain enabled during the ${graceDays}-day grace period (${graceDaysRemaining} day${graceDaysRemaining === 1 ? '' : 's'} left). Core read-only topology and monitoring remain unaffected.`;
  } else {
    state = 'expired';
    daysRemaining = 0;
    graceDaysRemaining = 0;
    reason = `License expired on ${payload.expiresAt} and the grace period has ended. Commercial features are disabled while core topology and monitoring remain available.`;
  }

  const licensedFeatures = [...new Set(payload.features)];
  const eeAvailableFeatures = new Set<string>(eeModule?.features ?? []);
  const activeFeatures =
    eeModule !== null && isLicenseEntitlementActive(state)
      ? licensedFeatures.filter((feature) => eeAvailableFeatures.has(feature))
      : [];
  const activeFeatureSet = new Set(activeFeatures);

  const edition: LicenseEdition =
    eeModule !== null && payload.tier !== 'community' && isLicenseEntitlementActive(state)
      ? 'enterprise'
      : 'community';

  if (eeModule === null && payload.tier !== 'community' && isLicenseEntitlementActive(state) && !reason) {
    reason = 'Valid license detected, but this Community build does not include commercial ee/ modules.';
  }

  return {
    edition,
    tier: payload.tier,
    state,
    eeModuleLoaded: eeModule !== null,
    ...(options.demoMode ? { demoMode: true } : {}),
    licenseId: payload.licenseId,
    org: payload.org,
    issuedAt: payload.issuedAt,
    expiresAt: payload.expiresAt,
    graceDays,
    graceEndsAt: new Date(graceEndsMs).toISOString(),
    ...(daysRemaining !== undefined ? { daysRemaining } : {}),
    ...(graceDaysRemaining !== undefined ? { graceDaysRemaining } : {}),
    ...(payload.maxWorkspaces !== undefined ? { maxWorkspaces: payload.maxWorkspaces } : {}),
    features: activeFeatures,
    licensedFeatures,
    catalog: buildFeatureCatalog(activeFeatureSet, eeModule),
    ...(reason ? { reason } : {}),
  };
}

function readRawLicenseFromEnv(env: NodeJS.ProcessEnv): { token?: string; error?: string } {
  const filePath = env.PV_LICENSE_FILE?.trim();
  if (filePath) {
    try {
      const content = readFileSync(filePath, 'utf8').trim();
      if (!content) {
        return { error: 'PV_LICENSE_FILE points to an empty file.' };
      }
      return { token: content };
    } catch {
      return { error: 'PV_LICENSE_FILE could not be read.' };
    }
  }
  const direct = env.PV_LICENSE_KEY;
  if (direct !== undefined) {
    const trimmed = direct.trim();
    if (!trimmed) {
      return {};
    }
    return { token: trimmed };
  }
  return {};
}

function warnEeModuleLoadFailed(path: string, reason: string): void {
  console.warn(JSON.stringify({ type: 'ee_module_load_failed', path, reason: redactText(reason) }));
}

export async function loadEeModule(
  eeEntryPath = resolve(import.meta.dirname, '../../ee/index.ts'),
): Promise<LoadedEeModule | null> {
  if (!existsSync(eeEntryPath)) {
    return null;
  }
  try {
    const loaded = (await import(pathToFileURL(eeEntryPath).href)) as {
      default?: LoadedEeModule;
      eeModule?: LoadedEeModule;
    };
    const mod = loaded.eeModule ?? loaded.default;
    if (!mod || !Array.isArray(mod.features)) {
      warnEeModuleLoadFailed(eeEntryPath, 'The module has no valid eeModule or default export.');
      return null;
    }
    return mod;
  } catch (error) {
    warnEeModuleLoadFailed(eeEntryPath, messageOf(error));
    return null;
  }
}

export function resolveLicenseStatus(options: LoadLicenseOptions = {}): LicenseStatus {
  const env = options.env ?? process.env;
  const eeModule = options.eeModule ?? null;
  const source = readRawLicenseFromEnv(env);
  if (source.error) {
    return buildCommunityStatus(eeModule, {
      state: 'invalid',
      reason: source.error,
      demoMode: options.demoMode,
    });
  }
  if (!source.token) {
    return buildCommunityStatus(eeModule, {
      state: 'community',
      demoMode: options.demoMode,
    });
  }
  return verifyLicenseToken(source.token, options);
}

export class LicenseManager {
  private readonly env: NodeJS.ProcessEnv;
  private readonly publicKey?: string | KeyObject;
  private readonly now?: Date | (() => Date);
  private readonly loadedEeModule: LoadedEeModule | null;
  private readonly demoMode: boolean;

  constructor(options: LoadLicenseOptions = {}) {
    this.env = options.env ?? process.env;
    this.publicKey = options.publicKey;
    this.now = options.now;
    this.loadedEeModule = options.eeModule ?? null;
    this.demoMode = options.demoMode ?? false;
  }

  status(): LicenseStatus {
    return resolveLicenseStatus({
      env: this.env,
      publicKey: this.publicKey,
      now: this.now,
      eeModule: this.loadedEeModule,
      demoMode: this.demoMode,
    });
  }

  eeModule(): LoadedEeModule | null {
    return this.loadedEeModule;
  }

  hasFeature(feature: CommercialFeature | string): boolean {
    return this.status().features.includes(feature);
  }

  assertFeature(feature: CommercialFeature | string): LicenseStatus {
    const current = this.status();
    if (current.features.includes(feature)) {
      return current;
    }
    let detail: string;
    if (!current.eeModuleLoaded) {
      detail = `Commercial feature "${feature}" is not available in this Community build (ee/ module is not installed).`;
    } else if (current.state === 'expired') {
      detail = `Commercial feature "${feature}" is disabled because the license has expired past its grace period.`;
    } else if (current.state === 'invalid') {
      detail = `Commercial feature "${feature}" is disabled because the configured license key is invalid.`;
    } else if (current.state === 'community') {
      detail = `Commercial feature "${feature}" requires a valid Platform Visualizer commercial license.`;
    } else {
      detail = `Commercial feature "${feature}" is not included in the active "${current.tier}" license.`;
    }
    throw new LicenseFeatureError(detail, {
      feature,
      licenseState: current.state,
      tier: current.tier,
      edition: current.edition,
      eeModuleLoaded: current.eeModuleLoaded,
    });
  }
}

export function requireLicenseFeature(license: LicenseManager, feature: CommercialFeature | string): LicenseStatus {
  return license.assertFeature(feature);
}
