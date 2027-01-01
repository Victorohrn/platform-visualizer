// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  isDemoMode,
  redactUrlCredentials,
  type EncryptionKeyRing,
} from '../src/server/crypto.ts';
import {
  assertSafeEgressUrl,
  isInsecureTlsAllowed,
  isLoopbackEgressAllowed,
} from '../src/server/egress.ts';
import { HttpError, request, type Reply, type RequestOptions } from '../src/server/io.ts';
import { redactText } from '../src/server/monitoring/redact.ts';
import type { Access } from '../src/shared/access.ts';
import type { Topology } from '../src/shared/model.ts';
import { captureDriftSnapshot, detectTopologyDrift, filterByCooldown } from './drift-detect.ts';
import { formatDriftPayload } from './drift-format.ts';
import {
  DriftStore,
  isDriftEnvReference,
  maskWebhookUrl,
  type DriftChannelCredentials,
  type EnvRefValidator,
} from './drift-store.ts';
import {
  DriftForbiddenError,
  DriftNotFoundError,
  type DriftChannelCreateInput,
  type DriftChannelSummary,
  type DriftChannelUpdateInput,
  type DriftDelivery,
  type DriftDeliveryPayload,
  type DriftEvent,
  type DriftRuleType,
} from './drift-types.ts';

export type DriftRequestFn = (url: string | URL, options?: RequestOptions) => Promise<Reply>;

export interface DriftAlertServiceOptions {
  db: DatabaseSync;
  encryptionKeys?: EncryptionKeyRing;
  env?: NodeJS.ProcessEnv;
  demoMode?: boolean;
  requestFn?: DriftRequestFn;
  now?: () => Date;
  getOrganization?: () => string;
  isFeatureEnabled?: () => boolean;
  assertEnvRef?: EnvRefValidator;
}

class BlockedDeliveryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BlockedDeliveryError';
  }
}

function buildDeliverySummary(events: readonly DriftEvent[], test: boolean): string {
  if (test) {
    return '[TEST] Platform Visualizer topology drift alert test delivery';
  }
  if (events.length === 1) {
    return events[0]!.title;
  }
  const highCount = events.filter((event) => event.severity === 'high').length;
  const highSuffix = highCount > 0 ? ` (${highCount} high severity)` : '';
  return `${events.length} topology drift events detected${highSuffix}`;
}

function sanitizeDeliveryError(
  error: unknown,
  resolvedUrl: string | undefined,
  signingSecret: string | undefined,
): string {
  let text = error instanceof Error ? error.message : String(error);
  if (resolvedUrl && resolvedUrl.length > 0) {
    const masked = maskWebhookUrl(resolvedUrl);
    text = text.split(resolvedUrl).join(masked);
    try {
      const parsed = new URL(resolvedUrl);
      if (parsed.pathname && parsed.pathname !== '/') {
        text = text.split(parsed.pathname).join('/•••');
      }
      if (parsed.search) {
        text = text.split(parsed.search).join('');
      }
    } catch {
      // Ignore unparseable URL when sanitizing error text.
    }
  }
  if (signingSecret && signingSecret.length > 0) {
    text = text.split(signingSecret).join('[REDACTED]');
  }
  text = redactText(redactUrlCredentials(text));
  return text.length > 500 ? `${text.slice(0, 499)}…` : text;
}

export class DriftAlertService {
  readonly store: DriftStore;
  private readonly env: NodeJS.ProcessEnv;
  private readonly demoModeFlag: boolean;
  private readonly requestFn: DriftRequestFn;
  private readonly now: () => Date;
  private readonly getOrganization: () => string;
  private readonly isFeatureEnabled: () => boolean;

  constructor(options: DriftAlertServiceOptions) {
    this.env = options.env ?? process.env;
    this.demoModeFlag = Boolean(options.demoMode);
    this.requestFn = options.requestFn ?? request;
    this.now = options.now ?? (() => new Date());
    this.getOrganization = options.getOrganization ?? (() => 'Platform Visualizer');
    this.isFeatureEnabled = options.isFeatureEnabled ?? (() => true);
    this.store = new DriftStore({
      db: options.db,
      ...(options.encryptionKeys ? { encryptionKeys: options.encryptionKeys } : {}),
      env: this.env,
      ...(options.assertEnvRef ? { assertEnvRef: options.assertEnvRef } : {}),
    });
  }

  private isDemo(): boolean {
    return this.demoModeFlag || isDemoMode(this.env);
  }

  private assertNotDemo(): void {
    if (this.isDemo()) {
      throw new DriftForbiddenError(
        'Topology drift alerts are disabled in demo mode.',
        'DEMO_MODE_DISABLED',
      );
    }
  }

  private assertEnabled(): void {
    if (!this.isFeatureEnabled()) {
      throw new DriftForbiddenError(
        'Topology drift alerts require a commercial license with the drift_alerts feature enabled.',
      );
    }
  }

  listChannels(): DriftChannelSummary[] {
    this.assertNotDemo();
    return this.store.listChannels();
  }

  createChannel(input: DriftChannelCreateInput): DriftChannelSummary {
    this.assertNotDemo();
    return this.store.createChannel(input, this.now().toISOString());
  }

  updateChannel(id: string, input: DriftChannelUpdateInput): DriftChannelSummary {
    this.assertNotDemo();
    return this.store.updateChannel(id, input, this.now().toISOString());
  }

  deleteChannel(id: string): boolean {
    this.assertNotDemo();
    return this.store.deleteChannel(id);
  }

  listDeliveries(limit = 50): DriftDelivery[] {
    this.assertNotDemo();
    return this.store.listDeliveries(limit);
  }

  rotateEncryptionKey(): { channelsUpdated: number } {
    this.assertNotDemo();
    return this.store.rotateEncryptionKey();
  }

  reconcileSecretsForPolicy(): {
    channelsEncrypted: number;
    reencrypted: number;
    encryptedPlaintext: number;
  } {
    this.assertNotDemo();
    return this.store.reconcileSecretsForPolicy();
  }

  private resolveChannelSecrets(
    channel: DriftChannelCredentials,
    captured: { webhookUrl?: string; signingSecret?: string },
  ): {
    webhookUrl: string;
    signingSecret?: string;
  } {
    let resolvedUrl = channel.webhookUrl;
    if (isDriftEnvReference(resolvedUrl)) {
      let varName: string;
      try {
        varName = this.store.validateEnvRef(resolvedUrl, 'webhookUrl');
      } catch (error) {
        throw new BlockedDeliveryError(error instanceof Error ? error.message : String(error));
      }
      const envVal = this.env[varName]?.trim();
      if (!envVal) {
        throw new Error(`Environment variable ${varName} for webhookUrl is not set or empty.`);
      }
      resolvedUrl = envVal;
    }
    captured.webhookUrl = resolvedUrl;

    let targetHost: string | undefined;
    try {
      targetHost = new URL(resolvedUrl).hostname || undefined;
    } catch {
      targetHost = undefined;
    }

    try {
      assertSafeEgressUrl(resolvedUrl, { env: this.env });
    } catch (error) {
      throw new BlockedDeliveryError(error instanceof Error ? error.message : String(error));
    }

    let resolvedSecret = channel.signingSecret;
    if (resolvedSecret && isDriftEnvReference(resolvedSecret)) {
      let varName: string;
      try {
        varName = this.store.validateEnvRef(resolvedSecret, 'signingSecret', targetHost);
      } catch (error) {
        throw new BlockedDeliveryError(error instanceof Error ? error.message : String(error));
      }
      const envVal = this.env[varName]?.trim();
      if (!envVal) {
        throw new Error(`Environment variable ${varName} for signingSecret is not set or empty.`);
      }
      resolvedSecret = envVal;
    }
    captured.signingSecret = resolvedSecret;

    return {
      webhookUrl: resolvedUrl,
      ...(resolvedSecret !== undefined ? { signingSecret: resolvedSecret } : {}),
    };
  }

  private async deliverToChannel(
    channel: DriftChannelCredentials,
    payload: DriftDeliveryPayload,
    nowIso: string,
    nowMs: number,
  ): Promise<DriftDelivery> {
    const uniqueRules: DriftRuleType[] = [...new Set(payload.events.map((event) => event.rule))];
    const captured: { webhookUrl?: string; signingSecret?: string } = {};

    try {
      const secrets = this.resolveChannelSecrets(channel, captured);

      const formatted = formatDriftPayload(channel.type, payload, secrets.signingSecret);
      const reply = await this.requestFn(secrets.webhookUrl, {
        method: 'POST',
        headers: formatted.headers,
        body: formatted.body,
        allowLoopback: isLoopbackEgressAllowed(this.env),
        allowPlainHttp: isInsecureTlsAllowed(this.env),
      });

      const delivery: DriftDelivery = {
        id: payload.eventId,
        channelId: channel.id,
        channelName: channel.name,
        channelType: channel.type,
        timestamp: nowIso,
        test: payload.test,
        status: 'succeeded',
        httpStatus: reply.status,
        eventCount: payload.events.length,
        rules: uniqueRules,
        summary: payload.summary,
      };
      this.store.recordDelivery(delivery);
      if (!payload.test) {
        this.store.setCooldownTimestamps(
          channel.id,
          payload.events.map((event) => event.fingerprint),
          nowMs,
        );
      }
      return delivery;
    } catch (error) {
      const isBlocked = error instanceof BlockedDeliveryError;
      const httpStatus = error instanceof HttpError ? error.status : undefined;
      const sanitizedError = sanitizeDeliveryError(error, captured.webhookUrl, captured.signingSecret);
      const delivery: DriftDelivery = {
        id: payload.eventId,
        channelId: channel.id,
        channelName: channel.name,
        channelType: channel.type,
        timestamp: nowIso,
        test: payload.test,
        status: isBlocked ? 'blocked' : 'failed',
        ...(httpStatus !== undefined ? { httpStatus } : {}),
        eventCount: payload.events.length,
        rules: uniqueRules,
        summary: payload.summary,
        error: sanitizedError,
      };
      this.store.recordDelivery(delivery);
      return delivery;
    }
  }

  async onTopologyUpdated(topology: Topology, access: Access): Promise<DriftDelivery[]> {
    if (this.isDemo() || !this.isFeatureEnabled()) {
      return [];
    }

    const nowDate = this.now();
    const nowIso = nowDate.toISOString();
    const nowMs = nowDate.getTime();
    const current = captureDriftSnapshot(topology, access);
    const previous = this.store.getBaseline();

    if (!previous) {
      this.store.saveBaseline(current, nowIso);
      return [];
    }

    const events = detectTopologyDrift(previous, current);
    this.store.saveBaseline(current, nowIso);
    if (events.length === 0) {
      return [];
    }

    const channels = this.store.listEnabledChannelCredentials();
    const deliveries: DriftDelivery[] = [];
    const organization = this.getOrganization();

    for (const channel of channels) {
      const ruleMatched = events.filter((event) => channel.rules.includes(event.rule));
      if (ruleMatched.length === 0) continue;

      const due = filterByCooldown(
        ruleMatched,
        channel.id,
        channel.cooldownMinutes,
        (chId, fingerprint) => this.store.getCooldownTimestamp(chId, fingerprint),
        nowMs,
      );
      if (due.length === 0) continue;

      const payload: DriftDeliveryPayload = {
        schemaVersion: 'pv-drift-alert/v1',
        eventId: randomUUID(),
        timestamp: nowIso,
        organization,
        test: false,
        summary: buildDeliverySummary(due, false),
        events: due,
      };

      const delivery = await this.deliverToChannel(channel, payload, nowIso, nowMs);
      deliveries.push(delivery);
    }

    return deliveries;
  }

  async testChannel(id: string): Promise<DriftDelivery> {
    this.assertNotDemo();
    this.assertEnabled();

    const channel = this.store.getChannelCredentials(id);
    if (!channel) {
      throw new DriftNotFoundError(`Drift alert channel "${id}" not found.`);
    }

    const nowDate = this.now();
    const nowIso = nowDate.toISOString();
    const nowMs = nowDate.getTime();
    const sampleRule: DriftRuleType = channel.rules[0] ?? 'new_internet_exposure';
    const sampleEvent: DriftEvent = {
      id: randomUUID(),
      rule: sampleRule,
      fingerprint: `test:${channel.id}`,
      severity: 'medium',
      title: 'Test topology drift alert',
      detail: 'This is a test alert sent from Platform Visualizer to verify drift channel delivery.',
      entityId: 'test-entity',
      entityName: 'example-service',
      entityKind: 'service',
      metadata: {
        test: true,
      },
    };

    const payload: DriftDeliveryPayload = {
      schemaVersion: 'pv-drift-alert/v1',
      eventId: randomUUID(),
      timestamp: nowIso,
      organization: this.getOrganization(),
      test: true,
      summary: buildDeliverySummary([sampleEvent], true),
      events: [sampleEvent],
    };

    return this.deliverToChannel(channel, payload, nowIso, nowMs);
  }
}
