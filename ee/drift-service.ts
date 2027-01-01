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
import { request, type Reply, type RequestOptions } from '../src/server/io.ts';
import { redactText } from '../src/server/monitoring/redact.ts';
import type { Access } from '../src/shared/access.ts';
import type { Topology } from '../src/shared/model.ts';
import {
  captureDriftSnapshot,
  compareDriftEvents,
  detectTopologyDrift,
  driftEventSubjects,
  filterByCooldown,
} from './drift-detect.ts';
import { formatDriftPayload } from './drift-format.ts';
import {
  DriftStore,
  isDriftEnvReference,
  maskUrlInText,
  type DriftChannelCredentials,
  type EnvRefValidator,
} from './drift-store.ts';
import {
  DriftForbiddenError,
  DriftNotFoundError,
  MIN_SIGNING_SECRET_LENGTH,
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

/** `HttpError` and other HTTP clients carry the response status in a numeric `status`. */
function upstreamStatus(error: unknown): number | undefined {
  const status = (error as { status?: unknown } | null | undefined)?.status;
  return typeof status === 'number' ? status : undefined;
}

interface ResolvedSecrets {
  webhookUrl?: string;
  webhookFromEnv?: boolean;
  signingSecret?: string;
}

function describeDeliveryError(error: unknown, secrets: ResolvedSecrets): string {
  const status = upstreamStatus(error);
  if (status !== undefined) {
    // The message of an HTTP error can hold the response body and the resolved host.
    return `Webhook endpoint answered HTTP ${status}`;
  }

  const code = (error as { code?: unknown } | null | undefined)?.code;
  let text = error instanceof Error ? error.message : String(error);
  if (typeof code === 'string' && (secrets.webhookFromEnv || !text)) {
    // Node puts the resolved address or the names in the certificate in the message.
    text = `Webhook request failed (${code})`;
  }
  if (secrets.signingSecret) {
    text = text.split(secrets.signingSecret).join('[REDACTED]');
  }
  if (secrets.webhookUrl) {
    text = maskUrlInText(text, secrets.webhookUrl, Boolean(secrets.webhookFromEnv));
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
  private deliveryDrainChain: Promise<unknown> = Promise.resolve();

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

  eraseIdentityData(identifier: string): number {
    return this.isDemo() ? 0 : this.store.eraseIdentityData(identifier);
  }

  pruneRetention(cutoffIso: string): number {
    return this.isDemo() ? 0 : this.store.pruneRetention(cutoffIso);
  }

  private resolveChannelSecrets(
    channel: DriftChannelCredentials,
    captured: ResolvedSecrets,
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
      captured.webhookFromEnv = true;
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
      if (envVal.length < MIN_SIGNING_SECRET_LENGTH) {
        throw new BlockedDeliveryError(
          `Environment variable ${varName} for signingSecret must have at least ${MIN_SIGNING_SECRET_LENGTH} characters.`,
        );
      }
      resolvedSecret = envVal;
    }
    captured.signingSecret = resolvedSecret;

    return {
      webhookUrl: resolvedUrl,
      ...(resolvedSecret !== undefined ? { signingSecret: resolvedSecret } : {}),
    };
  }

  /** Loads the credentials itself, so they are never older than the delivery they are used for. */
  private async deliverToChannel(
    channel: DriftChannelSummary,
    payload: DriftDeliveryPayload,
  ): Promise<DriftDelivery> {
    const captured: ResolvedSecrets = {};
    const startEpoch = this.store.erasureEpoch();
    let outcome: Pick<DriftDelivery, 'status' | 'httpStatus' | 'error'>;

    try {
      const credentials = this.store.getChannelCredentials(channel.id);
      if (!credentials) throw new DriftNotFoundError(`Drift alert channel "${channel.id}" not found.`);
      const secrets = this.resolveChannelSecrets(credentials, captured);
      const formatted = formatDriftPayload(credentials.type, payload, secrets.signingSecret);
      const reply = await this.requestFn(secrets.webhookUrl, {
        method: 'POST',
        headers: formatted.headers,
        body: formatted.body,
        allowLoopback: isLoopbackEgressAllowed(this.env),
        allowPlainHttp: isInsecureTlsAllowed(this.env),
        redactErrorBody: true,
      });
      outcome = { status: 'succeeded', httpStatus: reply.status };
    } catch (error) {
      const httpStatus = upstreamStatus(error);
      outcome = {
        status: error instanceof BlockedDeliveryError ? 'blocked' : 'failed',
        ...(httpStatus !== undefined ? { httpStatus } : {}),
        error: describeDeliveryError(error, captured),
      };
    }

    const delivery: DriftDelivery = {
      id: payload.eventId,
      channelId: channel.id,
      channelName: channel.name,
      channelType: channel.type,
      timestamp: payload.timestamp,
      test: payload.test,
      eventCount: payload.events.length,
      rules: [...new Set(payload.events.map((event) => event.rule))],
      summary: this.store.erasuresSince(startEpoch).scrub(payload.summary),
      ...outcome,
    };
    this.store.recordDelivery(delivery);
    return delivery;
  }

  /**
   * Queues the drift in the database before the first await, so a slow webhook or a shutdown cannot
   * lose a transition. Only the sending waits for earlier calls.
   */
  async onTopologyUpdated(topology: Topology, access: Access): Promise<DriftDelivery[]> {
    if (this.isDemo() || !this.isFeatureEnabled()) {
      return [];
    }
    this.queueDrift(topology, access);
    const drain = this.deliveryDrainChain.then(() => this.drainPendingEvents());
    this.deliveryDrainChain = drain.catch(() => undefined);
    return drain;
  }

  private queueDrift(topology: Topology, access: Access): void {
    const nowDate = this.now();
    const nowMs = nowDate.getTime();
    const previous = this.store.getBaseline();
    const current = captureDriftSnapshot(topology, access, previous);
    const events = previous ? detectTopologyDrift(previous, current, nowDate) : [];

    const candidates = this.store.listChannels().filter((channel) => channel.enabled);
    const queued = candidates.map((channel) => ({
      channelId: channel.id,
      events: filterByCooldown(
        events.filter((event) => channel.rules.includes(event.rule)),
        channel.id,
        channel.cooldownMinutes,
        (channelId, fingerprint) => this.store.getCooldownTimestamp(channelId, fingerprint),
        nowMs,
      ),
    }));
    this.store.commitDrift(current, queued, nowDate.toISOString());
  }

  private async drainPendingEvents(): Promise<DriftDelivery[]> {
    // The license can expire while this drain waits for an earlier one.
    if (!this.isFeatureEnabled()) return [];
    const deliveries: DriftDelivery[] = [];
    const organization = this.getOrganization();

    for (const { id } of this.store.listChannels()) {
      // An admin can change, disable, or delete the channel while an earlier delivery is in flight.
      const channel = this.store.getChannelSummary(id);
      if (!channel?.enabled) continue;

      const due = this.store
        .listPendingEvents(id)
        .filter((event) => channel.rules.includes(event.rule))
        .sort(compareDriftEvents);
      if (due.length === 0) continue;

      const startEpoch = this.store.erasureEpoch();
      const sentAt = this.now();
      const delivery = await this.deliverToChannel(channel, {
        schemaVersion: 'pv-drift-alert/v1',
        eventId: randomUUID(),
        timestamp: sentAt.toISOString(),
        organization,
        test: false,
        summary: buildDeliverySummary(due, false),
        events: due,
      });
      if (delivery.status === 'succeeded') {
        const erasures = this.store.erasuresSince(startEpoch);
        this.store.completePendingEvents(
          id,
          due.map((event) => ({
            fingerprint: event.fingerprint,
            eventId: event.id,
            subjects: driftEventSubjects(event),
            recordCooldown: !erasures.matchesEvent(event),
          })),
          sentAt.getTime(),
        );
      } else {
        this.store.trimPendingEvents(id);
      }
      deliveries.push(delivery);
    }

    return deliveries;
  }

  async testChannel(id: string): Promise<DriftDelivery> {
    this.assertNotDemo();
    this.assertEnabled();

    const channel = this.store.getChannelSummary(id);
    if (!channel) {
      throw new DriftNotFoundError(`Drift alert channel "${id}" not found.`);
    }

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
      timestamp: this.now().toISOString(),
      organization: this.getOrganization(),
      test: true,
      summary: buildDeliverySummary([sampleEvent], true),
      events: [sampleEvent],
    };

    return this.deliverToChannel(channel, payload);
  }
}
