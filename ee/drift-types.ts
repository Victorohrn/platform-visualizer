// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { z } from 'zod';
import {
  DRIFT_CHANNEL_TYPES,
  DRIFT_DELIVERY_STATUSES,
  DRIFT_RULE_TYPES,
  type DriftChannelType,
  type DriftDeliveryStatus,
  type DriftRuleType,
} from '../src/shared/ee.ts';

export { DRIFT_CHANNEL_TYPES, DRIFT_DELIVERY_STATUSES, DRIFT_RULE_TYPES };
export type { DriftChannelType, DriftDeliveryStatus, DriftRuleType };

export const driftRuleTypeSchema = z.enum(DRIFT_RULE_TYPES);
export const driftChannelTypeSchema = z.enum(DRIFT_CHANNEL_TYPES);
export const driftDeliveryStatusSchema = z.enum(DRIFT_DELIVERY_STATUSES);

/** Applies to an inline secret and to the value that an `env:` reference resolves to. */
export const MIN_SIGNING_SECRET_LENGTH = 16;

export const DRIFT_SEVERITIES = ['high', 'medium'] as const;
export type DriftSeverity = (typeof DRIFT_SEVERITIES)[number];
export const driftSeveritySchema = z.enum(DRIFT_SEVERITIES);

export const driftRulesSchema = z
  .array(driftRuleTypeSchema)
  .min(1, 'Select at least one drift rule.')
  .refine((rules) => new Set(rules).size === rules.length, {
    message: 'Drift rules must be unique.',
  });

export const driftChannelCreateSchema = z.object({
  name: z.string().trim().min(1).max(120),
  type: driftChannelTypeSchema,
  webhookUrl: z.string().trim().min(1).max(2048),
  signingSecret: z.string().max(512).optional(),
  enabled: z.boolean().default(true),
  rules: driftRulesSchema,
  cooldownMinutes: z.number().int().min(1).max(1440).default(60),
});
export type DriftChannelCreateInput = z.input<typeof driftChannelCreateSchema>;
export type DriftChannelCreate = z.output<typeof driftChannelCreateSchema>;

export const driftChannelUpdateSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  type: driftChannelTypeSchema.optional(),
  webhookUrl: z.string().trim().min(1).max(2048).optional(),
  signingSecret: z.string().max(512).optional(),
  enabled: z.boolean().optional(),
  rules: driftRulesSchema.optional(),
  cooldownMinutes: z.number().int().min(1).max(1440).optional(),
});
export type DriftChannelUpdateInput = z.input<typeof driftChannelUpdateSchema>;
export type DriftChannelUpdate = z.output<typeof driftChannelUpdateSchema>;

export const driftChannelSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  type: driftChannelTypeSchema,
  enabled: z.boolean(),
  rules: z.array(driftRuleTypeSchema),
  cooldownMinutes: z.number().int().min(1).max(1440),
  webhookPreview: z.string(),
  signingSecretConfigured: z.boolean(),
  createdAt: z.string(),
  updatedAt: z.string(),
  lastDeliveryAt: z.string().optional(),
  lastDeliveryStatus: driftDeliveryStatusSchema.optional(),
});
export type DriftChannelSummary = z.infer<typeof driftChannelSummarySchema>;

export const driftMetadataValueSchema = z.union([z.string(), z.number(), z.boolean()]);

export const driftEventSchema = z.object({
  id: z.string(),
  rule: driftRuleTypeSchema,
  fingerprint: z.string(),
  severity: driftSeveritySchema,
  title: z.string(),
  detail: z.string(),
  entityId: z.string().optional(),
  entityName: z.string().optional(),
  entityKind: z.string().optional(),
  /** When the change was seen. A retried delivery keeps it, unlike the payload's own timestamp. */
  detectedAt: z.string().optional(),
  metadata: z.record(z.string(), driftMetadataValueSchema).optional(),
});
export type DriftEvent = z.infer<typeof driftEventSchema>;

export const driftDeliverySchema = z.object({
  id: z.string(),
  channelId: z.string(),
  channelName: z.string(),
  channelType: driftChannelTypeSchema,
  timestamp: z.string(),
  test: z.boolean(),
  status: driftDeliveryStatusSchema,
  httpStatus: z.number().int().optional(),
  eventCount: z.number().int().nonnegative(),
  rules: z.array(driftRuleTypeSchema),
  summary: z.string(),
  error: z.string().optional(),
});
export type DriftDelivery = z.infer<typeof driftDeliverySchema>;

export const driftDeliveryPayloadSchema = z.object({
  schemaVersion: z.literal('pv-drift-alert/v1'),
  eventId: z.string(),
  timestamp: z.string(),
  organization: z.string(),
  test: z.boolean(),
  summary: z.string(),
  events: z.array(driftEventSchema),
});
export type DriftDeliveryPayload = z.infer<typeof driftDeliveryPayloadSchema>;

export const driftExposedEntitySnapshotSchema = z.object({
  id: z.string(),
  name: z.string(),
  kind: z.string(),
  exposureReason: z.enum(['both', 'perimeter_kind', 'external_link']),
  ports: z.array(z.string()),
  addresses: z.array(z.string()),
});
export type DriftExposedEntitySnapshot = z.infer<typeof driftExposedEntitySnapshotSchema>;

export const driftSpofSnapshotSchema = z.object({
  id: z.string(),
  name: z.string(),
  kind: z.string(),
  downCount: z.number().int().nonnegative(),
  atRiskCount: z.number().int().nonnegative(),
});
export type DriftSpofSnapshot = z.infer<typeof driftSpofSnapshotSchema>;

export const driftAccessFindingSnapshotSchema = z.object({
  fingerprint: z.string(),
  identityId: z.string(),
  identityName: z.string(),
  identityKind: z.string(),
  guest: z.boolean(),
  role: z.string(),
  level: z.string(),
  secrets: z.boolean(),
  targetIds: z.array(z.string()).default([]),
  scopeNames: z.array(z.string()),
  findingTitle: z.string(),
});
export type DriftAccessFindingSnapshot = z.infer<typeof driftAccessFindingSnapshotSchema>;

export const driftEntityStatusSnapshotSchema = z.object({
  id: z.string(),
  name: z.string(),
  kind: z.string(),
  status: z.enum(['up', 'down', 'unknown']),
});
export type DriftEntityStatusSnapshot = z.infer<typeof driftEntityStatusSnapshotSchema>;

export class DriftInputError extends Error {
  readonly statusCode = 400;
  readonly code: string;

  constructor(message: string, code = 'INPUT_ERROR') {
    super(message);
    this.name = 'DriftInputError';
    this.code = code;
  }
}

export class DriftNotFoundError extends Error {
  readonly statusCode = 404;
  readonly code = 'NOT_FOUND';

  constructor(message: string) {
    super(message);
    this.name = 'DriftNotFoundError';
  }
}

export class DriftForbiddenError extends Error {
  readonly statusCode = 403;
  readonly code: string;

  constructor(message: string, code = 'FORBIDDEN') {
    super(message);
    this.name = 'DriftForbiddenError';
    this.code = code;
  }
}

export const driftSnapshotSchema = z.object({
  exposed: z.record(z.string(), driftExposedEntitySnapshotSchema),
  spofs: z.record(z.string(), driftSpofSnapshotSchema),
  excessiveAccess: z.record(z.string(), driftAccessFindingSnapshotSchema),
  entityStatuses: z.record(z.string(), driftEntityStatusSnapshotSchema),
  lastDefiniteStatus: z.record(z.string(), z.enum(['up', 'down'])).default({}),
});
export type DriftSnapshot = z.infer<typeof driftSnapshotSchema>;
