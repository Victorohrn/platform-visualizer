// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { createHmac, timingSafeEqual } from 'node:crypto';
import type {
  DriftChannelType,
  DriftDeliveryPayload,
  DriftEvent,
  DriftRuleType,
} from './drift-types.ts';

export interface FormattedDriftPayload {
  body: string;
  headers: Record<string, string>;
}

const MAX_DISPLAY_EVENTS = 15;

function ruleLabel(rule: DriftRuleType): string {
  switch (rule) {
    case 'new_internet_exposure':
      return 'New Internet Exposure';
    case 'new_spof':
      return 'New Single Point of Failure';
    case 'new_excessive_access':
      return 'New Excessive Access';
    case 'entity_status_regression':
      return 'Entity Status Regression';
    default: {
      const exhaustive: never = rule;
      throw new Error(`Unhandled drift rule: ${String(exhaustive)}`);
    }
  }
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, Math.max(0, maxLen - 1))}…`;
}

function formatSlackPayload(payload: DriftDeliveryPayload): string {
  const headerPrefix = payload.test ? '[TEST] ' : '';
  const headerText = truncateText(`${headerPrefix}Platform Visualizer Topology Drift Alert`, 150);
  const displayed = payload.events.slice(0, MAX_DISPLAY_EVENTS);
  const overflow = payload.events.length - displayed.length;

  const blocks: Record<string, unknown>[] = [
    {
      type: 'header',
      text: {
        type: 'plain_text',
        text: headerText,
        emoji: false,
      },
    },
    {
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `*Summary:* ${payload.summary}`,
      },
      fields: [
        { type: 'mrkdwn', text: `*Organization:*\n${payload.organization}` },
        { type: 'mrkdwn', text: `*Events:*\n${payload.events.length}` },
        { type: 'mrkdwn', text: `*Timestamp:*\n${payload.timestamp}` },
        { type: 'mrkdwn', text: `*Mode:*\n${payload.test ? 'Test delivery' : 'Live alert'}` },
      ],
    },
    { type: 'divider' },
  ];

  for (const event of displayed) {
    const severityTag = event.severity === 'high' ? 'HIGH' : 'MEDIUM';
    const entityMeta =
      event.entityName && event.entityKind
        ? `\n_Entity:_ ${event.entityName} (${event.entityKind})`
        : '';
    blocks.push({
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `*[${severityTag}] ${ruleLabel(event.rule)}* — ${event.title}\n${event.detail}${entityMeta}`,
      },
    });
  }

  if (overflow > 0) {
    blocks.push({
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `_…and ${overflow} additional drift ${overflow === 1 ? 'event' : 'events'}._`,
      },
    });
  }

  blocks.push({
    type: 'context',
    elements: [
      {
        type: 'mrkdwn',
        text: `Platform Visualizer Drift Alerts | Schema: ${payload.schemaVersion} | Event ID: ${payload.eventId}`,
      },
    ],
  });

  return JSON.stringify({
    text: `${headerPrefix}${payload.summary}`,
    blocks,
  });
}

function formatTeamsEventContainer(event: DriftEvent): Record<string, unknown> {
  const severityTag = event.severity === 'high' ? 'HIGH' : 'MEDIUM';
  const items: Record<string, unknown>[] = [
    {
      type: 'TextBlock',
      text: `[${severityTag}] ${ruleLabel(event.rule)} — ${event.title}`,
      weight: 'Bolder',
      color: event.severity === 'high' ? 'Attention' : 'Warning',
      wrap: true,
    },
    {
      type: 'TextBlock',
      text: event.detail,
      wrap: true,
      spacing: 'Small',
    },
  ];
  if (event.entityName && event.entityKind) {
    items.push({
      type: 'TextBlock',
      text: `Entity: ${event.entityName} (${event.entityKind})`,
      isSubtle: true,
      size: 'Small',
      wrap: true,
      spacing: 'None',
    });
  }
  return {
    type: 'Container',
    separator: true,
    spacing: 'Medium',
    items,
  };
}

function formatTeamsPayload(payload: DriftDeliveryPayload): string {
  const headerPrefix = payload.test ? '[TEST] ' : '';
  const displayed = payload.events.slice(0, MAX_DISPLAY_EVENTS);
  const overflow = payload.events.length - displayed.length;

  const body: Record<string, unknown>[] = [
    {
      type: 'TextBlock',
      text: `${headerPrefix}Platform Visualizer Topology Drift Alert`,
      size: 'Large',
      weight: 'Bolder',
      wrap: true,
    },
    {
      type: 'TextBlock',
      text: payload.summary,
      wrap: true,
      spacing: 'Small',
    },
    {
      type: 'FactSet',
      facts: [
        { title: 'Organization', value: payload.organization },
        { title: 'Events', value: String(payload.events.length) },
        { title: 'Timestamp', value: payload.timestamp },
        { title: 'Event ID', value: payload.eventId },
      ],
    },
    ...displayed.map(formatTeamsEventContainer),
  ];

  if (overflow > 0) {
    body.push({
      type: 'TextBlock',
      text: `…and ${overflow} additional drift ${overflow === 1 ? 'event' : 'events'}.`,
      isSubtle: true,
      wrap: true,
      spacing: 'Small',
    });
  }

  return JSON.stringify({
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        contentUrl: null,
        content: {
          $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
          type: 'AdaptiveCard',
          version: '1.4',
          body,
        },
      },
    ],
  });
}

function computeSignatureHex(body: string, timestamp: string, secret: string): string {
  return createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex');
}

export function verifyWebhookSignature(
  body: string,
  timestamp: string,
  signatureHeader: string,
  secret: string,
): boolean {
  if (!secret || !timestamp || !signatureHeader.startsWith('sha256=')) {
    return false;
  }
  const providedHex = signatureHeader.slice('sha256='.length);
  if (!/^[0-9a-f]{64}$/i.test(providedHex)) {
    return false;
  }
  const expectedHex = computeSignatureHex(body, timestamp, secret);
  const providedBuf = Buffer.from(providedHex, 'hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return timingSafeEqual(providedBuf, expectedBuf);
}

export function formatDriftPayload(
  channelType: DriftChannelType,
  payload: DriftDeliveryPayload,
  signingSecret?: string,
): FormattedDriftPayload {
  switch (channelType) {
    case 'slack':
      return {
        body: formatSlackPayload(payload),
        headers: {
          'content-type': 'application/json',
        },
      };
    case 'teams':
      return {
        body: formatTeamsPayload(payload),
        headers: {
          'content-type': 'application/json',
        },
      };
    case 'webhook': {
      const body = JSON.stringify(payload);
      const headers: Record<string, string> = {
        'content-type': 'application/json',
      };
      if (signingSecret && signingSecret.length > 0) {
        const parsedMs = Date.parse(payload.timestamp);
        const timestamp = String(Math.floor((Number.isFinite(parsedMs) ? parsedMs : Date.now()) / 1000));
        const signatureHex = computeSignatureHex(body, timestamp, signingSecret);
        headers['X-PV-Timestamp'] = timestamp;
        headers['X-PV-Signature-256'] = `sha256=${signatureHex}`;
      }
      return { body, headers };
    }
    default: {
      const exhaustive: never = channelType;
      throw new Error(`Unsupported drift channel type: ${String(exhaustive)}`);
    }
  }
}
