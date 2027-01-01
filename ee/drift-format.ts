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
const SLACK_HEADER_MAX_CHARS = 150;
const SLACK_FIELD_MAX_CHARS = 2000;
const SLACK_TEXT_MAX_CHARS = 3000;
/** Teams rejects a webhook body over 28 KB. */
const TEAMS_MAX_BYTES = 24_000;
const DEFAULT_SIGNATURE_TOLERANCE_SECONDS = 300;

const MAX_SUMMARY_CHARS = 500;
const MAX_ORGANIZATION_CHARS = 200;
const MAX_TITLE_CHARS = 300;
const MAX_DETAIL_CHARS = 1000;
const MAX_ENTITY_CHARS = 200;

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
  return `${text.slice(0, maxLen - 1).replace(/[\uD800-\uDBFF]$/, '')}…`;
}

/** A line break in an entity name could otherwise start a forged alert line. */
function singleLine(text: string, maxLen: number): string {
  return truncateText(text.replace(/[\s\p{Cc}]+/gu, ' ').trim(), maxLen);
}

function slackEscape(text: string, maxLen: number): string {
  return singleLine(text, maxLen).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** Cuts already escaped text without leaving half an entity such as `&am`. */
function slackTruncate(escaped: string, maxLen: number): string {
  if (escaped.length <= maxLen) return escaped;
  return `${escaped.slice(0, maxLen - 1).replace(/&[a-z]*$|[\uD800-\uDBFF]$/, '')}…`;
}

/** `verbatim` stops Slack from turning bare URLs and channel names into links. */
function slackMrkdwn(escaped: string, maxLen = SLACK_TEXT_MAX_CHARS): Record<string, unknown> {
  return { type: 'mrkdwn', text: slackTruncate(escaped, maxLen), verbatim: true };
}

function teamsEscape(text: string, maxLen: number): string {
  return singleLine(text, maxLen).replace(/[\\[\]()<>*_`]/g, '\\$&');
}

function overflowNote(overflow: number): string {
  return `…and ${overflow} additional drift ${overflow === 1 ? 'event' : 'events'}.`;
}

function formatSlackPayload(payload: DriftDeliveryPayload): string {
  const headerPrefix = payload.test ? '[TEST] ' : '';
  const displayed = payload.events.slice(0, MAX_DISPLAY_EVENTS);
  const overflow = payload.events.length - displayed.length;
  const summary = slackEscape(payload.summary, MAX_SUMMARY_CHARS);
  const organization = slackEscape(payload.organization, MAX_ORGANIZATION_CHARS);

  const blocks: Record<string, unknown>[] = [
    {
      type: 'header',
      text: {
        type: 'plain_text',
        text: truncateText(`${headerPrefix}Platform Visualizer Topology Drift Alert`, SLACK_HEADER_MAX_CHARS),
        emoji: false,
      },
    },
    {
      type: 'section',
      text: slackMrkdwn(`*Summary:* ${summary}`),
      fields: [
        slackMrkdwn(`*Organization:*\n${organization}`, SLACK_FIELD_MAX_CHARS),
        slackMrkdwn(`*Events:*\n${payload.events.length}`, SLACK_FIELD_MAX_CHARS),
        slackMrkdwn(`*Timestamp:*\n${payload.timestamp}`, SLACK_FIELD_MAX_CHARS),
        slackMrkdwn(`*Mode:*\n${payload.test ? 'Test delivery' : 'Live alert'}`, SLACK_FIELD_MAX_CHARS),
      ],
    },
    { type: 'divider' },
  ];

  for (const event of displayed) {
    const severityTag = event.severity === 'high' ? 'HIGH' : 'MEDIUM';
    const title = slackEscape(event.title, MAX_TITLE_CHARS);
    const detail = slackEscape(event.detail, MAX_DETAIL_CHARS);
    const entityMeta =
      event.entityName && event.entityKind
        ? `\n_Entity:_ ${slackEscape(event.entityName, MAX_ENTITY_CHARS)} (${slackEscape(event.entityKind, MAX_ENTITY_CHARS)})`
        : '';
    blocks.push({
      type: 'section',
      text: slackMrkdwn(`*[${severityTag}] ${ruleLabel(event.rule)}* — ${title}\n${detail}${entityMeta}`),
    });
  }

  if (overflow > 0) {
    blocks.push({ type: 'section', text: slackMrkdwn(`_${overflowNote(overflow)}_`) });
  }

  blocks.push({
    type: 'context',
    elements: [
      slackMrkdwn(
        `Platform Visualizer Drift Alerts | Schema: ${payload.schemaVersion} | Event ID: ${payload.eventId}`,
      ),
    ],
  });

  return JSON.stringify({
    text: slackTruncate(`${headerPrefix}${summary}`, SLACK_TEXT_MAX_CHARS),
    blocks,
  });
}

function formatTeamsEventContainer(event: DriftEvent): Record<string, unknown> {
  const severityTag = event.severity === 'high' ? 'HIGH' : 'MEDIUM';
  const items: Record<string, unknown>[] = [
    {
      type: 'TextBlock',
      text: `[${severityTag}] ${ruleLabel(event.rule)} — ${teamsEscape(event.title, MAX_TITLE_CHARS)}`,
      weight: 'Bolder',
      color: event.severity === 'high' ? 'Attention' : 'Warning',
      wrap: true,
    },
    {
      type: 'TextBlock',
      text: teamsEscape(event.detail, MAX_DETAIL_CHARS),
      wrap: true,
      spacing: 'Small',
    },
  ];
  if (event.entityName && event.entityKind) {
    items.push({
      type: 'TextBlock',
      text: `Entity: ${teamsEscape(event.entityName, MAX_ENTITY_CHARS)} (${teamsEscape(event.entityKind, MAX_ENTITY_CHARS)})`,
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

function renderTeamsCard(payload: DriftDeliveryPayload, displayedCount: number): string {
  const headerPrefix = payload.test ? '[TEST] ' : '';
  const displayed = payload.events.slice(0, displayedCount);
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
      text: teamsEscape(payload.summary, MAX_SUMMARY_CHARS),
      wrap: true,
      spacing: 'Small',
    },
    {
      type: 'FactSet',
      facts: [
        { title: 'Organization', value: teamsEscape(payload.organization, MAX_ORGANIZATION_CHARS) },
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
      text: overflowNote(overflow),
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

function formatTeamsPayload(payload: DriftDeliveryPayload): string {
  let displayedCount = Math.min(payload.events.length, MAX_DISPLAY_EVENTS);
  let card = renderTeamsCard(payload, displayedCount);
  while (displayedCount > 0 && Buffer.byteLength(card, 'utf8') > TEAMS_MAX_BYTES) {
    displayedCount -= 1;
    card = renderTeamsCard(payload, displayedCount);
  }
  return card;
}

function computeSignatureHex(body: string, timestamp: string, secret: string): string {
  return createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex');
}

/**
 * Checks the age of the timestamp only when `nowSeconds` or `toleranceSeconds` is given. The
 * tolerance defaults to 300 seconds.
 */
export function verifyWebhookSignature(
  body: string,
  timestamp: string,
  signatureHeader: string,
  secret: string,
  options: { nowSeconds?: number; toleranceSeconds?: number } = {},
): boolean {
  if (!secret || !timestamp || !signatureHeader.startsWith('sha256=')) {
    return false;
  }
  if (options.nowSeconds !== undefined || options.toleranceSeconds !== undefined) {
    const now = options.nowSeconds ?? Date.now() / 1000;
    const tolerance = options.toleranceSeconds ?? DEFAULT_SIGNATURE_TOLERANCE_SECONDS;
    if (!(Math.abs(now - Number(timestamp)) <= tolerance)) return false;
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
