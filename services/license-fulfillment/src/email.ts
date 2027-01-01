import { mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createTransport } from 'nodemailer';
import { DEFAULT_LICENSE_GRACE_DAYS, type LicenseTier } from '../../../src/shared/license.ts';
import type { EmailConfig } from './config.ts';
import type { License } from './ledger.ts';

const TIMEOUT_MS = 10_000;

const TIER_LABELS: Record<LicenseTier, string> = {
  community: 'Community',
  team: 'Team',
  enterprise: 'Enterprise',
  msp: 'MSP',
};

export interface EmailMessage {
  /** The same for every attempt at one delivery. Providers use it to drop repeats. */
  id: string;
  to: string;
  subject: string;
  text: string;
  html: string;
}

export type SendEmail = (message: EmailMessage) => Promise<void>;

const escapeHtml = (value: string) =>
  value.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);

const COMPOSE_OVERRIDE = `services:
  platform-visualizer:
    environment:
      PV_LICENSE_FILE: /run/license/pv-license.txt
    volumes:
      - ./pv-license.txt:/run/license/pv-license.txt:ro`;

/** Depends only on the stored license and the settings, so a retry sends the same bytes. */
export function renderEmail({ payload, token, email }: License, config: EmailConfig, resends: number): EmailMessage {
  const plan = TIER_LABELS[payload.tier];
  const expires = `${payload.expiresAt.slice(0, 10)} (UTC)`;
  const graceDays = payload.graceDays ?? DEFAULT_LICENSE_GRACE_DAYS;
  const grace =
    graceDays > 0
      ? `${graceDays} days after the expiry date. Commercial features keep working during this time.`
      : 'None. Commercial features stop on the expiry date.';
  const facts = [
    ['Licensed to', payload.org],
    ['Plan', plan],
    ['Expires', expires],
    ['Grace period', grace],
  ] as const;
  const intro = `Here is your Platform Visualizer ${plan} license.`;
  const writeKey = `printf '%s\\n' '${token}' > pv-license.txt\nchmod 644 pv-license.txt`;
  const steps = [
    ['1. In the directory of your compose.yaml, write the key to a file. The container runs as another user and must be able to read it.', writeKey],
    ['2. Save this as compose.override.yaml in the same directory.', COMPOSE_OVERRIDE],
    ['3. Start the container again.', 'docker compose up -d --force-recreate'],
  ] as const;
  const closing = [
    'The key is verified on your server. Nothing is sent to us.',
    'If you pay by subscription, every renewal sends a new key to this address. Repeat steps 1 and 3 with it.',
  ];

  const text = [
    intro,
    facts.map(([label, value]) => `${label}: ${value}`).join('\n'),
    `License key:\n\n${token}`,
    ...steps.map(([step, code]) => `${step}\n\n${code}`),
    ...closing,
    `Documentation: ${config.docsUrl}\nSupport: ${config.supportUrl}`,
  ].join('\n\n');

  const block = (code: string) =>
    `<pre style="background:#f3f4f6;padding:12px;white-space:pre-wrap;overflow-wrap:anywhere">${escapeHtml(code)}</pre>`;
  const html = [
    '<!doctype html><html lang="en"><body style="font-family:sans-serif;line-height:1.5;max-width:640px">',
    `<p>${escapeHtml(intro)}</p>`,
    `<p>${facts.map(([label, value]) => `<strong>${label}:</strong> ${escapeHtml(value)}`).join('<br>')}</p>`,
    `<p><strong>License key</strong></p>${block(token)}`,
    ...steps.map(([step, code]) => `<p>${escapeHtml(step)}</p>${block(code)}`),
    ...closing.map((line) => `<p>${escapeHtml(line)}</p>`),
    `<p><a href="${escapeHtml(config.docsUrl)}">Documentation</a> | <a href="${escapeHtml(config.supportUrl)}">Support</a></p>`,
    '</body></html>',
  ].join('\n');

  return {
    // The operator asked for another copy, so the provider must not drop it as a repeat.
    id: resends === 0 ? payload.licenseId : `${payload.licenseId}-resend-${resends}`,
    to: email,
    subject: `Your Platform Visualizer ${plan} license key`,
    text: `${text}\n`,
    html,
  };
}

export function createEmailSender({ from, replyTo, transport }: EmailConfig): SendEmail {
  const senderDomain = from.replace(/>$/, '').split('@').at(-1);
  const messageId = (message: EmailMessage) => `<${message.id}@${senderDomain}>`;

  switch (transport.provider) {
    case 'resend':
      return async (message) => {
        const response = await fetch(transport.url, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${transport.apiKey}`,
            'content-type': 'application/json',
            'idempotency-key': message.id,
          },
          body: JSON.stringify({
            from,
            to: [message.to],
            subject: message.subject,
            html: message.html,
            text: message.text,
            reply_to: replyTo,
          }),
          redirect: 'error',
          signal: AbortSignal.timeout(TIMEOUT_MS),
        });
        // The body of an error can quote the recipient, so only the status is reported.
        await response.body?.cancel();
        if (!response.ok) throw new Error(`Resend answered ${response.status}.`);
      };
    case 'smtp': {
      const smtp = createTransport({
        host: transport.host,
        port: transport.port,
        secure: transport.secure,
        requireTLS: transport.requireTls,
        auth: transport.auth,
        connectionTimeout: TIMEOUT_MS,
        greetingTimeout: TIMEOUT_MS,
        socketTimeout: TIMEOUT_MS,
        dnsTimeout: TIMEOUT_MS,
        disableFileAccess: true,
        disableUrlAccess: true,
      });
      return async (message) => {
        await smtp.sendMail({
          from,
          to: { name: '', address: message.to },
          replyTo,
          messageId: messageId(message),
          subject: message.subject,
          text: message.text,
          html: message.html,
        });
      };
    }
    case 'file':
      return async (message) => {
        mkdirSync(transport.directory, { recursive: true, mode: 0o700 });
        const path = join(transport.directory, `${message.id}.eml`);
        const headers = [
          `From: ${from}`,
          `To: ${message.to}`,
          ...(replyTo ? [`Reply-To: ${replyTo}`] : []),
          `Subject: ${message.subject}`,
          `Message-ID: ${messageId(message)}`,
          'Content-Type: text/plain; charset=utf-8',
        ];
        writeFileSync(`${path}.tmp`, `${headers.join('\n')}\n\n${message.text}`, { mode: 0o600 });
        renameSync(`${path}.tmp`, path);
      };
    default: {
      const _exhaustive: never = transport;
      return _exhaustive;
    }
  }
}
