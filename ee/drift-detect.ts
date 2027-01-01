// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { randomUUID } from 'node:crypto';
import { auditAccess, worst, type Access, type Finding, type Holding } from '../src/shared/access.ts';
import type { Topology } from '../src/shared/model.ts';
import {
  OUTSIDE_KINDS,
  PERIMETER_KINDS,
  detectInternetExposure,
  detectSinglePointsOfFailure,
} from './analysis.ts';
import {
  DRIFT_RULE_TYPES,
  type DriftAccessFindingSnapshot,
  type DriftEntityStatusSnapshot,
  type DriftEvent,
  type DriftExposedEntitySnapshot,
  type DriftSnapshot,
  type DriftSpofSnapshot,
} from './drift-types.ts';

export { OUTSIDE_KINDS, PERIMETER_KINDS };

/** `auditAccess` lists place names in grant order in this title, so only the fixed part is stable. */
function findingKey(title: string): string {
  return title.replace(/^(Full control of all) of .+$/s, '$1');
}

function recordHighFindings(
  holding: Holding,
  findings: readonly Finding[],
  scopeNames: readonly string[],
  out: Record<string, DriftAccessFindingSnapshot>,
): void {
  if (worst([...findings]) !== 'high') return;
  const targetIds = [...holding.grant.on].sort();
  for (const finding of findings) {
    if (finding.severity !== 'high') continue;
    const fingerprint = `new_excessive_access:${holding.holder.id}:${holding.grant.role}:${holding.grant.level}:${targetIds.join(',')}:${findingKey(finding.title)}`;
    if (out[fingerprint]) continue;
    out[fingerprint] = {
      fingerprint,
      identityId: holding.holder.id,
      identityName: holding.holder.name,
      identityKind: holding.holder.kind,
      guest: holding.holder.guest,
      role: holding.grant.role,
      level: holding.grant.level,
      secrets: holding.grant.secrets,
      targetIds,
      scopeNames: [...scopeNames],
      findingTitle: finding.title,
    };
  }
}

function definiteStatus(snapshot: DriftSnapshot | undefined, entityId: string): 'up' | 'down' | undefined {
  const status = snapshot?.entityStatuses[entityId]?.status;
  return status === 'up' || status === 'down' ? status : snapshot?.lastDefiniteStatus[entityId];
}

/** `previous` carries the last up or down status of an entity across syncs that report it as unknown. */
export function captureDriftSnapshot(
  topology: Topology,
  access: Access,
  previous?: DriftSnapshot,
): DriftSnapshot {
  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));

  // 1. Internet-exposed entities (shared with compliance analysis)
  const exposed: Record<string, DriftExposedEntitySnapshot> = {};
  for (const [entityId, exposureReason] of detectInternetExposure(topology)) {
    const entity = entityById.get(entityId);
    if (!entity) continue;
    exposed[entity.id] = {
      id: entity.id,
      name: entity.name,
      kind: entity.kind,
      exposureReason,
      ports: entity.ports.slice(0, 10),
      addresses: entity.addresses.slice(0, 5),
    };
  }

  // 2. Single points of failure (shared with compliance analysis)
  const spofs: Record<string, DriftSpofSnapshot> = {};
  for (const spof of detectSinglePointsOfFailure(topology)) {
    spofs[spof.id] = {
      id: spof.id,
      name: spof.name,
      kind: spof.kind,
      downCount: spof.downCount,
      atRiskCount: spof.atRiskCount,
    };
  }

  // 3. High-severity IAM access findings
  const audit = auditAccess(access);
  const scopeById = new Map(access.scopes.map((scope) => [scope.id, scope]));
  const placeName = (id: string): string =>
    entityById.get(id)?.name ?? scopeById.get(id)?.name ?? id;

  const excessiveAccess: Record<string, DriftAccessFindingSnapshot> = {};
  for (const { direct, members } of audit.byGrant.values()) {
    if (!direct) continue;
    const scopeNames = direct.grant.on.map(placeName);
    const directTitles = new Set(direct.findings.map((finding) => finding.title));
    recordHighFindings(direct, direct.findings, scopeNames, excessiveAccess);
    for (const member of members) {
      const ownFindings = member.findings.filter((finding) => !directTitles.has(finding.title));
      recordHighFindings(member, ownFindings, scopeNames, excessiveAccess);
    }
  }

  // 4. Entity statuses
  const entityStatuses: Record<string, DriftEntityStatusSnapshot> = {};
  const lastDefiniteStatus: DriftSnapshot['lastDefiniteStatus'] = {};
  for (const entity of topology.entities) {
    entityStatuses[entity.id] = {
      id: entity.id,
      name: entity.name,
      kind: entity.kind,
      status: entity.status,
    };
    const definite = entity.status === 'unknown' ? definiteStatus(previous, entity.id) : entity.status;
    if (definite) lastDefiniteStatus[entity.id] = definite;
  }

  return {
    exposed,
    spofs,
    excessiveAccess,
    entityStatuses,
    lastDefiniteStatus,
  };
}

function describeExposureReason(reason: DriftExposedEntitySnapshot['exposureReason']): string {
  switch (reason) {
    case 'both':
      return 'perimeter kind with external link';
    case 'perimeter_kind':
      return 'perimeter kind';
    case 'external_link':
      return 'linked to external/internet entity';
    default: {
      const exhaustive: never = reason;
      throw new Error(`Unhandled exposure reason: ${String(exhaustive)}`);
    }
  }
}

/** Losing some targets of a grant changes its fingerprint but gives no new access. */
function isNarrowedAccess(finding: DriftAccessFindingSnapshot, previous: DriftSnapshot): boolean {
  return Object.values(previous.excessiveAccess).some(
    (known) =>
      known.identityId === finding.identityId &&
      known.role === finding.role &&
      known.level === finding.level &&
      findingKey(known.findingTitle) === findingKey(finding.findingTitle) &&
      finding.targetIds.every((id) => known.targetIds.includes(id)),
  );
}

export function compareDriftEvents(a: DriftEvent, b: DriftEvent): number {
  const sevDiff = (a.severity === 'high' ? 0 : 1) - (b.severity === 'high' ? 0 : 1);
  if (sevDiff !== 0) return sevDiff;
  const ruleDiff = DRIFT_RULE_TYPES.indexOf(a.rule) - DRIFT_RULE_TYPES.indexOf(b.rule);
  if (ruleDiff !== 0) return ruleDiff;
  return a.fingerprint.localeCompare(b.fingerprint);
}

export function detectTopologyDrift(previous: DriftSnapshot, current: DriftSnapshot): DriftEvent[] {
  const events: DriftEvent[] = [];

  // 1. New internet exposure
  for (const [entityId, entry] of Object.entries(current.exposed)) {
    if (previous.exposed[entityId]) continue;
    const portSuffix = entry.ports.length > 0 ? ` (ports: ${entry.ports.join(', ')})` : '';
    events.push({
      id: randomUUID(),
      rule: 'new_internet_exposure',
      fingerprint: `new_internet_exposure:${entry.id}`,
      severity: 'high',
      title: `New internet exposure: ${entry.name}`,
      detail: `${entry.name} (${entry.kind}) became internet-exposed via ${describeExposureReason(entry.exposureReason)}${portSuffix}.`,
      entityId: entry.id,
      entityName: entry.name,
      entityKind: entry.kind,
      metadata: {
        exposureReason: entry.exposureReason,
        portsCount: entry.ports.length,
        addressesCount: entry.addresses.length,
      },
    });
  }

  // 2. New single point of failure
  for (const [entityId, entry] of Object.entries(current.spofs)) {
    if (previous.spofs[entityId]) continue;
    const atRiskNote = entry.atRiskCount > 0 ? `, ${entry.atRiskCount} at risk` : '';
    events.push({
      id: randomUUID(),
      rule: 'new_spof',
      fingerprint: `new_spof:${entry.id}`,
      severity: entry.downCount >= 2 ? 'high' : 'medium',
      title: `New single point of failure: ${entry.name}`,
      detail: `Failure of ${entry.name} (${entry.kind}) would bring down ${entry.downCount} dependent ${entry.downCount === 1 ? 'entity' : 'entities'}${atRiskNote}.`,
      entityId: entry.id,
      entityName: entry.name,
      entityKind: entry.kind,
      metadata: {
        downCount: entry.downCount,
        atRiskCount: entry.atRiskCount,
      },
    });
  }

  // 3. New excessive IAM access
  for (const [fingerprint, finding] of Object.entries(current.excessiveAccess)) {
    if (previous.excessiveAccess[fingerprint] || isNarrowedAccess(finding, previous)) continue;
    const scopeText =
      finding.scopeNames.length > 0 ? ` on ${finding.scopeNames.slice(0, 3).join(', ')}` : '';
    events.push({
      id: randomUUID(),
      rule: 'new_excessive_access',
      fingerprint,
      severity: 'high',
      title: `New excessive access: ${finding.identityName}`,
      detail: `${finding.identityName} (${finding.identityKind}) gained high-severity finding "${finding.findingTitle}" via role "${finding.role}" (${finding.level})${scopeText}.`,
      metadata: {
        identityId: finding.identityId,
        identityName: finding.identityName,
        identityKind: finding.identityKind,
        role: finding.role,
        level: finding.level,
        secrets: finding.secrets,
        guest: finding.guest,
      },
    });
  }

  // 4. Entity status regression (up -> down, also through unknown)
  for (const [entityId, currentEntity] of Object.entries(current.entityStatuses)) {
    const previousStatus = definiteStatus(previous, entityId);
    if (previousStatus === 'up' && currentEntity.status === 'down') {
      events.push({
        id: randomUUID(),
        rule: 'entity_status_regression',
        fingerprint: `entity_status_regression:${currentEntity.id}`,
        severity: 'high',
        title: `Entity went down: ${currentEntity.name}`,
        detail: `${currentEntity.name} (${currentEntity.kind}) regressed from up to down.`,
        entityId: currentEntity.id,
        entityName: currentEntity.name,
        entityKind: currentEntity.kind,
        metadata: {
          previousStatus,
          currentStatus: currentEntity.status,
        },
      });
    }
  }

  return events.sort(compareDriftEvents);
}

export function filterByCooldown(
  events: readonly DriftEvent[],
  channelId: string,
  cooldownMinutes: number,
  lastSentLookup: (channelId: string, fingerprint: string) => number | undefined,
  nowMs: number = Date.now(),
): DriftEvent[] {
  const cooldownMs = Math.max(1, cooldownMinutes) * 60_000;
  const seen = new Set<string>();
  const due: DriftEvent[] = [];
  for (const event of events) {
    if (seen.has(event.fingerprint)) continue;
    seen.add(event.fingerprint);
    const lastSent = lastSentLookup(channelId, event.fingerprint);
    if (lastSent !== undefined && nowMs - lastSent < cooldownMs) {
      continue;
    }
    due.push(event);
  }
  return due;
}
