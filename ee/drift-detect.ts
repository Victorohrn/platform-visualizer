// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { randomUUID } from 'node:crypto';
import { auditAccess, worst, type Access, type Finding, type Holding } from '../src/shared/access.ts';
import { indexLinks, simulateFailure } from '../src/shared/analysis.ts';
import type { Kind, Topology } from '../src/shared/model.ts';
import {
  DRIFT_RULE_TYPES,
  type DriftAccessFindingSnapshot,
  type DriftEntityStatusSnapshot,
  type DriftEvent,
  type DriftExposedEntitySnapshot,
  type DriftSnapshot,
  type DriftSpofSnapshot,
} from './drift-types.ts';

export const PERIMETER_KINDS: ReadonlySet<Kind> = new Set([
  'ingress',
  'load_balancer',
  'tunnel',
  'dns_record',
]);

export const OUTSIDE_KINDS: ReadonlySet<Kind> = new Set(['internet', 'external']);

function recordHighFindings(
  holding: Holding,
  findings: readonly Finding[],
  scopeNames: readonly string[],
  out: Record<string, DriftAccessFindingSnapshot>,
): void {
  if (worst([...findings]) !== 'high') return;
  for (const finding of findings) {
    if (finding.severity !== 'high') continue;
    const fingerprint = `new_excessive_access:${holding.holder.id}:${holding.grant.role}:${holding.grant.level}:${finding.title}`;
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
      scopeNames: [...scopeNames],
      findingTitle: finding.title,
    };
  }
}

export function captureDriftSnapshot(topology: Topology, access: Access): DriftSnapshot {
  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));
  const graphIndex = indexLinks(topology.links);
  const alreadyDown = new Set(
    topology.entities.filter((entity) => entity.status === 'down').map((entity) => entity.id),
  );

  // 1. Internet-exposed entities (matching advisor.ts conventions)
  const externallyLinked = new Set<string>();
  for (const link of topology.links) {
    const fromEntity = entityById.get(link.from);
    const toEntity = entityById.get(link.to);
    if (!fromEntity || !toEntity) continue;
    if (OUTSIDE_KINDS.has(toEntity.kind) && !OUTSIDE_KINDS.has(fromEntity.kind)) {
      externallyLinked.add(fromEntity.id);
    }
    if (OUTSIDE_KINDS.has(fromEntity.kind) && !OUTSIDE_KINDS.has(toEntity.kind)) {
      externallyLinked.add(toEntity.id);
    }
  }

  const exposed: Record<string, DriftExposedEntitySnapshot> = {};
  for (const entity of topology.entities) {
    if (OUTSIDE_KINDS.has(entity.kind)) continue;
    const isPerimeter = PERIMETER_KINDS.has(entity.kind);
    const isExternal = externallyLinked.has(entity.id);
    if (!isPerimeter && !isExternal) continue;
    const exposureReason: DriftExposedEntitySnapshot['exposureReason'] =
      isPerimeter && isExternal ? 'both' : isPerimeter ? 'perimeter_kind' : 'external_link';
    exposed[entity.id] = {
      id: entity.id,
      name: entity.name,
      kind: entity.kind,
      exposureReason,
      ports: entity.ports.slice(0, 10),
      addresses: entity.addresses.slice(0, 5),
    };
  }

  // 2. Single points of failure (matching advisor.ts conventions)
  const spofs: Record<string, DriftSpofSnapshot> = {};
  for (const entity of topology.entities) {
    if (OUTSIDE_KINDS.has(entity.kind)) continue;
    if ((graphIndex.dependents.get(entity.id)?.length ?? 0) === 0) continue;
    const impact = simulateFailure(graphIndex, entity.id, alreadyDown);
    let downCount = 0;
    let atRiskCount = 0;
    for (const [affectedId, outcome] of impact) {
      const affected = entityById.get(affectedId);
      if (affected && OUTSIDE_KINDS.has(affected.kind)) continue;
      if (outcome === 'down') downCount++;
      else atRiskCount++;
    }
    if (downCount >= 1) {
      spofs[entity.id] = {
        id: entity.id,
        name: entity.name,
        kind: entity.kind,
        downCount,
        atRiskCount,
      };
    }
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
  for (const entity of topology.entities) {
    entityStatuses[entity.id] = {
      id: entity.id,
      name: entity.name,
      kind: entity.kind,
      status: entity.status,
    };
  }

  return {
    exposed,
    spofs,
    excessiveAccess,
    entityStatuses,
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
    if (previous.excessiveAccess[fingerprint]) continue;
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

  // 4. Entity status regression (up -> down)
  for (const [entityId, currentEntity] of Object.entries(current.entityStatuses)) {
    const previousEntity = previous.entityStatuses[entityId];
    if (!previousEntity) continue;
    if (previousEntity.status === 'up' && currentEntity.status === 'down') {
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
          previousStatus: previousEntity.status,
          currentStatus: currentEntity.status,
        },
      });
    }
  }

  events.sort((a, b) => {
    const sevDiff = (a.severity === 'high' ? 0 : 1) - (b.severity === 'high' ? 0 : 1);
    if (sevDiff !== 0) return sevDiff;
    const ruleDiff = DRIFT_RULE_TYPES.indexOf(a.rule) - DRIFT_RULE_TYPES.indexOf(b.rule);
    if (ruleDiff !== 0) return ruleDiff;
    return a.fingerprint.localeCompare(b.fingerprint);
  });

  return events;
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
