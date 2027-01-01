// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import {
  IDENTITY_KINDS,
  LEVELS,
  SEVERITIES,
  auditAccess,
  worst,
  type Access,
  type Finding,
  type IdentityKind,
  type Level,
  type Severity,
} from '../src/shared/access.ts';
import {
  indexLinks,
  simulateFailure,
  trace,
  type Impact,
} from '../src/shared/analysis.ts';
import type { Entity, Kind, Link, Relation, Topology } from '../src/shared/model.ts';

export const PERIMETER_KINDS: ReadonlySet<Kind> = new Set([
  'ingress',
  'load_balancer',
  'tunnel',
  'dns_record',
]);

export const OUTSIDE_KINDS: ReadonlySet<Kind> = new Set(['internet', 'external']);

export const CRITICAL_TARGET_KINDS: ReadonlySet<Kind> = new Set(['database', 'storage']);

export type ExposureReason = 'both' | 'perimeter_kind' | 'external_link';

const EXPOSURE_PRIORITY: Record<ExposureReason, number> = {
  both: 0,
  perimeter_kind: 1,
  external_link: 2,
};

export interface SpofAffectedEntity {
  id: string;
  name: string;
  kind: Kind;
  impact: Impact;
}

export interface SinglePointOfFailure {
  id: string;
  name: string;
  kind: Kind;
  group?: string;
  downCount: number;
  atRiskCount: number;
  blastRadius: number;
  affectedEntities: SpofAffectedEntity[];
}

export type CriticalTargetReason = 'spof' | 'database' | 'storage';

export interface CriticalPathNode {
  id: string;
  name: string;
  kind: Kind;
}

export interface CriticalPath {
  entrypointId: string;
  entrypointName: string;
  entrypointKind: Kind;
  exposureReason: ExposureReason;
  targetId: string;
  targetName: string;
  targetKind: Kind;
  targetReasons: CriticalTargetReason[];
  hops: number;
  path: CriticalPathNode[];
  relations: Relation[];
}

export interface AccessSeveritySummary {
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface WideScopeSummary {
  id: string;
  kind: string;
  name: string;
  containsCount: number;
}

export interface ExternalPrincipalSummary {
  id: string;
  name: string;
  kind: IdentityKind;
  kindLabel: string;
  guest: boolean;
  sources: string[];
  grantCount: number;
  findingCount: number;
  worstSeverity?: Severity;
}

export interface ExcessiveGrantSummary {
  grantId: string;
  identityId: string;
  identityName: string;
  identityKind: IdentityKind;
  identityKindLabel: string;
  guest: boolean;
  role: string;
  level: Level;
  secrets: boolean;
  limits?: string;
  source: string;
  targets: string[];
  via: string[];
  worstSeverity: Severity;
  findings: Finding[];
}

export interface AccessAuditSummary {
  sources: string[];
  identityCount: number;
  scopeCount: number;
  grantCount: number;
  severitySummary: AccessSeveritySummary;
  wideScopes: WideScopeSummary[];
  guestAndExternalPrincipals: ExternalPrincipalSummary[];
  excessiveGrants: ExcessiveGrantSummary[];
}

/**
 * Identifies non-outside entities exposed to the internet either because they are
 * perimeter infrastructure kinds or because they link directly to/from outside kinds.
 */
export function detectInternetExposure(topology: Topology): Map<string, ExposureReason> {
  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));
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

  const exposed = new Map<string, ExposureReason>();
  for (const entity of topology.entities) {
    if (OUTSIDE_KINDS.has(entity.kind)) continue;
    const isPerimeter = PERIMETER_KINDS.has(entity.kind);
    const isExternal = externallyLinked.has(entity.id);
    if (!isPerimeter && !isExternal) continue;
    const reason: ExposureReason =
      isPerimeter && isExternal ? 'both' : isPerimeter ? 'perimeter_kind' : 'external_link';
    exposed.set(entity.id, reason);
  }

  return exposed;
}

/**
 * Simulates failure of each non-outside entity with dependents and returns those
 * causing at least one non-outside entity to go down, sorted by blast severity.
 */
export function detectSinglePointsOfFailure(topology: Topology): SinglePointOfFailure[] {
  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));
  const graphIndex = indexLinks(topology.links);
  const alreadyDown = new Set(
    topology.entities.filter((entity) => entity.status === 'down').map((entity) => entity.id),
  );

  const spofs: SinglePointOfFailure[] = [];

  for (const entity of topology.entities) {
    if (OUTSIDE_KINDS.has(entity.kind)) continue;
    if ((graphIndex.dependents.get(entity.id)?.length ?? 0) === 0) continue;

    const impact = simulateFailure(graphIndex, entity.id, alreadyDown);
    let downCount = 0;
    let atRiskCount = 0;
    const affectedEntities: SpofAffectedEntity[] = [];

    for (const [affectedId, outcome] of impact) {
      const affected = entityById.get(affectedId);
      if (!affected || OUTSIDE_KINDS.has(affected.kind)) continue;
      if (outcome === 'down') downCount++;
      else atRiskCount++;
      affectedEntities.push({
        id: affected.id,
        name: affected.name,
        kind: affected.kind,
        impact: outcome,
      });
    }

    if (downCount >= 1) {
      affectedEntities.sort(
        (a, b) =>
          (a.impact === 'down' ? 0 : 1) - (b.impact === 'down' ? 0 : 1) ||
          a.name.localeCompare(b.name) ||
          a.id.localeCompare(b.id),
      );
      spofs.push({
        id: entity.id,
        name: entity.name,
        kind: entity.kind,
        ...(entity.group !== undefined ? { group: entity.group } : {}),
        downCount,
        atRiskCount,
        blastRadius: downCount + atRiskCount,
        affectedEntities,
      });
    }
  }

  spofs.sort(
    (a, b) =>
      b.downCount - a.downCount ||
      b.atRiskCount - a.atRiskCount ||
      a.name.localeCompare(b.name) ||
      a.id.localeCompare(b.id),
  );

  return spofs;
}

const DEFAULT_MAX_CRITICAL_PATHS = 25;

/**
 * Finds deterministic, deduplicated shortest dependency paths (BFS) from
 * internet-exposed entrypoints to critical targets (SPOFs, databases, storage).
 */
export function detectCriticalPaths(
  topology: Topology,
  exposedMap: ReadonlyMap<string, ExposureReason>,
  spofs: readonly SinglePointOfFailure[],
  maxPaths = DEFAULT_MAX_CRITICAL_PATHS,
): CriticalPath[] {
  if (maxPaths <= 0 || exposedMap.size === 0) return [];

  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));
  const spofById = new Map(spofs.map((spof) => [spof.id, spof]));

  const targetReasonsById = new Map<string, CriticalTargetReason[]>();
  for (const entity of topology.entities) {
    if (OUTSIDE_KINDS.has(entity.kind)) continue;
    const reasons: CriticalTargetReason[] = [];
    if (spofById.has(entity.id)) reasons.push('spof');
    if (entity.kind === 'database') reasons.push('database');
    if (entity.kind === 'storage') reasons.push('storage');
    if (reasons.length > 0) {
      targetReasonsById.set(entity.id, reasons);
    }
  }

  if (targetReasonsById.size === 0) return [];

  // Restrict dependency traversal to internal (non-outside) entities so paths stay concrete.
  const internalLinks: Link[] = topology.links.filter((link) => {
    const fromEntity = entityById.get(link.from);
    const toEntity = entityById.get(link.to);
    return Boolean(
      fromEntity &&
        toEntity &&
        !OUTSIDE_KINDS.has(fromEntity.kind) &&
        !OUTSIDE_KINDS.has(toEntity.kind),
    );
  });

  const graphIndex = indexLinks(internalLinks);

  // Sort outgoing dependency links deterministically once for reproducible BFS paths.
  const sortedDeps = new Map<string, Link[]>();
  for (const [fromId, links] of graphIndex.dependencies) {
    const copy = [...links].sort((a, b) => {
      const aName = entityById.get(a.to)?.name ?? a.to;
      const bName = entityById.get(b.to)?.name ?? b.to;
      return (
        aName.localeCompare(bName) ||
        a.to.localeCompare(b.to) ||
        a.relation.localeCompare(b.relation) ||
        a.id.localeCompare(b.id)
      );
    });
    sortedDeps.set(fromId, copy);
  }

  const entrypoints: Array<{ entity: Entity; reason: ExposureReason }> = [];
  for (const [id, reason] of exposedMap) {
    const entity = entityById.get(id);
    if (!entity || OUTSIDE_KINDS.has(entity.kind)) continue;
    entrypoints.push({ entity, reason });
  }
  entrypoints.sort(
    (a, b) =>
      EXPOSURE_PRIORITY[a.reason] - EXPOSURE_PRIORITY[b.reason] ||
      a.entity.name.localeCompare(b.entity.name) ||
      a.entity.id.localeCompare(b.entity.id),
  );

  const seenPairs = new Set<string>();
  const paths: CriticalPath[] = [];

  for (const { entity: entrypoint, reason: exposureReason } of entrypoints) {
    const reachableDepths = trace(graphIndex, entrypoint.id, 'dependencies');
    const reachableTargets: string[] = [];
    for (const targetId of reachableDepths.keys()) {
      if (targetReasonsById.has(targetId)) reachableTargets.push(targetId);
    }
    if (reachableTargets.length === 0) continue;

    // BFS shortest-path parent tree along sorted outgoing dependencies.
    const parent = new Map<string, { prevId: string; relation: Relation }>();
    const visited = new Set<string>([entrypoint.id]);
    const queue: string[] = [entrypoint.id];

    for (let i = 0; i < queue.length; i++) {
      const current = queue[i]!;
      for (const link of sortedDeps.get(current) ?? []) {
        if (visited.has(link.to)) continue;
        visited.add(link.to);
        parent.set(link.to, { prevId: current, relation: link.relation });
        queue.push(link.to);
      }
    }

    for (const targetId of reachableTargets) {
      const pairKey = `${entrypoint.id}->${targetId}`;
      if (seenPairs.has(pairKey)) continue;
      if (!parent.has(targetId)) continue;

      const targetEntity = entityById.get(targetId);
      const targetReasons = targetReasonsById.get(targetId);
      if (!targetEntity || !targetReasons) continue;

      const nodeIds: string[] = [];
      const relations: Relation[] = [];
      let cursor = targetId;
      while (cursor !== entrypoint.id) {
        nodeIds.push(cursor);
        const step = parent.get(cursor);
        if (!step) break;
        relations.push(step.relation);
        cursor = step.prevId;
      }
      if (cursor !== entrypoint.id) continue;
      nodeIds.push(entrypoint.id);
      nodeIds.reverse();
      relations.reverse();

      const pathNodes: CriticalPathNode[] = [];
      for (const id of nodeIds) {
        const nodeEntity = entityById.get(id);
        if (!nodeEntity) continue;
        pathNodes.push({ id: nodeEntity.id, name: nodeEntity.name, kind: nodeEntity.kind });
      }
      if (pathNodes.length !== nodeIds.length) continue;

      seenPairs.add(pairKey);
      paths.push({
        entrypointId: entrypoint.id,
        entrypointName: entrypoint.name,
        entrypointKind: entrypoint.kind,
        exposureReason,
        targetId: targetEntity.id,
        targetName: targetEntity.name,
        targetKind: targetEntity.kind,
        targetReasons: [...targetReasons],
        hops: relations.length,
        path: pathNodes,
        relations,
      });
    }
  }

  paths.sort((a, b) => {
    const aSpofDown = spofById.get(a.targetId)?.downCount ?? 0;
    const bSpofDown = spofById.get(b.targetId)?.downCount ?? 0;
    const aDataStore = CRITICAL_TARGET_KINDS.has(a.targetKind) ? 1 : 0;
    const bDataStore = CRITICAL_TARGET_KINDS.has(b.targetKind) ? 1 : 0;
    return (
      bSpofDown - aSpofDown ||
      bDataStore - aDataStore ||
      EXPOSURE_PRIORITY[a.exposureReason] - EXPOSURE_PRIORITY[b.exposureReason] ||
      a.hops - b.hops ||
      a.entrypointName.localeCompare(b.entrypointName) ||
      a.targetName.localeCompare(b.targetName) ||
      a.entrypointId.localeCompare(b.entrypointId) ||
      a.targetId.localeCompare(b.targetId)
    );
  });

  return paths.slice(0, maxPaths);
}

/**
 * Summarizes IAM access posture using auditAccess(): severity totals, wide scopes,
 * guest/external principals, and excessive holdings sorted by severity then identity name.
 */
export function buildAccessAuditSummary(access: Access, topology?: Topology): AccessAuditSummary {
  const audit = auditAccess(access);
  const scopeById = new Map(access.scopes.map((scope) => [scope.id, scope]));
  const entityById = new Map((topology?.entities ?? []).map((entity) => [entity.id, entity]));
  const resolveTargetName = (id: string): string =>
    entityById.get(id)?.name ?? scopeById.get(id)?.name ?? id;

  const severitySummary: AccessSeveritySummary = { high: 0, medium: 0, low: 0, total: 0 };
  const excessiveGrants: ExcessiveGrantSummary[] = [];

  for (const holdings of audit.byIdentity.values()) {
    for (const holding of holdings) {
      if (holding.findings.length === 0) continue;
      const worstSeverity = worst(holding.findings);
      if (!worstSeverity) continue;

      for (const finding of holding.findings) {
        switch (finding.severity) {
          case 'high':
            severitySummary.high++;
            break;
          case 'medium':
            severitySummary.medium++;
            break;
          case 'low':
            severitySummary.low++;
            break;
          default: {
            const _exhaustive: never = finding.severity;
            throw new Error(`Unhandled severity: ${String(_exhaustive)}`);
          }
        }
        severitySummary.total++;
      }

      excessiveGrants.push({
        grantId: holding.grant.id,
        identityId: holding.holder.id,
        identityName: holding.holder.name,
        identityKind: holding.holder.kind,
        identityKindLabel: IDENTITY_KINDS[holding.holder.kind],
        guest: holding.holder.guest,
        role: holding.grant.role,
        level: holding.grant.level,
        secrets: holding.grant.secrets,
        ...(holding.grant.limits !== undefined ? { limits: holding.grant.limits } : {}),
        source: holding.grant.source,
        targets: holding.grant.on.map(resolveTargetName),
        via: holding.via.map((parent) => parent.name),
        worstSeverity,
        findings: holding.findings.map((finding) => ({
          severity: finding.severity,
          title: finding.title,
          advice: finding.advice,
        })),
      });
    }
  }

  excessiveGrants.sort(
    (a, b) =>
      SEVERITIES.indexOf(a.worstSeverity) - SEVERITIES.indexOf(b.worstSeverity) ||
      a.identityName.localeCompare(b.identityName) ||
      LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) ||
      a.role.localeCompare(b.role) ||
      a.grantId.localeCompare(b.grantId) ||
      a.identityId.localeCompare(b.identityId),
  );

  const wideScopes: WideScopeSummary[] = access.scopes
    .filter((scope) => scope.wide)
    .map((scope) => ({
      id: scope.id,
      kind: scope.kind,
      name: scope.name,
      containsCount: scope.contains.length,
    }))
    .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));

  const guestAndExternalPrincipals: ExternalPrincipalSummary[] = access.identities
    .filter((identity) => identity.guest || identity.kind === 'outside' || identity.kind === 'anyone')
    .map((identity) => {
      const holdings = audit.byIdentity.get(identity.id) ?? [];
      const allFindings = holdings.flatMap((holding) => holding.findings);
      const principalWorst = worst(allFindings);
      return {
        id: identity.id,
        name: identity.name,
        kind: identity.kind,
        kindLabel: IDENTITY_KINDS[identity.kind],
        guest: identity.guest,
        sources: [...identity.sources].sort(),
        grantCount: holdings.length,
        findingCount: allFindings.length,
        ...(principalWorst !== undefined ? { worstSeverity: principalWorst } : {}),
      };
    })
    .sort((a, b) => {
      const aRank = a.worstSeverity ? SEVERITIES.indexOf(a.worstSeverity) : SEVERITIES.length;
      const bRank = b.worstSeverity ? SEVERITIES.indexOf(b.worstSeverity) : SEVERITIES.length;
      return aRank - bRank || a.name.localeCompare(b.name) || a.id.localeCompare(b.id);
    });

  return {
    sources: [...access.sources].sort(),
    identityCount: access.identities.length,
    scopeCount: access.scopes.length,
    grantCount: access.grants.length,
    severitySummary,
    wideScopes,
    guestAndExternalPrincipals,
    excessiveGrants,
  };
}
