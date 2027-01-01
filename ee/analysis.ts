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
  type Impact,
} from '../src/shared/analysis.ts';
import { classify, normalizeAddress, splitHostPort } from '../src/server/net.ts';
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
  /** At most MAX_AFFECTED_ENTITIES, worst first. The counts above always cover every affected entity. */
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

const PRIVATE_HOSTNAME = /(^|\.)(localhost|local|internal|lan)$/;

function isPrivateHost(value: string): boolean {
  const host = normalizeAddress(value.replace(/\/\d+$/, ''));
  const addressClass = classify(host);
  if (addressClass !== 'hostname') return addressClass !== 'public';
  const withPort = splitHostPort(host);
  return withPort ? isPrivateHost(withPort.address) : PRIVATE_HOSTNAME.test(host);
}

function isPrivateExternal(entity: Entity): boolean {
  const hosts = entity.addresses.length > 0 ? entity.addresses : [entity.name];
  return hosts.every(isPrivateHost);
}

/**
 * Identifies non-outside entities exposed to the internet: perimeter infrastructure kinds, anything
 * linked to the internet itself, and anything a publicly addressed external host connects in to.
 * An outbound connection to an external host exposes nothing.
 */
export function detectInternetExposure(topology: Topology): Map<string, ExposureReason> {
  const entityById = new Map(topology.entities.map((entity) => [entity.id, entity]));
  const externallyLinked = new Set<string>();

  for (const link of topology.links) {
    const fromEntity = entityById.get(link.from);
    const toEntity = entityById.get(link.to);
    if (!fromEntity || !toEntity) continue;
    if (toEntity.kind === 'internet' && !OUTSIDE_KINDS.has(fromEntity.kind)) {
      externallyLinked.add(fromEntity.id);
    }
    if (OUTSIDE_KINDS.has(toEntity.kind)) continue;
    if (fromEntity.kind === 'internet' || (fromEntity.kind === 'external' && !isPrivateExternal(fromEntity))) {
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

const MAX_AFFECTED_ENTITIES = 25;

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
        affectedEntities: affectedEntities.slice(0, MAX_AFFECTED_ENTITIES),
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
const MAX_PATH_HOPS = 25;
/** Shared by all entrypoints of one call, so many entrypoints into one large graph stay cheap. */
const MAX_LINKS_EXPLORED = 100_000;

export interface CriticalPathSearch {
  paths: CriticalPath[];
  /** A limit stopped the search, so more paths can exist. No paths then does not mean none exist. */
  truncated: boolean;
}

export function detectCriticalPaths(
  topology: Topology,
  exposedMap: ReadonlyMap<string, ExposureReason>,
  spofs: readonly SinglePointOfFailure[],
  maxPaths = DEFAULT_MAX_CRITICAL_PATHS,
): CriticalPath[] {
  return detectCriticalPathsWithMeta(topology, exposedMap, spofs, maxPaths).paths;
}

/**
 * Finds deterministic shortest dependency paths (BFS) from internet-exposed entrypoints to
 * critical targets (SPOFs, databases, storage). Entrypoints are searched most exposed first, so a
 * result capped at maxPaths favours the most exposed entrypoints.
 */
export function detectCriticalPathsWithMeta(
  topology: Topology,
  exposedMap: ReadonlyMap<string, ExposureReason>,
  spofs: readonly SinglePointOfFailure[],
  maxPaths = DEFAULT_MAX_CRITICAL_PATHS,
): CriticalPathSearch {
  if (exposedMap.size === 0) return { paths: [], truncated: false };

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

  if (targetReasonsById.size === 0) return { paths: [], truncated: false };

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

  const compareTargets = (aId: string, bId: string): number => {
    const isDataStore = (id: string) => Number(CRITICAL_TARGET_KINDS.has(entityById.get(id)!.kind));
    return (
      (spofById.get(bId)?.downCount ?? 0) - (spofById.get(aId)?.downCount ?? 0) ||
      isDataStore(bId) - isDataStore(aId)
    );
  };

  const paths: CriticalPath[] = [];
  let linksExplored = 0;
  let truncated = false;

  for (const { entity: entrypoint, reason: exposureReason } of entrypoints) {
    // With every slot taken, the search goes on only until it knows that one more path exists.
    if (truncated && (paths.length >= maxPaths || linksExplored >= MAX_LINKS_EXPLORED)) break;

    // BFS shortest-path parent tree along sorted outgoing dependencies.
    const reached = new Map<string, { hops: number; via?: { prevId: string; relation: Relation } }>([
      [entrypoint.id, { hops: 0 }],
    ]);
    const queue: string[] = [entrypoint.id];
    const targets: string[] = [];

    search: for (const current of queue) {
      const hops = reached.get(current)!.hops + 1;
      const links = sortedDeps.get(current) ?? [];
      if (links.length > 0 && linksExplored >= MAX_LINKS_EXPLORED) {
        truncated = true;
        break;
      }
      for (const link of links) {
        linksExplored++;
        if (reached.has(link.to)) continue;
        if (hops > MAX_PATH_HOPS) {
          truncated = true;
          break search;
        }
        reached.set(link.to, { hops, via: { prevId: current, relation: link.relation } });
        queue.push(link.to);
        if (targetReasonsById.has(link.to)) targets.push(link.to);
      }
    }

    // The sort is stable, so targets of equal weight stay nearest first.
    targets.sort(compareTargets);

    const slots = Math.max(0, maxPaths - paths.length);
    if (targets.length > slots) truncated = true;
    for (const targetId of targets.slice(0, slots)) {
      const targetEntity = entityById.get(targetId)!;
      const path: CriticalPathNode[] = [];
      const relations: Relation[] = [];
      for (let cursor: string | undefined = targetId; cursor !== undefined; ) {
        const node = entityById.get(cursor)!;
        path.unshift({ id: node.id, name: node.name, kind: node.kind });
        const via: { prevId: string; relation: Relation } | undefined = reached.get(cursor)!.via;
        if (via) relations.unshift(via.relation);
        cursor = via?.prevId;
      }

      paths.push({
        entrypointId: entrypoint.id,
        entrypointName: entrypoint.name,
        entrypointKind: entrypoint.kind,
        exposureReason,
        targetId,
        targetName: targetEntity.name,
        targetKind: targetEntity.kind,
        targetReasons: [...targetReasonsById.get(targetId)!],
        hops: relations.length,
        path,
        relations,
      });
    }
  }

  paths.sort(
    (a, b) =>
      compareTargets(a.targetId, b.targetId) ||
      EXPOSURE_PRIORITY[a.exposureReason] - EXPOSURE_PRIORITY[b.exposureReason] ||
      a.hops - b.hops ||
      a.entrypointName.localeCompare(b.entrypointName) ||
      a.targetName.localeCompare(b.targetName) ||
      a.entrypointId.localeCompare(b.entrypointId) ||
      a.targetId.localeCompare(b.targetId),
  );

  return { paths, truncated };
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
