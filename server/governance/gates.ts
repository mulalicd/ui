import crypto from 'node:crypto';
import path from 'node:path';
import {canonicalJsonHash} from '../lib/crypto.ts';
import {withProjectLock} from '../lib/lock.ts';
import {assertWithin, ensureDir, getProjectDir} from '../lib/paths.ts';
import {
  PHASE_IDS,
  type GateActor,
  type GateDecisionInput,
  type GateDisposition,
  type GateId,
  type PhaseId,
  type SpecDraftInput,
  type StopConditionInput,
} from '../schemas/validators.ts';
import {
  appendChainedJsonl,
  readChainedJsonlPayloads,
  writeJsonAtomic,
} from '../store/jsonl.ts';
import {
  appendProjectOperationUnlocked,
  getProjectManifest,
  listSources,
  saveProjectManifest,
  verifySourcesIntegrity,
  WorkspaceError,
  type ProjectManifest,
  type ProvenanceMetadata,
  type StopRecord,
} from '../store/workspace.ts';

export interface GateApprovalRecord {
  id: string;
  gateId: GateId;
  phase: PhaseId;
  actor: GateActor;
  disposition: GateDisposition;
  artifactPath: string;
  artifactSha256: string;
  boundSourcesSha256?: string;
  notes: string;
  conditions?: string;
  timestamp: string;
  provenance?: ProvenanceMetadata;
}

export interface SpecDraftDocument {
  schemaVersion: '1.0.0';
  specVersion: number;
  projectId: string;
  title: string;
  summary: string;
  targetClassification: string;
  evidenceLabel: string;
  openUnknowns: string[];
  linkedSourceIds: string[];
  createdAt: string;
  specSha256: string;
}

export interface GateStateSummary {
  gateId: GateId;
  latest: GateApprovalRecord | null;
  effectiveStatus: GateDisposition | 'PENDING';
  staleReason: string | null;
}

export interface AuthContext {
  authenticatedActor: 'OWNER';
  authSource: 'env' | 'claimed';
}

function buildProvenance(requestedLabel: GateActor, auth?: AuthContext): ProvenanceMetadata {
  return {
    authenticatedActor: auth?.authenticatedActor ?? 'OWNER',
    authSource: auth?.authSource ?? 'system',
    requestedLabel,
    decisionOrigin: auth ? 'OWNER_SESSION' : 'SYSTEM_AUTO',
  };
}

export function listGateRecords(projectId: string): GateApprovalRecord[] {
  const dir = getProjectDir(projectId);
  return readChainedJsonlPayloads<GateApprovalRecord>(path.join(dir, 'gates/approvals.jsonl'));
}

export function listStops(projectId: string): StopRecord[] {
  const dir = getProjectDir(projectId);
  return readChainedJsonlPayloads<StopRecord>(path.join(dir, 'gates/stops.jsonl'));
}

export function getActiveStops(projectId: string): StopRecord[] {
  const records = listStops(projectId);
  const byId = new Map<string, StopRecord>();
  for (const rec of records) {
    byId.set(rec.id, rec);
  }
  return Array.from(byId.values()).filter((s) => s.active);
}

/**
 * Locked stop raise mutation (SEC-B-09 / SEC-B-06 / CHG-005 / CHG-008).
 */
export function raiseStopCondition(
  projectId: string,
  input: StopConditionInput,
  auth?: AuthContext
): Promise<StopRecord> {
  return withProjectLock(projectId, async () => {
    const manifest = getProjectManifest(projectId);
    const dir = getProjectDir(manifest.id);
    const record: StopRecord = {
      id: `STOP-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      reason: input.reason,
      detail: input.detail,
      raisedBy: input.raisedBy,
      raisedAt: new Date().toISOString(),
      active: true,
      provenance: buildProvenance(input.raisedBy, auth),
    };
    const env = appendChainedJsonl(path.join(dir, 'gates/stops.jsonl'), record);
    manifest.ledgerTips = {
      ...(manifest.ledgerTips ?? {}),
      stops: {seq: env.seq, entryHash: env.entryHash},
    };
    await saveProjectManifest(manifest);
    return record;
  });
}

/**
 * Locked stop clear mutation with provenance tracking (SEC-B-09 / SEC-B-06 / CHG-005 / CHG-008).
 */
export function clearStopCondition(
  projectId: string,
  stopId: string,
  clearedBy: GateActor,
  resolutionNote: string,
  auth?: AuthContext
): Promise<StopRecord> {
  return withProjectLock(projectId, async () => {
    const manifest = getProjectManifest(projectId);
    const dir = getProjectDir(manifest.id);
    const active = getActiveStops(projectId).find((s) => s.id === stopId);
    if (!active) {
      throw new WorkspaceError(`Active stop condition '${stopId}' not found.`, 404, 'STOP_NOT_FOUND');
    }
    if (clearedBy !== 'OWNER') {
      throw new WorkspaceError(
        'Only OWNER actor may clear an active stop condition (SMP-000.1 / SMP-002.9).',
        403,
        'OWNER_REQUIRED'
      );
    }
    const updated: StopRecord = {
      ...active,
      active: false,
      clearedAt: new Date().toISOString(),
      clearedBy,
      resolutionNote: resolutionNote.trim() || 'Resolved by Owner.',
      clearProvenance: buildProvenance(clearedBy, auth),
    };
    const env = appendChainedJsonl(path.join(dir, 'gates/stops.jsonl'), updated);
    manifest.ledgerTips = {
      ...(manifest.ledgerTips ?? {}),
      stops: {seq: env.seq, entryHash: env.entryHash},
    };
    await saveProjectManifest(manifest);
    return updated;
  });
}

function computeSourcesDigest(projectId: string): string {
  const sources = listSources(projectId);
  return canonicalJsonHash(sources.map((s) => ({id: s.id, sha256: s.sha256})));
}

/**
 * Saves an immutable versioned spec draft atomically under specs/ (SMP-015.1)
 * strictly under projectLock -> registryLock (SEC-B-09).
 */
export function saveSpecDraftLocked(
  projectId: string,
  input: SpecDraftInput
): Promise<SpecDraftDocument> {
  return withProjectLock(projectId, async () => {
    const manifest = getProjectManifest(projectId);
    const dir = getProjectDir(manifest.id);
    const specsDir = assertWithin(dir, 'specs');
    ensureDir(specsDir);

    const nextVersion = manifest.activeSpecVersion + 1;
    const sources = listSources(projectId);
    const bodyWithoutHash = {
      schemaVersion: '1.0.0' as const,
      specVersion: nextVersion,
      projectId: manifest.id,
      title: input.title,
      summary: input.summary,
      targetClassification: input.targetClassification,
      evidenceLabel: input.evidenceLabel,
      openUnknowns: input.openUnknowns,
      linkedSourceIds: sources.map((s) => s.id),
      createdAt: new Date().toISOString(),
    };
    const specSha256 = canonicalJsonHash(bodyWithoutHash);
    const doc: SpecDraftDocument = {...bodyWithoutHash, specSha256};

    const filename = `reconstruction-spec.v${nextVersion}.json`;
    const targetPath = assertWithin(specsDir, filename);
    writeJsonAtomic(targetPath, doc, 0o444);

    const priorG2 = getGateSummaries(projectId).find((g) => g.gateId === 'G2')?.latest;
    if (
      priorG2 &&
      (priorG2.disposition === 'APPROVED' || priorG2.disposition === 'APPROVED_WITH_CONDITIONS')
    ) {
      const env = appendChainedJsonl<GateApprovalRecord>(path.join(dir, 'gates/approvals.jsonl'), {
        id: `GATE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
        gateId: 'G2',
        phase: manifest.phase,
        actor: 'ACA',
        disposition: 'STALE',
        artifactPath: `specs/${filename}`,
        artifactSha256: specSha256,
        boundSourcesSha256: computeSourcesDigest(projectId),
        notes: `Automatically marked STALE because spec updated to v${nextVersion} (${specSha256.slice(0, 12)}).`,
        timestamp: new Date().toISOString(),
        provenance: buildProvenance('ACA'),
      });
      manifest.ledgerTips = {
        ...(manifest.ledgerTips ?? {}),
        approvals: {seq: env.seq, entryHash: env.entryHash},
      };
    }

    manifest.activeSpecVersion = nextVersion;
    manifest.activeSpecFile = `specs/${filename}`;
    manifest.activeSpecSha256 = specSha256;
    manifest.targetClassification = input.targetClassification;
    await appendProjectOperationUnlocked(manifest, {
      timestamp: doc.createdAt,
      event: 'SPEC_VERSION_CREATED',
      specVersion: nextVersion,
      specSha256,
    });

    return doc;
  });
}

function resolveBoundArtifact(
  manifest: ProjectManifest,
  gateId: GateId
): {path: string; sha256: string; sourcesSha256?: string} {
  if (gateId === 'G2' || gateId === 'G3' || gateId === 'G5') {
    if (!manifest.activeSpecFile || !manifest.activeSpecSha256) {
      throw new WorkspaceError(
        `Gate ${gateId} requires an active Reconstruction Specification draft before recording a decision.`,
        409,
        'SPEC_REQUIRED'
      );
    }
    return {
      path: manifest.activeSpecFile,
      sha256: manifest.activeSpecSha256,
      sourcesSha256: computeSourcesDigest(manifest.id),
    };
  }
  return {path: 'sources/index.jsonl', sha256: computeSourcesDigest(manifest.id)};
}

export function getGateSummaries(projectId: string): GateStateSummary[] {
  const manifest = getProjectManifest(projectId);
  const records = listGateRecords(projectId);
  const gateIds: GateId[] = ['G1', 'G2', 'G3', 'G4', 'G5'];
  const currentSourcesDigest = computeSourcesDigest(projectId);

  return gateIds.map((gateId) => {
    const matching = records.filter((r) => r.gateId === gateId);
    const latest = matching.length > 0 ? matching[matching.length - 1] : null;
    if (!latest) {
      return {gateId, latest: null, effectiveStatus: 'PENDING', staleReason: null};
    }

    let staleReason: string | null = null;
    if (
      (gateId === 'G2' || gateId === 'G3' || gateId === 'G5') &&
      (latest.disposition === 'APPROVED' || latest.disposition === 'APPROVED_WITH_CONDITIONS')
    ) {
      if (manifest.activeSpecSha256 !== latest.artifactSha256) {
        staleReason = 'Bound specification hash no longer matches active specification.';
      } else if (
        latest.boundSourcesSha256 &&
        latest.boundSourcesSha256 !== currentSourcesDigest
      ) {
        staleReason = `Source inventory changed after ${gateId} approval; re-review required.`;
      }
    } else if (
      gateId === 'G1' &&
      (latest.disposition === 'APPROVED' || latest.disposition === 'APPROVED_WITH_CONDITIONS')
    ) {
      if (currentSourcesDigest !== latest.artifactSha256) {
        staleReason = 'Source inventory changed after G1 approval.';
      }
    }

    return {
      gateId,
      latest,
      effectiveStatus: staleReason ? 'STALE' : latest.disposition,
      staleReason,
    };
  });
}

export function recordGateDecision(
  projectId: string,
  input: GateDecisionInput,
  auth?: AuthContext
): Promise<GateApprovalRecord> {
  return withProjectLock(projectId, () => recordGateDecisionUnlocked(projectId, input, auth));
}

async function recordGateDecisionUnlocked(
  projectId: string,
  input: GateDecisionInput,
  auth?: AuthContext
): Promise<GateApprovalRecord> {
  const manifest = getProjectManifest(projectId);
  const dir = getProjectDir(manifest.id);

  // SMP-000.1 / SMP-013.6: ACA may recommend, never approve, reject, inject STALE, or overwrite an approved gate.
  const isApproval =
    input.disposition === 'APPROVED' ||
    input.disposition === 'APPROVED_WITH_CONDITIONS';
  const isOwnerOnlyDecision =
    isApproval ||
    input.disposition === 'REJECTED' ||
    input.disposition === 'CHANGE_SCOPE' ||
    input.disposition === 'STALE';

  if (input.actor === 'ACA' && isOwnerOnlyDecision) {
    throw new WorkspaceError(
      'ACA actor cannot issue approvals, rejections, scope changes, or STALE overrides; only OWNER may decide gates (SMP-000.1 / SMP-013.6).',
      403,
      'OWNER_AUTHORITY_REQUIRED'
    );
  }

  const currentGate = getGateSummaries(projectId).find((g) => g.gateId === input.gateId);
  if (
    input.actor === 'ACA' &&
    currentGate &&
    (currentGate.effectiveStatus === 'APPROVED' ||
      currentGate.effectiveStatus === 'APPROVED_WITH_CONDITIONS')
  ) {
    throw new WorkspaceError(
      `ACA actor cannot overwrite or downgrade an Owner-approved gate (${input.gateId}) (SMP-000.1 / SMP-013.6).`,
      403,
      'OWNER_AUTHORITY_REQUIRED'
    );
  }

  // DEF-B1-004: Prevent approving gates while a stop condition is active or before ready / on tampered inputs.
  if (isApproval) {
    const activeStops = getActiveStops(projectId);
    if (activeStops.length > 0) {
      throw new WorkspaceError(
        `Cannot approve ${input.gateId} while stop condition(s) are active: ${activeStops.map((s) => s.id).join(', ')} (SMP-002.9).`,
        409,
        'STOP_CONDITION_ACTIVE'
      );
    }
    if (input.gateId === 'G2' && PHASE_IDS.indexOf(manifest.phase) < PHASE_IDS.indexOf('P3')) {
      throw new WorkspaceError(
        `Gate G2 cannot be approved in phase ${manifest.phase}; advance to P3 (Owner review) first (SMP-002.2 / SMP-002.6).`,
        409,
        'PHASE_NOT_READY'
      );
    }
    if (input.gateId === 'G2' || input.gateId === 'G5') {
      const integrity = await verifySourcesIntegrity(projectId);
      if (!integrity.allOk) {
        throw new WorkspaceError(
          `Cannot approve ${input.gateId}: source or hash-chained ledger integrity verification failed (P0).`,
          409,
          'INTEGRITY_FAILURE'
        );
      }
    }
  }

  const bound = resolveBoundArtifact(manifest, input.gateId);
  const record: GateApprovalRecord = {
    id: `GATE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    gateId: input.gateId,
    phase: manifest.phase,
    actor: input.actor,
    disposition: input.disposition,
    artifactPath: bound.path,
    artifactSha256: bound.sha256,
    ...(bound.sourcesSha256 ? {boundSourcesSha256: bound.sourcesSha256} : {}),
    notes: input.notes,
    ...(input.conditions ? {conditions: input.conditions} : {}),
    timestamp: new Date().toISOString(),
    provenance: buildProvenance(input.actor, auth),
  };

  const env = appendChainedJsonl(path.join(dir, 'gates/approvals.jsonl'), record);
  manifest.ledgerTips = {
    ...(manifest.ledgerTips ?? {}),
    approvals: {seq: env.seq, entryHash: env.entryHash},
  };
  await saveProjectManifest(manifest);
  return record;
}

export function isGateApproved(projectId: string, gateId: GateId): boolean {
  const summary = getGateSummaries(projectId).find((g) => g.gateId === gateId);
  return (
    summary?.effectiveStatus === 'APPROVED' ||
    summary?.effectiveStatus === 'APPROVED_WITH_CONDITIONS'
  );
}

/**
 * Enforces sequential phase transitions (SMP-002.1 / SMP-002.2 / SMP-002.7)
 * strictly under projectLock -> registryLock (SEC-B-09) with chained operations.jsonl (SEC-B-10).
 */
export function transitionPhase(
  projectId: string,
  nextPhase: PhaseId,
  reason?: string
): Promise<ProjectManifest> {
  return withProjectLock(projectId, async () => {
    const manifest = getProjectManifest(projectId);
    const activeStops = getActiveStops(projectId);
    if (activeStops.length > 0) {
      throw new WorkspaceError(
        `Phase transition blocked by active stop condition(s): ${activeStops.map((s) => `${s.id} (${s.reason})`).join(', ')}.`,
        409,
        'STOP_CONDITION_ACTIVE'
      );
    }

    const currentIdx = PHASE_IDS.indexOf(manifest.phase);
    const nextIdx = PHASE_IDS.indexOf(nextPhase);
    if (nextIdx === -1) {
      throw new WorkspaceError(`Invalid phase: ${nextPhase}.`, 400, 'INVALID_PHASE');
    }
    if (nextIdx > currentIdx + 1) {
      throw new WorkspaceError(
        `Cannot skip phases (${manifest.phase} -> ${nextPhase}). Sequential transition required (SMP-002.2).`,
        409,
        'PHASE_SKIP_FORBIDDEN'
      );
    }
    const cleanReason = reason?.trim() ?? '';
    if (nextIdx < currentIdx && cleanReason.length < 3) {
      throw new WorkspaceError(
        `Backward phase transition (${manifest.phase} -> ${nextPhase}) requires a reason (min 3 characters).`,
        400,
        'ROLLBACK_REASON_REQUIRED'
      );
    }

    if (nextPhase === 'P1' && listSources(projectId).length === 0) {
      throw new WorkspaceError(
        'Cannot enter P1 (Forensic Analysis) with zero registered sources (SMP-003.1).',
        409,
        'SOURCES_REQUIRED'
      );
    }
    if (nextPhase === 'P3' && !manifest.activeSpecSha256) {
      throw new WorkspaceError(
        'Cannot enter P3 (Owner Review) without an active Reconstruction Specification (SMP-005.1).',
        409,
        'SPEC_REQUIRED'
      );
    }
    if (nextPhase === 'P4' && !isGateApproved(projectId, 'G2')) {
      throw new WorkspaceError(
        'Cannot enter P4 (Controlled Implementation) without a current, non-stale OWNER approval on Gate G2 (SMP-002.7).',
        409,
        'GATE_G2_REQUIRED'
      );
    }
    if (nextPhase === 'P7' && !isGateApproved(projectId, 'G5')) {
      throw new WorkspaceError(
        'Cannot complete P7 without OWNER final acceptance on Gate G5 (SMP-013.6 / SMP-017.8).',
        409,
        'GATE_G5_REQUIRED'
      );
    }

    const prev = manifest.phase;
    manifest.phase = nextPhase;
    await appendProjectOperationUnlocked(manifest, {
      timestamp: new Date().toISOString(),
      event: nextIdx < currentIdx ? 'PHASE_ROLLBACK' : 'PHASE_TRANSITION',
      from: prev,
      to: nextPhase,
      ...(cleanReason ? {reason: cleanReason} : {}),
    });

    return manifest;
  });
}

/**
 * Hard Phase A/B firewall: blocks target/ mutations unless G2 is APPROVED
 * for the exact current spec hash, phase is P4 or P6, and no stop condition is active.
 */
export function assertCanWriteTarget(projectId: string): {
  allowed: true;
  projectId: string;
  phase: PhaseId;
  specSha256: string;
} {
  const manifest = getProjectManifest(projectId);
  const activeStops = getActiveStops(projectId);
  if (activeStops.length > 0) {
    throw new WorkspaceError(
      `Target write blocked by active stop condition: ${activeStops[0].reason} (SMP-002.9).`,
      409,
      'STOP_CONDITION_ACTIVE'
    );
  }
  if (manifest.phase !== 'P4' && manifest.phase !== 'P6') {
    throw new WorkspaceError(
      `Target write forbidden in phase ${manifest.phase}. Writes allowed only in P4 or P6 after G2 approval (SMP-000.3 / SMP-002.4).`,
      409,
      'READ_ONLY_PHASE'
    );
  }
  if (!isGateApproved(projectId, 'G2') || !manifest.activeSpecSha256) {
    throw new WorkspaceError(
      'Target write blocked: Gate G2 is not APPROVED for the current specification hash (SMP-002.7 / SMP-009.1).',
      409,
      'GATE_G2_LOCKED'
    );
  }
  return {
    allowed: true,
    projectId: manifest.id,
    phase: manifest.phase,
    specSha256: manifest.activeSpecSha256,
  };
}
