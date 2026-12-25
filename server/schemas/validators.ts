export const EVIDENCE_LABELS = [
  'VERIFIED',
  'MEASURED',
  'INFERRED',
  'ASSUMED',
  'UNKNOWN',
  'N/A',
] as const;
export type EvidenceLabel = (typeof EVIDENCE_LABELS)[number];

export const TARGET_CLASSIFICATIONS = [
  'visual_demo',
  'functional_prototype',
  'local_standalone',
  'backend_integrated',
  'production_deployment',
] as const;
export type TargetClassification = (typeof TARGET_CLASSIFICATIONS)[number];

export const PHASE_IDS = ['P0', 'P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7'] as const;
export type PhaseId = (typeof PHASE_IDS)[number];

export const GATE_IDS = ['G1', 'G2', 'G3', 'G4', 'G5'] as const;
export type GateId = (typeof GATE_IDS)[number];

export const GATE_ACTORS = ['OWNER', 'ACA'] as const;
export type GateActor = (typeof GATE_ACTORS)[number];

export const GATE_DISPOSITIONS = [
  'APPROVED',
  'APPROVED_WITH_CONDITIONS',
  'REQUEST_MORE_ANALYSIS',
  'REJECTED',
  'CHANGE_SCOPE',
  'RECOMMENDED_FOR_REVIEW',
  'STALE',
] as const;
export type GateDisposition = (typeof GATE_DISPOSITIONS)[number];

export const STOP_REASONS = [
  'MISSING_REFERENCE',
  'INSUFFICIENT_EVIDENCE',
  'UNAPPROVED_DEPENDENCY',
  'ENVIRONMENT_MISMATCH',
  'SECURITY_OR_PRIVACY_RISK',
  'DAMAGE_RISK',
  'SCOPE_EXCEEDED',
  'PROTOCOL_CONFLICT',
] as const;
export type StopReason = (typeof STOP_REASONS)[number];

export const CAPABILITY_STATES = [
  'AVAILABLE_VERIFIED',
  'AVAILABLE_UNTESTED',
  'REQUIRES_CONFIG',
  'REQUIRES_DEPENDENCY',
  'NOT_AVAILABLE',
  'OUT_OF_SCOPE',
] as const;
export type CapabilityState = (typeof CAPABILITY_STATES)[number];

export const ALLOWED_SOURCE_TYPES = [
  'screenshot',
  'video',
  'gif',
  'svg',
  'html',
  'json',
  'design_asset',
] as const;
export type SourceType = (typeof ALLOWED_SOURCE_TYPES)[number];

export class ValidationError extends Error {
  public readonly statusCode = 400;
  public readonly code = 'VALIDATION_ERROR';
  public readonly details: string[];

  constructor(details: string[]) {
    super(details.join('; '));
    this.name = 'ValidationError';
    this.details = details;
  }
}

function isOneOf<T extends string>(list: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && (list as readonly string[]).includes(value);
}

export interface CreateProjectInput {
  name: string;
  description: string;
  targetClassification: TargetClassification;
}

export function validateCreateProjectInput(body: unknown): CreateProjectInput {
  const errors: string[] = [];
  if (!body || typeof body !== 'object') {
    throw new ValidationError(['Request body must be a JSON object.']);
  }
  const obj = body as Record<string, unknown>;
  const name = typeof obj.name === 'string' ? obj.name.trim() : '';
  const description = typeof obj.description === 'string' ? obj.description.trim() : '';
  const targetClassification = obj.targetClassification ?? 'local_standalone';

  if (name.length < 2 || name.length > 100) {
    errors.push('name must be between 2 and 100 characters.');
  }
  if (description.length > 500) {
    errors.push('description must not exceed 500 characters.');
  }
  if (!isOneOf(TARGET_CLASSIFICATIONS, targetClassification)) {
    errors.push(`targetClassification must be one of: ${TARGET_CLASSIFICATIONS.join(', ')}.`);
  }

  if (errors.length > 0) {
    throw new ValidationError(errors);
  }
  return {name, description, targetClassification: targetClassification as TargetClassification};
}

export interface GateDecisionInput {
  gateId: GateId;
  actor: GateActor;
  disposition: GateDisposition;
  notes: string;
  conditions?: string;
}

export function validateGateDecisionInput(body: unknown): GateDecisionInput {
  const errors: string[] = [];
  if (!body || typeof body !== 'object') {
    throw new ValidationError(['Request body must be a JSON object.']);
  }
  const obj = body as Record<string, unknown>;
  if (!isOneOf(GATE_IDS, obj.gateId)) {
    errors.push(`gateId must be one of: ${GATE_IDS.join(', ')}.`);
  }
  if (!isOneOf(GATE_ACTORS, obj.actor)) {
    errors.push(`actor must be one of: ${GATE_ACTORS.join(', ')}.`);
  }
  if (!isOneOf(GATE_DISPOSITIONS, obj.disposition)) {
    errors.push(`disposition must be one of: ${GATE_DISPOSITIONS.join(', ')}.`);
  }
  const notes = typeof obj.notes === 'string' ? obj.notes.trim() : '';
  if (notes.length < 3 || notes.length > 1000) {
    errors.push('notes must be between 3 and 1000 characters.');
  }
  const conditions = typeof obj.conditions === 'string' ? obj.conditions.trim() : undefined;

  if (errors.length > 0) {
    throw new ValidationError(errors);
  }
  return {
    gateId: obj.gateId as GateId,
    actor: obj.actor as GateActor,
    disposition: obj.disposition as GateDisposition,
    notes,
    ...(conditions ? {conditions} : {}),
  };
}

export interface StopConditionInput {
  reason: StopReason;
  detail: string;
  raisedBy: GateActor;
}

export function validateStopConditionInput(body: unknown): StopConditionInput {
  const errors: string[] = [];
  if (!body || typeof body !== 'object') {
    throw new ValidationError(['Request body must be a JSON object.']);
  }
  const obj = body as Record<string, unknown>;
  if (!isOneOf(STOP_REASONS, obj.reason)) {
    errors.push(`reason must be one of: ${STOP_REASONS.join(', ')}.`);
  }
  const detail = typeof obj.detail === 'string' ? obj.detail.trim() : '';
  if (detail.length < 3 || detail.length > 500) {
    errors.push('detail must be between 3 and 500 characters.');
  }
  if (!isOneOf(GATE_ACTORS, obj.raisedBy)) {
    errors.push(`raisedBy must be one of: ${GATE_ACTORS.join(', ')}.`);
  }
  if (errors.length > 0) {
    throw new ValidationError(errors);
  }
  return {
    reason: obj.reason as StopReason,
    detail,
    raisedBy: obj.raisedBy as GateActor,
  };
}

export interface SpecDraftInput {
  title: string;
  summary: string;
  targetClassification: TargetClassification;
  evidenceLabel: EvidenceLabel;
  openUnknowns: string[];
}

export function validateSpecDraftInput(body: unknown): SpecDraftInput {
  const errors: string[] = [];
  if (!body || typeof body !== 'object') {
    throw new ValidationError(['Request body must be a JSON object.']);
  }
  const obj = body as Record<string, unknown>;
  const title = typeof obj.title === 'string' ? obj.title.trim() : '';
  const summary = typeof obj.summary === 'string' ? obj.summary.trim() : '';
  if (title.length < 3 || title.length > 160) {
    errors.push('title must be between 3 and 160 characters.');
  }
  if (summary.length < 5 || summary.length > 4000) {
    errors.push('summary must be between 5 and 4000 characters.');
  }
  if (!isOneOf(TARGET_CLASSIFICATIONS, obj.targetClassification)) {
    errors.push(`targetClassification must be one of: ${TARGET_CLASSIFICATIONS.join(', ')}.`);
  }
  if (!isOneOf(EVIDENCE_LABELS, obj.evidenceLabel)) {
    errors.push(`evidenceLabel must be one of: ${EVIDENCE_LABELS.join(', ')}.`);
  }
  const rawUnknowns = Array.isArray(obj.openUnknowns) ? obj.openUnknowns : [];
  const openUnknowns = rawUnknowns
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim())
    .filter(Boolean);

  if (errors.length > 0) {
    throw new ValidationError(errors);
  }
  return {
    title,
    summary,
    targetClassification: obj.targetClassification as TargetClassification,
    evidenceLabel: obj.evidenceLabel as EvidenceLabel,
    openUnknowns,
  };
}

export function validateEvidenceLabel(value: unknown): EvidenceLabel {
  if (!isOneOf(EVIDENCE_LABELS, value)) {
    throw new ValidationError([`evidenceLabel must be one of: ${EVIDENCE_LABELS.join(', ')}.`]);
  }
  return value;
}

export interface DetectedFileType {
  sourceType: SourceType;
  mimeType: string;
}

/**
 * Magic-byte and extension sniff for safe zero-dependency intake validation.
 */
export function detectFileType(head: Buffer, filename: string): DetectedFileType | null {
  const lower = filename.toLowerCase();

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    head.length >= 8 &&
    head[0] === 0x89 &&
    head[1] === 0x50 &&
    head[2] === 0x4e &&
    head[3] === 0x47
  ) {
    return {sourceType: 'screenshot', mimeType: 'image/png'};
  }

  // GIF: GIF87a or GIF89a
  const ascii6 = head.subarray(0, 6).toString('ascii');
  if (ascii6 === 'GIF87a' || ascii6 === 'GIF89a') {
    return {sourceType: 'gif', mimeType: 'image/gif'};
  }

  // JPEG: FF D8 FF
  if (head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) {
    return {sourceType: 'screenshot', mimeType: 'image/jpeg'};
  }

  // WebP: RIFF....WEBP
  if (
    head.length >= 12 &&
    head.subarray(0, 4).toString('ascii') === 'RIFF' &&
    head.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return {sourceType: 'screenshot', mimeType: 'image/webp'};
  }

  // MP4 / MOV: ....ftyp
  if (head.length >= 12 && head.subarray(4, 8).toString('ascii') === 'ftyp') {
    return {sourceType: 'video', mimeType: 'video/mp4'};
  }

  // WebM / MKV: 1A 45 DF A3
  if (
    head.length >= 4 &&
    head[0] === 0x1a &&
    head[1] === 0x45 &&
    head[2] === 0xdf &&
    head[3] === 0xa3
  ) {
    return {sourceType: 'video', mimeType: 'video/webm'};
  }

  // Text-based safe reference types (strip optional UTF-8 BOM)
  const textHead = head.subarray(0, 512).toString('utf8').replace(/^\uFEFF/, '').trimStart();
  if (lower.endsWith('.svg') && (textHead.startsWith('<svg') || textHead.startsWith('<?xml'))) {
    return {sourceType: 'svg', mimeType: 'image/svg+xml'};
  }
  if (
    (lower.endsWith('.html') || lower.endsWith('.htm')) &&
    (textHead.toLowerCase().startsWith('<!doctype') || textHead.toLowerCase().startsWith('<html'))
  ) {
    return {sourceType: 'html', mimeType: 'text/html'};
  }
  if (lower.endsWith('.json') && (textHead.startsWith('{') || textHead.startsWith('['))) {
    return {sourceType: 'json', mimeType: 'application/json'};
  }

  return null;
}
