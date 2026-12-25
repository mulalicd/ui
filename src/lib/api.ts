export type TargetClassification =
  | 'visual_demo'
  | 'functional_prototype'
  | 'local_standalone'
  | 'backend_integrated'
  | 'production_deployment';

export type PhaseId = 'P0' | 'P1' | 'P2' | 'P3' | 'P4' | 'P5' | 'P6' | 'P7';
export type GateId = 'G1' | 'G2' | 'G3' | 'G4' | 'G5';
export type GateActor = 'OWNER' | 'ACA';
export type GateDisposition =
  | 'APPROVED'
  | 'APPROVED_WITH_CONDITIONS'
  | 'REQUEST_MORE_ANALYSIS'
  | 'REJECTED'
  | 'CHANGE_SCOPE'
  | 'RECOMMENDED_FOR_REVIEW'
  | 'STALE';

export type EvidenceLabel = 'VERIFIED' | 'MEASURED' | 'INFERRED' | 'ASSUMED' | 'UNKNOWN' | 'N/A';

export type StopReason =
  | 'MISSING_REFERENCE'
  | 'INSUFFICIENT_EVIDENCE'
  | 'UNAPPROVED_DEPENDENCY'
  | 'ENVIRONMENT_MISMATCH'
  | 'SECURITY_OR_PRIVACY_RISK'
  | 'DAMAGE_RISK'
  | 'SCOPE_EXCEEDED'
  | 'PROTOCOL_CONFLICT';

export interface ProvenanceMetadata {
  authenticatedActor: 'OWNER';
  authSource: 'env' | 'claimed' | 'system';
  requestedLabel: GateActor;
  decisionOrigin: 'OWNER_SESSION' | 'SYSTEM_AUTO';
}

export interface RegistryEntry {
  id: string;
  name: string;
  targetClassification: TargetClassification;
  phase: PhaseId;
  createdAt: string;
  updatedAt: string;
}

export interface ProjectManifest extends RegistryEntry {
  schemaVersion: '1.0.0';
  smpVersion: '1.0.0';
  description: string;
  activeSpecVersion: number;
  activeSpecFile: string | null;
  activeSpecSha256: string | null;
  storageNote: string;
}

export interface SourceProbeMetadata {
  width?: number;
  height?: number;
  durationSec?: number;
  fps?: string;
  codec?: string;
  format?: string;
  frameCount?: number;
  probeTool: 'ffprobe' | 'identify' | 'none';
  probeStatus: 'MEASURED' | 'UNKNOWN';
  probeNote?: string;
}

export interface SourceRecord {
  id: string;
  sourceType: string;
  originalFilename: string;
  storedFilename: string;
  mimeType: string;
  byteSize: number;
  acquisitionMethod: string;
  receivedAt: string;
  relevantRange: string;
  sha256: string;
  inspectionStatus: string;
  limitations: string[];
  probe: SourceProbeMetadata;
}

export interface JsonlChainCheckResult {
  file: string;
  totalLines: number;
  status: 'OK' | 'EMPTY' | 'CHAIN_BROKEN' | 'CORRUPT_LINE';
  brokenAtLine?: number;
  reason?: string;
}

export interface SourceIntegrityReport {
  checkedAt: string;
  allOk: boolean;
  items: Array<{
    id: string;
    storedFilename: string;
    expectedSha256: string;
    actualSha256: string | null;
    status: 'OK' | 'INTEGRITY_FAILURE' | 'MISSING';
    severity: 'NONE' | 'P0';
  }>;
  ledgerIntegrity: JsonlChainCheckResult[];
}

export interface GateApprovalRecord {
  id: string;
  gateId: GateId;
  phase: PhaseId;
  actor: GateActor;
  disposition: GateDisposition;
  artifactPath: string;
  artifactSha256: string;
  notes: string;
  conditions?: string;
  timestamp: string;
  provenance?: ProvenanceMetadata;
}

export interface GateStateSummary {
  gateId: GateId;
  latest: GateApprovalRecord | null;
  effectiveStatus: GateDisposition | 'PENDING';
  staleReason: string | null;
}

export interface StopRecord {
  id: string;
  reason: StopReason;
  detail: string;
  raisedBy: GateActor;
  raisedAt: string;
  active: boolean;
  clearedAt?: string;
  clearedBy?: GateActor;
  resolutionNote?: string;
  provenance?: ProvenanceMetadata;
  clearProvenance?: ProvenanceMetadata;
}

export interface ProjectDetail {
  manifest: ProjectManifest;
  sources: SourceRecord[];
  gates: GateStateSummary[];
  gateHistory: GateApprovalRecord[];
  activeStops: StopRecord[];
  exports: string[];
}

export interface CdpDomainCheckResult {
  domain: string;
  command: string;
  status: 'VERIFIED' | 'FAIL';
  durationMs: number;
  evidence: string;
  error?: string;
}

export interface CdpSmokeTestReport {
  executedAt: string;
  executablePath: string;
  browserVersion: {
    protocolVersion?: string;
    product?: string;
    revision?: string;
    jsVersion?: string;
  };
  allPassed: boolean;
  checks: CdpDomainCheckResult[];
}

export interface CapabilityItem {
  id: string;
  name: string;
  category: 'runtime' | 'media' | 'browser' | 'archive' | 'excluded';
  state:
    | 'AVAILABLE_VERIFIED'
    | 'AVAILABLE_UNTESTED'
    | 'REQUIRES_CONFIG'
    | 'REQUIRES_DEPENDENCY'
    | 'NOT_AVAILABLE'
    | 'OUT_OF_SCOPE';
  detail: string;
  binaryPath?: string;
}

export interface CapabilitiesPayload {
  probedAt: string;
  nodeVersion: string;
  platform: string;
  zeroCostMode: true;
  externalAiEnabled: false;
  offlineCore: true;
  items: CapabilityItem[];
  lastCdpReport: CdpSmokeTestReport | null;
}

export interface ExportArchiveResult {
  archiveFilename: string;
  checksumFilename: string;
  archiveSha256: string;
  archiveBytes: number;
  fileCount: number;
  createdAt: string;
}

export interface AuthStatusPayload {
  configured: boolean;
  source: 'env' | 'claimed' | 'corrupt' | 'none';
  authenticated: boolean;
  actor: 'OWNER' | null;
  expiresAt: string | null;
  bootstrapRequired: boolean;
}

export interface AuthLoginResponse {
  token: string;
  actor: 'OWNER';
  expiresAt: string;
  source: 'env' | 'claimed';
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: string[];
  constructor(status: number, code: string, message: string, details?: string[]) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

// Hold session Bearer token strictly in JS memory (never localStorage/sessionStorage).
let memoryAuthToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null): void {
  memoryAuthToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

function buildAuthHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra);
  if (memoryAuthToken) {
    headers.set('Authorization', `Bearer ${memoryAuthToken}`);
  }
  return headers;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: buildAuthHeaders(init?.headers),
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (res.status === 401 && !url.startsWith('/api/auth/')) {
    memoryAuthToken = null;
    unauthorizedHandler?.();
  }
  if (!res.ok) {
    throw new ApiError(
      res.status,
      typeof data.error === 'string' ? data.error : 'REQUEST_FAILED',
      typeof data.message === 'string' ? data.message : `Request failed (${res.status})`,
      Array.isArray(data.details) ? (data.details as string[]) : undefined
    );
  }
  return data as T;
}

export const api = {
  getAuthStatus: () => requestJson<AuthStatusPayload>('/api/auth/status'),
  setupOwner: (password: string, bootstrapToken: string) =>
    requestJson<AuthLoginResponse>('/api/auth/setup', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password, bootstrapToken}),
    }),
  loginOwner: (password: string) =>
    requestJson<AuthLoginResponse>('/api/auth/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password}),
    }),
  changePassword: (currentPassword: string, newPassword: string) =>
    requestJson<{ok: true; sessionsRevoked: number; reLoginRequired: true}>(
      '/api/auth/change-password',
      {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({currentPassword, newPassword}),
      }
    ),
  logoutOwner: () => requestJson<{ok: true; auditWarning?: boolean}>('/api/auth/logout', {method: 'POST'}),
  getCapabilities: () => requestJson<CapabilitiesPayload>('/api/capabilities'),
  runCdpSmokeTest: () => requestJson<CdpSmokeTestReport>('/api/cdp/smoke-test', {method: 'POST'}),
  listProjects: () => requestJson<{projects: RegistryEntry[]}>('/api/projects'),
  createProject: (payload: {
    name: string;
    description: string;
    targetClassification: TargetClassification;
  }) =>
    requestJson<ProjectManifest>('/api/projects', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    }),
  getProject: (id: string) => requestJson<ProjectDetail>(`/api/projects/${encodeURIComponent(id)}`),
  uploadSource: async (projectId: string, file: File, relevantRange = 'full') => {
    const res = await fetch(`/api/projects/${encodeURIComponent(projectId)}/sources`, {
      method: 'POST',
      headers: buildAuthHeaders({
        'Content-Type': file.type || 'application/octet-stream',
        'X-Filename': encodeURIComponent(file.name),
        'X-Relevant-Range': relevantRange,
      }),
      body: file,
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status === 401) {
      memoryAuthToken = null;
      unauthorizedHandler?.();
    }
    if (!res.ok) {
      throw new ApiError(
        res.status,
        typeof data.error === 'string' ? data.error : 'UPLOAD_FAILED',
        typeof data.message === 'string' ? data.message : `Upload failed (${res.status})`
      );
    }
    return data as unknown as SourceRecord;
  },
  verifySources: (projectId: string) =>
    requestJson<SourceIntegrityReport>(`/api/projects/${encodeURIComponent(projectId)}/sources/verify`, {
      method: 'POST',
    }),
  saveSpecDraft: (
    projectId: string,
    payload: {
      title: string;
      summary: string;
      targetClassification: TargetClassification;
      evidenceLabel: EvidenceLabel;
      openUnknowns: string[];
    }
  ) =>
    requestJson<{specVersion: number; specSha256: string}>(
      `/api/projects/${encodeURIComponent(projectId)}/spec-draft`,
      {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload),
      }
    ),
  recordGate: (
    projectId: string,
    payload: {
      gateId: GateId;
      actor: GateActor;
      disposition: GateDisposition;
      notes: string;
      conditions?: string;
    }
  ) =>
    requestJson<GateApprovalRecord>(`/api/projects/${encodeURIComponent(projectId)}/gates`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    }),
  transitionPhase: (projectId: string, phase: PhaseId, reason?: string) =>
    requestJson<ProjectManifest>(`/api/projects/${encodeURIComponent(projectId)}/phase`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(reason ? {phase, reason} : {phase}),
    }),
  raiseStop: (
    projectId: string,
    payload: {reason: StopReason; detail: string; raisedBy: GateActor}
  ) =>
    requestJson<StopRecord>(`/api/projects/${encodeURIComponent(projectId)}/stop`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    }),
  clearStop: (projectId: string, stopId: string, actor: GateActor, resolutionNote: string) =>
    requestJson<StopRecord>(
      `/api/projects/${encodeURIComponent(projectId)}/stop/${encodeURIComponent(stopId)}/clear`,
      {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({actor, resolutionNote}),
      }
    ),
  checkTargetGuard: (projectId: string) =>
    requestJson<{allowed: true; projectId: string; phase: PhaseId; specSha256: string}>(
      `/api/projects/${encodeURIComponent(projectId)}/target/guard-check`,
      {method: 'POST'}
    ),
  exportArchive: (projectId: string) =>
    requestJson<ExportArchiveResult>(`/api/projects/${encodeURIComponent(projectId)}/export`, {
      method: 'POST',
    }),
  downloadExport: async (projectId: string, filename: string): Promise<void> => {
    const res = await fetch(
      `/api/projects/${encodeURIComponent(projectId)}/exports/${encodeURIComponent(filename)}`,
      {headers: buildAuthHeaders()}
    );
    if (res.status === 401) {
      memoryAuthToken = null;
      unauthorizedHandler?.();
      throw new ApiError(401, 'UNAUTHORIZED', 'Verified Owner session required.');
    }
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      throw new ApiError(
        res.status,
        typeof data.error === 'string' ? data.error : 'DOWNLOAD_FAILED',
        typeof data.message === 'string' ? data.message : `Download failed (${res.status})`
      );
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  },
};

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDateTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export const TARGET_LABELS: Record<TargetClassification, string> = {
  visual_demo: 'Visual demonstration',
  functional_prototype: 'Functional prototype',
  local_standalone: 'Local standalone application',
  backend_integrated: 'Backend-integrated application',
  production_deployment: 'Production deployment',
};
