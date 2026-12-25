import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {IncomingMessage} from 'node:http';
import {sha256File} from '../lib/crypto.ts';
import {runExecFile} from '../lib/exec.ts';
import {withProjectLock, withRegistryLock} from '../lib/lock.ts';
import {
  PROJECTS_DIR,
  WORKSPACE_ROOT,
  assertSafeId,
  assertWithin,
  ensureDir,
  getProjectDir,
  sanitizeFilename,
} from '../lib/paths.ts';
import {
  detectFileType,
  type CreateProjectInput,
  type GateActor,
  type PhaseId,
  type SourceType,
  type StopReason,
  type TargetClassification,
} from '../schemas/validators.ts';
import {
  appendChainedJsonl,
  isUnchainedLegacyJsonl,
  migrateLegacyOperationsJsonl,
  readChainedJsonlPayloads,
  readJson,
  verifyChainedJsonl,
  writeJsonAtomic,
  writeTextAtomic,
  type JsonlChainCheckResult,
  type LedgerTip,
  type LegacyMigrationResult,
} from './jsonl.ts';

export const MAX_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MiB safety cap

export const PROJECT_SUBDIRS = [
  'sources/originals',
  'sources/derivatives',
  'evidence',
  'specs',
  'gates',
  'target',
  'runs',
  'diffs',
  'defects',
  'qa',
  'reports',
  'exports',
  'logs',
] as const;

export interface ProvenanceMetadata {
  authenticatedActor: 'OWNER';
  authSource: 'env' | 'claimed' | 'system';
  requestedLabel: GateActor;
  decisionOrigin: 'OWNER_SESSION' | 'SYSTEM_AUTO';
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

export interface ProjectManifest {
  schemaVersion: '1.0.0';
  smpVersion: '1.0.0';
  id: string;
  name: string;
  description: string;
  targetClassification: TargetClassification;
  phase: PhaseId;
  activeSpecVersion: number;
  activeSpecFile: string | null;
  activeSpecSha256: string | null;
  createdAt: string;
  updatedAt: string;
  storageNote: string;
  ledgerTips?: {
    sources?: LedgerTip;
    approvals?: LedgerTip;
    stops?: LedgerTip;
    operations?: LedgerTip;
  };
}

export interface RegistryEntry {
  id: string;
  name: string;
  targetClassification: TargetClassification;
  phase: PhaseId;
  createdAt: string;
  updatedAt: string;
}

export interface WorkspaceRegistry {
  schemaVersion: '1.0.0';
  updatedAt: string;
  projects: RegistryEntry[];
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
  sourceType: SourceType;
  originalFilename: string;
  storedFilename: string;
  mimeType: string;
  byteSize: number;
  acquisitionMethod: 'raw_stream_upload';
  receivedAt: string;
  relevantRange: string;
  sha256: string;
  inspectionStatus: 'REGISTERED' | 'INSPECTED';
  limitations: string[];
  probe: SourceProbeMetadata;
}

export interface SourceIntegrityItem {
  id: string;
  storedFilename: string;
  expectedSha256: string;
  actualSha256: string | null;
  status: 'OK' | 'INTEGRITY_FAILURE' | 'MISSING';
  severity: 'NONE' | 'P0';
}

export interface ExportArchiveResult {
  archiveFilename: string;
  checksumFilename: string;
  archiveSha256: string;
  archiveBytes: number;
  fileCount: number;
  createdAt: string;
}

export class WorkspaceError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  constructor(message: string, statusCode = 400, code = 'WORKSPACE_ERROR') {
    super(message);
    this.name = 'WorkspaceError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function getRegistryPath(): string {
  return path.join(WORKSPACE_ROOT, 'registry.json');
}

export function initWorkspace(): WorkspaceRegistry {
  ensureDir(PROJECTS_DIR);
  const existing = readJson<WorkspaceRegistry>(getRegistryPath());
  if (existing) {
    return existing;
  }
  const initial: WorkspaceRegistry = {
    schemaVersion: '1.0.0',
    updatedAt: new Date().toISOString(),
    projects: [],
  };
  writeJsonAtomic(getRegistryPath(), initial);
  return initial;
}

export function listProjects(): RegistryEntry[] {
  const reg = initWorkspace();
  return reg.projects;
}

function generateProjectId(name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  const suffix = crypto.randomBytes(3).toString('hex');
  return assertSafeId(`${slug || 'project'}-${suffix}`, 'projectId');
}

/**
 * Serializes project creation under registryLock (SEC-B-09 / CHG-008) and
 * initializes logs/operations.jsonl as a SHA-256 hash-chained ledger (SEC-B-10 / CHG-009).
 */
export function createProject(input: CreateProjectInput): Promise<ProjectManifest> {
  return withRegistryLock(() => {
    const reg = initWorkspace();
    const id = generateProjectId(input.name);
    const dir = getProjectDir(id);
    for (const sub of PROJECT_SUBDIRS) {
      ensureDir(assertWithin(dir, sub));
    }

    const now = new Date().toISOString();
    const opsPath = path.join(dir, 'logs/operations.jsonl');
    const opsEnv = appendChainedJsonl(opsPath, {
      timestamp: now,
      event: 'PROJECT_CREATED',
      projectId: id,
      targetClassification: input.targetClassification,
    });

    const manifest: ProjectManifest = {
      schemaVersion: '1.0.0',
      smpVersion: '1.0.0',
      id,
      name: input.name,
      description: input.description,
      targetClassification: input.targetClassification,
      phase: 'P0',
      activeSpecVersion: 0,
      activeSpecFile: null,
      activeSpecSha256: null,
      createdAt: now,
      updatedAt: now,
      storageNote:
        'Local-only persistence under smp-workspace/. Container storage is ephemeral across cloud redeploys; export .tar.gz archives for durable backup.',
      ledgerTips: {
        operations: {seq: opsEnv.seq, entryHash: opsEnv.entryHash},
      },
    };

    writeJsonAtomic(path.join(dir, 'manifest.json'), manifest);

    reg.projects.unshift({
      id,
      name: manifest.name,
      targetClassification: manifest.targetClassification,
      phase: manifest.phase,
      createdAt: now,
      updatedAt: now,
    });
    reg.updatedAt = now;
    writeJsonAtomic(getRegistryPath(), reg);

    return manifest;
  });
}

export function getProjectManifest(projectId: string): ProjectManifest {
  const dir = getProjectDir(projectId);
  const manifest = readJson<ProjectManifest>(path.join(dir, 'manifest.json'));
  if (!manifest) {
    throw new WorkspaceError(`Project '${projectId}' not found.`, 404, 'PROJECT_NOT_FOUND');
  }
  return manifest;
}

/**
 * Persists manifest and registry entry strictly under projectLock -> registryLock hierarchy (SEC-B-09).
 */
export function saveProjectManifest(manifest: ProjectManifest): Promise<ProjectManifest> {
  return withProjectLock(manifest.id, () =>
    withRegistryLock(() => {
      const dir = getProjectDir(manifest.id);
      manifest.updatedAt = new Date().toISOString();
      writeJsonAtomic(path.join(dir, 'manifest.json'), manifest);

      const reg = initWorkspace();
      const entry = reg.projects.find((p) => p.id === manifest.id);
      if (entry) {
        entry.phase = manifest.phase;
        entry.name = manifest.name;
        entry.targetClassification = manifest.targetClassification;
        entry.updatedAt = manifest.updatedAt;
        reg.updatedAt = manifest.updatedAt;
        writeJsonAtomic(getRegistryPath(), reg);
      }
      return manifest;
    })
  );
}

/**
 * Explicit reversible migration entrypoint for legacy unchained operations.jsonl (SEC-B-10).
 */
export function migrateProjectOperationsLog(projectId: string): Promise<LegacyMigrationResult> {
  return withProjectLock(projectId, async () => {
    const manifest = getProjectManifest(projectId);
    const dir = getProjectDir(manifest.id);
    const opsPath = path.join(dir, 'logs/operations.jsonl');
    const result = migrateLegacyOperationsJsonl(opsPath);
    if (result.migrated && result.tip) {
      manifest.ledgerTips = {...(manifest.ledgerTips ?? {}), operations: result.tip};
      await saveProjectManifest(manifest);
    }
    return result;
  });
}

/**
 * Appends a hash-chained record into logs/operations.jsonl under projectLock (SEC-B-09 / SEC-B-10).
 * Caller MUST hold projectLock(projectId) if calling Unlocked variant.
 */
export async function appendProjectOperationUnlocked(
  manifest: ProjectManifest,
  payload: Record<string, unknown>
): Promise<LedgerTip> {
  const dir = getProjectDir(manifest.id);
  const opsPath = path.join(dir, 'logs/operations.jsonl');
  if (isUnchainedLegacyJsonl(opsPath)) {
    const migrated = migrateLegacyOperationsJsonl(opsPath);
    if (migrated.tip) {
      manifest.ledgerTips = {...(manifest.ledgerTips ?? {}), operations: migrated.tip};
    }
  }
  const env = appendChainedJsonl(opsPath, payload);
  const tip: LedgerTip = {seq: env.seq, entryHash: env.entryHash};
  manifest.ledgerTips = {...(manifest.ledgerTips ?? {}), operations: tip};
  await saveProjectManifest(manifest);
  return tip;
}

export function appendProjectOperation(
  projectId: string,
  payload: Record<string, unknown>
): Promise<LedgerTip> {
  return withProjectLock(projectId, () => {
    const manifest = getProjectManifest(projectId);
    return appendProjectOperationUnlocked(manifest, payload);
  });
}

export function listSources(projectId: string): SourceRecord[] {
  const dir = getProjectDir(projectId);
  if (!fs.existsSync(path.join(dir, 'manifest.json'))) {
    throw new WorkspaceError(`Project '${projectId}' not found.`, 404, 'PROJECT_NOT_FOUND');
  }
  return readChainedJsonlPayloads<SourceRecord>(path.join(dir, 'sources/index.jsonl'));
}

async function probeMediaMetadata(
  filePath: string,
  sourceType: SourceType,
  logEntry: (entry: Record<string, unknown>) => void
): Promise<SourceProbeMetadata> {
  if (sourceType === 'video' || sourceType === 'gif') {
    const res = await runExecFile(
      'ffprobe',
      [
        '-v',
        'error',
        '-select_streams',
        'v:0',
        '-show_entries',
        'stream=codec_name,width,height,r_frame_rate,nb_frames,duration',
        '-show_entries',
        'format=format_name,duration',
        '-of',
        'json',
        filePath,
      ],
      {timeoutMs: 10000, logEntry}
    );
    if (res.ok) {
      try {
        const parsed = JSON.parse(res.stdout) as {
          streams?: Array<{
            codec_name?: string;
            width?: number;
            height?: number;
            r_frame_rate?: string;
            nb_frames?: string;
            duration?: string;
          }>;
          format?: {format_name?: string; duration?: string};
        };
        const stream = parsed.streams?.[0];
        const durationRaw = stream?.duration ?? parsed.format?.duration;
        const durationSec = durationRaw ? Number.parseFloat(durationRaw) : undefined;
        const frameCount = stream?.nb_frames ? Number.parseInt(stream.nb_frames, 10) : undefined;
        return {
          width: stream?.width,
          height: stream?.height,
          durationSec: Number.isFinite(durationSec) ? durationSec : undefined,
          fps: stream?.r_frame_rate,
          codec: stream?.codec_name,
          format: parsed.format?.format_name,
          frameCount: Number.isFinite(frameCount) ? frameCount : undefined,
          probeTool: 'ffprobe',
          probeStatus: 'MEASURED',
        };
      } catch (err) {
        return {
          probeTool: 'ffprobe',
          probeStatus: 'UNKNOWN',
          probeNote: `Failed to parse ffprobe JSON: ${(err as Error).message}`,
        };
      }
    }
    return {
      probeTool: 'ffprobe',
      probeStatus: 'UNKNOWN',
      probeNote: res.stderr.trim() || res.error || 'ffprobe returned non-zero exit status.',
    };
  }

  if (sourceType === 'screenshot') {
    const res = await runExecFile('identify', ['-format', '%m %w %h', filePath], {
      timeoutMs: 8000,
      logEntry,
    });
    if (res.ok) {
      const parts = res.stdout.trim().split(/\s+/);
      const format = parts[0];
      const width = Number.parseInt(parts[1] ?? '', 10);
      const height = Number.parseInt(parts[2] ?? '', 10);
      if (Number.isFinite(width) && Number.isFinite(height)) {
        return {
          format,
          width,
          height,
          probeTool: 'identify',
          probeStatus: 'MEASURED',
        };
      }
    }
    return {
      probeTool: 'identify',
      probeStatus: 'UNKNOWN',
      probeNote: res.stderr.trim() || res.error || 'identify failed.',
    };
  }

  return {
    probeTool: 'none',
    probeStatus: 'UNKNOWN',
    probeNote: 'No binary media probe required for text-based reference.',
  };
}

/**
 * Streams a raw binary upload directly to disk, validates size and magic bytes,
 * hashes via SHA-256, sets immutable read-only mode (0444), and logs chained metadata.
 */
export function ingestSourceStream(
  projectId: string,
  req: IncomingMessage,
  rawFilename: string,
  relevantRange = 'full'
): Promise<SourceRecord> {
  return withProjectLock(projectId, () => ingestSourceStreamUnlocked(projectId, req, rawFilename, relevantRange));
}

async function ingestSourceStreamUnlocked(
  projectId: string,
  req: IncomingMessage,
  rawFilename: string,
  relevantRange = 'full'
): Promise<SourceRecord> {
  const manifest = getProjectManifest(projectId);
  const dir = getProjectDir(manifest.id);
  const safeName = sanitizeFilename(rawFilename);
  const originalsDir = assertWithin(dir, 'sources/originals');
  ensureDir(originalsDir);

  const existing = listSources(projectId);
  const nextIndex = existing.length + 1;
  const sourceId = `SRC-${String(nextIndex).padStart(3, '0')}`;
  const storedFilename = `${sourceId}_${safeName}`;
  const targetPath = assertWithin(originalsDir, storedFilename);
  const tmpNonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = `${targetPath}.${process.pid}.${tmpNonce}.part`;

  if (fs.existsSync(targetPath)) {
    throw new WorkspaceError(`Source file '${storedFilename}' already exists and is immutable.`, 409, 'IMMUTABLE_SOURCE');
  }

  const contentLengthHeader = req.headers['content-length'];
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > MAX_UPLOAD_BYTES) {
      throw new WorkspaceError(
        `Upload exceeds maximum allowed size (${MAX_UPLOAD_BYTES} bytes).`,
        413,
        'PAYLOAD_TOO_LARGE'
      );
    }
  }

  let byteSize = 0;
  let headBuf = Buffer.alloc(0);
  let renamedPath: string | null = null;
  const hash = crypto.createHash('sha256');
  const writeStream = fs.createWriteStream(tmpPath, {flags: 'wx'});

  try {
    await new Promise<void>((resolve, reject) => {
      let aborted = false;
      const fail = (err: Error) => {
        if (aborted) return;
        aborted = true;
        writeStream.destroy();
        reject(err);
      };

      req.on('data', (chunk: Buffer) => {
        byteSize += chunk.length;
        if (byteSize > MAX_UPLOAD_BYTES) {
          fail(
            new WorkspaceError(
              `Upload exceeded maximum allowed size (${MAX_UPLOAD_BYTES} bytes).`,
              413,
              'PAYLOAD_TOO_LARGE'
            )
          );
          req.destroy();
          return;
        }
        if (headBuf.length < 512) {
          headBuf = Buffer.concat([headBuf, chunk.subarray(0, 512 - headBuf.length)]);
        }
        hash.update(chunk);
        if (!writeStream.write(chunk)) {
          req.pause();
          writeStream.once('drain', () => req.resume());
        }
      });

      req.on('end', () => {
        if (!aborted) {
          writeStream.end(() => resolve());
        }
      });
      req.on('error', fail);
      writeStream.on('error', fail);
    });

    if (byteSize === 0) {
      throw new WorkspaceError('Uploaded file is empty.', 400, 'EMPTY_UPLOAD');
    }

    const detected = detectFileType(headBuf, safeName);
    if (!detected) {
      throw new WorkspaceError(
        'Unsupported or unrecognized file signature. Allowed: PNG, GIF, JPEG, WebP, MP4, WebM, SVG, HTML, JSON.',
        415,
        'UNSUPPORTED_MEDIA_TYPE'
      );
    }

    const digest = hash.digest('hex');
    fs.renameSync(tmpPath, targetPath);
    renamedPath = targetPath;
    if (process.platform !== 'win32') {
      fs.chmodSync(targetPath, 0o444); // Protect original from accidental overwrite (SMP-003.2)
    }

    const pendingExecLogs: Array<Record<string, unknown>> = [];
    const probe = await probeMediaMetadata(targetPath, detected.sourceType, (entry) => {
      pendingExecLogs.push(entry);
    });

    const limitations: string[] = [];
    if (
      probe.probeStatus === 'UNKNOWN' &&
      detected.sourceType !== 'svg' &&
      detected.sourceType !== 'html' &&
      detected.sourceType !== 'json'
    ) {
      limitations.push(`Metadata probe incomplete: ${probe.probeNote ?? 'unknown error'}`);
    }
    if (detected.sourceType === 'video' || detected.sourceType === 'gif') {
      limitations.push('Full temporal frame inspection pending Phase 1 forensic pipeline.');
    }

    const record: SourceRecord = {
      id: sourceId,
      sourceType: detected.sourceType,
      originalFilename: safeName,
      storedFilename,
      mimeType: detected.mimeType,
      byteSize,
      acquisitionMethod: 'raw_stream_upload',
      receivedAt: new Date().toISOString(),
      relevantRange: relevantRange.trim() || 'full',
      sha256: digest,
      inspectionStatus: 'REGISTERED',
      limitations,
      probe,
    };

    const env = appendChainedJsonl(path.join(dir, 'sources/index.jsonl'), record);
    manifest.ledgerTips = {
      ...(manifest.ledgerTips ?? {}),
      sources: {seq: env.seq, entryHash: env.entryHash},
    };

    // Route exec.ts probe log entries + SOURCE_REGISTERED through chained operations.jsonl (SEC-B-10).
    for (const entry of pendingExecLogs) {
      await appendProjectOperationUnlocked(manifest, entry);
    }
    await appendProjectOperationUnlocked(manifest, {
      timestamp: record.receivedAt,
      event: 'SOURCE_REGISTERED',
      sourceId: record.id,
      sha256: record.sha256,
      byteSize: record.byteSize,
      mimeType: record.mimeType,
    });

    return record;
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure on temp file.
    }
    if (renamedPath) {
      try {
        if (fs.existsSync(renamedPath)) {
          if (process.platform !== 'win32') {
            fs.chmodSync(renamedPath, 0o644);
          }
          fs.unlinkSync(renamedPath);
        }
      } catch (cleanupErr) {
        console.error(
          '[aca-workspace] Failed to roll back orphaned source file:',
          cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr)
        );
      }
    }
    throw err;
  }
}

export function verifySourcesIntegrity(projectId: string): Promise<{
  checkedAt: string;
  allOk: boolean;
  items: SourceIntegrityItem[];
  ledgerIntegrity: JsonlChainCheckResult[];
}> {
  return withProjectLock(projectId, async () => {
    const dir = getProjectDir(projectId);
    const sources = listSources(projectId);
    const originalsDir = assertWithin(dir, 'sources/originals');
    const items: SourceIntegrityItem[] = [];

    for (const src of sources) {
      const filePath = assertWithin(originalsDir, src.storedFilename);
      if (!fs.existsSync(filePath)) {
        items.push({
          id: src.id,
          storedFilename: src.storedFilename,
          expectedSha256: src.sha256,
          actualSha256: null,
          status: 'MISSING',
          severity: 'P0',
        });
        continue;
      }
      const actual = await sha256File(filePath);
      const match = actual === src.sha256;
      items.push({
        id: src.id,
        storedFilename: src.storedFilename,
        expectedSha256: src.sha256,
        actualSha256: actual,
        status: match ? 'OK' : 'INTEGRITY_FAILURE',
        severity: match ? 'NONE' : 'P0',
      });
    }

    const manifest = getProjectManifest(projectId);
    const opsPath = path.join(dir, 'logs/operations.jsonl');
    const ledgerIntegrity: JsonlChainCheckResult[] = [
      verifyChainedJsonl(path.join(dir, 'sources/index.jsonl'), manifest.ledgerTips?.sources),
      verifyChainedJsonl(path.join(dir, 'gates/approvals.jsonl'), manifest.ledgerTips?.approvals),
      verifyChainedJsonl(path.join(dir, 'gates/stops.jsonl'), manifest.ledgerTips?.stops),
      verifyChainedJsonl(opsPath, manifest.ledgerTips?.operations),
    ];

    const checkedAt = new Date().toISOString();
    const ledgersOk = ledgerIntegrity.every((l) => l.status === 'OK' || l.status === 'EMPTY');
    const allOk = items.every((item) => item.status === 'OK') && ledgersOk;

    // Only append to operations.jsonl if it is intact (avoid mutating evidence of a broken chain).
    const opsStatus = ledgerIntegrity.find((l) => l.file === 'operations.jsonl')?.status;
    if (opsStatus === 'OK' || opsStatus === 'EMPTY') {
      await appendProjectOperationUnlocked(manifest, {
        timestamp: checkedAt,
        event: 'SOURCE_INTEGRITY_VERIFIED',
        allOk,
        ledgersOk,
        count: items.length,
      });
    }

    return {checkedAt, allOk, items, ledgerIntegrity};
  });
}

function collectFilesRecursive(baseDir: string, currentDir: string, excludeTop = 'exports'): string[] {
  const entries = fs.readdirSync(currentDir, {withFileTypes: true});
  const out: string[] = [];
  for (const entry of entries) {
    const full = path.join(currentDir, entry.name);
    const rel = path.relative(baseDir, full);
    if (rel === excludeTop || rel.startsWith(`${excludeTop}${path.sep}`)) {
      continue;
    }
    if (entry.isDirectory()) {
      out.push(...collectFilesRecursive(baseDir, full, excludeTop));
    } else if (entry.isFile()) {
      out.push(rel);
    }
  }
  return out.sort();
}

export function exportProjectArchive(projectId: string): Promise<ExportArchiveResult> {
  return withProjectLock(projectId, () => exportProjectArchiveUnlocked(projectId));
}

async function exportProjectArchiveUnlocked(projectId: string): Promise<ExportArchiveResult> {
  const manifest = getProjectManifest(projectId);
  const dir = getProjectDir(manifest.id);
  const exportsDir = assertWithin(dir, 'exports');
  ensureDir(exportsDir);

  const files = collectFilesRecursive(dir, dir, 'exports');
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const archiveFilename = `${manifest.id}-${stamp}.tar.gz`;
  const checksumFilename = `${manifest.id}-${stamp}.SHA256SUMS.txt`;
  const archivePath = assertWithin(exportsDir, archiveFilename);
  const checksumPath = assertWithin(exportsDir, checksumFilename);

  // Snapshot deterministically (--sort=name, fixed owner/group/mtime, gzip -n)
  // without mutating logs/operations.jsonl mid-archive so SHA256SUMS match bytes exactly.
  const tarRes = await runExecFile(
    'tar',
    [
      '--sort=name',
      '--owner=0',
      '--group=0',
      '--numeric-owner',
      '--mtime=UTC 1970-01-01',
      '--exclude=./exports',
      '-cf',
      `${archivePath}.tar`,
      '-C',
      dir,
      '.',
    ],
    {timeoutMs: 30000}
  );
  if (!tarRes.ok) {
    await appendProjectOperationUnlocked(manifest, {
      timestamp: new Date().toISOString(),
      event: 'ARCHIVE_EXPORT_FAILED',
      step: 'tar',
      stderr: tarRes.stderr.slice(0, 1000),
      error: tarRes.error,
    });
    throw new WorkspaceError(`tar archive failed: ${tarRes.stderr || tarRes.error}`, 500, 'ARCHIVE_FAILED');
  }

  const gzipRes = await runExecFile('gzip', ['-n', '-f', `${archivePath}.tar`], {
    timeoutMs: 30000,
  });
  if (!gzipRes.ok) {
    await appendProjectOperationUnlocked(manifest, {
      timestamp: new Date().toISOString(),
      event: 'ARCHIVE_EXPORT_FAILED',
      step: 'gzip',
      stderr: gzipRes.stderr.slice(0, 1000),
      error: gzipRes.error,
    });
    throw new WorkspaceError(`gzip compression failed: ${gzipRes.stderr || gzipRes.error}`, 500, 'ARCHIVE_FAILED');
  }
  fs.renameSync(`${archivePath}.tar.gz`, archivePath);

  const lines: string[] = [];
  for (const rel of files) {
    const fileHash = await sha256File(path.join(dir, rel));
    lines.push(`${fileHash}  ${rel}`);
  }
  const archiveSha256 = await sha256File(archivePath);
  const archiveBytes = fs.statSync(archivePath).size;
  lines.push(`${archiveSha256}  ${archiveFilename}`);
  writeTextAtomic(checksumPath, `${lines.join('\n')}\n`);

  const createdAt = new Date().toISOString();
  await appendProjectOperationUnlocked(manifest, {
    timestamp: createdAt,
    event: 'ARCHIVE_EXPORTED',
    archiveFilename,
    archiveSha256,
    archiveBytes,
    fileCount: files.length,
  });

  return {
    archiveFilename,
    checksumFilename,
    archiveSha256,
    archiveBytes,
    fileCount: files.length,
    createdAt,
  };
}

export function listExports(projectId: string): string[] {
  const dir = getProjectDir(projectId);
  const exportsDir = assertWithin(dir, 'exports');
  if (!fs.existsSync(exportsDir)) return [];
  return fs
    .readdirSync(exportsDir)
    .filter((f) => f.endsWith('.tar.gz') || f.endsWith('.SHA256SUMS.txt'))
    .sort()
    .reverse();
}
