import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {canonicalJsonHash, sha256FileSync} from '../lib/crypto.ts';
import {ensureDir} from '../lib/paths.ts';

export interface ChainedJsonlEnvelope<T> {
  seq: number;
  prevHash: string;
  entryHash: string;
  payload: T;
}

export interface LedgerTip {
  seq: number;
  entryHash: string;
}

export interface JsonlChainCheckResult {
  file: string;
  totalLines: number;
  status: 'OK' | 'EMPTY' | 'CHAIN_BROKEN' | 'CORRUPT_LINE';
  brokenAtLine?: number;
  reason?: string;
}

export interface LegacyMigrationResult {
  migrated: boolean;
  legacyFile?: string;
  legacySha256?: string;
  legacyLineCount?: number;
  tip?: LedgerTip;
}

export function readJsonl<T>(filePath: string): T[] {
  if (!fs.existsSync(filePath)) {
    return [];
  }
  const content = fs.readFileSync(filePath, 'utf8');
  if (!content.trim()) {
    return [];
  }
  const records: T[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    try {
      records.push(JSON.parse(trimmed) as T);
    } catch (err) {
      throw new Error(
        `Corrupt JSONL line ${i + 1} in ${path.basename(filePath)}: ${(err as Error).message}`
      );
    }
  }
  return records;
}

function isEnvelope(value: unknown): value is ChainedJsonlEnvelope<unknown> {
  if (!value || typeof value !== 'object') return false;
  const obj = value as Record<string, unknown>;
  return (
    typeof obj.seq === 'number' &&
    typeof obj.prevHash === 'string' &&
    typeof obj.entryHash === 'string' &&
    'payload' in obj
  );
}

/**
 * Checks whether an existing JSONL file contains legacy unchained lines.
 */
export function isUnchainedLegacyJsonl(filePath: string): boolean {
  if (!fs.existsSync(filePath)) {
    return false;
  }
  const content = fs.readFileSync(filePath, 'utf8');
  const firstNonEmpty = content.split(/\r?\n/).find((l) => l.trim().length > 0);
  if (!firstNonEmpty) {
    return false;
  }
  try {
    const parsed = JSON.parse(firstNonEmpty) as unknown;
    return !isEnvelope(parsed);
  } catch {
    return true;
  }
}

/**
 * Reversible, fail-closed migration protocol for legacy unchained operations.jsonl (SEC-B-10):
 * 1. Compute SHA-256 of raw legacy bytes and count non-empty lines (preserving malformed lines verbatim).
 * 2. Copy raw bytes to logs/operations.legacy.<ISO-stamp>.jsonl (chmod 0444) and verify SHA-256 matches.
 * 3. Atomically replace active operations.jsonl with a single chained GENESIS anchor linking legacySha256.
 * 4. Verify the new chain passes verifyChainedJsonl AND backup SHA matches.
 * On any failure, leave the original file untouched and throw.
 */
export function migrateLegacyOperationsJsonl(filePath: string): LegacyMigrationResult {
  if (!isUnchainedLegacyJsonl(filePath)) {
    return {migrated: false};
  }
  const dir = path.dirname(filePath);
  const rawBytes = fs.readFileSync(filePath);
  const legacySha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');
  const legacyText = rawBytes.toString('utf8');
  const legacyLineCount = legacyText.split(/\r?\n/).filter((l) => l.trim().length > 0).length;

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const baseName = path.basename(filePath, '.jsonl');
  const legacyFilename = `${baseName}.legacy.${stamp}.jsonl`;
  const legacyPath = path.join(dir, legacyFilename);

  // Step 2: Preserve raw bytes verbatim with wx flag and 0444 read-only mode.
  let fd: number | null = null;
  try {
    fd = fs.openSync(legacyPath, 'wx', 0o600);
    fs.writeFileSync(fd, rawBytes);
    fs.closeSync(fd);
    fd = null;
    if (process.platform !== 'win32') {
      fs.chmodSync(legacyPath, 0o444);
    }
    const backupHash = sha256FileSync(legacyPath);
    if (backupHash !== legacySha256) {
      throw new Error(`Legacy backup SHA-256 mismatch (${backupHash} !== ${legacySha256}).`);
    }

    // Step 3: Build GENESIS chained envelope linking the exact preserved legacy file & hash.
    const payload = {
      timestamp: new Date().toISOString(),
      event: 'LEGACY_LOG_MIGRATED',
      legacyFile: legacyFilename,
      legacySha256,
      legacyLineCount,
      migratedAt: new Date().toISOString(),
    };
    const seq = 1;
    const prevHash = 'GENESIS';
    const entryHash = canonicalJsonHash({seq, prevHash, payload});
    const genesisEnv: ChainedJsonlEnvelope<typeof payload> = {
      seq,
      prevHash,
      entryHash,
      payload,
    };

    writeTextAtomic(filePath, `${JSON.stringify(genesisEnv)}\n`, 0o600);

    // Step 4: Post-check chain & backup integrity.
    const tip: LedgerTip = {seq, entryHash};
    const verify = verifyChainedJsonl(filePath, tip);
    if (verify.status !== 'OK') {
      throw new Error(`Post-migration chain check failed: ${verify.reason ?? verify.status}`);
    }
    if (sha256FileSync(legacyPath) !== legacySha256) {
      throw new Error('Post-migration legacy backup verification failed.');
    }

    return {
      migrated: true,
      legacyFile: legacyFilename,
      legacySha256,
      legacyLineCount,
      tip,
    };
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    // Fail-closed: restore raw original bytes if active file was replaced after failure.
    try {
      const currentHash = fs.existsSync(filePath) ? sha256FileSync(filePath) : null;
      if (currentHash !== legacySha256) {
        writeTextAtomic(filePath, legacyText, 0o600);
      }
    } catch {
      // ignore secondary restore error; rethrow original
    }
    throw new Error(
      `Legacy JSONL migration aborted (fail closed): ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

/**
 * Appends a tamper-evident SHA-256 hash-chained record into a JSONL ledger.
 */
export function appendChainedJsonl<T>(
  filePath: string,
  payload: T,
  mode?: number
): ChainedJsonlEnvelope<T> {
  ensureDir(path.dirname(filePath), mode === 0o600 ? 0o700 : undefined);
  const existing = readChainedJsonlEnvelopes<T>(filePath);
  const last = existing.length > 0 ? existing[existing.length - 1] : null;
  const seq = last ? last.seq + 1 : 1;
  const prevHash = last ? last.entryHash : 'GENESIS';
  const entryHash = canonicalJsonHash({seq, prevHash, payload});
  const envelope: ChainedJsonlEnvelope<T> = {seq, prevHash, entryHash, payload};
  const existed = fs.existsSync(filePath);
  fs.appendFileSync(filePath, `${JSON.stringify(envelope)}\n`, {
    encoding: 'utf8',
    ...(typeof mode === 'number' ? {mode} : {}),
  });
  if (!existed && typeof mode === 'number' && process.platform !== 'win32') {
    fs.chmodSync(filePath, mode);
  }
  return envelope;
}

export function readChainedJsonlEnvelopes<T>(filePath: string): Array<ChainedJsonlEnvelope<T>> {
  const raw = readJsonl<unknown>(filePath);
  const out: Array<ChainedJsonlEnvelope<T>> = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    if (!isEnvelope(item)) {
      throw new Error(
        `Integrity failure in ${path.basename(filePath)} line ${i + 1}: missing hash-chain envelope fields.`
      );
    }
    out.push(item as ChainedJsonlEnvelope<T>);
  }
  return out;
}

export function readChainedJsonlPayloads<T>(filePath: string): T[] {
  return readChainedJsonlEnvelopes<T>(filePath).map((env) => env.payload);
}

export function verifyChainedJsonl(filePath: string, expectedTip?: LedgerTip): JsonlChainCheckResult {
  const name = path.basename(filePath);
  if (!fs.existsSync(filePath)) {
    if (expectedTip && expectedTip.seq > 0) {
      return {
        file: name,
        totalLines: 0,
        status: 'CHAIN_BROKEN',
        brokenAtLine: 1,
        reason: `Ledger file missing (expected tip seq=${expectedTip.seq}).`,
      };
    }
    return {file: name, totalLines: 0, status: 'EMPTY'};
  }
  const content = fs.readFileSync(filePath, 'utf8');
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0) {
    if (expectedTip && expectedTip.seq > 0) {
      return {
        file: name,
        totalLines: 0,
        status: 'CHAIN_BROKEN',
        brokenAtLine: 1,
        reason: `Ledger file truncated to empty (expected tip seq=${expectedTip.seq}).`,
      };
    }
    return {file: name, totalLines: 0, status: 'EMPTY'};
  }

  let expectedPrev = 'GENESIS';
  let expectedSeq = 1;
  for (let i = 0; i < lines.length; i++) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(lines[i]);
    } catch (err) {
      return {
        file: name,
        totalLines: lines.length,
        status: 'CORRUPT_LINE',
        brokenAtLine: i + 1,
        reason: `Malformed JSON: ${(err as Error).message}`,
      };
    }

    if (!isEnvelope(parsed)) {
      return {
        file: name,
        totalLines: lines.length,
        status: 'CHAIN_BROKEN',
        brokenAtLine: i + 1,
        reason: 'Missing hash-chain envelope fields (seq/prevHash/entryHash/payload).',
      };
    }
    if (parsed.seq !== expectedSeq) {
      return {
        file: name,
        totalLines: lines.length,
        status: 'CHAIN_BROKEN',
        brokenAtLine: i + 1,
        reason: `Sequence mismatch: expected ${expectedSeq}, got ${parsed.seq}.`,
      };
    }
    if (parsed.prevHash !== expectedPrev) {
      return {
        file: name,
        totalLines: lines.length,
        status: 'CHAIN_BROKEN',
        brokenAtLine: i + 1,
        reason: `Previous hash mismatch at line ${i + 1}.`,
      };
    }
    const recomputed = canonicalJsonHash({
      seq: parsed.seq,
      prevHash: parsed.prevHash,
      payload: parsed.payload,
    });
    if (recomputed !== parsed.entryHash) {
      return {
        file: name,
        totalLines: lines.length,
        status: 'CHAIN_BROKEN',
        brokenAtLine: i + 1,
        reason: `Entry hash mismatch at line ${i + 1} (record modified).`,
      };
    }
    expectedPrev = parsed.entryHash;
    expectedSeq++;
  }

  if (expectedTip) {
    const actualSeq = expectedSeq - 1;
    if (actualSeq !== expectedTip.seq || expectedPrev !== expectedTip.entryHash) {
      return {
        file: name,
        totalLines: lines.length,
        status: 'CHAIN_BROKEN',
        brokenAtLine: lines.length,
        reason: `Tail truncation or tip mismatch: expected seq=${expectedTip.seq}, got seq=${actualSeq}.`,
      };
    }
  }

  return {file: name, totalLines: lines.length, status: 'OK'};
}

/**
 * Atomic file replacement using random nonce + exclusive create ('wx') to prevent
 * same-ms collisions and symlink clobbering (SEC-B-15 / CHG-010).
 */
export function writeTextAtomic(filePath: string, content: string, mode?: number): void {
  ensureDir(path.dirname(filePath));
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = `${filePath}.${process.pid}.${nonce}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, {
      encoding: 'utf8',
      flag: 'wx',
      ...(typeof mode === 'number' ? {mode} : {}),
    });
    if (typeof mode === 'number' && process.platform !== 'win32') {
      fs.chmodSync(tmpPath, mode);
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
}

export function writeJsonAtomic<T>(filePath: string, data: T, mode?: number): void {
  writeTextAtomic(filePath, `${JSON.stringify(data, null, 2)}\n`, mode);
}

export function readJson<T>(filePath: string): T | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
}
