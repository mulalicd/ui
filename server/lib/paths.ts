import fs from 'node:fs';
import path from 'node:path';

export const PROJECT_ROOT = process.cwd();
export const WORKSPACE_ROOT = path.resolve(PROJECT_ROOT, 'smp-workspace');
export const PROJECTS_DIR = path.join(WORKSPACE_ROOT, 'projects');
export const CAPABILITIES_DIR = path.join(WORKSPACE_ROOT, '_capabilities');

const SAFE_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const WINDOWS_RESERVED_NAME_PATTERN = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
const WINDOWS_DRIVE_OR_UNC_PATTERN = /^[a-zA-Z]:|^\\\\/;
const CONTROL_CHARS_PATTERN = /[\x00-\x1f\x7f]/;
const UNSAFE_WINDOWS_FILENAME_CHARS = /[:*?"<>|]/;

export class SecurityPathError extends Error {
  public readonly statusCode = 400;
  public readonly code = 'INVALID_PATH';
  constructor(message: string) {
    super(message);
    this.name = 'SecurityPathError';
  }
}

export function assertSafeId(id: string, label = 'identifier'): string {
  if (typeof id !== 'string' || !SAFE_ID_PATTERN.test(id)) {
    throw new SecurityPathError(
      `Invalid ${label}: must match ${SAFE_ID_PATTERN.toString()}`
    );
  }
  if (WINDOWS_RESERVED_NAME_PATTERN.test(id)) {
    throw new SecurityPathError(`Invalid ${label}: reserved system device name.`);
  }
  return id;
}

export function sanitizeFilename(raw: string): string {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new SecurityPathError('Filename must be a non-empty string.');
  }
  if (CONTROL_CHARS_PATTERN.test(raw)) {
    throw new SecurityPathError('Filename contains forbidden control characters.');
  }
  if (raw.includes('\0') || raw.includes('/') || raw.includes('\\') || raw.includes('..')) {
    throw new SecurityPathError('Filename contains forbidden path characters.');
  }
  if (WINDOWS_DRIVE_OR_UNC_PATTERN.test(raw)) {
    throw new SecurityPathError('Filename must not contain drive letters or UNC prefixes.');
  }
  if (UNSAFE_WINDOWS_FILENAME_CHARS.test(raw)) {
    throw new SecurityPathError('Filename contains forbidden special characters (ADS/wildcards).');
  }
  if (/[.\s]$/.test(raw)) {
    throw new SecurityPathError('Filename must not end with a trailing dot or space.');
  }

  const normalized = raw.normalize('NFC');
  const cleaned = normalized.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '');
  if (!cleaned || cleaned.length > 180) {
    throw new SecurityPathError('Filename is empty or exceeds maximum length after sanitization.');
  }
  if (/[.\s]$/.test(cleaned)) {
    throw new SecurityPathError('Sanitized filename must not end with a trailing dot or space.');
  }
  if (WINDOWS_RESERVED_NAME_PATTERN.test(cleaned)) {
    throw new SecurityPathError('Filename matches a reserved system device name.');
  }
  return cleaned;
}

function isEscapingRelative(rootDir: string, targetPath: string): boolean {
  const rel = path.relative(rootDir, targetPath);
  if (path.isAbsolute(rel)) {
    return true;
  }
  if (rel === '..' || rel.startsWith(`..${path.sep}`) || rel.startsWith('../') || rel.startsWith('..\\')) {
    return true;
  }
  if (process.platform === 'win32') {
    const r = rootDir.toLowerCase();
    const t = targetPath.toLowerCase();
    if (t !== r && !t.startsWith(r.endsWith(path.sep) ? r : `${r}${path.sep}`)) {
      return true;
    }
  }
  return false;
}

function resolveDeepestExistingAncestor(targetPath: string): string | null {
  let current = targetPath;
  while (true) {
    try {
      fs.lstatSync(current);
      return current;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        throw new SecurityPathError(`Unable to inspect path safely: ${code ?? 'unknown error'}.`);
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return null;
      }
      current = parent;
    }
  }
}

export function assertWithin(rootDir: string, candidatePath: string): string {
  if (typeof candidatePath !== 'string' || candidatePath.includes('\0')) {
    throw new SecurityPathError('Path contains forbidden null byte.');
  }
  if (CONTROL_CHARS_PATTERN.test(candidatePath)) {
    throw new SecurityPathError('Path contains forbidden control characters.');
  }
  if (WINDOWS_DRIVE_OR_UNC_PATTERN.test(candidatePath)) {
    throw new SecurityPathError('Absolute drive letters and UNC paths are forbidden.');
  }

  const resolvedRoot = path.resolve(rootDir);
  const resolvedCandidate = path.resolve(resolvedRoot, candidatePath);
  if (isEscapingRelative(resolvedRoot, resolvedCandidate)) {
    throw new SecurityPathError('Resolved path escapes allowed directory root.');
  }

  const realRoot = fs.existsSync(resolvedRoot) ? fs.realpathSync(resolvedRoot) : resolvedRoot;

  let exists = false;
  let isSymlink = false;
  try {
    const stat = fs.lstatSync(resolvedCandidate);
    exists = true;
    isSymlink = stat.isSymbolicLink();
  } catch {
    exists = false;
  }

  if (exists) {
    if (isSymlink && !fs.existsSync(resolvedCandidate)) {
      const linkTarget = fs.readlinkSync(resolvedCandidate);
      const resolvedTarget = path.resolve(path.dirname(resolvedCandidate), linkTarget);
      if (
        isEscapingRelative(resolvedRoot, resolvedTarget) ||
        isEscapingRelative(realRoot, resolvedTarget)
      ) {
        throw new SecurityPathError('Resolved dangling symlink escapes allowed directory root.');
      }
      return resolvedCandidate;
    }
    const realCandidate = fs.realpathSync(resolvedCandidate);
    if (isEscapingRelative(realRoot, realCandidate)) {
      throw new SecurityPathError('Resolved symlink escapes allowed directory root.');
    }
    return resolvedCandidate;
  }

  // Ancestor realpath check (SEC-B-14): prevents non-existent child writes under a symlinked parent.
  const deepestAncestor = resolveDeepestExistingAncestor(resolvedCandidate);
  if (deepestAncestor && deepestAncestor !== resolvedRoot) {
    if (!isEscapingRelative(resolvedRoot, deepestAncestor)) {
      let realAncestor: string;
      try {
        const ancStat = fs.lstatSync(deepestAncestor);
        if (ancStat.isSymbolicLink() && !fs.existsSync(deepestAncestor)) {
          const linkTarget = fs.readlinkSync(deepestAncestor);
          realAncestor = path.resolve(path.dirname(deepestAncestor), linkTarget);
        } else {
          realAncestor = fs.realpathSync(deepestAncestor);
        }
      } catch {
        throw new SecurityPathError('Failed to resolve ancestor directory safely.');
      }
      if (isEscapingRelative(realRoot, realAncestor)) {
        throw new SecurityPathError('Ancestor symlink escapes allowed directory root.');
      }
    }
  }

  return resolvedCandidate;
}

export function ensureDir(dirPath: string, mode?: number): string {
  fs.mkdirSync(dirPath, {recursive: true, ...(typeof mode === 'number' ? {mode} : {})});
  if (typeof mode === 'number' && process.platform !== 'win32') {
    fs.chmodSync(dirPath, mode);
  }
  return dirPath;
}

export function getProjectDir(projectId: string): string {
  const safeId = assertSafeId(projectId, 'projectId');
  return assertWithin(PROJECTS_DIR, safeId);
}
