import fs from 'node:fs';
import path from 'node:path';
import {ensureDir} from '../lib/paths.ts';
import {appendChainedJsonl, verifyChainedJsonl, type JsonlChainCheckResult} from '../store/jsonl.ts';

export type AuthAuditEventType =
  | 'BOOTSTRAP_TOKEN_ROTATED'
  | 'SETUP_SUCCESS'
  | 'SETUP_DENIED'
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'RATE_LIMITED'
  | 'LOGOUT'
  | 'PASSWORD_CHANGED'
  | 'PASSWORD_CHANGE_FAILED'
  | 'OWNER_PASSWORD_RESET_CLI'
  | 'CREDENTIAL_CORRUPT'
  | 'AUTH_ENV_IGNORED'
  | 'SESSION_EVICTED';

export interface AuthAuditPayload {
  timestamp: string;
  event: AuthAuditEventType;
  actor: 'OWNER' | 'UNAUTHENTICATED' | 'SYSTEM_CLI';
  clientKey?: string;
  source?: string;
  detail?: string;
}

export function getAuthDirPath(): string {
  return path.resolve(process.cwd(), 'smp-workspace', '_auth');
}

export function getAuthAuditPath(): string {
  return path.join(getAuthDirPath(), 'auth-audit.jsonl');
}

function sanitizeClientKey(key?: string): string | undefined {
  if (!key) return undefined;
  return key.slice(0, 64).replace(/[^\w.:[\]-]/g, '_');
}

function sanitizeDetail(detail?: string): string | undefined {
  if (!detail) return undefined;
  // Never store long arbitrary blobs or anything resembling bearer tokens/secrets.
  return detail.slice(0, 200).replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]');
}

/**
 * Appends a hash-chained security audit event to smp-workspace/_auth/auth-audit.jsonl (0600).
 * Throws on failure so state-changing auth operations fail closed (SEC-B-08 / CHG-007).
 */
export function appendAuthAudit(
  event: AuthAuditEventType,
  meta: {
    actor: 'OWNER' | 'UNAUTHENTICATED' | 'SYSTEM_CLI';
    clientKey?: string;
    source?: string;
    detail?: string;
  }
): void {
  const dir = getAuthDirPath();
  ensureDir(dir, 0o700);
  const auditPath = getAuthAuditPath();

  // Fail closed if existing audit path is a symlink (including dangling symlinks) or non-regular file.
  try {
    const stat = fs.lstatSync(auditPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error('Auth audit file must be a regular non-symlink file.');
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }

  const payload: AuthAuditPayload = {
    timestamp: new Date().toISOString(),
    event,
    actor: meta.actor,
    ...(meta.clientKey ? {clientKey: sanitizeClientKey(meta.clientKey)} : {}),
    ...(meta.source ? {source: meta.source.slice(0, 32)} : {}),
    ...(meta.detail ? {detail: sanitizeDetail(meta.detail)} : {}),
  };

  appendChainedJsonl(auditPath, payload, 0o600);
  if (process.platform !== 'win32') {
    fs.chmodSync(auditPath, 0o600);
  }
}

export function appendAuthAuditBestEffort(
  event: AuthAuditEventType,
  meta: {
    actor: 'OWNER' | 'UNAUTHENTICATED' | 'SYSTEM_CLI';
    clientKey?: string;
    source?: string;
    detail?: string;
  }
): boolean {
  try {
    appendAuthAudit(event, meta);
    return true;
  } catch (err) {
    console.error(
      `[aca-auth-audit] Failed to write ${event}:`,
      err instanceof Error ? err.message : 'unknown error'
    );
    return false;
  }
}

export function verifyAuthAuditChain(): JsonlChainCheckResult {
  return verifyChainedJsonl(getAuthAuditPath());
}
