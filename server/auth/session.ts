import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {withRegistryLock} from '../lib/lock.ts';
import {ensureDir} from '../lib/paths.ts';
import {writeJsonAtomic, writeTextAtomic} from '../store/jsonl.ts';
import {appendAuthAudit, appendAuthAuditBestEffort, getAuthDirPath} from './audit.ts';

// Single committed scrypt profile (SEC-B-12): matches Node 22 defaults while pinned explicitly.
export const SCRYPT_PARAMS = {
  N: 16384,
  r: 8,
  p: 1,
  keylen: 64,
  maxmem: 64 * 1024 * 1024,
} as const;

const MAX_CONCURRENT_SCRYPT = 2;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours absolute
const SESSION_IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes idle (SEC-B-13)
const MAX_ACTIVE_SESSIONS = 10; // concurrent session cap (SEC-B-13)
const RATE_LIMIT_WINDOW_MS = 60 * 1000; // 1 minute
const RATE_LIMIT_LOGIN_MAX_FAILURES = 8;
const RATE_LIMIT_SETUP_MAX_FAILURES = 5;
const RATE_LIMIT_BACKOFF_CAP_MS = 15 * 60 * 1000; // 15 minutes max backoff
const GLOBAL_SOFT_CAP_FAILURES = 40;
const GLOBAL_SOFT_DELAY_MIN_MS = 250;
const GLOBAL_SOFT_DELAY_MAX_MS = 1500;
const MAX_TRACKED_CLIENT_KEYS = 1024; // bounded failure tracker (SEC-B-05)
const MIN_PASSWORD_LENGTH = 10;
const MAX_PASSWORD_LENGTH = 256;
const HEX_PATTERN = /^[0-9a-f]+$/i;

export interface StoredKdfParams {
  N: number;
  r: number;
  p: number;
  keylen: number;
}

export interface StoredOwnerCredential {
  schemaVersion: '1.0.0' | '1.1.0';
  algorithm: 'scrypt';
  kdfParams?: StoredKdfParams;
  saltHex: string;
  hashHex: string;
  createdAt: string;
  updatedAt?: string;
  minSessionCreatedAt?: number;
}

export type CredentialSource = 'env' | 'claimed' | 'corrupt' | 'none';

export type CredentialReadState =
  | {state: 'absent'}
  | {state: 'valid'; record: StoredOwnerCredential}
  | {state: 'corrupt'; reason: string};

export interface AuthSession {
  tokenHash: string;
  actor: 'OWNER';
  authSource: 'env' | 'claimed';
  createdAt: string;
  createdAtMs: number;
  lastActivityMs: number;
  expiresAt: string;
  expiresAtMs: number;
}

export interface AuthStatusPayload {
  configured: boolean;
  source: CredentialSource;
  authenticated: boolean;
  actor: 'OWNER' | null;
  expiresAt: string | null;
  bootstrapRequired: boolean;
}

export class AuthError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly retryAfterSec?: number;

  constructor(message: string, statusCode: number, code: string, retryAfterSec?: number) {
    super(message);
    this.name = 'AuthError';
    this.statusCode = statusCode;
    this.code = code;
    this.retryAfterSec = retryAfterSec;
  }
}

interface FailureBucket {
  timestamps: number[];
  lockoutUntilMs: number;
  lockoutStrikes: number;
}

const sessions = new Map<string, AuthSession>();
const failedBuckets = new Map<string, FailureBucket>();
let globalFailureTimestamps: number[] = [];

let activeScryptCount = 0;
let cachedEnvPassword: string | null = null;
let cachedEnvHash: {salt: Buffer; hash: Buffer} | null = null;
let envIgnoredAuditLogged = false;
let corruptAuditLoggedKey: string | null = null;

// Bootstrap token state: only SHA-256 hash lives in memory; raw token exists only in 0600 file.
let bootstrapTokenHash: Buffer | null = null;

export function getAuthFilePath(): string {
  return path.join(getAuthDirPath(), 'owner.json');
}

export function getBootstrapTokenFilePath(): string {
  return path.join(getAuthDirPath(), 'bootstrap.token');
}

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

function hashTokenBuffer(token: string): Buffer {
  return crypto.createHash('sha256').update(token, 'utf8').digest();
}

/**
 * Unified password policy across OWNER_PASSWORD, setup, login, and change-password (SEC-B-11):
 * reject non-strings, reject leading/trailing whitespace, reject whitespace-only, enforce 10..256.
 */
export function validatePasswordPolicy(rawPassword: unknown): string {
  if (typeof rawPassword !== 'string') {
    throw new AuthError('Password must be a string.', 400, 'INVALID_PASSWORD');
  }
  if (rawPassword !== rawPassword.trim()) {
    throw new AuthError(
      'Password must not start or end with whitespace.',
      400,
      'INVALID_PASSWORD'
    );
  }
  if (rawPassword.length < MIN_PASSWORD_LENGTH || rawPassword.length > MAX_PASSWORD_LENGTH) {
    throw new AuthError(
      `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`,
      400,
      'INVALID_PASSWORD'
    );
  }
  return rawPassword;
}

export function deriveScryptPinned(password: string, salt: Buffer): Buffer {
  if (activeScryptCount >= MAX_CONCURRENT_SCRYPT) {
    throw new AuthError('Authentication subsystem busy. Retry shortly.', 503, 'AUTH_BUSY', 1);
  }
  activeScryptCount++;
  try {
    return crypto.scryptSync(password, salt, SCRYPT_PARAMS.keylen, {
      N: SCRYPT_PARAMS.N,
      r: SCRYPT_PARAMS.r,
      p: SCRYPT_PARAMS.p,
      maxmem: SCRYPT_PARAMS.maxmem,
    });
  } finally {
    activeScryptCount--;
  }
}

function verifyPasswordAgainst(password: string, salt: Buffer, expectedHash: Buffer): boolean {
  const actual = deriveScryptPinned(password, salt);
  if (actual.length !== expectedHash.length) {
    return false;
  }
  return crypto.timingSafeEqual(actual, expectedHash);
}

function isValidKdfParams(params: unknown): params is StoredKdfParams {
  if (!params || typeof params !== 'object') return false;
  const p = params as Record<string, unknown>;
  return (
    p.N === SCRYPT_PARAMS.N &&
    p.r === SCRYPT_PARAMS.r &&
    p.p === SCRYPT_PARAMS.p &&
    p.keylen === SCRYPT_PARAMS.keylen
  );
}

/**
 * Tri-state fail-closed credential store reader (SEC-B-02 / CHG-001).
 * Never conflates corruption, bad permissions, symlinks, or unreadable files with ENOENT.
 */
export function readClaimedCredentialState(): CredentialReadState {
  const filePath = getAuthFilePath();
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return {state: 'absent'};
    }
    return {state: 'corrupt', reason: `stat_failed_${code ?? 'error'}`};
  }

  if (stat.isSymbolicLink()) {
    return {state: 'corrupt', reason: 'symlink_forbidden'};
  }
  if (!stat.isFile()) {
    return {state: 'corrupt', reason: 'not_regular_file'};
  }
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
    return {state: 'corrupt', reason: 'insecure_file_mode'};
  }

  let rawText: string;
  try {
    rawText = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return {state: 'corrupt', reason: `read_failed_${code ?? 'error'}`};
  }

  let raw: Partial<StoredOwnerCredential>;
  try {
    raw = JSON.parse(rawText) as Partial<StoredOwnerCredential>;
  } catch {
    return {state: 'corrupt', reason: 'invalid_json'};
  }

  if (!raw || typeof raw !== 'object') {
    return {state: 'corrupt', reason: 'invalid_root'};
  }
  if (raw.schemaVersion !== '1.0.0' && raw.schemaVersion !== '1.1.0') {
    return {state: 'corrupt', reason: 'unsupported_schema'};
  }
  if (raw.algorithm !== 'scrypt') {
    return {state: 'corrupt', reason: 'unsupported_algorithm'};
  }
  if (raw.schemaVersion === '1.1.0' && !isValidKdfParams(raw.kdfParams)) {
    return {state: 'corrupt', reason: 'invalid_kdf_params'};
  }
  if (
    typeof raw.saltHex !== 'string' ||
    raw.saltHex.length < 32 ||
    raw.saltHex.length % 2 !== 0 ||
    !HEX_PATTERN.test(raw.saltHex)
  ) {
    return {state: 'corrupt', reason: 'invalid_salt_hex'};
  }
  if (
    typeof raw.hashHex !== 'string' ||
    raw.hashHex.length !== SCRYPT_PARAMS.keylen * 2 ||
    !HEX_PATTERN.test(raw.hashHex)
  ) {
    return {state: 'corrupt', reason: 'invalid_hash_hex'};
  }
  if (raw.minSessionCreatedAt !== undefined) {
    if (
      typeof raw.minSessionCreatedAt !== 'number' ||
      !Number.isFinite(raw.minSessionCreatedAt) ||
      raw.minSessionCreatedAt < 0
    ) {
      return {state: 'corrupt', reason: 'invalid_min_session_timestamp'};
    }
  }

  return {state: 'valid', record: raw as StoredOwnerCredential};
}

function getEnvPasswordHashStrict(): {salt: Buffer; hash: Buffer} | null {
  const rawEnv = process.env.OWNER_PASSWORD;
  if (rawEnv === undefined || rawEnv === '') {
    cachedEnvPassword = null;
    cachedEnvHash = null;
    return null;
  }
  // Fail closed on invalid OWNER_PASSWORD (never silently trim whitespace per SEC-B-11).
  let validPass: string;
  try {
    validPass = validatePasswordPolicy(rawEnv);
  } catch {
    throw new AuthError(
      'OWNER_PASSWORD environment value does not meet password policy requirements (10-256 chars, no leading/trailing whitespace).',
      503,
      'INVALID_ENV_CREDENTIAL'
    );
  }
  if (cachedEnvPassword === validPass && cachedEnvHash) {
    return cachedEnvHash;
  }
  const salt = crypto.randomBytes(16);
  const hash = deriveScryptPinned(validPass, salt);
  cachedEnvPassword = validPass;
  cachedEnvHash = {salt, hash};
  return cachedEnvHash;
}

function recordCorruptAuditOnce(reason: string): void {
  const key = `${getAuthFilePath()}:${reason}`;
  if (corruptAuditLoggedKey === key) return;
  corruptAuditLoggedKey = key;
  appendAuthAuditBestEffort('CREDENTIAL_CORRUPT', {
    actor: 'UNAUTHENTICATED',
    source: 'corrupt',
    detail: `Credential store invalid (${reason}); setup remains locked.`,
  });
}

function recordEnvIgnoredOnce(): void {
  if (envIgnoredAuditLogged) return;
  envIgnoredAuditLogged = true;
  appendAuthAuditBestEffort('AUTH_ENV_IGNORED', {
    actor: 'SYSTEM_CLI',
    source: 'claimed',
    detail: 'OWNER_PASSWORD ignored because local credential store already exists (OQ-06).',
  });
}

/**
 * Resolves authoritative credential source honoring OQ-06:
 * - Corrupt owner.json ALWAYS resolves to 'corrupt' (never bypassed by OWNER_PASSWORD).
 * - Valid claimed owner.json ALWAYS takes precedence over OWNER_PASSWORD.
 * - OWNER_PASSWORD applies ONLY when owner.json is genuinely absent (ENOENT).
 */
export function getCredentialSource(): CredentialSource {
  const claimed = readClaimedCredentialState();
  if (claimed.state === 'corrupt') {
    recordCorruptAuditOnce(claimed.reason);
    return 'corrupt';
  }
  if (claimed.state === 'valid') {
    if (process.env.OWNER_PASSWORD) {
      recordEnvIgnoredOnce();
    }
    return 'claimed';
  }
  const envRaw = process.env.OWNER_PASSWORD;
  if (envRaw !== undefined && envRaw !== '') {
    return 'env';
  }
  return 'none';
}

export function isLoopbackAddress(addr: string | undefined): boolean {
  if (!addr || typeof addr !== 'string') return false;
  const trimmed = addr.trim().toLowerCase();
  if (trimmed === '127.0.0.1' || trimmed === '::1' || trimmed === '::ffff:127.0.0.1') {
    return true;
  }
  return trimmed.startsWith('127.') && net.isIPv4(trimmed);
}

/**
 * Removes any stale bootstrap.token file and clears in-memory hash.
 */
export function clearBootstrapToken(): void {
  bootstrapTokenHash = null;
  const tokenPath = getBootstrapTokenFilePath();
  try {
    if (fs.existsSync(tokenPath)) {
      fs.unlinkSync(tokenPath);
    }
  } catch {
    // Ignore unlink failure on non-existent file.
  }
}

/**
 * Generates a fresh CSPRNG 256-bit one-time loopback bootstrap token at startup
 * when owner.json is genuinely absent and OWNER_PASSWORD is unset (ADR-01 / OQ-04).
 * Logs ONLY the file path (0600) — NEVER writes the raw token to stdout or public logs.
 */
export function initBootstrapTokenIfNeeded(): {created: boolean; tokenPath: string | null} {
  const source = getCredentialSource();
  if (source !== 'none') {
    clearBootstrapToken();
    return {created: false, tokenPath: null};
  }
  const dir = getAuthDirPath();
  ensureDir(dir, 0o700);
  const tokenPath = getBootstrapTokenFilePath();
  // Always unlink stale token on restart before first claim (OQ-04).
  clearBootstrapToken();

  const rawToken = crypto.randomBytes(32).toString('base64url');
  bootstrapTokenHash = hashTokenBuffer(rawToken);
  writeTextAtomic(tokenPath, `${rawToken}\n`, 0o600);
  appendAuthAuditBestEffort('BOOTSTRAP_TOKEN_ROTATED', {
    actor: 'SYSTEM_CLI',
    source: 'none',
    detail: 'Fresh one-time loopback bootstrap token written to _auth/bootstrap.token (0600).',
  });
  return {created: true, tokenPath};
}

function parseCidrEntry(cidr: string): {isV6: boolean; prefix: bigint; mask: bigint} | null {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return null;
  const ip = parts[0].trim();
  const bits = Number.parseInt(parts[1].trim(), 10);
  if (net.isIPv4(ip) && Number.isFinite(bits) && bits >= 0 && bits <= 32) {
    const octets = ip.split('.').map((o) => BigInt(Number.parseInt(o, 10)));
    const val = (octets[0] << 24n) | (octets[1] << 16n) | (octets[2] << 8n) | octets[3];
    const mask = bits === 0 ? 0n : ((0xffffffffn << BigInt(32 - bits)) & 0xffffffffn);
    return {isV6: false, prefix: val & mask, mask};
  }
  if (ip === '::1' && bits === 128) {
    return {isV6: true, prefix: 1n, mask: (1n << 128n) - 1n};
  }
  return null;
}

function ipMatchesCidrs(ip: string, cidrs: string[]): boolean {
  const clean = ip.trim().toLowerCase().replace(/^::ffff:/, '');
  if (net.isIPv4(clean)) {
    const octets = clean.split('.').map((o) => BigInt(Number.parseInt(o, 10)));
    const val = (octets[0] << 24n) | (octets[1] << 16n) | (octets[2] << 8n) | octets[3];
    for (const c of cidrs) {
      const parsed = parseCidrEntry(c);
      if (parsed && !parsed.isV6 && (val & parsed.mask) === parsed.prefix) {
        return true;
      }
    }
    return false;
  }
  if (clean === '::1') {
    return cidrs.some((c) => c.trim() === '::1/128');
  }
  return false;
}

/**
 * Right-to-left trusted-proxy client IP resolver (SEC-B-05 / CHG-004).
 * Strictly ignores X-Forwarded-For unless TRUST_PROXY=true AND remoteAddress matches TRUST_PROXY_CIDRS.
 */
export function resolveClientIp(
  remoteAddress: string | undefined,
  xForwardedFor: string | string[] | undefined,
  trustProxyEnv = process.env.TRUST_PROXY,
  trustProxyCidrsEnv = process.env.TRUST_PROXY_CIDRS
): string {
  const peer = (remoteAddress ?? 'local').trim() || 'local';
  if (trustProxyEnv !== 'true') {
    return peer;
  }
  const cidrs = (trustProxyCidrsEnv ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (cidrs.length === 0 || !ipMatchesCidrs(peer, cidrs)) {
    return peer;
  }
  const rawXff = Array.isArray(xForwardedFor) ? xForwardedFor.join(',') : xForwardedFor ?? '';
  const chain = rawXff
    .split(',')
    .map((s) => s.trim())
    .filter((s) => net.isIP(s) !== 0);
  if (chain.length === 0) {
    return peer;
  }
  // Walk right-to-left stopping at the first hop outside trusted proxy CIDRs.
  for (let i = chain.length - 1; i >= 0; i--) {
    const hop = chain[i];
    if (!ipMatchesCidrs(hop, cidrs)) {
      return hop;
    }
  }
  return chain[0];
}

function pruneExpiredSessions(now = Date.now()): void {
  const claimed = readClaimedCredentialState();
  const minCreated = claimed.state === 'valid' ? claimed.record.minSessionCreatedAt ?? 0 : 0;

  for (const [key, session] of sessions.entries()) {
    const expiredAbsolute = session.expiresAtMs <= now;
    const expiredIdle = now - session.lastActivityMs > SESSION_IDLE_TIMEOUT_MS;
    const invalidatedByReset = session.authSource === 'claimed' && session.createdAtMs < minCreated;
    if (expiredAbsolute || expiredIdle || invalidatedByReset) {
      sessions.delete(key);
    }
  }
}

function pruneExpiredFailureBuckets(now = Date.now()): void {
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  globalFailureTimestamps = globalFailureTimestamps.filter((ts) => ts > windowStart);

  for (const [key, bucket] of failedBuckets.entries()) {
    const recent = bucket.timestamps.filter((ts) => ts > windowStart);
    if (recent.length === 0 && bucket.lockoutUntilMs <= now) {
      failedBuckets.delete(key);
    } else {
      bucket.timestamps = recent;
    }
  }

  // Enforce strict memory cap (SEC-B-05).
  while (failedBuckets.size > MAX_TRACKED_CLIENT_KEYS) {
    const oldestKey = failedBuckets.keys().next().value;
    if (oldestKey === undefined) break;
    failedBuckets.delete(oldestKey);
  }
}

function getBucketKey(scope: 'login' | 'setup', clientKey: string): string {
  return `${scope}:${clientKey}`;
}

function getGlobalSoftDelayMs(now = Date.now()): number {
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  globalFailureTimestamps = globalFailureTimestamps.filter((ts) => ts > windowStart);
  if (globalFailureTimestamps.length < GLOBAL_SOFT_CAP_FAILURES) {
    return 0;
  }
  const over = globalFailureTimestamps.length - GLOBAL_SOFT_CAP_FAILURES;
  return Math.min(GLOBAL_SOFT_DELAY_MAX_MS, GLOBAL_SOFT_DELAY_MIN_MS + over * 50);
}

async function maybeApplySoftGlobalDelay(): Promise<void> {
  const delayMs = getGlobalSoftDelayMs();
  if (delayMs > 0) {
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
}

function assertNotRateLimited(scope: 'login' | 'setup', clientKey: string): void {
  const now = Date.now();
  pruneExpiredFailureBuckets(now);
  const key = getBucketKey(scope, clientKey);
  const bucket = failedBuckets.get(key);
  if (!bucket) return;

  if (bucket.lockoutUntilMs > now) {
    const retryAfterSec = Math.max(1, Math.ceil((bucket.lockoutUntilMs - now) / 1000));
    appendAuthAuditBestEffort('RATE_LIMITED', {
      actor: 'UNAUTHENTICATED',
      clientKey,
      source: scope,
      detail: `Rate limit active (${retryAfterSec}s).`,
    });
    throw new AuthError(
      `Too many failed authentication attempts. Retry in ${retryAfterSec}s.`,
      429,
      'TOO_MANY_ATTEMPTS',
      retryAfterSec
    );
  }

  const maxFailures =
    scope === 'setup' ? RATE_LIMIT_SETUP_MAX_FAILURES : RATE_LIMIT_LOGIN_MAX_FAILURES;
  if (bucket.timestamps.length >= maxFailures) {
    bucket.lockoutStrikes = Math.min(bucket.lockoutStrikes + 1, 6);
    const penaltyMs = Math.min(
      RATE_LIMIT_BACKOFF_CAP_MS,
      RATE_LIMIT_WINDOW_MS * Math.pow(2, bucket.lockoutStrikes - 1)
    );
    bucket.lockoutUntilMs = now + penaltyMs;
    const retryAfterSec = Math.max(1, Math.ceil(penaltyMs / 1000));
    appendAuthAuditBestEffort('RATE_LIMITED', {
      actor: 'UNAUTHENTICATED',
      clientKey,
      source: scope,
      detail: `Rate limit triggered (${scope}, strike ${bucket.lockoutStrikes}, ${retryAfterSec}s).`,
    });
    throw new AuthError(
      `Too many failed authentication attempts. Retry in ${retryAfterSec}s.`,
      429,
      'TOO_MANY_ATTEMPTS',
      retryAfterSec
    );
  }
}

function recordFailedAttempt(scope: 'login' | 'setup', clientKey: string): void {
  const now = Date.now();
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  globalFailureTimestamps.push(now);
  globalFailureTimestamps = globalFailureTimestamps.filter((ts) => ts > windowStart);

  const key = getBucketKey(scope, clientKey);
  const existing = failedBuckets.get(key);
  const timestamps = (existing?.timestamps ?? []).filter((ts) => ts > windowStart);
  timestamps.push(now);

  // Move to end for LRU eviction behavior.
  if (existing) {
    failedBuckets.delete(key);
  }
  failedBuckets.set(key, {
    timestamps,
    lockoutUntilMs: existing?.lockoutUntilMs ?? 0,
    lockoutStrikes: existing?.lockoutStrikes ?? 0,
  });

  // Trigger lockout immediately once threshold reached on this failure?
  // Leave next check or set soft lockout window for deterministic 429 after N failures.
  const maxFailures =
    scope === 'setup' ? RATE_LIMIT_SETUP_MAX_FAILURES : RATE_LIMIT_LOGIN_MAX_FAILURES;
  if (timestamps.length >= maxFailures) {
    const bucket = failedBuckets.get(key)!;
    bucket.lockoutStrikes = Math.min(bucket.lockoutStrikes + 1, 6);
    const penaltyMs = Math.min(
      RATE_LIMIT_BACKOFF_CAP_MS,
      RATE_LIMIT_WINDOW_MS * Math.pow(2, bucket.lockoutStrikes - 1)
    );
    bucket.lockoutUntilMs = now + penaltyMs;
  }

  pruneExpiredFailureBuckets(now);
}

function clearFailedAttempts(scope: 'login' | 'setup', clientKey: string): void {
  failedBuckets.delete(getBucketKey(scope, clientKey));
}

function createOwnerSession(authSource: 'env' | 'claimed'): {token: string; session: AuthSession} {
  pruneExpiredSessions();
  // Enforce concurrent session cap (SEC-B-13): evict oldest session on overflow.
  while (sessions.size >= MAX_ACTIVE_SESSIONS) {
    const oldestKey = sessions.keys().next().value;
    if (oldestKey === undefined) break;
    sessions.delete(oldestKey);
    appendAuthAuditBestEffort('SESSION_EVICTED', {
      actor: 'OWNER',
      source: authSource,
      detail: 'Oldest active session evicted due to MAX_ACTIVE_SESSIONS cap.',
    });
  }

  const now = Date.now();
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashToken(token);
  const expiresAtMs = now + SESSION_TTL_MS;
  const session: AuthSession = {
    tokenHash,
    actor: 'OWNER',
    authSource,
    createdAt: new Date(now).toISOString(),
    createdAtMs: now,
    lastActivityMs: now,
    expiresAt: new Date(expiresAtMs).toISOString(),
    expiresAtMs,
  };
  sessions.set(tokenHash, session);
  return {token, session};
}

function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader || typeof authHeader !== 'string') return null;
  const match = authHeader.match(/^Bearer\s+([A-Za-z0-9._~+/=-]{20,256})$/);
  return match?.[1] ?? null;
}

export function verifyBearerHeader(authHeader: string | undefined): AuthSession | null {
  const now = Date.now();
  pruneExpiredSessions(now);
  const token = extractBearerToken(authHeader);
  if (!token) return null;
  const tokenHash = hashToken(token);
  const session = sessions.get(tokenHash);
  if (!session) {
    return null;
  }
  session.lastActivityMs = now;
  return session;
}

export function revokeBearerHeader(
  authHeader: string | undefined,
  clientKey?: string
): {revoked: boolean; auditWarning: boolean} {
  const token = extractBearerToken(authHeader);
  const revoked = token ? sessions.delete(hashToken(token)) : false;
  // Always revoke in memory first; never fail open if audit write fails (SEC-B-08).
  const auditOk = appendAuthAuditBestEffort('LOGOUT', {
    actor: revoked ? 'OWNER' : 'UNAUTHENTICATED',
    clientKey,
    detail: revoked ? 'Session revoked on logout.' : 'Logout called without active session.',
  });
  return {revoked, auditWarning: !auditOk};
}

export function getAuthStatus(authHeader: string | undefined): AuthStatusPayload {
  const source = getCredentialSource();
  const session = source === 'corrupt' ? null : verifyBearerHeader(authHeader);
  return {
    configured: source !== 'none',
    source,
    authenticated: session !== null,
    actor: session ? session.actor : null,
    expiresAt: session ? session.expiresAt : null,
    bootstrapRequired: source === 'none',
  };
}

function verifyBootstrapToken(providedToken: unknown): boolean {
  if (typeof providedToken !== 'string' || providedToken.length < 16 || providedToken.length > 256) {
    return false;
  }
  if (!bootstrapTokenHash) {
    return false;
  }
  const actualHash = hashTokenBuffer(providedToken.trim());
  if (actualHash.length !== bootstrapTokenHash.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualHash, bootstrapTokenHash);
}

/**
 * Hardened one-time first-run Owner bootstrap (SEC-B-01, SEC-B-02, SEC-B-08, OQ-04, OQ-06):
 * - Loopback peer ONLY (non-loopback returns 403 SETUP_DISABLED_REMOTE).
 * - Corrupt owner.json returns 503 CREDENTIAL_STORE_CORRUPT (never bypassed, never auto-reopens).
 * - Requires CSPRNG one-time bootstrap.token (verified via timingSafeEqual).
 * - Writes SETUP_SUCCESS audit record BEFORE committing owner.json (fail-closed 503 on audit failure).
 * - Immediately invalidates & deletes bootstrap.token on success.
 */
export async function setupOwnerPassword(
  rawPassword: unknown,
  options: {
    bootstrapToken: unknown;
    peerAddress: string | undefined;
    clientKey: string;
  }
): Promise<{token: string; actor: 'OWNER'; expiresAt: string; source: 'claimed'}> {
  if (!isLoopbackAddress(options.peerAddress)) {
    appendAuthAuditBestEffort('SETUP_DENIED', {
      actor: 'UNAUTHENTICATED',
      clientKey: options.clientKey,
      source: 'setup',
      detail: 'Non-loopback setup attempt rejected.',
    });
    throw new AuthError(
      'First-run Owner setup is restricted strictly to the loopback interface.',
      403,
      'SETUP_DISABLED_REMOTE'
    );
  }

  assertNotRateLimited('setup', options.clientKey);
  await maybeApplySoftGlobalDelay();

  return withRegistryLock(() => {
    const source = getCredentialSource();
    if (source === 'corrupt') {
      throw new AuthError(
        'Credential store is corrupted or unreadable. Run offline scripts/reset-owner.ts to recover safely.',
        503,
        'CREDENTIAL_STORE_CORRUPT'
      );
    }
    if (source !== 'none') {
      throw new AuthError(
        source === 'env'
          ? 'Owner password is managed by OWNER_PASSWORD environment configuration.'
          : 'Owner password has already been initialized. Use sign-in instead.',
        409,
        'AUTH_ALREADY_CONFIGURED'
      );
    }

    if (!verifyBootstrapToken(options.bootstrapToken)) {
      recordFailedAttempt('setup', options.clientKey);
      appendAuthAuditBestEffort('SETUP_DENIED', {
        actor: 'UNAUTHENTICATED',
        clientKey: options.clientKey,
        source: 'setup',
        detail: 'Missing or invalid one-time bootstrap token.',
      });
      throw new AuthError(
        'Valid one-time loopback bootstrap token from smp-workspace/_auth/bootstrap.token is required.',
        403,
        'INVALID_BOOTSTRAP_TOKEN'
      );
    }

    const validPassword = validatePasswordPolicy(rawPassword);

    // Fail-closed audit write BEFORE committing owner.json (SEC-B-08).
    try {
      appendAuthAudit('SETUP_SUCCESS', {
        actor: 'OWNER',
        clientKey: options.clientKey,
        source: 'claimed',
        detail: 'Initial Owner credential claimed via loopback bootstrap token.',
      });
    } catch {
      throw new AuthError(
        'Unable to record authentication audit entry. Setup aborted.',
        503,
        'AUDIT_WRITE_FAILED'
      );
    }

    const now = Date.now();
    const salt = crypto.randomBytes(16);
    const hash = deriveScryptPinned(validPassword, salt);
    const record: StoredOwnerCredential = {
      schemaVersion: '1.1.0',
      algorithm: 'scrypt',
      kdfParams: {
        N: SCRYPT_PARAMS.N,
        r: SCRYPT_PARAMS.r,
        p: SCRYPT_PARAMS.p,
        keylen: SCRYPT_PARAMS.keylen,
      },
      saltHex: salt.toString('hex'),
      hashHex: hash.toString('hex'),
      createdAt: new Date(now).toISOString(),
      minSessionCreatedAt: now,
    };

    const filePath = getAuthFilePath();
    ensureDir(path.dirname(filePath), 0o700);
    writeJsonAtomic(filePath, record, 0o600);

    clearBootstrapToken();
    clearFailedAttempts('setup', options.clientKey);

    const {token, session} = createOwnerSession('claimed');
    return {
      token,
      actor: session.actor,
      expiresAt: session.expiresAt,
      source: 'claimed',
    };
  });
}

export async function loginOwner(
  rawPassword: unknown,
  clientKey: string
): Promise<{token: string; actor: 'OWNER'; expiresAt: string; source: 'env' | 'claimed'}> {
  assertNotRateLimited('login', clientKey);
  await maybeApplySoftGlobalDelay();

  const source = getCredentialSource();
  if (source === 'corrupt') {
    throw new AuthError(
      'Credential store is corrupted or unreadable. Run offline scripts/reset-owner.ts to recover safely.',
      503,
      'CREDENTIAL_STORE_CORRUPT'
    );
  }
  if (source === 'none') {
    throw new AuthError(
      'Owner password is not configured yet. Complete first-run loopback setup first.',
      409,
      'AUTH_NOT_CONFIGURED'
    );
  }

  let candidatePass: string;
  try {
    candidatePass = validatePasswordPolicy(rawPassword);
  } catch {
    recordFailedAttempt('login', clientKey);
    appendAuthAuditBestEffort('LOGIN_FAILED', {
      actor: 'UNAUTHENTICATED',
      clientKey,
      source,
      detail: 'Password format rejected on login.',
    });
    throw new AuthError('Invalid Owner password.', 401, 'INVALID_CREDENTIALS');
  }

  if (source === 'claimed') {
    const state = readClaimedCredentialState();
    if (state.state !== 'valid') {
      throw new AuthError(
        'Credential store is corrupted or unreadable. Run offline scripts/reset-owner.ts to recover safely.',
        503,
        'CREDENTIAL_STORE_CORRUPT'
      );
    }
    const ok = verifyPasswordAgainst(
      candidatePass,
      Buffer.from(state.record.saltHex, 'hex'),
      Buffer.from(state.record.hashHex, 'hex')
    );
    if (!ok) {
      recordFailedAttempt('login', clientKey);
      appendAuthAuditBestEffort('LOGIN_FAILED', {
        actor: 'UNAUTHENTICATED',
        clientKey,
        source: 'claimed',
        detail: 'Invalid password.',
      });
      throw new AuthError('Invalid Owner password.', 401, 'INVALID_CREDENTIALS');
    }
  } else {
    const envCred = getEnvPasswordHashStrict();
    if (!envCred) {
      throw new AuthError('Owner password is not configured.', 409, 'AUTH_NOT_CONFIGURED');
    }
    const ok = verifyPasswordAgainst(candidatePass, envCred.salt, envCred.hash);
    if (!ok) {
      recordFailedAttempt('login', clientKey);
      appendAuthAuditBestEffort('LOGIN_FAILED', {
        actor: 'UNAUTHENTICATED',
        clientKey,
        source: 'env',
        detail: 'Invalid password.',
      });
      throw new AuthError('Invalid Owner password.', 401, 'INVALID_CREDENTIALS');
    }
  }

  // Fail-closed audit write BEFORE issuing Bearer session token (SEC-B-08).
  try {
    appendAuthAudit('LOGIN_SUCCESS', {
      actor: 'OWNER',
      clientKey,
      source,
      detail: 'Verified Owner session issued.',
    });
  } catch {
    throw new AuthError(
      'Unable to record authentication audit entry. Sign-in aborted.',
      503,
      'AUDIT_WRITE_FAILED'
    );
  }

  clearFailedAttempts('login', clientKey);
  const {token, session} = createOwnerSession(source);
  return {token, actor: session.actor, expiresAt: session.expiresAt, source};
}

/**
 * Authenticated password change (ADR-04 / OQ-05):
 * - Verifies currentPassword via timingSafeEqual
 * - Validates newPassword policy & rejects reuse
 * - Preserves previous owner.json backup (0600)
 * - Writes PASSWORD_CHANGED audit record BEFORE atomic replace (fail-closed 503)
 * - Revokes ALL active sessions including current (OQ-05)
 */
export async function changeOwnerPassword(
  currentPassword: unknown,
  newPassword: unknown,
  clientKey: string
): Promise<{ok: true; sessionsRevoked: number; reLoginRequired: true}> {
  assertNotRateLimited('login', clientKey);
  await maybeApplySoftGlobalDelay();

  return withRegistryLock(() => {
    const source = getCredentialSource();
    if (source === 'corrupt') {
      throw new AuthError(
        'Credential store is corrupted or unreadable. Run offline scripts/reset-owner.ts to recover safely.',
        503,
        'CREDENTIAL_STORE_CORRUPT'
      );
    }
    if (source === 'env') {
      throw new AuthError(
        'Owner password is managed by OWNER_PASSWORD environment configuration.',
        409,
        'PASSWORD_MANAGED_BY_ENV'
      );
    }
    if (source !== 'claimed') {
      throw new AuthError('Owner credential is not configured.', 409, 'AUTH_NOT_CONFIGURED');
    }

    const state = readClaimedCredentialState();
    if (state.state !== 'valid') {
      throw new AuthError(
        'Credential store is corrupted or unreadable. Run offline scripts/reset-owner.ts to recover safely.',
        503,
        'CREDENTIAL_STORE_CORRUPT'
      );
    }

    let currValid: string;
    try {
      currValid = validatePasswordPolicy(currentPassword);
    } catch {
      recordFailedAttempt('login', clientKey);
      appendAuthAuditBestEffort('PASSWORD_CHANGE_FAILED', {
        actor: 'OWNER',
        clientKey,
        source: 'claimed',
        detail: 'Invalid current password format.',
      });
      throw new AuthError('Current password is incorrect.', 401, 'INVALID_CREDENTIALS');
    }

    const ok = verifyPasswordAgainst(
      currValid,
      Buffer.from(state.record.saltHex, 'hex'),
      Buffer.from(state.record.hashHex, 'hex')
    );
    if (!ok) {
      recordFailedAttempt('login', clientKey);
      appendAuthAuditBestEffort('PASSWORD_CHANGE_FAILED', {
        actor: 'OWNER',
        clientKey,
        source: 'claimed',
        detail: 'Current password verification failed.',
      });
      throw new AuthError('Current password is incorrect.', 401, 'INVALID_CREDENTIALS');
    }

    const nextValid = validatePasswordPolicy(newPassword);
    if (nextValid === currValid) {
      throw new AuthError(
        'New password must differ from the current password.',
        400,
        'PASSWORD_REUSE_FORBIDDEN'
      );
    }

    const filePath = getAuthFilePath();
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = `${filePath}.prev.${stamp}`;
    const prevBytes = fs.readFileSync(filePath);
    fs.writeFileSync(backupPath, prevBytes, {flag: 'wx', mode: 0o600});
    if (process.platform !== 'win32') {
      fs.chmodSync(backupPath, 0o600);
    }

    // Fail-closed audit write BEFORE atomic replacement (ADR-04).
    try {
      appendAuthAudit('PASSWORD_CHANGED', {
        actor: 'OWNER',
        clientKey,
        source: 'claimed',
        detail: 'Owner password rotated; all active sessions invalidated (OQ-05).',
      });
    } catch {
      throw new AuthError(
        'Unable to record password change audit entry. Password unchanged.',
        503,
        'AUDIT_WRITE_FAILED'
      );
    }

    const now = Date.now();
    const salt = crypto.randomBytes(16);
    const hash = deriveScryptPinned(nextValid, salt);
    const updatedRecord: StoredOwnerCredential = {
      schemaVersion: '1.1.0',
      algorithm: 'scrypt',
      kdfParams: {
        N: SCRYPT_PARAMS.N,
        r: SCRYPT_PARAMS.r,
        p: SCRYPT_PARAMS.p,
        keylen: SCRYPT_PARAMS.keylen,
      },
      saltHex: salt.toString('hex'),
      hashHex: hash.toString('hex'),
      createdAt: state.record.createdAt,
      updatedAt: new Date(now).toISOString(),
      minSessionCreatedAt: now,
    };

    writeJsonAtomic(filePath, updatedRecord, 0o600);
    const revokedCount = sessions.size;
    sessions.clear(); // OQ-05: revoke ALL sessions including current.
    clearFailedAttempts('login', clientKey);

    return {ok: true, sessionsRevoked: revokedCount, reLoginRequired: true};
  });
}

export function getAuthDiagnosticsForTests(): {
  failedBucketCount: number;
  activeSessionCount: number;
  hasBootstrapToken: boolean;
} {
  if (process.env.NODE_ENV !== 'test') {
    throw new Error('FORBIDDEN_OUTSIDE_TEST: getAuthDiagnosticsForTests is restricted to NODE_ENV=test.');
  }
  return {
    failedBucketCount: failedBuckets.size,
    activeSessionCount: sessions.size,
    hasBootstrapToken: bootstrapTokenHash !== null,
  };
}

export function recordFailedAttemptForTests(scope: 'login' | 'setup', clientKey: string): void {
  if (process.env.NODE_ENV !== 'test') {
    throw new Error('FORBIDDEN_OUTSIDE_TEST: recordFailedAttemptForTests is restricted to NODE_ENV=test.');
  }
  recordFailedAttempt(scope, clientKey);
}

export function clearAllAuthStateForTests(): void {
  if (process.env.NODE_ENV !== 'test') {
    throw new Error('FORBIDDEN_OUTSIDE_TEST: clearAllAuthStateForTests is restricted to NODE_ENV=test.');
  }
  sessions.clear();
  failedBuckets.clear();
  globalFailureTimestamps = [];
  cachedEnvPassword = null;
  cachedEnvHash = null;
  bootstrapTokenHash = null;
  envIgnoredAuditLogged = false;
  corruptAuditLoggedKey = null;
}
