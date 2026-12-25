import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import express, {type NextFunction, type Request, type Response} from 'express';
import {
  AuthError,
  changeOwnerPassword,
  getAuthStatus,
  initBootstrapTokenIfNeeded,
  isLoopbackAddress,
  loginOwner,
  resolveClientIp,
  revokeBearerHeader,
  setupOwnerPassword,
  verifyBearerHeader,
  type AuthSession,
} from './server/auth/session.ts';
import {probeCapabilities} from './server/capabilities.ts';
import {
  assertCanWriteTarget,
  clearStopCondition,
  getActiveStops,
  getGateSummaries,
  listGateRecords,
  raiseStopCondition,
  recordGateDecision,
  saveSpecDraftLocked,
  transitionPhase,
} from './server/governance/gates.ts';
import {LockOrderError, LockTimeoutError} from './server/lib/lock.ts';
import {SecurityPathError, assertWithin, getProjectDir} from './server/lib/paths.ts';
import {
  PHASE_IDS,
  ValidationError,
  validateCreateProjectInput,
  validateGateDecisionInput,
  validateSpecDraftInput,
  validateStopConditionInput,
  type GateActor,
  type PhaseId,
} from './server/schemas/validators.ts';
import {
  WorkspaceError,
  createProject,
  exportProjectArchive,
  getProjectManifest,
  ingestSourceStream,
  initWorkspace,
  listExports,
  listProjects,
  listSources,
  verifySourcesIntegrity,
} from './server/store/workspace.ts';
import {runCdpSmokeTest} from './server/vrh/smoke-test.ts';

function readCliFlag(flag: string): string | undefined {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === flag && args[i + 1] && !args[i + 1].startsWith('--')) {
      return args[i + 1];
    }
    if (arg.startsWith(`${flag}=`)) {
      return arg.slice(flag.length + 1);
    }
  }
  return undefined;
}

export type NetworkMode = 'loopback' | 'development_preview';

export interface DevPreviewPolicy {
  mode: 'development_preview';
  previewHost: string;
  previewOrigin: string;
  allowedHosts: Set<string>;
  allowedOrigins: Set<string>;
  frameAncestors: string[];
  cspHeader: string;
}

const LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '::1', '[::1]'] as const;
const STRICT_DEV_SERVICE_RE = /^ais-dev-[a-z0-9-]+$/i;
const STRICT_HOST_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;
const STRICT_HTTPS_ORIGIN_RE =
  /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::\d{1,5})?$/i;

/**
 * Enforces locked Owner decision OQ-01 (ADR-02 / SEC-B-07) plus explicit development_preview mode:
 * - Default & mandatory production mode is 'loopback'.
 * - 'development_preview' is STRICTLY forbidden when NODE_ENV=production (no fallback ever).
 * - 'platform_proxy', 'public_tls_required', and unknown modes are always refused.
 */
export function resolveNetworkMode(
  envMode = process.env.NETWORK_MODE,
  nodeEnv = process.env.NODE_ENV
): NetworkMode {
  const normalized = (envMode ?? '').trim().toLowerCase();
  const normalizedEnv = (nodeEnv ?? '').trim().toLowerCase();
  if (!normalized || normalized === 'loopback') {
    return 'loopback';
  }
  if (normalized === 'development_preview') {
    if (normalizedEnv === 'production') {
      throw new Error(
        "NETWORK_MODE_NOT_ALLOWED: 'development_preview' is strictly forbidden in production (OQ-01)."
      );
    }
    if (normalizedEnv !== 'development' && normalizedEnv !== 'test') {
      throw new Error(
        `NETWORK_MODE_NOT_ALLOWED: 'development_preview' requires NODE_ENV=development (got '${normalizedEnv || 'unset'}').`
      );
    }
    return 'development_preview';
  }
  throw new Error(
    `NETWORK_MODE_NOT_ALLOWED: '${normalized}' is disabled in this release. Allowed: 'loopback' (mandatory in production) or explicit 'development_preview' (dev only).`
  );
}

/**
 * Strict BIND_HOST validator (OQ-01 / SEC-B-07 / CHG-006).
 * Rejects wildcard (0.0.0.0, ::), LAN IPs, and malformed values.
 */
export function resolveBindHost(envHost = process.env.BIND_HOST, cliHost = readCliFlag('--host')): string {
  const candidate = (cliHost?.trim() || envHost?.trim() || '127.0.0.1').trim();
  const lower = candidate.toLowerCase();
  if (lower === 'localhost') {
    return '127.0.0.1';
  }
  const ipVersion = net.isIP(candidate);
  if (ipVersion === 0) {
    throw new Error(`INVALID_BIND_HOST: '${candidate}' is not a valid IP literal.`);
  }
  if (!isLoopbackAddress(candidate)) {
    throw new Error(
      `NON_LOOPBACK_BIND_FORBIDDEN: '${candidate}' refused. Wildcard (0.0.0.0/::) and non-loopback binds are prohibited under OQ-01.`
    );
  }
  return candidate;
}

/**
 * Strictly parses platform-injected CSP_HEADER_VALUE into validated non-wildcard frame-ancestors tokens.
 * Rejects '*', broad wildcards, non-HTTPS origins, and malformed values (fail-closed).
 */
export function parseVerifiedFrameAncestors(rawCspHeader: string | undefined): string[] {
  if (!rawCspHeader || typeof rawCspHeader !== 'string') {
    throw new Error(
      'DEV_PREVIEW_CSP_INVALID: CSP_HEADER_VALUE is missing; cannot verify parent iframe origin safely.'
    );
  }
  const directive = rawCspHeader
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.toLowerCase().startsWith('frame-ancestors '));
  if (!directive) {
    throw new Error(
      'DEV_PREVIEW_CSP_INVALID: CSP_HEADER_VALUE lacks an explicit frame-ancestors directive.'
    );
  }
  const tokens = directive
    .slice('frame-ancestors '.length)
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) {
    throw new Error('DEV_PREVIEW_CSP_INVALID: frame-ancestors directive is empty.');
  }

  const validated: string[] = [];
  let hasExternalHttpsOrigin = false;
  for (const token of tokens) {
    if (token.includes('*')) {
      throw new Error(`DEV_PREVIEW_CSP_INVALID: Wildcard token '${token}' is forbidden.`);
    }
    if (token === "'self'") {
      validated.push("'self'");
      continue;
    }
    if (!STRICT_HTTPS_ORIGIN_RE.test(token)) {
      throw new Error(`DEV_PREVIEW_CSP_INVALID: Invalid or non-HTTPS parent origin '${token}'.`);
    }
    let parsed: URL;
    try {
      parsed = new URL(token);
    } catch {
      throw new Error(`DEV_PREVIEW_CSP_INVALID: Unparseable parent origin '${token}'.`);
    }
    if (parsed.protocol !== 'https:' || parsed.pathname !== '/' || parsed.search || parsed.hash) {
      throw new Error(`DEV_PREVIEW_CSP_INVALID: Parent origin '${token}' must be a bare HTTPS origin.`);
    }
    validated.push(parsed.origin);
    hasExternalHttpsOrigin = true;
  }

  if (!hasExternalHttpsOrigin) {
    throw new Error(
      'DEV_PREVIEW_CSP_INVALID: No verified external HTTPS parent origin found in CSP_HEADER_VALUE.'
    );
  }
  return Array.from(new Set(validated));
}

/**
 * Verifies exact development_preview runtime identity from platform-injected env vars.
 * Never invents hostnames, never trusts wildcards, never allows production or ais-pre-*.
 */
export function resolveDevPreviewPolicy(env: NodeJS.ProcessEnv = process.env): DevPreviewPolicy {
  const nodeEnv = (env.NODE_ENV ?? '').trim().toLowerCase();
  if (nodeEnv === 'production') {
    throw new Error(
      "NETWORK_MODE_NOT_ALLOWED: 'development_preview' policy cannot be built in production."
    );
  }
  if (nodeEnv !== 'development' && nodeEnv !== 'test') {
    throw new Error(
      `DEV_PREVIEW_ENV_NOT_VERIFIED: NODE_ENV must be 'development' (got '${nodeEnv || 'unset'}').`
    );
  }

  const kService = (env.K_SERVICE ?? '').trim();
  if (!kService || !STRICT_DEV_SERVICE_RE.test(kService)) {
    throw new Error(
      "DEV_PREVIEW_ENV_NOT_VERIFIED: K_SERVICE must match verified hosted dev preview pattern 'ais-dev-*'."
    );
  }

  const rawAllowedHost = (env.NG_ALLOWED_HOSTS ?? '').trim().toLowerCase();
  if (!rawAllowedHost || rawAllowedHost.includes('*') || rawAllowedHost.includes(',') || rawAllowedHost.includes(' ')) {
    throw new Error(
      'DEV_PREVIEW_HOST_INVALID: NG_ALLOWED_HOSTS must be a single exact non-wildcard hostname.'
    );
  }
  if (!STRICT_HOST_RE.test(rawAllowedHost) || !rawAllowedHost.startsWith('ais-dev-')) {
    throw new Error(
      `DEV_PREVIEW_HOST_INVALID: '${rawAllowedHost}' is not a valid single ais-dev-* hostname.`
    );
  }

  const rawAppUrl = (env.APP_URL ?? '').trim();
  let parsedAppUrl: URL;
  try {
    parsedAppUrl = new URL(rawAppUrl);
  } catch {
    throw new Error('DEV_PREVIEW_ORIGIN_INVALID: APP_URL must be a valid HTTPS URL.');
  }
  if (
    parsedAppUrl.protocol !== 'https:' ||
    parsedAppUrl.hostname.toLowerCase() !== rawAllowedHost ||
    parsedAppUrl.port !== ''
  ) {
    throw new Error(
      'DEV_PREVIEW_ORIGIN_INVALID: APP_URL must use https:// and match NG_ALLOWED_HOSTS exactly.'
    );
  }

  const frameAncestors = parseVerifiedFrameAncestors(env.CSP_HEADER_VALUE);
  const cspHeader =
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors " +
    frameAncestors.join(' ');

  return {
    mode: 'development_preview',
    previewHost: rawAllowedHost,
    previewOrigin: parsedAppUrl.origin,
    allowedHosts: new Set<string>([...LOOPBACK_HOSTS, rawAllowedHost]),
    allowedOrigins: new Set<string>([parsedAppUrl.origin]),
    frameAncestors,
    cspHeader,
  };
}

/**
 * Resolves server bind host for the active network mode:
 * - 'loopback' (mandatory in production): strictly delegates to resolveBindHost() (127.0.0.1/::1 only).
 * - 'development_preview' (verified dev container only): permits 0.0.0.0 or loopback literals.
 */
export function resolveServerBindHost(
  networkMode: NetworkMode,
  env: NodeJS.ProcessEnv = process.env,
  cliHost = readCliFlag('--host')
): string {
  if (networkMode === 'loopback') {
    return resolveBindHost(env.BIND_HOST, cliHost);
  }
  // Double-check verified environment before allowing wildcard dev bind.
  resolveDevPreviewPolicy(env);
  const candidate = (cliHost?.trim() || env.BIND_HOST?.trim() || '127.0.0.1').trim();
  const lower = candidate.toLowerCase();
  if (lower === 'localhost') {
    return '127.0.0.1';
  }
  if (lower === '0.0.0.0' || isLoopbackAddress(candidate)) {
    return lower === '0.0.0.0' ? '0.0.0.0' : candidate;
  }
  throw new Error(
    `DEV_PREVIEW_BIND_FORBIDDEN: '${candidate}' is not allowed in development_preview (only 0.0.0.0 or loopback).`
  );
}

const PORT = Number.parseInt(readCliFlag('--port') ?? process.env.PORT ?? '3000', 10) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Locked production / loopback CSP (OQ-02): NEVER modified by development_preview.
const PRODUCTION_CONTENT_SECURITY_POLICY =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

const PRIVATE_STATIC_PREFIXES = [
  '/assets/aistudio',
  '/smp-workspace',
  '/server',
  '/server.ts',
  '/scripts',
  '/tests',
  '/.env',
  '/.git',
  '/.aistudio',
  '/package.json',
  '/package-lock.json',
  '/bun.lock',
  '/tsconfig.json',
  '/vite.config.ts',
  '/metadata.json',
  '/readme.md',
] as const;

type AuthedRequest = Request & {authSession?: AuthSession};

function buildLoopbackHosts(): Set<string> {
  // Strictly loopback-only allowlist (OQ-01 / SEC-B-03): zero automatic sibling origin trust.
  return new Set<string>(LOOPBACK_HOSTS);
}

function parseHostHeader(hostHeader: string): {hostname: string; hostWithPort: string} | null {
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed || /\s/.test(trimmed)) return null;
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) return null;
    const hostname = trimmed.slice(0, closeIdx + 1);
    const rest = trimmed.slice(closeIdx + 1);
    if (rest && !/^:\d{1,5}$/.test(rest)) return null;
    return {hostname, hostWithPort: trimmed};
  }
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx !== -1) {
    const portPart = trimmed.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(portPart)) return null;
    const hostname = trimmed.slice(0, colonIdx);
    if (!hostname) return null;
    return {hostname, hostWithPort: trimmed};
  }
  return {hostname: trimmed, hostWithPort: trimmed};
}

/**
 * Exact Origin check with zero early bypass (SEC-B-03 / CHG-003).
 * Rejects 'null', malformed URLs, non-http(s) schemes, disallowed hosts, and mismatched host+port.
 * In development_preview, non-loopback Origin must additionally be HTTPS and exact-match previewOrigin.
 */
function isOriginAllowed(
  rawOrigin: string,
  reqHostWithPort: string,
  allowedHosts: Set<string>,
  devPreviewPolicy: DevPreviewPolicy | null = null
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }
  const originHost = parsed.hostname.toLowerCase();
  if (!allowedHosts.has(originHost)) {
    return false;
  }
  if (devPreviewPolicy && originHost === devPreviewPolicy.previewHost) {
    return (
      parsed.protocol === 'https:' &&
      parsed.origin === devPreviewPolicy.previewOrigin &&
      parsed.host.toLowerCase() === reqHostWithPort
    );
  }
  return parsed.host.toLowerCase() === reqHostWithPort;
}

function requireJsonContentType(req: Request, res: Response, next: NextFunction): void {
  const ct = (req.headers['content-type'] ?? '').toLowerCase();
  if (!ct.includes('application/json')) {
    res.status(415).json({
      error: 'UNSUPPORTED_MEDIA_TYPE',
      message: 'Content-Type: application/json is required.',
    });
    return;
  }
  next();
}

function isBlockedPrivatePath(rawPath: string): boolean {
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return true;
  }
  const normalized = decoded.replace(/\\/g, '/').toLowerCase();
  if (normalized.includes('..') || normalized.includes('\0')) {
    return true;
  }
  return PRIVATE_STATIC_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`)
  );
}

function handleError(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (
    err instanceof SyntaxError &&
    'status' in err &&
    (err as {status?: unknown}).status === 400 &&
    'body' in err
  ) {
    res.status(400).json({error: 'INVALID_JSON', message: 'Malformed JSON request body.'});
    return;
  }
  if (err instanceof AuthError) {
    if (err.retryAfterSec) {
      res.setHeader('Retry-After', String(err.retryAfterSec));
    }
    res.status(err.statusCode).json({error: err.code, message: err.message});
    return;
  }
  if (err instanceof LockTimeoutError || err instanceof LockOrderError) {
    res.status(err.statusCode).json({error: err.code, message: err.message});
    return;
  }
  if (err instanceof ValidationError) {
    res.status(err.statusCode).json({error: err.code, message: err.message, details: err.details});
    return;
  }
  if (err instanceof SecurityPathError) {
    res.status(err.statusCode).json({error: err.code, message: err.message});
    return;
  }
  if (err instanceof WorkspaceError) {
    res.status(err.statusCode).json({error: err.code, message: err.message});
    return;
  }
  const detail = err instanceof Error ? err.message : 'Unexpected server error';
  console.error('[aca-server] Unhandled error:', detail);
  res.status(500).json({error: 'INTERNAL_ERROR', message: 'Internal server error.'});
}

function getParam(value: string | string[] | undefined): string {
  return Array.isArray(value) ? (value[0] ?? '') : (value ?? '');
}

function wrap(
  fn: (req: AuthedRequest, res: Response) => Promise<void> | void
): express.RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req as AuthedRequest, res)).catch(next);
  };
}

export interface CreateAppOptions {
  networkMode?: NetworkMode;
  env?: NodeJS.ProcessEnv;
}

export function createApp(options: CreateAppOptions = {}): express.Express {
  const env = options.env ?? process.env;
  const networkMode = options.networkMode ?? resolveNetworkMode(env.NETWORK_MODE, env.NODE_ENV);
  if (networkMode === 'development_preview' && (env.NODE_ENV ?? '').trim().toLowerCase() === 'production') {
    throw new Error(
      "NETWORK_MODE_NOT_ALLOWED: 'development_preview' is strictly forbidden in production (OQ-01)."
    );
  }
  const devPreviewPolicy = networkMode === 'development_preview' ? resolveDevPreviewPolicy(env) : null;
  const activeCsp = devPreviewPolicy
    ? devPreviewPolicy.cspHeader
    : PRODUCTION_CONTENT_SECURITY_POLICY;

  initWorkspace();
  const app = express();

  // Disable X-Powered-By; attach strict security headers (OQ-02 / CHG-014).
  // Production / loopback ALWAYS enforces CSP frame-ancestors 'none' and X-Frame-Options: DENY.
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy', activeCsp);
    if (!devPreviewPolicy) {
      res.setHeader('X-Frame-Options', 'DENY');
    }
    next();
  });

  // Strict Host, Origin, and Sec-Fetch-Site validation (SEC-B-03 / SEC-B-04 / CHG-003).
  const allowedHosts = devPreviewPolicy ? devPreviewPolicy.allowedHosts : buildLoopbackHosts();
  app.use((req, res, next) => {
    const rawHost = req.headers.host;
    if (!rawHost) {
      res.status(403).json({error: 'INVALID_HOST', message: 'Host header is required.'});
      return;
    }
    const parsedHost = parseHostHeader(rawHost);
    if (!parsedHost || !allowedHosts.has(parsedHost.hostname)) {
      res.status(403).json({error: 'INVALID_HOST', message: 'Host header is not permitted.'});
      return;
    }

    const isMutating =
      req.method === 'POST' ||
      req.method === 'PUT' ||
      req.method === 'PATCH' ||
      req.method === 'DELETE';

    if (isMutating) {
      const fetchSite = (req.headers['sec-fetch-site'] ?? '').toString().trim().toLowerCase();
      if (fetchSite === 'cross-site') {
        res.status(403).json({
          error: 'CROSS_SITE_BLOCKED',
          message: 'Cross-site state-changing request blocked.',
        });
        return;
      }
      const rawOrigin = req.headers.origin;
      if (rawOrigin !== undefined) {
        if (
          typeof rawOrigin !== 'string' ||
          !isOriginAllowed(rawOrigin, parsedHost.hostWithPort, allowedHosts, devPreviewPolicy)
        ) {
          res.status(403).json({
            error: 'INVALID_ORIGIN',
            message: 'Cross-origin or mismatched-port state-changing request blocked.',
          });
          return;
        }
      }
    }

    // Block private / internal paths before API fallback or static serving (SEC-B-17 / CHG-014).
    if (!req.path.startsWith('/api/') && isBlockedPrivatePath(req.path)) {
      res.status(404).end('Not Found');
      return;
    }

    next();
  });

  const jsonParser = express.json({limit: '2mb'});

  // Public liveness endpoint (no workspace data or secrets exposed)
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'aca-smp-control-plane',
      smpVersion: '1.0.0',
      persistence: 'local-smp-workspace',
      networkMode,
      externalAi: false,
      authRequired: true,
      timestamp: new Date().toISOString(),
    });
  });

  // Public Owner authentication endpoints (zero-dependency scrypt + in-memory Bearer sessions)
  app.get('/api/auth/status', (req, res) => {
    res.json(getAuthStatus(req.headers.authorization));
  });

  app.post(
    '/api/auth/setup',
    requireJsonContentType,
    jsonParser,
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as {password?: unknown; bootstrapToken?: unknown};
      const clientKey = resolveClientIp(req.socket.remoteAddress, req.headers['x-forwarded-for']);
      const result = await setupOwnerPassword(body.password, {
        bootstrapToken: body.bootstrapToken,
        peerAddress: req.socket.remoteAddress,
        clientKey,
      });
      res.status(201).json(result);
    })
  );

  app.post(
    '/api/auth/login',
    requireJsonContentType,
    jsonParser,
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as {password?: unknown};
      const clientKey = resolveClientIp(req.socket.remoteAddress, req.headers['x-forwarded-for']);
      const result = await loginOwner(body.password, clientKey);
      res.json(result);
    })
  );

  app.post('/api/auth/logout', (req, res) => {
    const clientKey = resolveClientIp(req.socket.remoteAddress, req.headers['x-forwarded-for']);
    const result = revokeBearerHeader(req.headers.authorization, clientKey);
    res.json({ok: true, ...(result.auditWarning ? {auditWarning: true} : {})});
  });

  // Protect all remaining /api/* endpoints behind a verified OWNER Bearer session
  app.use('/api', (req: AuthedRequest, res, next) => {
    const session = verifyBearerHeader(req.headers.authorization);
    if (!session) {
      res.status(401).json({
        error: 'UNAUTHORIZED',
        message: 'Verified Owner session required.',
      });
      return;
    }
    req.authSession = session;
    next();
  });

  // Authenticated password change (ADR-04 / OQ-05): revokes ALL sessions including current.
  app.post(
    '/api/auth/change-password',
    requireJsonContentType,
    jsonParser,
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as {currentPassword?: unknown; newPassword?: unknown};
      const clientKey = resolveClientIp(req.socket.remoteAddress, req.headers['x-forwarded-for']);
      const result = await changeOwnerPassword(body.currentPassword, body.newPassword, clientKey);
      res.json(result);
    })
  );

  app.get(
    '/api/capabilities',
    wrap(async (_req, res) => {
      const payload = await probeCapabilities();
      res.json(payload);
    })
  );

  app.post(
    '/api/cdp/smoke-test',
    wrap(async (_req, res) => {
      const report = await runCdpSmokeTest();
      res.json(report);
    })
  );

  app.get(
    '/api/projects',
    wrap((_req, res) => {
      res.json({projects: listProjects()});
    })
  );

  app.post(
    '/api/projects',
    jsonParser,
    wrap(async (req, res) => {
      const input = validateCreateProjectInput(req.body);
      const manifest = await createProject(input);
      res.status(201).json(manifest);
    })
  );

  app.get(
    '/api/projects/:id',
    wrap((req, res) => {
      const id = getParam(req.params.id);
      const manifest = getProjectManifest(id);
      const sources = listSources(id);
      const gates = getGateSummaries(id);
      const gateHistory = listGateRecords(id);
      const activeStops = getActiveStops(id);
      const exportsList = listExports(id);
      res.json({manifest, sources, gates, gateHistory, activeStops, exports: exportsList});
    })
  );

  app.get(
    '/api/projects/:id/sources',
    wrap((req, res) => {
      const id = getParam(req.params.id);
      res.json({sources: listSources(id)});
    })
  );

  // Zero-dependency raw binary streaming upload with 30s idle socket timeout
  app.post(
    '/api/projects/:id/sources',
    wrap(async (req, res) => {
      req.setTimeout(30_000, () => {
        req.destroy(new WorkspaceError('Upload stream timed out.', 408, 'UPLOAD_TIMEOUT'));
      });
      const id = getParam(req.params.id);
      const rawFilename = req.header('x-filename') ?? '';
      let decodedFilename: string;
      try {
        decodedFilename = decodeURIComponent(rawFilename);
      } catch {
        throw new ValidationError(['X-Filename header contains malformed percent-encoding.']);
      }
      const relevantRange = req.header('x-relevant-range') ?? 'full';
      const record = await ingestSourceStream(id, req, decodedFilename, relevantRange);
      res.status(201).json(record);
    })
  );

  app.post(
    '/api/projects/:id/sources/verify',
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const result = await verifySourcesIntegrity(id);
      res.json(result);
    })
  );

  app.post(
    '/api/projects/:id/spec-draft',
    jsonParser,
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const input = validateSpecDraftInput(req.body);
      const doc = await saveSpecDraftLocked(id, input);
      res.status(201).json(doc);
    })
  );

  app.post(
    '/api/projects/:id/gates',
    jsonParser,
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const input = validateGateDecisionInput(req.body);
      const authCtx = {
        authenticatedActor: req.authSession!.actor,
        authSource: req.authSession!.authSource,
      };
      const record = await recordGateDecision(id, input, authCtx);
      res.status(201).json(record);
    })
  );

  app.post(
    '/api/projects/:id/phase',
    jsonParser,
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const body = (req.body ?? {}) as {phase?: unknown; reason?: unknown};
      const phase = body.phase;
      if (typeof phase !== 'string' || !(PHASE_IDS as readonly string[]).includes(phase)) {
        throw new ValidationError([`phase must be one of: ${PHASE_IDS.join(', ')}.`]);
      }
      const reason = typeof body.reason === 'string' ? body.reason : undefined;
      const manifest = await transitionPhase(id, phase as PhaseId, reason);
      res.json(manifest);
    })
  );

  app.post(
    '/api/projects/:id/stop',
    jsonParser,
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const input = validateStopConditionInput(req.body);
      const authCtx = {
        authenticatedActor: req.authSession!.actor,
        authSource: req.authSession!.authSource,
      };
      const record = await raiseStopCondition(id, input, authCtx);
      res.status(201).json(record);
    })
  );

  app.post(
    '/api/projects/:id/stop/:stopId/clear',
    jsonParser,
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const stopId = getParam(req.params.stopId);
      const body = (req.body ?? {}) as {actor?: unknown; resolutionNote?: unknown};
      if (body.actor !== 'OWNER' && body.actor !== 'ACA') {
        throw new ValidationError(['actor must be OWNER or ACA.']);
      }
      const actor: GateActor = body.actor;
      const note = typeof body.resolutionNote === 'string' ? body.resolutionNote : '';
      const authCtx = {
        authenticatedActor: req.authSession!.actor,
        authSource: req.authSession!.authSource,
      };
      const updated = await clearStopCondition(id, stopId, actor, note, authCtx);
      res.json(updated);
    })
  );

  // Dry-run target write firewall check proving hard G2 + Phase A/B enforcement
  app.post(
    '/api/projects/:id/target/guard-check',
    wrap((req, res) => {
      const id = getParam(req.params.id);
      const check = assertCanWriteTarget(id);
      res.json(check);
    })
  );

  app.post(
    '/api/projects/:id/export',
    wrap(async (req, res) => {
      const id = getParam(req.params.id);
      const result = await exportProjectArchive(id);
      res.status(201).json(result);
    })
  );

  app.get(
    '/api/projects/:id/exports/:file',
    wrap((req, res) => {
      const id = getParam(req.params.id);
      const filename = getParam(req.params.file);
      if (!filename || filename.includes('/') || filename.includes('\\') || filename.includes('..')) {
        throw new SecurityPathError('Invalid export filename.');
      }
      if (!filename.endsWith('.tar.gz') && !filename.endsWith('.SHA256SUMS.txt')) {
        throw new SecurityPathError('Only .tar.gz and .SHA256SUMS.txt export files may be downloaded.');
      }
      const exportsDir = assertWithin(getProjectDir(id), 'exports');
      const fullPath = assertWithin(exportsDir, filename);
      if (!fs.existsSync(fullPath)) {
        throw new WorkspaceError('Export archive not found.', 404, 'EXPORT_NOT_FOUND');
      }
      res.download(fullPath, filename);
    })
  );

  app.use('/api', (_req, res) => {
    res.status(404).json({error: 'NOT_FOUND', message: 'API endpoint not found.'});
  });

  app.use(handleError);
  return app;
}

async function startServer(): Promise<void> {
  // Enforce OQ-01 fail-closed startup gates BEFORE binding any socket.
  // Production mode ALWAYS enforces loopback-only (127.0.0.1/::1) and CSP frame-ancestors 'none'.
  const networkMode = resolveNetworkMode(process.env.NETWORK_MODE, process.env.NODE_ENV);
  const bindHost = resolveServerBindHost(networkMode, process.env);

  const devPreviewPolicy =
    networkMode === 'development_preview' ? resolveDevPreviewPolicy(process.env) : null;
  if (devPreviewPolicy) {
    console.warn(
      `[aca-server] WARNING: NETWORK_MODE=development_preview active (host=${devPreviewPolicy.previewHost}, bind=${bindHost}). Production remains strictly locked to loopback + frame-ancestors 'none'.`
    );
  }

  const app = createApp({networkMode, env: process.env});

  // Initialize / rotate one-time loopback bootstrap token on restart before first claim (OQ-04).
  const bootstrap = initBootstrapTokenIfNeeded();
  if (bootstrap.created && bootstrap.tokenPath) {
    console.log(
      `[aca-auth] First-run Owner bootstrap token written to ${bootstrap.tokenPath} (mode 0600). Raw token is never logged.`
    );
  }

  if (IS_PROD) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir, {dotfiles: 'deny', index: false}));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/') || isBlockedPrivatePath(req.path)) {
        next();
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
        allowedHosts: devPreviewPolicy ? [devPreviewPolicy.previewHost] : undefined,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const server = app.listen(PORT, bindHost, () => {
    console.log(
      `ACA SMP Control Plane listening on http://${bindHost}:${PORT} (mode=${networkMode}, prod=${IS_PROD})`
    );
  });
  server.headersTimeout = 35_000;
  server.requestTimeout = 35_000;
}

// Start HTTP server only when executed directly (allows unit/integration tests to import createApp).
const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectRun) {
  startServer().catch((err) => {
    console.error('Fatal server startup error:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
