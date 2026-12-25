import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {Readable} from 'node:stream';
import {after, test} from 'node:test';
import {createApp, resolveBindHost, resolveNetworkMode} from '../server.ts';
import {
  clearAllAuthStateForTests,
  initBootstrapTokenIfNeeded,
} from '../server/auth/session.ts';
import {runExecFile} from '../server/lib/exec.ts';
import {assertSafeId, assertWithin, getProjectDir, sanitizeFilename, SecurityPathError} from '../server/lib/paths.ts';
import {
  assertCanWriteTarget,
  clearStopCondition,
  getGateSummaries,
  raiseStopCondition,
  recordGateDecision,
  saveSpecDraftLocked,
  transitionPhase,
} from '../server/governance/gates.ts';
import {
  validateCreateProjectInput,
  validateEvidenceLabel,
  ValidationError,
} from '../server/schemas/validators.ts';
import {
  appendChainedJsonl,
  readChainedJsonlEnvelopes,
  readChainedJsonlPayloads,
  verifyChainedJsonl,
} from '../server/store/jsonl.ts';
import {
  MAX_UPLOAD_BYTES,
  createProject,
  exportProjectArchive,
  ingestSourceStream,
  verifySourcesIntegrity,
} from '../server/store/workspace.ts';
import {runCdpSmokeTest} from '../server/vrh/smoke-test.ts';

process.env.NODE_ENV = 'test';

const createdProjectDirs: string[] = [];

after(() => {
  // Clean up test projects from smp-workspace so workspace stays clean.
  for (const dir of createdProjectDirs) {
    try {
      const walk = (d: string) => {
        if (!fs.existsSync(d)) return;
        for (const entry of fs.readdirSync(d, {withFileTypes: true})) {
          const full = path.join(d, entry.name);
          if (entry.isDirectory()) walk(full);
          else fs.chmodSync(full, 0o644);
        }
      };
      walk(dir);
      fs.rmSync(dir, {recursive: true, force: true});
    } catch {
      // ignore
    }
  }
  const regPath = path.resolve(process.cwd(), 'smp-workspace/registry.json');
  if (fs.existsSync(regPath)) {
    const reg = JSON.parse(fs.readFileSync(regPath, 'utf8')) as {
      projects: Array<{id: string}>;
    };
    const removedIds = new Set(createdProjectDirs.map((d) => path.basename(d)));
    reg.projects = reg.projects.filter((p) => !removedIds.has(p.id));
    fs.writeFileSync(regPath, `${JSON.stringify(reg, null, 2)}\n`, 'utf8');
  }
});

test('QA-SEC-01: Zero imports or calls to @google/genai or GEMINI_API_KEY in server/, scripts/, and src/', () => {
  const scanDirs = ['server', 'scripts', 'src'];
  const files: string[] = ['server.ts'];
  const walk = (d: string) => {
    if (!fs.existsSync(d)) return;
    for (const entry of fs.readdirSync(d, {withFileTypes: true})) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(ts|tsx|js|jsx)$/.test(entry.name)) files.push(full);
    }
  };
  for (const dir of scanDirs) walk(dir);

  const forbiddenPatterns = [
    /(?:import|from|require)\s*(?:\(|['"])[^'"]*@google\/genai/,
    /process\.env\.GEMINI_API_KEY/,
    /GoogleGenAI/,
  ];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.equal(pat.test(content), false, `Forbidden AI SDK pattern ${pat} in ${file}`);
    }
  }
});

test('QA-SEC-02: Path containment and filename sanitization reject traversal and null bytes', () => {
  assert.throws(() => assertSafeId('../evil'), SecurityPathError);
  assert.throws(() => assertSafeId('foo/bar'), SecurityPathError);
  assert.throws(() => sanitizeFilename('../../etc/passwd'), SecurityPathError);
  assert.throws(() => sanitizeFilename('bad\0name.png'), SecurityPathError);
  assert.throws(() => assertWithin('/tmp/aca-root', '../escape'), SecurityPathError);
  assert.equal(sanitizeFilename('sample $(id).png'), 'sample___id_.png');
});

test('QA-EVD-02: Strict pure-TS validators reject invalid enums', () => {
  assert.throws(() => validateEvidenceLabel('GUESS'), ValidationError);
  assert.equal(validateEvidenceLabel('MEASURED'), 'MEASURED');
  assert.throws(
    () => validateCreateProjectInput({name: 'x', description: '', targetClassification: 'invalid'}),
    ValidationError
  );
});

test('QA-INT-01..04 & QA-PKG-01: Project intake, immutable PNG, tamper detection, and .tar.gz archive checksum', async () => {
  const manifest = await createProject({
    name: 'Batch1 Test Suite',
    description: 'Automated test project',
    targetClassification: 'local_standalone',
  });
  const dir = getProjectDir(manifest.id);
  createdProjectDirs.push(dir);

  const pngBytes = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
    'base64'
  );
  const fakeReq = Readable.from([pngBytes]) as unknown as import('node:http').IncomingMessage;
  fakeReq.headers = {'content-length': String(pngBytes.length)};

  const src = await ingestSourceStream(manifest.id, fakeReq, 'pixel.png', 'full');
  assert.equal(src.id, 'SRC-001');
  assert.equal(src.sourceType, 'screenshot');
  assert.equal(src.mimeType, 'image/png');
  assert.equal(src.probe.probeStatus, 'MEASURED');
  assert.equal(src.probe.width, 1);
  assert.equal(src.probe.height, 1);

  const originalPath = path.join(dir, 'sources/originals', src.storedFilename);
  const mode = fs.statSync(originalPath).mode & 0o777;
  assert.equal(mode, 0o444, 'Original source must be chmod 0444 read-only');

  const intact = await verifySourcesIntegrity(manifest.id);
  assert.equal(intact.allOk, true);
  assert.equal(intact.ledgerIntegrity.find((l) => l.file === 'operations.jsonl')?.status, 'OK');

  const exp = await exportProjectArchive(manifest.id);
  const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-extract-'));
  try {
    const untar = await runExecFile('tar', [
      '-xzf',
      path.join(dir, 'exports', exp.archiveFilename),
      '-C',
      extractDir,
    ]);
    assert.equal(untar.ok, true);
    const sums = fs
      .readFileSync(path.join(dir, 'exports', exp.checksumFilename), 'utf8')
      .trim()
      .split('\n')
      .filter((line) => !line.endsWith(exp.archiveFilename));
    assert.ok(sums.length >= 2);
    for (const line of sums) {
      const [expected, rel] = line.split('  ');
      const full = path.join(extractDir, rel);
      assert.equal(fs.existsSync(full), true, `Extracted file missing: ${rel}`);
      const res = await runExecFile('sha256sum', [rel], {cwd: extractDir});
      assert.equal(res.stdout.trim().split(/\s+/)[0], expected, `Checksum mismatch for ${rel}`);
    }
  } finally {
    fs.rmSync(extractDir, {recursive: true, force: true});
  }

  // Tamper original and verify P0 INTEGRITY_FAILURE detection
  fs.chmodSync(originalPath, 0o644);
  fs.appendFileSync(originalPath, Buffer.from([0x00]));
  const tampered = await verifySourcesIntegrity(manifest.id);
  assert.equal(tampered.allOk, false);
  assert.equal(tampered.items[0]?.status, 'INTEGRITY_FAILURE');
  assert.equal(tampered.items[0]?.severity, 'P0');
});

test('QA-GOV-01..07 & QA-PHS-01..06: Phase guards, OWNER vs ACA separation, G2 hash lock, STALE invalidation, and stops', async () => {
  const manifest = await createProject({
    name: 'Governance Gate Test',
    description: 'Verifies firewall and hash binding',
    targetClassification: 'local_standalone',
  });
  createdProjectDirs.push(getProjectDir(manifest.id));

  const pngBytes = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
    'base64'
  );
  const req = Readable.from([pngBytes]) as unknown as import('node:http').IncomingMessage;
  req.headers = {'content-length': String(pngBytes.length)};
  await ingestSourceStream(manifest.id, req, 'ref.png', 'full');

  await assert.rejects(() => transitionPhase(manifest.id, 'P4'), /skip/i);
  assert.throws(() => assertCanWriteTarget(manifest.id), /forbidden in phase P0/i);

  await transitionPhase(manifest.id, 'P1');
  await transitionPhase(manifest.id, 'P2');

  await assert.rejects(
    () => transitionPhase(manifest.id, 'P3'),
    /without an active Reconstruction Specification/i
  );

  await saveSpecDraftLocked(manifest.id, {
    title: 'Baseline Spec',
    summary: 'Initial layout and color tokens.',
    targetClassification: 'local_standalone',
    evidenceLabel: 'MEASURED',
    openUnknowns: ['Hover timing unknown'],
  });
  await transitionPhase(manifest.id, 'P3');

  await assert.rejects(
    () =>
      recordGateDecision(manifest.id, {
        gateId: 'G2',
        actor: 'ACA',
        disposition: 'APPROVED',
        notes: 'Unauthorized attempt',
      }),
    /ACA actor cannot issue approvals/i
  );

  await assert.rejects(() => transitionPhase(manifest.id, 'P4'), /Gate G2/i);

  await recordGateDecision(manifest.id, {
    gateId: 'G2',
    actor: 'OWNER',
    disposition: 'APPROVED',
    notes: 'Spec v1 approved for local implementation.',
  });
  await transitionPhase(manifest.id, 'P4');
  assert.equal(assertCanWriteTarget(manifest.id).allowed, true);

  await saveSpecDraftLocked(manifest.id, {
    title: 'Updated Spec v2',
    summary: 'Modified spacing constraint.',
    targetClassification: 'local_standalone',
    evidenceLabel: 'MEASURED',
    openUnknowns: [],
  });
  const g2 = getGateSummaries(manifest.id).find((g) => g.gateId === 'G2');
  assert.equal(g2?.effectiveStatus, 'STALE');
  assert.throws(() => assertCanWriteTarget(manifest.id), /not APPROVED/i);

  const stop = await raiseStopCondition(manifest.id, {
    reason: 'INSUFFICIENT_EVIDENCE',
    detail: 'Missing mobile frame reference',
    raisedBy: 'ACA',
  });
  await assert.rejects(() => transitionPhase(manifest.id, 'P5'), /stop condition/i);
  await assert.rejects(
    () => clearStopCondition(manifest.id, stop.id, 'ACA', 'Trying to self-clear'),
    /Only OWNER/i
  );
  await clearStopCondition(manifest.id, stop.id, 'OWNER', 'Approved to proceed without mobile frame.');
});

test('QA-CDP-01: Raw CDP smoke test verifies Chromium 155 domains against loopback fixture', async () => {
  const report = await runCdpSmokeTest();
  assert.ok(report.checks.length >= 8, 'Expected at least 8 CDP domain checks');
  const failed = report.checks.filter((c) => c.status !== 'VERIFIED');
  assert.equal(
    failed.length,
    0,
    `CDP checks failed: ${failed.map((f) => `${f.domain}/${f.command}: ${f.error}`).join(' | ')}`
  );
  assert.equal(report.allPassed, true);
});

const TINY_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64'
);

function makeFakeUploadReq(buf: Buffer): import('node:http').IncomingMessage {
  const req = Readable.from([buf]) as unknown as import('node:http').IncomingMessage;
  req.headers = {'content-length': String(buf.length)};
  return req;
}

async function loginTestOwner(baseUrl: string, password: string): Promise<string> {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password}),
  });
  assert.equal(res.status, 200, 'Expected test Owner login to succeed');
  const body = (await res.json()) as {token: string};
  assert.ok(body.token && body.token.length >= 20);
  return body.token;
}

test('QA-HTTP-01: Live Express HTTP checks for health, auth gate, malformed X-Filename, signature, 413, clearStop actor, and export allowlist', async () => {
  const prevCwd = process.cwd();
  const prevPass = process.env.OWNER_PASSWORD;
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-http01-'));
  const testPass = 'test-owner-passphrase-123';
  process.env.OWNER_PASSWORD = testPass;
  process.chdir(tmpWs);
  clearAllAuthStateForTests();

  const app = createApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as {
      ok: boolean;
      externalAi: boolean;
      persistence: string;
      authRequired: boolean;
      networkMode: string;
    };
    assert.equal(health.ok, true);
    assert.equal(health.externalAi, false);
    assert.equal(health.persistence, 'local-smp-workspace');
    assert.equal(health.authRequired, true);
    assert.equal(health.networkMode, 'loopback');

    const unauthProj = await fetch(`${baseUrl}/api/projects`);
    assert.equal(unauthProj.status, 401);

    const token = await loginTestOwner(baseUrl, testPass);
    const authHeaders = {Authorization: `Bearer ${token}`};

    const createRes = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: {...authHeaders, 'Content-Type': 'application/json'},
      body: JSON.stringify({
        name: 'HTTP Integration Test',
        description: 'Live HTTP guard test',
        targetClassification: 'local_standalone',
      }),
    });
    assert.equal(createRes.status, 201);
    const project = (await createRes.json()) as {id: string};

    const badHeaderRes = await fetch(`${baseUrl}/api/projects/${project.id}/sources`, {
      method: 'POST',
      headers: {...authHeaders, 'X-Filename': '%E0%A4%A', 'Content-Type': 'application/octet-stream'},
      body: TINY_PNG,
    });
    assert.equal(badHeaderRes.status, 400);

    const badSigRes = await fetch(`${baseUrl}/api/projects/${project.id}/sources`, {
      method: 'POST',
      headers: {...authHeaders, 'X-Filename': 'fake.png', 'Content-Type': 'application/octet-stream'},
      body: Buffer.from('not-actually-a-png-file-signature'),
    });
    assert.equal(badSigRes.status, 415);

    const oversizedStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        `${baseUrl}/api/projects/${project.id}/sources`,
        {
          method: 'POST',
          headers: {
            ...authHeaders,
            'X-Filename': 'huge.png',
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(MAX_UPLOAD_BYTES + 1),
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        }
      );
      req.on('error', (err) => {
        if ((err as NodeJS.ErrnoException).code === 'ECONNRESET' || (err as NodeJS.ErrnoException).code === 'EPIPE') {
          return;
        }
        reject(err);
      });
      req.write(TINY_PNG);
    });
    assert.equal(oversizedStatus, 413);

    const badActorRes = await fetch(`${baseUrl}/api/projects/${project.id}/stop/STOP-000000/clear`, {
      method: 'POST',
      headers: {...authHeaders, 'Content-Type': 'application/json'},
      body: JSON.stringify({actor: 'INVALID', resolutionNote: 'nope'}),
    });
    assert.equal(badActorRes.status, 400);

    const badExtRes = await fetch(`${baseUrl}/api/projects/${project.id}/exports/manifest.json`, {
      headers: authHeaders,
    });
    assert.equal(badExtRes.status, 400);
  } finally {
    clearAllAuthStateForTests();
    process.chdir(prevCwd);
    if (prevPass === undefined) delete process.env.OWNER_PASSWORD;
    else process.env.OWNER_PASSWORD = prevPass;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpWs, {recursive: true, force: true});
  }
});

test('QA-SEC-03: Real symlink escaping root is blocked by assertWithin', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-symlink-'));
  const rootDir = path.join(tmpBase, 'root');
  const outsideDir = path.join(tmpBase, 'outside');
  fs.mkdirSync(rootDir);
  fs.mkdirSync(outsideDir);
  fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'outside', 'utf8');
  const linkPath = path.join(rootDir, 'escape-link');
  fs.symlinkSync(outsideDir, linkPath);

  try {
    assert.throws(() => assertWithin(rootDir, 'escape-link/secret.txt'), SecurityPathError);
    assert.throws(() => assertWithin(rootDir, 'escape-link'), SecurityPathError);
  } finally {
    fs.rmSync(tmpBase, {recursive: true, force: true});
  }
});

test('QA-INT-05: Synthetic ffmpeg MP4 & GIF probe MEASURED metadata and chained JSONL detects tampering', async () => {
  const manifest = await createProject({
    name: 'Media Probe & Chain Test',
    description: 'Verifies ffprobe on synthetic MP4/GIF and hash-chain tamper detection',
    targetClassification: 'local_standalone',
  });
  const dir = getProjectDir(manifest.id);
  createdProjectDirs.push(dir);

  const tmpMedia = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-media-'));
  try {
    const mp4Path = path.join(tmpMedia, 'sample.mp4');
    const gifPath = path.join(tmpMedia, 'sample.gif');

    const mp4Gen = await runExecFile('ffmpeg', [
      '-y',
      '-f',
      'lavfi',
      '-i',
      'color=c=blue:s=32x32:d=0.5:r=10',
      '-c:v',
      'libx264',
      '-pix_fmt',
      'yuv420p',
      mp4Path,
    ]);
    assert.equal(mp4Gen.ok, true, `ffmpeg mp4 generation failed: ${mp4Gen.stderr}`);

    const gifGen = await runExecFile('ffmpeg', [
      '-y',
      '-f',
      'lavfi',
      '-i',
      'color=c=red:s=24x24:d=0.4:r=5',
      gifPath,
    ]);
    assert.equal(gifGen.ok, true, `ffmpeg gif generation failed: ${gifGen.stderr}`);

    const mp4Src = await ingestSourceStream(manifest.id, makeFakeUploadReq(fs.readFileSync(mp4Path)), 'sample.mp4', '0:00-0:00.5');
    assert.equal(mp4Src.sourceType, 'video');
    assert.equal(mp4Src.probe.probeTool, 'ffprobe');
    assert.equal(mp4Src.probe.probeStatus, 'MEASURED');
    assert.equal(mp4Src.probe.width, 32);
    assert.equal(mp4Src.probe.height, 32);

    const gifSrc = await ingestSourceStream(manifest.id, makeFakeUploadReq(fs.readFileSync(gifPath)), 'sample.gif', 'full');
    assert.equal(gifSrc.sourceType, 'gif');
    assert.equal(gifSrc.probe.probeTool, 'ffprobe');
    assert.equal(gifSrc.probe.probeStatus, 'MEASURED');
    assert.equal(gifSrc.probe.width, 24);
    assert.equal(gifSrc.probe.height, 24);

    const intact = await verifySourcesIntegrity(manifest.id);
    assert.equal(intact.allOk, true);
    assert.equal(intact.ledgerIntegrity.find((l) => l.file === 'index.jsonl')?.status, 'OK');
    assert.equal(intact.ledgerIntegrity.find((l) => l.file === 'operations.jsonl')?.status, 'OK');

    const indexPath = path.join(dir, 'sources/index.jsonl');
    const lines = fs.readFileSync(indexPath, 'utf8').trimEnd().split('\n');
    const first = JSON.parse(lines[0]) as {payload: {originalFilename: string}};
    first.payload.originalFilename = 'tampered.mp4';
    lines[0] = JSON.stringify(first);
    fs.writeFileSync(indexPath, `${lines.join('\n')}\n`, 'utf8');

    const chainCheck = verifyChainedJsonl(indexPath);
    assert.equal(chainCheck.status, 'CHAIN_BROKEN');
    assert.equal(chainCheck.brokenAtLine, 1);

    const afterTamper = await verifySourcesIntegrity(manifest.id);
    assert.equal(afterTamper.allOk, false);
    assert.equal(afterTamper.ledgerIntegrity.find((l) => l.file === 'index.jsonl')?.status, 'CHAIN_BROKEN');
  } finally {
    fs.rmSync(tmpMedia, {recursive: true, force: true});
  }
});

test('QA-GOV-08: Stop blocks G2 approval, G2 blocked pre-P3, new source stales G2, rollback requires reason', async () => {
  const manifest = await createProject({
    name: 'Governance Hardening Test',
    description: 'Verifies DEF-B1-004 gate & rollback rules',
    targetClassification: 'local_standalone',
  });
  const dir = getProjectDir(manifest.id);
  createdProjectDirs.push(dir);

  await ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'base.png', 'full');
  await transitionPhase(manifest.id, 'P1');
  await transitionPhase(manifest.id, 'P2');
  await saveSpecDraftLocked(manifest.id, {
    title: 'Initial Spec',
    summary: 'Spec summary for G2 hardening checks.',
    targetClassification: 'local_standalone',
    evidenceLabel: 'MEASURED',
    openUnknowns: [],
  });

  await assert.rejects(
    () =>
      recordGateDecision(manifest.id, {
        gateId: 'G2',
        actor: 'OWNER',
        disposition: 'APPROVED',
        notes: 'Too early',
      }),
    /cannot be approved in phase P2/i
  );

  await transitionPhase(manifest.id, 'P3');

  const stop = await raiseStopCondition(manifest.id, {
    reason: 'INSUFFICIENT_EVIDENCE',
    detail: 'Hold approval during review',
    raisedBy: 'ACA',
  });
  await assert.rejects(
    () =>
      recordGateDecision(manifest.id, {
        gateId: 'G2',
        actor: 'OWNER',
        disposition: 'APPROVED',
        notes: 'Should be blocked by active stop',
      }),
    /stop condition/i
  );
  await clearStopCondition(manifest.id, stop.id, 'OWNER', 'Cleared for approval.');

  await recordGateDecision(manifest.id, {
    gateId: 'G2',
    actor: 'OWNER',
    disposition: 'APPROVED',
    notes: 'Approved in P3.',
  });
  assert.equal(getGateSummaries(manifest.id).find((g) => g.gateId === 'G2')?.effectiveStatus, 'APPROVED');

  await ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'extra.png', 'full');
  const staleG2 = getGateSummaries(manifest.id).find((g) => g.gateId === 'G2');
  assert.equal(staleG2?.effectiveStatus, 'STALE');
  assert.match(staleG2?.staleReason ?? '', /Source inventory changed/i);

  await assert.rejects(() => transitionPhase(manifest.id, 'P2'), /requires a reason/i);
  await assert.rejects(() => transitionPhase(manifest.id, 'P2', 'no'), /requires a reason/i);
  await transitionPhase(manifest.id, 'P2', 'Re-open spec after extra source upload.');

  const ops = readChainedJsonlPayloads<{event?: string; from?: string; to?: string; reason?: string}>(
    path.join(dir, 'logs/operations.jsonl')
  );
  const rollback = ops.find((o) => o.event === 'PHASE_ROLLBACK');
  assert.ok(rollback, 'Expected PHASE_ROLLBACK audit entry');
  assert.equal(rollback?.from, 'P3');
  assert.equal(rollback?.to, 'P2');
  assert.equal(rollback?.reason, 'Re-open spec after extra source upload.');
});

test('QA-PKG-02: Consecutive exports of identical state produce byte-identical .tar.gz archives with UTC 1970-01-01 mtimes', async () => {
  const manifest = await createProject({
    name: 'Archive Determinism Test',
    description: 'Verifies DEF-B1-005 mtime determinism',
    targetClassification: 'local_standalone',
  });
  const dir = getProjectDir(manifest.id);
  createdProjectDirs.push(dir);
  await ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'det.png', 'full');

  const opsPath = path.join(dir, 'logs/operations.jsonl');
  const opsSnapshot = fs.readFileSync(opsPath, 'utf8');
  const manifestPath = path.join(dir, 'manifest.json');
  const manifestSnapshot = fs.readFileSync(manifestPath, 'utf8');

  const first = await exportProjectArchive(manifest.id);
  await new Promise((r) => setTimeout(r, 15));
  fs.writeFileSync(opsPath, opsSnapshot, 'utf8');
  fs.writeFileSync(manifestPath, manifestSnapshot, 'utf8');

  const second = await exportProjectArchive(manifest.id);
  assert.equal(first.archiveSha256, second.archiveSha256, 'Consecutive identical exports must match SHA-256');
  assert.equal(first.archiveBytes, second.archiveBytes);

  const listRes = await runExecFile('tar', [
    '--utc',
    '-tvzf',
    path.join(dir, 'exports', first.archiveFilename),
  ]);
  assert.equal(listRes.ok, true);
  assert.match(listRes.stdout, /1970-01-01 00:00/);
});

test('QA-CONC-01: Concurrent ingestSourceStream uploads serialize cleanly with unique sequential IDs', async () => {
  const manifest = await createProject({
    name: 'Concurrent Upload Test',
    description: 'Verifies per-project async mutex (DEF-B1-007)',
    targetClassification: 'local_standalone',
  });
  createdProjectDirs.push(getProjectDir(manifest.id));

  const [a, b] = await Promise.all([
    ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'one.png', 'full'),
    ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'two.png', 'full'),
  ]);
  const ids = [a.id, b.id].sort();
  assert.deepEqual(ids, ['SRC-001', 'SRC-002']);
});

test('QA-FIX02-01: Tail truncation detection, fail-closed chained readers, and chained stops.jsonl (DEF-B1-003)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-chain-'));
  try {
    const ledger = path.join(tmpDir, 'test.jsonl');
    appendChainedJsonl(ledger, {n: 1});
    appendChainedJsonl(ledger, {n: 2});
    const tip = appendChainedJsonl(ledger, {n: 3});
    const lines = fs.readFileSync(ledger, 'utf8').trimEnd().split('\n');

    const truncated = path.join(tmpDir, 'tail.jsonl');
    fs.writeFileSync(truncated, `${lines.slice(0, 2).join('\n')}\n`, 'utf8');
    const tailCheck = verifyChainedJsonl(truncated, {seq: tip.seq, entryHash: tip.entryHash});
    assert.equal(tailCheck.status, 'CHAIN_BROKEN');
    assert.match(tailCheck.reason ?? '', /Tail truncation/i);

    const missingCheck = verifyChainedJsonl(path.join(tmpDir, 'gone.jsonl'), {
      seq: tip.seq,
      entryHash: tip.entryHash,
    });
    assert.equal(missingCheck.status, 'CHAIN_BROKEN');

    const unwrapped = path.join(tmpDir, 'unwrapped.jsonl');
    fs.writeFileSync(unwrapped, `${lines.join('\n')}\n${JSON.stringify({n: 4})}\n`, 'utf8');
    assert.throws(() => readChainedJsonlPayloads(unwrapped), /missing hash-chain envelope/i);
    assert.throws(() => readChainedJsonlEnvelopes(unwrapped), /missing hash-chain envelope/i);
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }

  const manifest = await createProject({
    name: 'Stops Chain Test',
    description: 'Verifies stops.jsonl chain and manifest tip',
    targetClassification: 'local_standalone',
  });
  const dir = getProjectDir(manifest.id);
  createdProjectDirs.push(dir);
  const stop = await raiseStopCondition(manifest.id, {
    reason: 'INSUFFICIENT_EVIDENCE',
    detail: 'Checking chained stops ledger',
    raisedBy: 'ACA',
  });
  await clearStopCondition(manifest.id, stop.id, 'OWNER', 'Verified.');
  const check = await verifySourcesIntegrity(manifest.id);
  assert.equal(check.allOk, true);
  const stopsCheck = check.ledgerIntegrity.find((l) => l.file === 'stops.jsonl');
  assert.equal(stopsCheck?.status, 'OK');
  assert.equal(stopsCheck?.totalLines, 2);

  const stopsPath = path.join(dir, 'gates/stops.jsonl');
  const stopLines = fs.readFileSync(stopsPath, 'utf8').trimEnd().split('\n');
  fs.writeFileSync(stopsPath, `${stopLines[0]}\n`, 'utf8');
  const afterTailDrop = await verifySourcesIntegrity(manifest.id);
  assert.equal(afterTailDrop.allOk, false);
  assert.equal(afterTailDrop.ledgerIntegrity.find((l) => l.file === 'stops.jsonl')?.status, 'CHAIN_BROKEN');
});

test('QA-FIX02-02: ACA cannot downgrade/override approved gate, tampered source blocks G2, G3 tracks source digest (DEF-B1-004)', async () => {
  const manifest = await createProject({
    name: 'Fix02 Gate Hardening',
    description: 'Verifies DEF-B1-004 closure',
    targetClassification: 'local_standalone',
  });
  const dir = getProjectDir(manifest.id);
  createdProjectDirs.push(dir);
  const src = await ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'orig.png', 'full');
  await transitionPhase(manifest.id, 'P1');
  await transitionPhase(manifest.id, 'P2');
  await saveSpecDraftLocked(manifest.id, {
    title: 'Spec v1',
    summary: 'Spec for DEF-B1-004 verification.',
    targetClassification: 'local_standalone',
    evidenceLabel: 'MEASURED',
    openUnknowns: [],
  });
  await transitionPhase(manifest.id, 'P3');

  await assert.rejects(
    () =>
      recordGateDecision(manifest.id, {
        gateId: 'G2',
        actor: 'ACA',
        disposition: 'STALE',
        notes: 'Unauthorized STALE',
      }),
    /STALE overrides/i
  );

  await recordGateDecision(manifest.id, {
    gateId: 'G2',
    actor: 'OWNER',
    disposition: 'APPROVED',
    notes: 'Approved G2',
  });
  await recordGateDecision(manifest.id, {
    gateId: 'G3',
    actor: 'OWNER',
    disposition: 'APPROVED',
    notes: 'Approved G3',
  });

  await assert.rejects(
    () =>
      recordGateDecision(manifest.id, {
        gateId: 'G2',
        actor: 'ACA',
        disposition: 'REQUEST_MORE_ANALYSIS',
        notes: 'Attempted downgrade',
      }),
    /cannot overwrite or downgrade/i
  );
  assert.equal(getGateSummaries(manifest.id).find((g) => g.gateId === 'G2')?.effectiveStatus, 'APPROVED');

  await ingestSourceStream(manifest.id, makeFakeUploadReq(TINY_PNG), 'second.png', 'full');
  assert.equal(getGateSummaries(manifest.id).find((g) => g.gateId === 'G2')?.effectiveStatus, 'STALE');
  assert.equal(getGateSummaries(manifest.id).find((g) => g.gateId === 'G3')?.effectiveStatus, 'STALE');

  const origPath = path.join(dir, 'sources/originals', src.storedFilename);
  fs.chmodSync(origPath, 0o644);
  fs.appendFileSync(origPath, Buffer.from([0xaa]));
  await assert.rejects(
    () =>
      recordGateDecision(manifest.id, {
        gateId: 'G2',
        actor: 'OWNER',
        disposition: 'APPROVED',
        notes: 'Should fail integrity check',
      }),
    /integrity verification failed/i
  );
});

test('QA-FIX02-03: Malformed JSON returns 400, arbitrary Host/Origin blocked with 403, unknown /api returns JSON 404 (DEF-B1-010, 013, 014)', async () => {
  const prevCwd = process.cwd();
  const prevPass = process.env.OWNER_PASSWORD;
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-fix02-03-'));
  const testPass = 'test-owner-passphrase-456';
  process.env.OWNER_PASSWORD = testPass;
  process.chdir(tmpWs);
  clearAllAuthStateForTests();

  const app = createApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const token = await loginTestOwner(baseUrl, testPass);
    const authHeaders = {Authorization: `Bearer ${token}`};

    const badJson = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: {...authHeaders, 'Content-Type': 'application/json'},
      body: '{bad-json',
    });
    assert.equal(badJson.status, 400);
    const badJsonBody = (await badJson.json()) as {error: string};
    assert.equal(badJsonBody.error, 'INVALID_JSON');

    const badHostStatus = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: address.port,
          path: '/api/health',
          method: 'GET',
          headers: {Host: 'evil.attacker.test'},
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(badHostStatus, 403);

    const badOrigin = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: {
        ...authHeaders,
        'Content-Type': 'application/json',
        Origin: 'https://evil.attacker.test',
      },
      body: JSON.stringify({name: 'Blocked', description: '', targetClassification: 'local_standalone'}),
    });
    assert.equal(badOrigin.status, 403);
    const badOriginBody = (await badOrigin.json()) as {error: string};
    assert.equal(badOriginBody.error, 'INVALID_ORIGIN');

    const badPortOrigin = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: {
        ...authHeaders,
        'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:9999',
      },
      body: JSON.stringify({name: 'Blocked Port', description: '', targetClassification: 'local_standalone'}),
    });
    assert.equal(badPortOrigin.status, 403);

    const notFound = await fetch(`${baseUrl}/api/does-not-exist`, {headers: authHeaders});
    assert.equal(notFound.status, 404);
    assert.match(notFound.headers.get('content-type') ?? '', /application\/json/i);
    const nfBody = (await notFound.json()) as {error: string};
    assert.equal(nfBody.error, 'NOT_FOUND');

    const unauthNotFound = await fetch(`${baseUrl}/api/does-not-exist`);
    assert.equal(unauthNotFound.status, 401);
  } finally {
    clearAllAuthStateForTests();
    process.chdir(prevCwd);
    if (prevPass === undefined) delete process.env.OWNER_PASSWORD;
    else process.env.OWNER_PASSWORD = prevPass;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpWs, {recursive: true, force: true});
  }
});

test('QA-FIX02-04: Dangling symlink escaping root is blocked by assertWithin (DEF-B1-015)', () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-dangling-'));
  const rootDir = path.join(tmpBase, 'root');
  fs.mkdirSync(rootDir);
  fs.symlinkSync(path.join(tmpBase, 'nonexistent-outside'), path.join(rootDir, 'dangling-escape'));
  try {
    assert.throws(() => assertWithin(rootDir, 'dangling-escape'), SecurityPathError);
  } finally {
    fs.rmSync(tmpBase, {recursive: true, force: true});
  }
});

test('QA-AUTH-01: Strict loopback-only bind (OQ-01), one-time CSPRNG bootstrap token (OQ-04), spoofed OWNER 401, throttling, and logout', async () => {
  assert.equal(resolveNetworkMode(undefined), 'loopback');
  assert.equal(resolveNetworkMode('loopback'), 'loopback');
  assert.throws(() => resolveNetworkMode('platform_proxy'), /NETWORK_MODE_NOT_ALLOWED/);
  assert.throws(() => resolveNetworkMode('public_tls_required'), /NETWORK_MODE_NOT_ALLOWED/);

  assert.equal(resolveBindHost(undefined, undefined), '127.0.0.1');
  assert.equal(resolveBindHost('', ''), '127.0.0.1');
  assert.equal(resolveBindHost('localhost', undefined), '127.0.0.1');
  assert.throws(() => resolveBindHost('0.0.0.0', undefined), /NON_LOOPBACK_BIND_FORBIDDEN/);
  assert.throws(() => resolveBindHost('127.0.0.1', '0.0.0.0'), /NON_LOOPBACK_BIND_FORBIDDEN/);
  assert.throws(() => resolveBindHost('not-an-ip', undefined), /INVALID_BIND_HOST/);

  const prevCwd = process.cwd();
  const prevPass = process.env.OWNER_PASSWORD;
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-auth-'));
  delete process.env.OWNER_PASSWORD;
  process.chdir(tmpWs);
  clearAllAuthStateForTests();

  const app = createApp();
  const boot = initBootstrapTokenIfNeeded();
  assert.equal(boot.created, true);
  assert.ok(boot.tokenPath && fs.existsSync(boot.tokenPath));
  assert.equal(fs.statSync(boot.tokenPath).mode & 0o777, 0o600);
  const bootstrapToken = fs.readFileSync(boot.tokenPath, 'utf8').trim();
  assert.ok(bootstrapToken.length >= 32);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const noHostStatus = await new Promise<string>((resolve, reject) => {
      const sock = net.connect({host: '127.0.0.1', port: address.port});
      let data = '';
      sock.on('connect', () => sock.write('GET /api/health HTTP/1.0\r\n\r\n'));
      sock.on('data', (c) => (data += c.toString('utf8')));
      sock.on('end', () => resolve(data.split('\r\n')[0] ?? ''));
      sock.on('error', reject);
    });
    assert.match(noHostStatus, /403/);

    const initialStatus = (await (await fetch(`${baseUrl}/api/auth/status`)).json()) as {
      configured: boolean;
      source: string;
      authenticated: boolean;
      bootstrapRequired: boolean;
    };
    assert.equal(initialStatus.configured, false);
    assert.equal(initialStatus.source, 'none');
    assert.equal(initialStatus.authenticated, false);
    assert.equal(initialStatus.bootstrapRequired, true);

    const spoofGate = await fetch(`${baseUrl}/api/projects/demo-123/gates`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        gateId: 'G2',
        actor: 'OWNER',
        disposition: 'APPROVED',
        notes: 'Unauthorized spoof attempt',
      }),
    });
    assert.equal(spoofGate.status, 401);

    // Setup without token rejected -> 403
    const noTokenSetup = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: 'local-owner-strong-secret-99'}),
    });
    assert.equal(noTokenSetup.status, 403);

    // Short password rejected with valid token -> 400
    const shortSetup = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: 'short', bootstrapToken}),
    });
    assert.equal(shortSetup.status, 400);

    // Valid bootstrap token + strong password -> 201 and deletes token file
    const ownerPass = 'local-owner-strong-secret-99';
    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: ownerPass, bootstrapToken}),
    });
    assert.equal(setupRes.status, 201);
    const setupBody = (await setupRes.json()) as {token: string; actor: string; source: string};
    assert.equal(setupBody.actor, 'OWNER');
    assert.equal(setupBody.source, 'claimed');
    assert.equal(fs.existsSync(boot.tokenPath), false, 'Bootstrap token file must be deleted on claim');

    // Second claim -> 409
    const secondSetup = await fetch(`${baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password: 'another-valid-password-123', bootstrapToken}),
    });
    assert.equal(secondSetup.status, 409);

    const authFile = path.join(tmpWs, 'smp-workspace', '_auth', 'owner.json');
    assert.equal(fs.statSync(authFile).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.dirname(authFile)).mode & 0o777, 0o700);

    const authedHeaders = {Authorization: `Bearer ${setupBody.token}`};
    const listOk = await fetch(`${baseUrl}/api/projects`, {headers: authedHeaders});
    assert.equal(listOk.status, 200);

    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {method: 'POST', headers: authedHeaders});
    assert.equal(logoutRes.status, 200);
    const listAfterLogout = await fetch(`${baseUrl}/api/projects`, {headers: authedHeaders});
    assert.equal(listAfterLogout.status, 401);

    let saw429 = false;
    for (let i = 0; i < 10; i++) {
      const badLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password: 'wrong-password-123'}),
      });
      if (badLogin.status === 429) {
        saw429 = true;
        break;
      }
      assert.equal(badLogin.status, 401);
    }
    assert.equal(saw429, true, 'Expected rate limit 429 after repeated failed logins');
  } finally {
    clearAllAuthStateForTests();
    process.chdir(prevCwd);
    if (prevPass === undefined) delete process.env.OWNER_PASSWORD;
    else process.env.OWNER_PASSWORD = prevPass;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpWs, {recursive: true, force: true});
  }
});
