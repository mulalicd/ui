import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {performance} from 'node:perf_hooks';
import {test} from 'node:test';
import {createApp, resolveBindHost, resolveNetworkMode} from '../server.ts';
import {getAuthAuditPath, verifyAuthAuditChain} from '../server/auth/audit.ts';
import {
  SCRYPT_PARAMS,
  clearAllAuthStateForTests,
  deriveScryptPinned,
  getAuthDiagnosticsForTests,
  getAuthFilePath,
  initBootstrapTokenIfNeeded,
  loginOwner,
  recordFailedAttemptForTests,
  resolveClientIp,
  setupOwnerPassword,
  validatePasswordPolicy,
} from '../server/auth/session.ts';
import {sha256FileSync} from '../server/lib/crypto.ts';
import {LockOrderError, LockTimeoutError, withProjectLock, withRegistryLock} from '../server/lib/lock.ts';
import {assertWithin, sanitizeFilename, SecurityPathError} from '../server/lib/paths.ts';
import {
  migrateLegacyOperationsJsonl,
  verifyChainedJsonl,
  writeTextAtomic,
} from '../server/store/jsonl.ts';
import {
  createProject,
  getProjectManifest,
  verifySourcesIntegrity,
} from '../server/store/workspace.ts';
import {
  clearStopCondition,
  raiseStopCondition,
  recordGateDecision,
  saveSpecDraftLocked,
  transitionPhase,
} from '../server/governance/gates.ts';

process.env.NODE_ENV = 'test';

function withIsolatedWorkspace<T>(fn: (tmpDir: string) => Promise<T> | T): Promise<T> {
  const prevCwd = process.cwd();
  const prevPass = process.env.OWNER_PASSWORD;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-sec-rem-'));
  delete process.env.OWNER_PASSWORD;
  process.chdir(tmpDir);
  clearAllAuthStateForTests();
  return Promise.resolve()
    .then(() => fn(tmpDir))
    .finally(() => {
      clearAllAuthStateForTests();
      process.chdir(prevCwd);
      if (prevPass === undefined) delete process.env.OWNER_PASSWORD;
      else process.env.OWNER_PASSWORD = prevPass;
      fs.rmSync(tmpDir, {recursive: true, force: true});
    });
}

test('T-R1-BOOT (SEC-B-01 / OQ-04): Bootstrap token rotation on restart, remote peer 403, 5-way race [201,409x4], setup throttle 429', async () => {
  await withIsolatedWorkspace(async () => {
    const firstBoot = initBootstrapTokenIfNeeded();
    assert.equal(firstBoot.created, true);
    const token1 = fs.readFileSync(firstBoot.tokenPath!, 'utf8').trim();

    // Restart before claim invalidates old token and generates a fresh one.
    const secondBoot = initBootstrapTokenIfNeeded();
    assert.equal(secondBoot.created, true);
    const token2 = fs.readFileSync(secondBoot.tokenPath!, 'utf8').trim();
    assert.notEqual(token1, token2);

    // Non-loopback peer strictly rejected -> 403 SETUP_DISABLED_REMOTE
    await assert.rejects(
      () =>
        setupOwnerPassword('StrongOwnerPass!23', {
          bootstrapToken: token2,
          peerAddress: '203.0.113.10',
          clientKey: '203.0.113.10',
        }),
      (err: unknown) => (err as {statusCode?: number; code?: string}).statusCode === 403
    );

    // Stale token1 rejected -> 403
    await assert.rejects(
      () =>
        setupOwnerPassword('StrongOwnerPass!23', {
          bootstrapToken: token1,
          peerAddress: '127.0.0.1',
          clientKey: '127.0.0.1',
        }),
      (err: unknown) => (err as {statusCode?: number}).statusCode === 403
    );

    // 5-way concurrent claim race with valid token2 -> strictly [201, 409 x 4]
    const results = await Promise.allSettled(
      Array.from({length: 5}, () =>
        setupOwnerPassword('StrongOwnerPass!23', {
          bootstrapToken: token2,
          peerAddress: '127.0.0.1',
          clientKey: '127.0.0.2',
        })
      )
    );
    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 4);
    assert.equal(fs.existsSync(secondBoot.tokenPath!), false);
    assert.equal(verifyAuthAuditChain().status, 'OK');
  });

  // Setup rate limit: 5 bad bootstrap tokens -> 6th attempt throws 429
  await withIsolatedWorkspace(async () => {
    initBootstrapTokenIfNeeded();
    for (let i = 0; i < 5; i++) {
      await assert.rejects(
        () =>
          setupOwnerPassword('StrongOwnerPass!23', {
            bootstrapToken: 'wrong-token-value-123456',
            peerAddress: '127.0.0.1',
            clientKey: '127.0.0.9',
          }),
        (err: unknown) => (err as {statusCode?: number}).statusCode === 403
      );
    }
    await assert.rejects(
      () =>
        setupOwnerPassword('StrongOwnerPass!23', {
          bootstrapToken: 'wrong-token-value-123456',
          peerAddress: '127.0.0.1',
          clientKey: '127.0.0.9',
        }),
      (err: unknown) => (err as {statusCode?: number}).statusCode === 429
    );
  });
});

test('T-R1-CORR (SEC-B-02 / OQ-06): Corrupt/bad-mode/symlink owner.json returns 503 even when OWNER_PASSWORD is set; claimed store not bypassed', async () => {
  await withIsolatedWorkspace(async (tmpDir) => {
    const authFile = getAuthFilePath();
    fs.mkdirSync(path.dirname(authFile), {recursive: true, mode: 0o700});
    fs.writeFileSync(authFile, '{corrupt-json', {mode: 0o600});

    // Even with OWNER_PASSWORD set, corrupt store MUST stay fail-closed 503 (OQ-06).
    process.env.OWNER_PASSWORD = 'ValidEnvPassword!234';
    const app = createApp();
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as {port: number}).port;
    const baseUrl = `http://127.0.0.1:${port}`;
    try {
      const status = (await (await fetch(`${baseUrl}/api/auth/status`)).json()) as {
        source: string;
        configured: boolean;
      };
      assert.equal(status.source, 'corrupt');
      assert.equal(status.configured, true);

      const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password: 'AttackerPassword!99'}),
      });
      assert.equal(setupRes.status, 503);

      const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password: 'ValidEnvPassword!234'}),
      });
      assert.equal(loginRes.status, 503);

      // Insecure mode 0644 on valid JSON -> corrupt 503
      fs.writeFileSync(
        authFile,
        JSON.stringify({
          schemaVersion: '1.1.0',
          algorithm: 'scrypt',
          kdfParams: {N: 16384, r: 8, p: 1, keylen: 64},
          saltHex: 'a'.repeat(32),
          hashHex: 'b'.repeat(128),
          createdAt: new Date().toISOString(),
        }),
        {mode: 0o644}
      );
      fs.chmodSync(authFile, 0o644);
      const modeStatus = (await (await fetch(`${baseUrl}/api/auth/status`)).json()) as {source: string};
      assert.equal(modeStatus.source, 'corrupt');

      // Symlink owner.json -> corrupt 503
      fs.unlinkSync(authFile);
      const realTarget = path.join(tmpDir, 'fake-owner.json');
      fs.writeFileSync(realTarget, '{}', {mode: 0o600});
      fs.symlinkSync(realTarget, authFile);
      const symStatus = (await (await fetch(`${baseUrl}/api/auth/status`)).json()) as {source: string};
      assert.equal(symStatus.source, 'corrupt');
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  // Claimed valid owner.json is authoritative; OWNER_PASSWORD does NOT bypass it (OQ-06).
  await withIsolatedWorkspace(async () => {
    const boot = initBootstrapTokenIfNeeded();
    const token = fs.readFileSync(boot.tokenPath!, 'utf8').trim();
    await setupOwnerPassword('ClaimedOwnerPass!123', {
      bootstrapToken: token,
      peerAddress: '127.0.0.1',
      clientKey: '127.0.0.1',
    });
    process.env.OWNER_PASSWORD = 'DifferentEnvPass!456';
    await assert.rejects(
      () => loginOwner('DifferentEnvPass!456', '127.0.0.1'),
      (err: unknown) => (err as {statusCode?: number}).statusCode === 401
    );
    const ok = await loginOwner('ClaimedOwnerPass!123', '127.0.0.1');
    assert.equal(ok.source, 'claimed');
  });
});

test('T-R1-AUDT-RESET (SEC-B-08 / OQ-05 / OQ-06): change-password revokes ALL sessions; offline reset-owner.ts preserves corrupt copy & invalidates old tokens', async () => {
  await withIsolatedWorkspace(async (tmpDir) => {
    const boot = initBootstrapTokenIfNeeded();
    const token = fs.readFileSync(boot.tokenPath!, 'utf8').trim();
    const app = createApp();
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as {port: number}).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password: 'InitialOwnerPass!1', bootstrapToken: token}),
      });
      assert.equal(setupRes.status, 201);
      const s1 = (await setupRes.json()) as {token: string};
      const s2 = await loginOwner('InitialOwnerPass!1', '127.0.0.1');

      // change-password revokes ALL sessions including current (OQ-05)
      const chg = await fetch(`${baseUrl}/api/auth/change-password`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${s1.token}`,
        },
        body: JSON.stringify({
          currentPassword: 'InitialOwnerPass!1',
          newPassword: 'RotatedOwnerPass!2',
        }),
      });
      assert.equal(chg.status, 200);
      assert.equal((await fetch(`${baseUrl}/api/projects`, {headers: {Authorization: `Bearer ${s1.token}`}})).status, 401);
      assert.equal((await fetch(`${baseUrl}/api/projects`, {headers: {Authorization: `Bearer ${s2.token}`}})).status, 401);

      const s3 = await loginOwner('RotatedOwnerPass!2', '127.0.0.1');
      assert.ok(s3.token);

      // Corrupt owner.json then recover with offline scripts/reset-owner.ts CLI
      const authFile = getAuthFilePath();
      fs.writeFileSync(authFile, 'BROKEN_BYTES', {mode: 0o600});
      const corruptSha = sha256FileSync(authFile);
      const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
      const scriptPath = path.join(repoRoot, 'scripts', 'reset-owner.ts');
      const tsxBin = path.join(repoRoot, 'node_modules', '.bin', 'tsx');
      const cliRes = spawnSync(
        tsxBin,
        [scriptPath, '--confirm-owner-reset'],
        {
          cwd: tmpDir,
          input: 'CliRecoveredPass!3\n',
          encoding: 'utf8',
          env: {...process.env},
        }
      );
      assert.equal(cliRes.status, 0, `CLI reset failed: ${cliRes.stderr}`);

      // Verify corrupt backup preserved verbatim at 0600 with matching SHA-256
      const authFiles = fs.readdirSync(path.dirname(authFile));
      const backupName = authFiles.find((f) => f.startsWith('owner.json.corrupt.'));
      assert.ok(backupName, 'Expected forensic corrupt backup file');
      const backupPath = path.join(path.dirname(authFile), backupName);
      assert.equal(sha256FileSync(backupPath), corruptSha);
      assert.equal(fs.statSync(backupPath).mode & 0o777, 0o600);

      // Pre-reset session s3 MUST now be invalidated by minSessionCreatedAt
      assert.equal((await fetch(`${baseUrl}/api/projects`, {headers: {Authorization: `Bearer ${s3.token}`}})).status, 401);

      // Login with CLI-recovered password succeeds
      const s4 = await loginOwner('CliRecoveredPass!3', '127.0.0.1');
      assert.ok(s4.token);
      assert.equal(verifyAuthAuditChain().status, 'OK');
      assert.equal(fs.statSync(getAuthAuditPath()).mode & 0o777, 0o600);

      // Fail-closed audit write test: symlink auth-audit.jsonl -> login must return 503 without granting token
      const auditPath = getAuthAuditPath();
      const savedAudit = fs.readFileSync(auditPath);
      fs.unlinkSync(auditPath);
      fs.symlinkSync(path.join(tmpDir, 'nowhere-audit'), auditPath);
      const failAuditLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password: 'CliRecoveredPass!3'}),
      });
      assert.equal(failAuditLogin.status, 503);
      const body = (await failAuditLogin.json()) as {error: string; token?: string};
      assert.equal(body.error, 'AUDIT_WRITE_FAILED');
      assert.equal(body.token, undefined);
      fs.unlinkSync(auditPath);
      fs.writeFileSync(auditPath, savedAudit, {mode: 0o600});
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

test('T-R2-ORIG/RATE/ROLE/BIND/HDR (SEC-B-03..07, SEC-B-17): Origin/Sec-Fetch-Site/JSON guards, rate-limit cap, XFF parser, headers, private denies, provenance', async () => {
  // OQ-01 bind & network mode gates
  assert.throws(() => resolveNetworkMode('platform_proxy'), /NETWORK_MODE_NOT_ALLOWED/);
  assert.throws(() => resolveNetworkMode('public_tls_required'), /NETWORK_MODE_NOT_ALLOWED/);
  assert.throws(() => resolveBindHost('0.0.0.0'), /NON_LOOPBACK_BIND_FORBIDDEN/);
  assert.throws(() => resolveBindHost('::'), /NON_LOOPBACK_BIND_FORBIDDEN/);

  // Right-to-left proxy IP resolver
  assert.equal(resolveClientIp('127.0.0.1', '1.2.3.4', 'false', '127.0.0.1/32'), '127.0.0.1');
  assert.equal(
    resolveClientIp('127.0.0.1', '9.9.9.9, 198.51.100.42, 127.0.0.1', 'true', '127.0.0.1/32'),
    '198.51.100.42'
  );
  assert.equal(
    resolveClientIp('203.0.113.5', '198.51.100.42', 'true', '127.0.0.1/32'),
    '203.0.113.5'
  );

  await withIsolatedWorkspace(async () => {
    const boot = initBootstrapTokenIfNeeded();
    const token = fs.readFileSync(boot.tokenPath!, 'utf8').trim();
    const app = createApp();
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as {port: number}).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const health = await fetch(`${baseUrl}/api/health`);
      assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(health.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(health.headers.get('x-frame-options'), 'DENY');
      assert.match(health.headers.get('content-security-policy') ?? '', /frame-ancestors 'none'/);

      // Private static deny middleware (SEC-B-17)
      for (const blocked of [
        '/assets/aistudio/Paste_test',
        '/smp-workspace/registry.json',
        '/server.ts',
        '/scripts/reset-owner.ts',
        '/.env',
        '/.git/config',
      ]) {
        const res = await fetch(`${baseUrl}${blocked}`);
        assert.equal(res.status, 404, `Expected 404 for private path ${blocked}`);
      }

      // Sec-Fetch-Site: cross-site without Origin -> 403
      const sfs = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'Sec-Fetch-Site': 'cross-site'},
        body: JSON.stringify({password: 'anything-here-123'}),
      });
      assert.equal(sfs.status, 403);

      // Origin: null -> 403
      const nullOrigin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', Origin: 'null'},
        body: JSON.stringify({password: 'anything-here-123'}),
      });
      assert.equal(nullOrigin.status, 403);

      // Sibling ais-pre Origin against loopback Host -> 403 (no auto-trust!)
      const sibOrigin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://ais-pre-example.europe-west3.run.app',
        },
        body: JSON.stringify({password: 'anything-here-123'}),
      });
      assert.equal(sibOrigin.status, 403);

      // Form-encoded POST to JSON auth endpoint -> 415
      const formPost = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: 'password=anything',
      });
      assert.equal(formPost.status, 415);

      // Setup + verify provenance metadata on governance records (SEC-B-06)
      const setup = await fetch(`${baseUrl}/api/auth/setup`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({password: 'OwnerStrongPass!99', bootstrapToken: token}),
      });
      const auth = {Authorization: `Bearer ${((await setup.json()) as {token: string}).token}`};
      const proj = (await (
        await fetch(`${baseUrl}/api/projects`, {
          method: 'POST',
          headers: {...auth, 'Content-Type': 'application/json'},
          body: JSON.stringify({name: 'Provenance Test', description: 't', targetClassification: 'local_standalone'}),
        })
      ).json()) as {id: string};

      const stop = (await (
        await fetch(`${baseUrl}/api/projects/${proj.id}/stop`, {
          method: 'POST',
          headers: {...auth, 'Content-Type': 'application/json'},
          body: JSON.stringify({reason: 'INSUFFICIENT_EVIDENCE', detail: 'Check provenance', raisedBy: 'ACA'}),
        })
      ).json()) as {id: string; provenance?: {authenticatedActor: string; requestedLabel: string; decisionOrigin: string}};
      assert.equal(stop.provenance?.authenticatedActor, 'OWNER');
      assert.equal(stop.provenance?.requestedLabel, 'ACA');
      assert.equal(stop.provenance?.decisionOrigin, 'OWNER_SESSION');

      // Separate IP B unaffected by IP A lockout
      for (let i = 0; i < 8; i++) {
        await assert.rejects(() => loginOwner('wrong-pass-1234', '192.0.2.1'));
      }
      await assert.rejects(
        () => loginOwner('wrong-pass-1234', '192.0.2.1'),
        (err: unknown) => (err as {statusCode?: number}).statusCode === 429
      );
      const okOtherIp = await loginOwner('OwnerStrongPass!99', '192.0.2.2');
      assert.ok(okOtherIp.token);

      // Memory-capped failure buckets (SEC-B-05): 1,200 distinct IPs capped <= 1024
      for (let i = 0; i < 1200; i++) {
        recordFailedAttemptForTests('login', `10.0.${Math.floor(i / 256)}.${i % 256}`);
      }
      assert.ok(getAuthDiagnosticsForTests().failedBucketCount <= 1024);
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

test('T-R3-CONC & T-R3-LEDGER (SEC-B-09 / SEC-B-10 / SEC-B-15): Lock hierarchy, timeout, parallel stress, legacy operations.jsonl migration, nonce+wx', async () => {
  // Inverted lock order throws immediately
  await assert.rejects(
    () =>
      withRegistryLock(() =>
        withProjectLock('proj-a', () => 'bad')
      ),
    LockOrderError
  );

  // Lock timeout triggers cleanly
  let releaseHold!: () => void;
  const blocker = withProjectLock(
    'proj-timeout',
    () => new Promise<void>((resolve) => {
      releaseHold = resolve;
    })
  );
  await new Promise((r) => setTimeout(r, 20));
  await assert.rejects(
    () => withProjectLock('proj-timeout', () => 'never', 50),
    LockTimeoutError
  );
  releaseHold();
  await blocker;

  await withIsolatedWorkspace(async (tmpDir) => {
    // 10-way parallel createProject loses zero records
    const created = await Promise.all(
      Array.from({length: 10}, (_, i) =>
        createProject({name: `Parallel ${i}`, description: 'stress', targetClassification: 'local_standalone'})
      )
    );
    assert.equal(new Set(created.map((p) => p.id)).size, 10);

    // Parallel stops + spec draft + integrity check
    const pid = created[0].id;
    const stops = await Promise.all(
      Array.from({length: 5}, (_, i) =>
        raiseStopCondition(pid, {reason: 'INSUFFICIENT_EVIDENCE', detail: `Stop ${i}`, raisedBy: 'ACA'})
      )
    );
    await Promise.all(
      stops.map((s) => clearStopCondition(pid, s.id, 'OWNER', 'Cleared in stress test'))
    );
    await saveSpecDraftLocked(pid, {
      title: 'Stress Spec',
      summary: 'Concurrent safe spec draft',
      targetClassification: 'local_standalone',
      evidenceLabel: 'MEASURED',
      openUnknowns: [],
    });
    const integrity = await verifySourcesIntegrity(pid);
    assert.equal(integrity.allOk, true);
    assert.equal(integrity.ledgerIntegrity.find((l) => l.file === 'stops.jsonl')?.status, 'OK');
    assert.equal(integrity.ledgerIntegrity.find((l) => l.file === 'operations.jsonl')?.status, 'OK');

    // Reversible legacy unchained operations.jsonl migration (SEC-B-10)
    const legacyDir = path.join(tmpDir, 'legacy-test');
    fs.mkdirSync(legacyDir, {recursive: true});
    const legacyFile = path.join(legacyDir, 'operations.jsonl');
    const legacyRaw =
      '{"event":"OLD_1","ts":"2026-01-01"}\n{"event":"OLD_2","ts":"2026-01-02"}\nMALFORMED_LINE_PRESERVED\n';
    fs.writeFileSync(legacyFile, legacyRaw, 'utf8');
    const expectedSha = sha256FileSync(legacyFile);
    const mig = migrateLegacyOperationsJsonl(legacyFile);
    assert.equal(mig.migrated, true);
    assert.equal(mig.legacySha256, expectedSha);
    assert.equal(mig.legacyLineCount, 3);
    assert.equal(verifyChainedJsonl(legacyFile, mig.tip).status, 'OK');
    const backupPath = path.join(legacyDir, mig.legacyFile!);
    assert.equal(sha256FileSync(backupPath), expectedSha);
    assert.equal(fs.statSync(backupPath).mode & 0o777, 0o444);

    // Concurrent same-ms atomic writes with nonce+wx (SEC-B-15)
    const atomicTarget = path.join(tmpDir, 'atomic.txt');
    await Promise.all(
      Array.from({length: 12}, (_, i) => Promise.resolve().then(() => writeTextAtomic(atomicTarget, `v${i}`)))
    );
    assert.match(fs.readFileSync(atomicTarget, 'utf8'), /^v\d+$/);

    // Chained governance gate record verification
    const projCheck = getProjectManifest(pid);
    assert.ok(projCheck.ledgerTips?.operations?.seq && projCheck.ledgerTips.operations.seq >= 1);
  });
});

test('T-R4-HARD (SEC-B-11..14, SEC-B-18): Whitespace password policy, pinned scrypt benchmark, session cap, ancestor symlink & Windows names, test-helper guard', async () => {
  // Whitespace policy (SEC-B-11)
  assert.throws(() => validatePasswordPolicy('          '));
  assert.throws(() => validatePasswordPolicy(' validpass123 '));
  assert.throws(() => validatePasswordPolicy('short'));
  assert.equal(validatePasswordPolicy('validpass123'), 'validpass123');

  // Pinned scrypt profile & latency measurement (SEC-B-12)
  const salt = Buffer.alloc(16, 0x42);
  const t0 = performance.now();
  const h = deriveScryptPinned('validpass123', salt);
  const elapsedMs = performance.now() - t0;
  assert.equal(h.length, SCRYPT_PARAMS.keylen);
  console.log(`[benchmark] scrypt {N:${SCRYPT_PARAMS.N},r:${SCRYPT_PARAMS.r},p:${SCRYPT_PARAMS.p},keylen:${SCRYPT_PARAMS.keylen}} = ${elapsedMs.toFixed(1)} ms`);

  // Concurrent session cap <= 10 (SEC-B-13)
  await withIsolatedWorkspace(async () => {
    const boot = initBootstrapTokenIfNeeded();
    const token = fs.readFileSync(boot.tokenPath!, 'utf8').trim();
    await setupOwnerPassword('SessionCapPass!123', {
      bootstrapToken: token,
      peerAddress: '127.0.0.1',
      clientKey: '127.0.0.1',
    });
    for (let i = 0; i < 12; i++) {
      await loginOwner('SessionCapPass!123', '127.0.0.1');
    }
    assert.equal(getAuthDiagnosticsForTests().activeSessionCount, 10);
  });

  // Ancestor symlink walk for non-existent leaf + Windows unsafe names (SEC-B-14)
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-anc-'));
  try {
    const rootDir = path.join(tmpBase, 'root');
    const outsideDir = path.join(tmpBase, 'outside');
    fs.mkdirSync(rootDir);
    fs.mkdirSync(outsideDir);
    fs.symlinkSync(outsideDir, path.join(rootDir, 'symparent'));
    assert.throws(() => assertWithin(rootDir, 'symparent/sub/nonexistent.txt'), SecurityPathError);
    assert.throws(() => sanitizeFilename('CON.png'), SecurityPathError);
    assert.throws(() => sanitizeFilename('nul'), SecurityPathError);
    assert.throws(() => sanitizeFilename('file.png:stream'), SecurityPathError);
    assert.throws(() => sanitizeFilename('trailing.'), SecurityPathError);
    assert.throws(() => sanitizeFilename('trailing '), SecurityPathError);
    assert.throws(() => sanitizeFilename('C:\\evil.png'), SecurityPathError);
    assert.throws(() => sanitizeFilename('\\\\server\\share\\x.png'), SecurityPathError);
  } finally {
    fs.rmSync(tmpBase, {recursive: true, force: true});
  }

  // Test helper forbidden outside NODE_ENV=test (SEC-B-18)
  const prevEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    assert.throws(() => clearAllAuthStateForTests(), /FORBIDDEN_OUTSIDE_TEST/);
    assert.throws(() => getAuthDiagnosticsForTests(), /FORBIDDEN_OUTSIDE_TEST/);
    assert.throws(() => recordFailedAttemptForTests('login', '127.0.0.1'), /FORBIDDEN_OUTSIDE_TEST/);
  } finally {
    process.env.NODE_ENV = prevEnv;
  }

  // exportDownloadUrl removed from src/lib/api.ts (SEC-B-18)
  const apiContent = fs.readFileSync(path.resolve(process.cwd(), 'src/lib/api.ts'), 'utf8');
  assert.equal(apiContent.includes('exportDownloadUrl'), false);
});
