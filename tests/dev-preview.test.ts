import assert from 'node:assert/strict';
import http from 'node:http';
import {test} from 'node:test';
import {
  createApp,
  parseVerifiedFrameAncestors,
  resolveBindHost,
  resolveDevPreviewPolicy,
  resolveNetworkMode,
  resolveServerBindHost,
} from '../server.ts';

process.env.NODE_ENV = 'test';

const VALID_DEV_PREVIEW_ENV: NodeJS.ProcessEnv = {
  NODE_ENV: 'development',
  NETWORK_MODE: 'development_preview',
  K_SERVICE: 'ais-dev-fat7d4setaosdurd2ev3ej',
  NG_ALLOWED_HOSTS: 'ais-dev-fat7d4setaosdurd2ev3ej-339378642161.europe-west3.run.app',
  APP_URL: 'https://ais-dev-fat7d4setaosdurd2ev3ej-339378642161.europe-west3.run.app',
  CSP_HEADER_VALUE:
    "frame-ancestors 'self' https://aistudio.google.com https://makersuite.google.com;",
};

function rawHttpRequest(
  port: number,
  options: {method: string; path: string; headers?: Record<string, string>; body?: string}
): Promise<{status: number; headers: http.IncomingHttpHeaders; body: string}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk.toString();
        });
        res.on('end', () => {
          resolve({status: res.statusCode ?? 0, headers: res.headers, body: data});
        });
      }
    );
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

test('Phase D Matrix: development_preview accepts verified Host/Origin/parent origins and rejects unknown/wildcard/malformed', async () => {
  const mode = resolveNetworkMode('development_preview', 'development');
  assert.equal(mode, 'development_preview');
  const bindHost = resolveServerBindHost('development_preview', VALID_DEV_PREVIEW_ENV, '0.0.0.0');
  assert.equal(bindHost, '0.0.0.0');

  // Wildcard / invalid Host / sibling ais-pre / wildcard parent origin MUST fail closed.
  assert.throws(
    () => resolveDevPreviewPolicy({...VALID_DEV_PREVIEW_ENV, NG_ALLOWED_HOSTS: '*.run.app'}),
    /DEV_PREVIEW_HOST_INVALID/
  );
  assert.throws(
    () =>
      resolveDevPreviewPolicy({
        ...VALID_DEV_PREVIEW_ENV,
        NG_ALLOWED_HOSTS: 'ais-pre-fat7d4setaosdurd2ev3ej-339378642161.europe-west3.run.app',
      }),
    /DEV_PREVIEW_HOST_INVALID/
  );
  assert.throws(
    () => resolveDevPreviewPolicy({...VALID_DEV_PREVIEW_ENV, K_SERVICE: 'ais-pre-something'}),
    /DEV_PREVIEW_ENV_NOT_VERIFIED/
  );
  assert.throws(
    () => parseVerifiedFrameAncestors("frame-ancestors 'self' https://*.google.com;"),
    /DEV_PREVIEW_CSP_INVALID/
  );
  assert.throws(
    () => parseVerifiedFrameAncestors('frame-ancestors *;'),
    /DEV_PREVIEW_CSP_INVALID/
  );
  assert.throws(
    () => parseVerifiedFrameAncestors('frame-ancestors http://aistudio.google.com;'),
    /DEV_PREVIEW_CSP_INVALID/
  );
  assert.throws(() => parseVerifiedFrameAncestors(undefined), /DEV_PREVIEW_CSP_INVALID/);

  const app = createApp({networkMode: 'development_preview', env: VALID_DEV_PREVIEW_ENV});
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as {port: number}).port;

  try {
    const devHost = VALID_DEV_PREVIEW_ENV.NG_ALLOWED_HOSTS!;
    const devOrigin = VALID_DEV_PREVIEW_ENV.APP_URL!;

    // 1. Development preview + valid Host -> PASS
    const okHost = await rawHttpRequest(port, {
      method: 'GET',
      path: '/api/health',
      headers: {Host: devHost},
    });
    assert.equal(okHost.status, 200);
    assert.equal(JSON.parse(okHost.body).networkMode, 'development_preview');
    const csp = String(okHost.headers['content-security-policy'] ?? '');
    assert.match(csp, /frame-ancestors 'self' https:\/\/aistudio\.google\.com https:\/\/makersuite\.google\.com/);
    assert.equal(csp.includes('*'), false);
    assert.equal(okHost.headers['x-frame-options'], undefined);

    // 2. Development preview + valid Origin -> PASS (passes origin guard; hits auth 403/401/409, NOT INVALID_ORIGIN)
    const okOrigin = await rawHttpRequest(port, {
      method: 'POST',
      path: '/api/auth/login',
      headers: {
        Host: devHost,
        Origin: devOrigin,
        'Content-Type': 'application/json',
        'Sec-Fetch-Site': 'same-origin',
      },
      body: JSON.stringify({password: 'wrong-pass-123'}),
    });
    assert.notEqual(okOrigin.body.includes('INVALID_ORIGIN'), true);
    assert.notEqual(okOrigin.body.includes('INVALID_HOST'), true);

    // 3. Development preview + unknown Host -> REJECT (403)
    const badHost = await rawHttpRequest(port, {
      method: 'GET',
      path: '/api/health',
      headers: {Host: 'evil.example.com'},
    });
    assert.equal(badHost.status, 403);

    // 4. Development preview + wildcard Host -> REJECT (403)
    const wildHost = await rawHttpRequest(port, {
      method: 'GET',
      path: '/api/health',
      headers: {Host: '*.europe-west3.run.app'},
    });
    assert.equal(wildHost.status, 403);

    // 5. Development preview + unknown Origin -> REJECT (403)
    const badOrigin = await rawHttpRequest(port, {
      method: 'POST',
      path: '/api/auth/login',
      headers: {
        Host: devHost,
        Origin: 'https://ais-pre-fat7d4setaosdurd2ev3ej-339378642161.europe-west3.run.app',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({password: 'wrong-pass-123'}),
    });
    assert.equal(badOrigin.status, 403);

    // 6. Non-HTTPS Origin for preview host -> REJECT (403)
    const httpOrigin = await rawHttpRequest(port, {
      method: 'POST',
      path: '/api/auth/login',
      headers: {
        Host: devHost,
        Origin: `http://${devHost}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({password: 'wrong-pass-123'}),
    });
    assert.equal(httpOrigin.status, 403);

    // 7. Private paths remain strictly 404 even in development_preview
    for (const blocked of ['/server.ts', '/smp-workspace/registry.json', '/.env', '/assets/aistudio/x']) {
      const r = await rawHttpRequest(port, {
        method: 'GET',
        path: blocked,
        headers: {Host: devHost},
      });
      assert.equal(r.status, 404, `Expected 404 for ${blocked} in development_preview`);
    }

    // 8. Owner bootstrap stays loopback-only (X-Forwarded-For does not grant remote access)
    const remoteSetup = await rawHttpRequest(port, {
      method: 'POST',
      path: '/api/auth/setup',
      headers: {
        Host: devHost,
        Origin: devOrigin,
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.99',
      },
      body: JSON.stringify({password: 'StrongPass!123', bootstrapToken: 'invalid-token-123456'}),
    });
    assert.equal([403, 409, 503].includes(remoteSetup.status), true);
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Phase E Isolation: production strictly forbids development_preview, 0.0.0.0, unknown Origin, and locks CSP frame-ancestors none', async () => {
  // Production + development_preview -> REJECT
  assert.throws(
    () => resolveNetworkMode('development_preview', 'production'),
    /NETWORK_MODE_NOT_ALLOWED/
  );
  // Production + 0.0.0.0 -> REJECT
  assert.throws(() => resolveBindHost('0.0.0.0', undefined), /NON_LOOPBACK_BIND_FORBIDDEN/);
  assert.throws(
    () => resolveServerBindHost('loopback', {NODE_ENV: 'production', BIND_HOST: '0.0.0.0'}, '0.0.0.0'),
    /NON_LOOPBACK_BIND_FORBIDDEN/
  );
  // Production + 127.0.0.1 -> PASS
  assert.equal(
    resolveServerBindHost('loopback', {NODE_ENV: 'production', BIND_HOST: '127.0.0.1'}, undefined),
    '127.0.0.1'
  );
  // Switching from dev preview env directly to production MUST throw if dev mode is requested.
  assert.throws(
    () =>
      createApp({
        networkMode: 'development_preview',
        env: {...VALID_DEV_PREVIEW_ENV, NODE_ENV: 'production'},
      }),
    /NETWORK_MODE_NOT_ALLOWED/
  );
  assert.throws(
    () =>
      resolveDevPreviewPolicy({
        ...VALID_DEV_PREVIEW_ENV,
        NODE_ENV: 'production',
      }),
    /NETWORK_MODE_NOT_ALLOWED/
  );

  // Even when dev preview env vars remain present, production loopback ignores them completely.
  const prodApp = createApp({
    networkMode: 'loopback',
    env: {...VALID_DEV_PREVIEW_ENV, NODE_ENV: 'production', NETWORK_MODE: 'loopback'},
  });
  const server = http.createServer(prodApp);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as {port: number}).port;

  try {
    const health = await rawHttpRequest(port, {
      method: 'GET',
      path: '/api/health',
      headers: {Host: `127.0.0.1:${port}`},
    });
    assert.equal(health.status, 200);
    assert.equal(JSON.parse(health.body).networkMode, 'loopback');
    assert.match(String(health.headers['content-security-policy'] ?? ''), /frame-ancestors 'none'/);
    assert.equal(health.headers['x-frame-options'], 'DENY');

    // Dev preview Host leaked into production -> REJECT (403)
    const leakHost = await rawHttpRequest(port, {
      method: 'GET',
      path: '/api/health',
      headers: {Host: VALID_DEV_PREVIEW_ENV.NG_ALLOWED_HOSTS!},
    });
    assert.equal(leakHost.status, 403);

    // Dev preview Origin leaked into production -> REJECT (403)
    const leakOrigin = await rawHttpRequest(port, {
      method: 'POST',
      path: '/api/auth/login',
      headers: {
        Host: `127.0.0.1:${port}`,
        Origin: VALID_DEV_PREVIEW_ENV.APP_URL!,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({password: 'wrong-pass-123'}),
    });
    assert.equal(leakOrigin.status, 403);
  } finally {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
