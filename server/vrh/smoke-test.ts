import http from 'node:http';
import path from 'node:path';
import {sha256Buffer} from '../lib/crypto.ts';
import {CAPABILITIES_DIR, ensureDir} from '../lib/paths.ts';
import {writeJsonAtomic} from '../store/jsonl.ts';
import {DEFAULT_CHROMIUM_PATH, RawCdpClient} from './cdp-client.ts';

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

export const CDP_REPORT_PATH = path.join(CAPABILITIES_DIR, 'cdp-report.json');

const FIXTURE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>ACA CDP Fixture</title>
<style>
  body { margin: 0; font-family: sans-serif; background: #f8f9fa; color: #0f172a; }
  #box { width: 180px; height: 64px; background: #0f172a; color: #fff; display: flex; align-items: center; justify-content: center; transition: opacity 120ms linear; }
  @media (prefers-reduced-motion: reduce) { #box { transition: none; } }
</style>
</head>
<body>
  <button id="btn" type="button">Trigger</button>
  <div id="box">Ready</div>
  <script>
    document.getElementById('btn').addEventListener('click', () => {
      document.getElementById('box').textContent = 'Clicked';
    });
    window.__triggerErr = () => { setTimeout(() => { throw new Error('ACA_SMOKE_INTENTIONAL_ERROR'); }, 10); };
  </script>
</body>
</html>`;

/**
 * Empirically verifies raw CDP domains against a strictly loopback-only HTML fixture.
 * Zero external network traffic. Persists results to smp-workspace/_capabilities/cdp-report.json.
 */
export async function runCdpSmokeTest(): Promise<CdpSmokeTestReport> {
  const checks: CdpDomainCheckResult[] = [];
  let client: RawCdpClient | null = null;
  let server: http.Server | null = null;
  let browserVersion: CdpSmokeTestReport['browserVersion'] = {};

  const record = async (
    domain: string,
    command: string,
    fn: () => Promise<string>
  ) => {
    const start = Date.now();
    try {
      const evidence = await fn();
      checks.push({
        domain,
        command,
        status: 'VERIFIED',
        durationMs: Date.now() - start,
        evidence,
      });
    } catch (err) {
      checks.push({
        domain,
        command,
        status: 'FAIL',
        durationMs: Date.now() - start,
        evidence: 'Failed during runtime execution',
        error: (err as Error).message,
      });
    }
  };

  try {
    server = http.createServer((req, res) => {
      if (req.url === '/missing-asset.png') {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'});
      res.end(FIXTURE_HTML);
    });

    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind local loopback fixture server.');
    }
    const fixtureUrl = `http://127.0.0.1:${addr.port}/`;

    client = await RawCdpClient.launch({executablePath: DEFAULT_CHROMIUM_PATH});

    await record('Browser', 'Browser.getVersion', async () => {
      const res = await client!.send<CdpSmokeTestReport['browserVersion']>('Browser.getVersion');
      browserVersion = {
        protocolVersion: res.protocolVersion,
        product: res.product,
        revision: res.revision,
        jsVersion: res.jsVersion,
      };
      return `${res.product ?? 'unknown'} (CDP ${res.protocolVersion ?? '?'})`;
    });

    let targetId = '';
    let sessionId = '';
    await record('Target', 'Target.createTarget + attachToTarget', async () => {
      const created = await client!.send<{targetId: string}>('Target.createTarget', {
        url: 'about:blank',
      });
      targetId = created.targetId;
      const attached = await client!.send<{sessionId: string}>('Target.attachToTarget', {
        targetId,
        flatten: true,
      });
      sessionId = attached.sessionId;
      return `targetId=${targetId.slice(0, 8)}... sessionId=${sessionId.slice(0, 8)}...`;
    });

    await record('Domains', 'Page/Runtime/DOM/CSS/Network/Log.enable', async () => {
      await client!.send('Page.enable', {}, sessionId);
      await client!.send('Runtime.enable', {}, sessionId);
      await client!.send('DOM.enable', {}, sessionId);
      await client!.send('CSS.enable', {}, sessionId);
      await client!.send('Network.enable', {}, sessionId);
      await client!.send('Log.enable', {}, sessionId);
      return 'All 6 CDP domains enabled';
    });

    const networkUrls: string[] = [];
    let failedAssetSeen = false;
    let runtimeExceptionSeen = false;
    let screencastFrames = 0;

    client.on('Network.requestWillBeSent', (params, sid) => {
      if (sid === sessionId) {
        const req = params.request as {url?: string} | undefined;
        if (req?.url) networkUrls.push(req.url);
      }
    });
    client.on('Network.responseReceived', (params, sid) => {
      if (sid === sessionId) {
        const resp = params.response as {status?: number; url?: string} | undefined;
        if (resp?.status === 404 && resp.url?.includes('missing-asset.png')) {
          failedAssetSeen = true;
        }
      }
    });
    client.on('Runtime.exceptionThrown', (_params, sid) => {
      if (sid === sessionId) {
        runtimeExceptionSeen = true;
      }
    });
    client.on('Page.screencastFrame', (params, sid) => {
      if (sid === sessionId && typeof params.sessionId === 'number') {
        screencastFrames++;
        void client?.send('Page.screencastFrameAck', {sessionId: params.sessionId}, sessionId).catch(() => {});
      }
    });

    await record('Page', 'Page.navigate', async () => {
      const loaded = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          off();
          reject(new Error('Page.loadEventFired timed out after 4000ms.'));
        }, 4000);
        const off = client!.on('Page.loadEventFired', (_p, sid) => {
          if (sid === sessionId) {
            clearTimeout(timer);
            off();
            resolve();
          }
        });
      });
      await client!.send('Page.navigate', {url: fixtureUrl}, sessionId);
      await loaded;
      return `Loaded loopback ${fixtureUrl}`;
    });

    await record('Emulation', 'setDeviceMetricsOverride + setEmulatedMedia', async () => {
      await client!.send(
        'Emulation.setDeviceMetricsOverride',
        {width: 1280, height: 720, deviceScaleFactor: 1, mobile: false},
        sessionId
      );
      await client!.send(
        'Emulation.setEmulatedMedia',
        {features: [{name: 'prefers-reduced-motion', value: 'reduce'}]},
        sessionId
      );
      const res = await client!.send<{result?: {value?: boolean}}>(
        'Runtime.evaluate',
        {expression: "window.matchMedia('(prefers-reduced-motion: reduce)').matches", returnByValue: true},
        sessionId
      );
      if (res.result?.value !== true) {
        throw new Error('prefers-reduced-motion media feature did not evaluate true.');
      }
      return '1280x720 DPR=1, prefers-reduced-motion=reduce confirmed';
    });

    await record('Page', 'Page.captureScreenshot', async () => {
      const shot = await client!.send<{data: string}>(
        'Page.captureScreenshot',
        {format: 'png'},
        sessionId
      );
      const buf = Buffer.from(shot.data, 'base64');
      if (buf.length < 100 || buf[0] !== 0x89 || buf[1] !== 0x50) {
        throw new Error('Returned screenshot is not a valid PNG buffer.');
      }
      return `PNG ${buf.length} bytes, sha256=${sha256Buffer(buf).slice(0, 16)}...`;
    });

    await record('DOM/CSS', 'DOM.querySelector + CSS.getComputedStyleForNode', async () => {
      const doc = await client!.send<{root: {nodeId: number}}>('DOM.getDocument', {}, sessionId);
      const q = await client!.send<{nodeId: number}>(
        'DOM.querySelector',
        {nodeId: doc.root.nodeId, selector: '#box'},
        sessionId
      );
      const style = await client!.send<{computedStyle: Array<{name: string; value: string}>}>(
        'CSS.getComputedStyleForNode',
        {nodeId: q.nodeId},
        sessionId
      );
      const width = style.computedStyle.find((p) => p.name === 'width')?.value;
      if (width !== '180px') {
        throw new Error(`Expected #box width=180px, got ${width}`);
      }
      return `#box computed width=${width}, props=${style.computedStyle.length}`;
    });

    await record('Input', 'Input.dispatchMouseEvent', async () => {
      const pt = await client!.send<{result?: {value?: {x: number; y: number}}}>(
        'Runtime.evaluate',
        {
          expression: `(() => { const r = document.getElementById('btn').getBoundingClientRect(); return {x: r.left + r.width/2, y: r.top + r.height/2}; })()`,
          returnByValue: true,
        },
        sessionId
      );
      const {x, y} = pt.result?.value ?? {x: 10, y: 10};
      await client!.send('Input.dispatchMouseEvent', {type: 'mousePressed', x, y, button: 'left', clickCount: 1}, sessionId);
      await client!.send('Input.dispatchMouseEvent', {type: 'mouseReleased', x, y, button: 'left', clickCount: 1}, sessionId);
      const txt = await client!.send<{result?: {value?: string}}>(
        'Runtime.evaluate',
        {expression: "document.getElementById('box').textContent", returnByValue: true},
        sessionId
      );
      if (txt.result?.value !== 'Clicked') {
        throw new Error(`Expected #box text='Clicked', got '${txt.result?.value}'`);
      }
      return `Click dispatched at (${Math.round(x)},${Math.round(y)}) -> state='Clicked'`;
    });

    await record('Runtime/Network', 'exceptionThrown + 404 observation', async () => {
      await client!.send(
        'Runtime.evaluate',
        {expression: "window.__triggerErr(); fetch('/missing-asset.png').catch(()=>{});"},
        sessionId
      );
      await new Promise((r) => setTimeout(r, 250));
      if (!runtimeExceptionSeen) {
        throw new Error('Intentional runtime exception was not observed.');
      }
      if (!failedAssetSeen) {
        throw new Error('Intentional 404 response was not observed.');
      }
      return `Exception=caught, 404=caught, requests=${networkUrls.length} (loopback only)`;
    });

    await record('Page', 'Page.startScreencast', async () => {
      await client!.send(
        'Page.startScreencast',
        {format: 'png', maxWidth: 640, maxHeight: 360, everyNthFrame: 1},
        sessionId
      );
      await client!.send(
        'Runtime.evaluate',
        {expression: "document.getElementById('box').style.opacity = '0.4';"},
        sessionId
      );
      await new Promise((r) => setTimeout(r, 350));
      await client!.send('Page.stopScreencast', {}, sessionId);
      if (screencastFrames < 1) {
        throw new Error('No screencast frames received within 350ms window.');
      }
      return `Received ${screencastFrames} screencast frame(s)`;
    });
  } finally {
    await client?.close();
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
  }

  const report: CdpSmokeTestReport = {
    executedAt: new Date().toISOString(),
    executablePath: DEFAULT_CHROMIUM_PATH,
    browserVersion,
    allPassed: checks.length > 0 && checks.every((c) => c.status === 'VERIFIED'),
    checks,
  };

  ensureDir(CAPABILITIES_DIR);
  writeJsonAtomic(CDP_REPORT_PATH, report);
  return report;
}
