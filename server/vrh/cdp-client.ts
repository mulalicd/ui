import {spawn, type ChildProcess} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_CHROMIUM_PATH =
  '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';

interface PendingCommand {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

type EventHandler = (params: Record<string, unknown>, sessionId?: string) => void;

export interface CdpLaunchOptions {
  executablePath?: string;
  startupTimeoutMs?: number;
  commandTimeoutMs?: number;
}

/**
 * Zero-dependency raw Chrome DevTools Protocol client over Node 22 built-in WebSocket.
 * Verified against HeadlessChrome/155.0.8059.12 inside gVisor with single-shot stderr guard.
 */
export class RawCdpClient {
  private readonly proc: ChildProcess;
  private readonly ws: WebSocket;
  private readonly userDataDir: string;
  private readonly commandTimeoutMs: number;
  private nextId = 1;
  private pending = new Map<number, PendingCommand>();
  private listeners = new Map<string, Set<EventHandler>>();
  private closed = false;

  private constructor(
    proc: ChildProcess,
    ws: WebSocket,
    userDataDir: string,
    commandTimeoutMs: number
  ) {
    this.proc = proc;
    this.ws = ws;
    this.userDataDir = userDataDir;
    this.commandTimeoutMs = commandTimeoutMs;

    this.ws.addEventListener('message', (event) => {
      try {
        const raw = typeof event.data === 'string' ? event.data : String(event.data);
        const msg = JSON.parse(raw) as {
          id?: number;
          method?: string;
          params?: Record<string, unknown>;
          sessionId?: string;
          result?: unknown;
          error?: {code?: number; message?: string};
        };

        if (typeof msg.id === 'number') {
          const entry = this.pending.get(msg.id);
          if (entry) {
            clearTimeout(entry.timer);
            this.pending.delete(msg.id);
            if (msg.error) {
              entry.reject(new Error(`CDP error (${msg.error.code ?? 'unknown'}): ${msg.error.message ?? 'unknown'}`));
            } else {
              entry.resolve(msg.result);
            }
          }
          return;
        }

        if (msg.method) {
          const set = this.listeners.get(msg.method);
          if (set) {
            for (const handler of set) {
              handler(msg.params ?? {}, msg.sessionId);
            }
          }
        }
      } catch (err) {
        console.error('[aca-cdp] Malformed WebSocket frame:', err instanceof Error ? err.message : String(err));
      }
    });
  }

  public static async launch(options: CdpLaunchOptions = {}): Promise<RawCdpClient> {
    const executablePath = options.executablePath ?? DEFAULT_CHROMIUM_PATH;
    if (!fs.existsSync(executablePath)) {
      throw new Error(`Chromium binary not found at ${executablePath}`);
    }

    const startupTimeoutMs = options.startupTimeoutMs ?? 12000;
    const commandTimeoutMs = options.commandTimeoutMs ?? 10000;
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aca-cdp-'));

    const proc = spawn(
      executablePath,
      [
        '--headless',
        '--no-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--disable-background-networking',
        '--no-first-run',
        '--remote-debugging-address=127.0.0.1',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        'about:blank',
      ],
      {stdio: ['ignore', 'ignore', 'pipe']}
    );

    const wsUrl = await new Promise<string>((resolve, reject) => {
      let settled = false;
      let stderrBuf = '';

      const finish = (err?: Error, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) {
          try {
            proc.kill('SIGKILL');
          } catch {
            // ignore
          }
          try {
            fs.rmSync(userDataDir, {recursive: true, force: true});
          } catch {
            // ignore
          }
          reject(err);
        } else if (url) {
          resolve(url);
        }
      };

      const timer = setTimeout(() => {
        finish(new Error(`Timed out waiting for Chromium DevTools endpoint. stderr=${stderrBuf.slice(0, 400)}`));
      }, startupTimeoutMs);

      proc.stderr?.on('data', (chunk: Buffer) => {
        if (settled) return; // Single-shot guard prevents duplicate connects on repeated stderr chunks.
        stderrBuf += chunk.toString('utf8');
        const match = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (match?.[1]) {
          finish(undefined, match[1]);
        }
      });

      proc.once('exit', (code) => {
        finish(new Error(`Chromium exited prematurely (code=${code}). stderr=${stderrBuf.slice(0, 400)}`));
      });
      proc.once('error', (err) => {
        finish(err);
      });
    });

    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('WebSocket open timed out.')), startupTimeoutMs);
      ws.addEventListener(
        'open',
        () => {
          clearTimeout(timer);
          resolve();
        },
        {once: true}
      );
      ws.addEventListener(
        'error',
        () => {
          clearTimeout(timer);
          reject(new Error('Failed to open WebSocket to Chromium DevTools endpoint.'));
        },
        {once: true}
      );
    });

    return new RawCdpClient(proc, ws, userDataDir, commandTimeoutMs);
  }

  public on(method: string, handler: EventHandler): () => void {
    let set = this.listeners.get(method);
    if (!set) {
      set = new Set();
      this.listeners.set(method, set);
    }
    set.add(handler);
    return () => {
      set?.delete(handler);
    };
  }

  public send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string
  ): Promise<T> {
    if (this.closed) {
      return Promise.reject(new Error(`CDP client is closed; cannot send ${method}.`));
    }
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP command '${method}' timed out after ${this.commandTimeoutMs}ms.`));
      }, this.commandTimeoutMs);

      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });

      const payload: Record<string, unknown> = {id, method, params};
      if (sessionId) {
        payload.sessionId = sessionId;
      }
      this.ws.send(JSON.stringify(payload));
    });
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(`CDP client closed before command ${id} resolved.`));
    }
    this.pending.clear();
    this.listeners.clear();

    try {
      this.ws.close();
    } catch {
      // ignore
    }
    await new Promise<void>((resolve) => {
      if (this.proc.exitCode !== null) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        try {
          this.proc.kill('SIGKILL');
        } catch {
          // ignore
        }
        resolve();
      }, 1500);
      this.proc.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
      try {
        this.proc.kill('SIGTERM');
      } catch {
        clearTimeout(timer);
        resolve();
      }
    });

    try {
      fs.rmSync(this.userDataDir, {recursive: true, force: true});
    } catch {
      // ignore
    }
  }
}
