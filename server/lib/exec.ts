import {execFile} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {ensureDir} from './paths.ts';

export interface ExecResult {
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  error?: string;
}

export interface ExecOptions {
  timeoutMs?: number;
  maxBuffer?: number;
  cwd?: string;
  logFile?: string;
  logEntry?: (entry: Record<string, unknown>) => void;
}

/**
 * Executes an external binary strictly via execFile (never a shell string)
 * to eliminate command injection and satisfy SMP-009.9 & SMP-016.8.
 * Supports injected chained logger callback (SEC-B-10 / CHG-009).
 */
export function runExecFile(
  command: string,
  args: string[],
  options: ExecOptions = {}
): Promise<ExecResult> {
  const started = Date.now();
  const timeoutMs = options.timeoutMs ?? 15000;
  const maxBuffer = options.maxBuffer ?? 8 * 1024 * 1024;

  return new Promise((resolve) => {
    execFile(
      command,
      args,
      {
        cwd: options.cwd,
        timeout: timeoutMs,
        maxBuffer,
        shell: false,
      },
      (error, stdout, stderr) => {
        const durationMs = Date.now() - started;
        const result: ExecResult = {
          ok: !error,
          exitCode: error
            ? typeof (error as {code?: unknown}).code === 'number'
              ? (error as {code: number}).code
              : 1
            : 0,
          stdout: stdout?.toString() ?? '',
          stderr: stderr?.toString() ?? '',
          durationMs,
          ...(error ? {error: error.message} : {}),
        };

        const entry: Record<string, unknown> = {
          timestamp: new Date().toISOString(),
          event: 'EXEC_FILE',
          command,
          args,
          ok: result.ok,
          exitCode: result.exitCode,
          durationMs,
          ...(result.ok ? {} : {stderr: result.stderr.slice(0, 1000), error: result.error}),
        };

        if (options.logEntry) {
          try {
            options.logEntry(entry);
          } catch (logErr) {
            console.error(
              '[aca-exec] Failed to append chained operation log:',
              logErr instanceof Error ? logErr.message : String(logErr)
            );
          }
        } else if (options.logFile) {
          try {
            ensureDir(path.dirname(options.logFile));
            fs.appendFileSync(options.logFile, `${JSON.stringify(entry)}\n`, 'utf8');
          } catch (logErr) {
            console.error(
              '[aca-exec] Failed to append operation log:',
              logErr instanceof Error ? logErr.message : String(logErr)
            );
          }
        }

        resolve(result);
      }
    );
  });
}

export async function findBinary(name: string): Promise<string | null> {
  const res = await runExecFile('which', [name], {timeoutMs: 3000});
  const found = res.stdout.trim();
  return res.ok && found ? found : null;
}
