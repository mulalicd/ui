import {AsyncLocalStorage} from 'node:async_hooks';

export const REGISTRY_LOCK_KEY = '__global_registry__';
export const DEFAULT_LOCK_TIMEOUT_MS = 10_000;

export class LockTimeoutError extends Error {
  public readonly statusCode = 503;
  public readonly code = 'LOCK_TIMEOUT';

  constructor(key: string, timeoutMs: number) {
    super(`Timed out waiting for lock '${key}' after ${timeoutMs}ms.`);
    this.name = 'LockTimeoutError';
  }
}

export class LockOrderError extends Error {
  public readonly statusCode = 500;
  public readonly code = 'LOCK_ORDER_VIOLATION';

  constructor(message: string) {
    super(message);
    this.name = 'LockOrderError';
  }
}

/**
 * Centralized single-process async mutex contract (SEC-B-09).
 *
 * Scope note: queues live strictly in-memory for a single Node.js process.
 * Multi-worker clustering or multiple processes require OS advisory file locks (flock).
 *
 * Strict lock hierarchy to prevent deadlocks:
 *   Level 1: projectLock(projectId)
 *   Level 2: registryLock('__global_registry__')
 * Acquiring any Level 1 projectLock while holding Level 2 registryLock throws LockOrderError.
 */
const queues = new Map<string, Promise<unknown>>();
const heldLocksContext = new AsyncLocalStorage<Set<string>>();

function getHeldLocks(): Set<string> {
  return heldLocksContext.getStore() ?? new Set<string>();
}

function acquireKey<T>(
  key: string,
  fn: () => Promise<T> | T,
  timeoutMs = DEFAULT_LOCK_TIMEOUT_MS
): Promise<T> {
  const held = getHeldLocks();

  // Re-entrancy on the exact same key within the same async execution chain is safe
  // (e.g. locked mutator calling internal helper that also requests the same lock).
  if (held.has(key)) {
    return Promise.resolve().then(() => fn());
  }

  // Enforce strict global lock hierarchy: Level 1 (project) -> Level 2 (registry).
  if (key !== REGISTRY_LOCK_KEY && held.has(REGISTRY_LOCK_KEY)) {
    throw new LockOrderError(
      `Cannot acquire project lock '${key}' while holding '${REGISTRY_LOCK_KEY}' (must acquire projectLock -> registryLock).`
    );
  }
  if (key !== REGISTRY_LOCK_KEY) {
    for (const activeKey of held) {
      if (activeKey !== REGISTRY_LOCK_KEY && activeKey !== key) {
        throw new LockOrderError(
          `Cannot acquire project lock '${key}' while holding another project lock '${activeKey}'.`
        );
      }
    }
  }

  const prev = queues.get(key) ?? Promise.resolve();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  let releaseWait: (() => void) | null = null;
  const waited = new Promise<T>((resolve, reject) => {
    releaseWait = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      reject(new LockTimeoutError(key, timeoutMs));
    };

    timer = setTimeout(() => {
      timedOut = true;
      releaseWait?.();
    }, timeoutMs);

    const run = async () => {
      if (timedOut) {
        return;
      }
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      const nextHeld = new Set(held);
      nextHeld.add(key);
      try {
        const result = await heldLocksContext.run(nextHeld, () => fn());
        resolve(result);
      } catch (err) {
        reject(err);
      }
    };

    const next = prev.then(run, run);
    const tail = next.then(
      () => undefined,
      () => undefined
    );
    queues.set(key, tail);
    void tail.finally(() => {
      if (queues.get(key) === tail) {
        queues.delete(key);
      }
    });
  });

  return waited;
}

export function withProjectLock<T>(
  projectId: string,
  fn: () => Promise<T> | T,
  timeoutMs = DEFAULT_LOCK_TIMEOUT_MS
): Promise<T> {
  if (!projectId || projectId === REGISTRY_LOCK_KEY) {
    throw new LockOrderError(`Invalid project lock key: '${projectId}'.`);
  }
  return acquireKey(projectId, fn, timeoutMs);
}

export function withRegistryLock<T>(
  fn: () => Promise<T> | T,
  timeoutMs = DEFAULT_LOCK_TIMEOUT_MS
): Promise<T> {
  return acquireKey(REGISTRY_LOCK_KEY, fn, timeoutMs);
}
