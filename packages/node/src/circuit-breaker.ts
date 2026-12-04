export const DEFAULT_FAILURE_THRESHOLD = 5;
export const DEFAULT_WINDOW_MS = 60_000;

export interface CircuitBreakerOptions {
  failureThreshold?: number;
  windowMs?: number;
  cooldownMs?: number;
}

export class HookCircuitBreaker {
  public readonly failureThreshold: number;
  public readonly windowMs: number;
  public readonly cooldownMs: number | undefined;
  private readonly failures = new Map<string, number[]>();
  private readonly openedAt = new Map<string, number>();

  constructor(options: CircuitBreakerOptions = {}) {
    this.failureThreshold = Math.max(
      1,
      Math.floor(options.failureThreshold ?? DEFAULT_FAILURE_THRESHOLD),
    );
    this.windowMs = Math.max(1_000, options.windowMs ?? DEFAULT_WINDOW_MS);
    this.cooldownMs = options.cooldownMs;
  }

  public isOpen(hookName: string, now: number = Date.now()): boolean {
    const opened = this.openedAt.get(hookName);
    if (opened === undefined) {
      return false;
    }
    if (this.cooldownMs === undefined) {
      return true;
    }
    if (now - opened >= this.cooldownMs) {
      this.openedAt.delete(hookName);
      this.failures.delete(hookName);
      return false;
    }
    return true;
  }

  public recordFailure(hookName: string, now: number = Date.now()): boolean {
    const opened = this.openedAt.get(hookName);
    if (opened !== undefined) {
      if (this.cooldownMs !== undefined && now - opened >= this.cooldownMs) {
        this.openedAt.delete(hookName);
        this.failures.delete(hookName);
      } else {
        return false;
      }
    }

    const cutoff = now - this.windowMs;
    const list = this.failures.get(hookName) ?? [];
    while (list.length > 0 && (list[0] ?? 0) < cutoff) {
      list.shift();
    }
    list.push(now);
    this.failures.set(hookName, list);

    if (list.length >= this.failureThreshold) {
      this.openedAt.set(hookName, now);
      return true;
    }
    return false;
  }

  public recordSuccess(hookName: string): void {
    if (this.failures.size > 0) {
      this.failures.delete(hookName);
    }
  }

  public failureCount(hookName: string): number {
    return this.failures.get(hookName)?.length ?? 0;
  }

  public disabledHooks(now: number = Date.now()): string[] {
    const out: string[] = [];
    for (const name of Array.from(this.openedAt.keys())) {
      if (this.isOpen(name, now)) {
        out.push(name);
      }
    }
    return out.sort();
  }

  public reset(hookName?: string): void {
    if (hookName === undefined) {
      this.failures.clear();
      this.openedAt.clear();
      return;
    }
    this.failures.delete(hookName);
    this.openedAt.delete(hookName);
  }
}
