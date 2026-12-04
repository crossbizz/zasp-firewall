import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { type AgentConfig, logSafe } from "./config.js";
import { runBypassingHooks } from "./context.js";
import type { FirewallRuntime } from "./runtime.js";

export const DEFAULT_POLICY_FILENAME = "zasp-firewall.toml";
const DEFAULT_POLL_INTERVAL_MS = 250;

export function resolvePolicyFilePath(cfg: AgentConfig): string | undefined {
  if (cfg.policyFile) {
    return path.resolve(cfg.policyFile);
  }
  return runBypassingHooks(() => {
    const candidate = path.resolve(process.cwd(), DEFAULT_POLICY_FILENAME);
    try {
      if (fs.statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {
      // No default policy file present.
    }
    return undefined;
  });
}

function envPollIntervalMs(fallbackMs = DEFAULT_POLL_INTERVAL_MS): number {
  const raw = process.env.ZASP_POLICY_POLL_INTERVAL_MS?.trim();
  if (!raw) {
    return fallbackMs;
  }
  const parsed = Number.parseFloat(raw);
  if (Number.isFinite(parsed) && parsed > 0) {
    return Math.max(20, Math.min(parsed, 60_000));
  }
  return fallbackMs;
}

export function sha256Text(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

export class PolicyWatcher {
  private readonly runtime: FirewallRuntime;
  public readonly filePath: string;
  private readonly pollIntervalMs: number;
  private timer: ReturnType<typeof setInterval> | undefined;
  private fsWatcher: fs.FSWatcher | undefined;
  private lastSeenHash: string | undefined;
  private lastStatSig: string | undefined;
  private running = false;

  constructor(
    runtime: FirewallRuntime,
    filePath: string,
    pollIntervalMs?: number,
  ) {
    this.runtime = runtime;
    this.filePath = path.resolve(filePath);
    this.pollIntervalMs = pollIntervalMs ?? envPollIntervalMs();
  }

  public seedHash(contentHash: string | undefined): void {
    this.lastSeenHash = contentHash;
  }

  public start(): void {
    if (this.running) {
      return;
    }
    this.running = true;

    this.timer = setInterval(() => {
      this.checkOnce();
    }, this.pollIntervalMs);
    this.timer.unref?.();

    runBypassingHooks(() => {
      try {
        if (fs.existsSync(this.filePath)) {
          this.fsWatcher = fs.watch(
            this.filePath,
            { persistent: false },
            () => {
              this.checkOnce();
            },
          );
          this.fsWatcher.on("error", () => {
            // Fall back silently to stat polling.
          });
        }
      } catch {
        // Polling timer handles all platforms reliably.
      }
    });
  }

  public stop(): void {
    this.running = false;
    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    if (this.fsWatcher !== undefined) {
      try {
        this.fsWatcher.close();
      } catch {
        // Ignore close errors.
      }
      this.fsWatcher = undefined;
    }
  }

  public checkOnce(): boolean {
    return runBypassingHooks(() => {
      let stat: fs.Stats;
      try {
        stat = fs.statSync(this.filePath);
      } catch {
        return false;
      }

      const statSig = `${stat.mtimeMs}:${stat.size}`;
      let raw: string;
      try {
        raw = fs.readFileSync(this.filePath, "utf8");
      } catch (err) {
        if (this.lastStatSig === statSig) {
          return false;
        }
        this.lastStatSig = statSig;
        const msg = err instanceof Error ? err.message : String(err);
        this.runtime.recordPolicyError(
          `unable to read policy file '${this.filePath}': ${msg}`,
          `file:${this.filePath}`,
        );
        return false;
      }

      const hash = sha256Text(raw);
      if (hash === this.lastSeenHash) {
        this.lastStatSig = statSig;
        return false;
      }
      this.lastSeenHash = hash;
      this.lastStatSig = statSig;

      try {
        return this.runtime.tryApplyPolicyToml(raw, `file:${this.filePath}`);
      } catch (err) {
        this.runtime.internalErrors += 1;
        logSafe(
          "warn",
          `zasp-firewall policy watcher error: ${err instanceof Error ? err.name : typeof err}`,
          this.runtime.config.zaspToken,
        );
        return false;
      }
    });
  }
}
