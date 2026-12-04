import crypto from "node:crypto";
import {
  type AgentConfig,
  buildCoreConfigJson,
  loadAgentConfigFromEnv,
  logSafe,
} from "./config.js";
import { EventReporter } from "./reporter.js";
import { type CoreEventBatch, WasmCoreEngine } from "./wasm.js";

export type BlockHandler = (context: {
  requestId: string;
  route: string;
  method: string;
}) => unknown;

export class FirewallRuntime {
  public readonly instanceId: string = crypto.randomUUID();
  public config: AgentConfig = loadAgentConfigFromEnv();
  public protected = false;
  public readonly activeHooks: string[] = [];
  public blockHandler: BlockHandler | undefined;
  public internalErrors = 0;
  private engineInstance: WasmCoreEngine | undefined;
  private reporterInstance: EventReporter | undefined;

  public get engine(): WasmCoreEngine | undefined {
    if (!this.engineInstance) {
      try {
        this.engineInstance = new WasmCoreEngine(buildCoreConfigJson(this.config));
      } catch (err) {
        this.internalErrors += 1;
        logSafe(
          "warn",
          `zasp-firewall wasm core unavailable; running inert (${err instanceof Error ? err.message : String(err)})`,
          this.config.zaspToken,
        );
        return undefined;
      }
    }
    return this.engineInstance;
  }

  public reloadEnvConfig(): void {
    this.config = loadAgentConfigFromEnv();
    const eng = this.engine;
    if (eng) {
      eng.swapConfigJson(buildCoreConfigJson(this.config));
    }
  }

  public registerHook(name: string): void {
    if (!this.activeHooks.includes(name)) {
      this.activeHooks.push(name);
    }
  }

  public drainEventBatch(maxEvents = 100): CoreEventBatch {
    const eng = this.engine;
    if (!eng) {
      return {
        schema: "zasp.firewall.events/v1",
        instance_id: this.instanceId,
        events: [],
      };
    }
    return eng.drainEventBatch(this.instanceId, maxEvents);
  }

  public bufferedEvents(): number {
    return this.engine?.bufferedEvents() ?? 0;
  }

  public droppedEvents(): number {
    return this.engine?.droppedEvents() ?? 0;
  }

  public startReporter(): void {
    if (!this.reporterInstance) {
      this.reporterInstance = new EventReporter(this);
    }
    if (this.reporterInstance.isConfigured()) {
      this.reporterInstance.start();
    }
  }

  public notifyReporter(): void {
    this.reporterInstance?.notify();
  }

  public async flushReporter(): Promise<boolean> {
    if (!this.reporterInstance) {
      this.reporterInstance = new EventReporter(this);
    }
    return this.reporterInstance.flush();
  }

  public stopReporter(): void {
    this.reporterInstance?.stop();
  }

  public logStartup(): void {
    const hooks = this.activeHooks.length > 0 ? this.activeHooks.join(", ") : "none";
    const zasp =
      this.config.zaspUrl && this.config.zaspToken
        ? "configured"
        : "not configured (findings in this log)";
    logSafe(
      "info",
      `zasp-firewall 0.1.0 active · mode=${this.config.mode} · hooks: ${hooks} · zasp: ${zasp}`,
      this.config.zaspToken,
    );
  }
}

// Store singleton on globalThis so CJS and ESM realms in the same Node process share one runtime.
const RUNTIME_KEY = Symbol.for("zasp.firewall.runtime.v1");

export function getRuntime(): FirewallRuntime {
  const g = globalThis as Record<symbol, unknown>;
  let rt = g[RUNTIME_KEY] as FirewallRuntime | undefined;
  if (!rt) {
    rt = new FirewallRuntime();
    g[RUNTIME_KEY] = rt;
  }
  return rt;
}
