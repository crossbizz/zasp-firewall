import crypto from "node:crypto";
import fs from "node:fs";
import { HookCircuitBreaker } from "./circuit-breaker.js";
import {
  type AgentConfig,
  type FirewallMode,
  buildCoreConfigJson,
  loadAgentConfigFromEnv,
  logSafe,
} from "./config.js";
import { runBypassingHooks } from "./context.js";
import {
  type DiscoveredMcpServer,
  type DiscoveredModel,
  DiscoveryTracker,
  type InventoryPayload,
  type McpTransport,
} from "./discovery.js";
import {
  PolicyWatcher,
  resolvePolicyFilePath,
  sha256Text,
} from "./policy-watcher.js";
import { EventReporter } from "./reporter.js";
import { type CoreEventBatch, WasmCoreEngine } from "./wasm.js";

export type BlockHandler = (context: {
  requestId: string;
  route: string;
  method: string;
}) => unknown;

export type HookState =
  | "active"
  | "disabled_errors"
  | "unsupported_version"
  | "disabled_config"
  | "bypassed";

export interface HookStatus {
  package: string;
  version: string;
  state: HookState;
  supportedRange?: string;
}

export class FirewallRuntime {
  public readonly instanceId: string = crypto.randomUUID();
  public config: AgentConfig = loadAgentConfigFromEnv();
  public protected = false;
  public readonly activeHooks: string[] = [];
  public readonly hookStatuses = new Map<string, HookStatus>();
  public blockHandler: BlockHandler | undefined;
  public internalErrors = 0;
  public checksTimedOut = 0;
  public readonly circuitBreaker = new HookCircuitBreaker();
  public readonly discovery = new DiscoveryTracker();
  public effectiveMode: FirewallMode =
    this.config.disabled || this.config.mode === "off" ? "off" : this.config.mode;
  public policySource = "defaults";
  public policyHash = "";
  public policyLastError: string | undefined;
  public policyErrorCount = 0;
  public policyReloadCount = 0;
  public reportingFilePath: string | undefined = this.config.logFile;
  public heartbeatSeconds = 60;
  private killSwitchActive = this.config.disabled || this.config.mode === "off";
  private checkDeadlineMs = this.config.checkDeadlineMs;
  private engineInstance: WasmCoreEngine | undefined;
  private reporterInstance: EventReporter | undefined;
  private policyWatcher: PolicyWatcher | undefined;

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
    this.killSwitchActive = this.config.disabled || this.config.mode === "off";
    this.checkDeadlineMs = this.config.checkDeadlineMs;
    this.effectiveMode = this.killSwitchActive ? "off" : this.config.mode;
    this.policySource = "defaults";
    this.policyLastError = undefined;
    this.reportingFilePath = this.config.logFile;
    this.heartbeatSeconds = 60;
    const baseJson = buildCoreConfigJson(this.config);
    this.policyHash = sha256Text(baseJson);
    const eng = this.engine;
    if (eng) {
      eng.swapConfigJson(baseJson);
    }

    const policyPath = resolvePolicyFilePath(this.config);
    if (policyPath) {
      runBypassingHooks(() => {
        if (!fs.existsSync(policyPath)) {
          return;
        }
        try {
          const rawToml = fs.readFileSync(policyPath, "utf8");
          this.tryApplyPolicyToml(rawToml, `file:${policyPath}`);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          this.recordPolicyError(
            `unable to read policy file '${policyPath}': ${msg}`,
            `file:${policyPath}`,
          );
        }
      });
    }
  }

  private syncStateFromConfigObject(parsed: Record<string, unknown>): void {
    const enabled = parsed.enabled !== false;
    const killSwitch = parsed.kill_switch === true;
    const defaultMode = String(parsed.default_mode ?? "block").toLowerCase();
    const rules = parsed.rules;
    let anyRuleActive = false;
    if (rules && typeof rules === "object" && !Array.isArray(rules)) {
      for (const val of Object.values(rules as Record<string, unknown>)) {
        if (
          val &&
          typeof val === "object" &&
          String((val as { mode?: unknown }).mode ?? "").toLowerCase() !== "off"
        ) {
          anyRuleActive = true;
          break;
        }
      }
    }
    const allRulesOff = defaultMode === "off" && !anyRuleActive;
    this.killSwitchActive =
      this.config.disabled || !enabled || killSwitch || allRulesOff;
    if (this.killSwitchActive) {
      this.effectiveMode = "off";
    } else if (defaultMode === "monitor" || defaultMode === "block" || defaultMode === "off") {
      this.effectiveMode = defaultMode;
    } else {
      this.effectiveMode = "block";
    }
    if (typeof parsed.check_deadline_ms === "number" && Number.isFinite(parsed.check_deadline_ms)) {
      this.checkDeadlineMs = Math.max(0, parsed.check_deadline_ms);
    }
    const reporting = parsed.reporting;
    if (reporting && typeof reporting === "object" && !Array.isArray(reporting)) {
      const rep = reporting as Record<string, unknown>;
      if (typeof rep.heartbeat_seconds === "number" && rep.heartbeat_seconds >= 5) {
        this.heartbeatSeconds = Math.round(rep.heartbeat_seconds);
      }
      this.reportingFilePath =
        typeof rep.file_path === "string" && rep.file_path.trim().length > 0
          ? rep.file_path.trim()
          : this.config.logFile;
    }
  }

  public swapConfigJson(rawJson: string): number {
    const eng = this.engine;
    if (!eng) {
      throw new Error("zasp-firewall wasm core unavailable");
    }
    const version = eng.swapConfigJson(rawJson);
    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    this.syncStateFromConfigObject(parsed);
    this.policyHash = sha256Text(rawJson);
    this.policyLastError = undefined;
    return version;
  }

  public applyPolicyToml(rawToml: string, source = "toml"): number {
    const eng = this.engine;
    if (!eng) {
      throw new Error("zasp-firewall wasm core unavailable");
    }
    const version = eng.applyPolicyToml(rawToml, this.config.explicitEnvMode);
    const parsed = JSON.parse(eng.configJson()) as Record<string, unknown>;
    this.syncStateFromConfigObject(parsed);
    this.policySource = source;
    this.policyHash = sha256Text(rawToml);
    this.policyLastError = undefined;
    this.policyReloadCount += 1;
    return version;
  }

  public recordPolicyError(message: string, source = "policy"): void {
    this.policyLastError = message;
    this.policyErrorCount += 1;
    logSafe(
      "warn",
      `zasp-firewall rejected invalid policy (${source}): ${message}; keeping previous policy`,
      this.config.zaspToken,
    );
  }

  public tryApplyPolicyToml(rawToml: string, source = "toml"): boolean {
    try {
      const version = this.applyPolicyToml(rawToml, source);
      logSafe(
        "info",
        `zasp-firewall loaded policy from ${source} · mode=${this.effectiveMode} · version=${version}`,
        this.config.zaspToken,
      );
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.recordPolicyError(msg, source);
      return false;
    }
  }

  public startPolicyWatcher(): void {
    const policyPath = resolvePolicyFilePath(this.config);
    if (!policyPath) {
      return;
    }
    if (this.policyWatcher && this.policyWatcher.filePath === policyPath) {
      this.policyWatcher.start();
      return;
    }
    this.stopPolicyWatcher();
    const watcher = new PolicyWatcher(this, policyPath);
    runBypassingHooks(() => {
      try {
        if (fs.existsSync(policyPath)) {
          watcher.seedHash(sha256Text(fs.readFileSync(policyPath, "utf8")));
        }
      } catch {
        // Watcher will retry on next poll.
      }
    });
    this.policyWatcher = watcher;
    watcher.start();
  }

  public stopPolicyWatcher(): void {
    if (this.policyWatcher) {
      this.policyWatcher.stop();
      this.policyWatcher = undefined;
    }
  }

  public isKillSwitched(): boolean {
    return this.killSwitchActive || this.config.disabled;
  }

  public setKillSwitch(active: boolean): void {
    this.killSwitchActive = Boolean(active);
    this.effectiveMode = this.killSwitchActive ? "off" : this.config.mode;
    const eng = this.engine;
    if (eng) {
      try {
        const parsed = JSON.parse(buildCoreConfigJson(this.config)) as Record<
          string,
          unknown
        >;
        parsed.kill_switch = this.killSwitchActive;
        parsed.enabled = !this.killSwitchActive;
        eng.swapConfigJson(JSON.stringify(parsed));
      } catch {
        // Fail open.
      }
    }
  }

  public getCheckDeadlineMs(): number {
    return this.checkDeadlineMs;
  }

  public setCheckDeadlineMs(deadlineMs: number): void {
    this.checkDeadlineMs = Math.max(0, deadlineMs);
  }

  public recordHookStatus(
    pkg: string,
    version: string,
    state: HookState,
    supportedRange?: string,
  ): void {
    const status: HookStatus = {
      package: pkg,
      version,
      state,
    };
    if (supportedRange !== undefined) {
      status.supportedRange = supportedRange;
    }
    this.hookStatuses.set(pkg, status);
    if (state === "active" && !this.activeHooks.includes(pkg)) {
      this.activeHooks.push(pkg);
    }
  }

  public registerHook(name: string, version = "builtin"): void {
    this.recordHookStatus(name, version, "active");
  }

  public getHookStatuses(): HookStatus[] {
    const out: HookStatus[] = [];
    for (const status of this.hookStatuses.values()) {
      const copy: HookStatus = { ...status };
      if (this.circuitBreaker.isOpen(copy.package)) {
        copy.state = "disabled_errors";
      } else if (copy.state === "disabled_errors") {
        copy.state = "active";
      }
      out.push(copy);
    }
    return out.sort((a, b) => a.package.localeCompare(b.package));
  }

  public isHookDisabled(pkg: string): boolean {
    return this.circuitBreaker.isOpen(pkg);
  }

  public recordHookFailure(pkg: string, reason = "error"): boolean {
    const tripped = this.circuitBreaker.recordFailure(pkg);
    if (tripped) {
      const existing = this.hookStatuses.get(pkg);
      this.hookStatuses.set(pkg, {
        package: pkg,
        version: existing?.version ?? "unknown",
        state: "disabled_errors",
      });
      logSafe(
        "warn",
        `zasp-firewall circuit breaker opened for hook '${pkg}' (${reason}); hook disabled, remaining hooks active`,
        this.config.zaspToken,
      );
    }
    return tripped;
  }

  public recordHookSuccess(pkg: string): void {
    this.circuitBreaker.recordSuccess(pkg);
  }

  public resetCircuitBreaker(pkg?: string): void {
    this.circuitBreaker.reset(pkg);
    const keys = pkg !== undefined ? [pkg] : Array.from(this.hookStatuses.keys());
    for (const k of keys) {
      const existing = this.hookStatuses.get(k);
      if (existing && existing.state === "disabled_errors") {
        existing.state = "active";
      }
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

  public recordModelCall(provider?: string, model?: string): void {
    this.discovery.recordModelCall(provider, model);
  }

  public getDiscoveredModels(): DiscoveredModel[] {
    return this.discovery.snapshotModels();
  }

  public recordMcpServer(
    identity?: string,
    transport?: McpTransport | string,
    tools?: Iterable<string>,
  ): void {
    this.discovery.recordMcpServer(identity, transport, tools);
  }

  public getDiscoveredMcpServers(): DiscoveredMcpServer[] {
    return this.discovery.snapshotMcpServers();
  }

  public buildInventoryPayload(agentId?: string): InventoryPayload {
    return this.discovery.buildInventoryPayload({
      instanceId: this.instanceId,
      service: this.config.service,
      agentId,
    });
  }

  public async flushInventory(): Promise<boolean> {
    if (!this.reporterInstance) {
      this.reporterInstance = new EventReporter(this);
    }
    return this.reporterInstance.flushInventory();
  }

  public stopReporter(): void {
    this.reporterInstance?.stop();
  }

  public logStartup(): void {
    const hooks = this.activeHooks.length > 0 ? this.activeHooks.join(", ") : "none";
    const statuses = this.getHookStatuses();
    const unsupported = statuses
      .filter((h) => h.state === "unsupported_version")
      .map((h) => `${h.package}@${h.version}`);
    const unsupportedSuffix =
      unsupported.length > 0 ? ` · unsupported: ${unsupported.join(", ")}` : "";
    const bypassed = statuses
      .filter((h) => h.state === "bypassed")
      .map((h) => `${h.package}@${h.version}`);
    const bypassedSuffix =
      bypassed.length > 0 ? ` · bypassed: ${bypassed.join(", ")}` : "";
    const zasp =
      this.config.zaspUrl && this.config.zaspToken
        ? "configured"
        : "not configured (findings in this log)";
    const modeStr = this.isKillSwitched() ? "off" : this.effectiveMode;
    logSafe(
      "info",
      `zasp-firewall 0.1.0 active · mode=${modeStr} · hooks: ${hooks}${unsupportedSuffix}${bypassedSuffix} · zasp: ${zasp}`,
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
