import {
  type CircuitBreakerOptions,
  HookCircuitBreaker,
} from "./circuit-breaker.js";
import {
  type RequestContextInit,
  getRequestContext,
  runWithContext,
} from "./context.js";
import { FirewallBlockedError } from "./errors.js";
import { type FaultInjector, setFaultInjector } from "./fail-open.js";
import { checkIngressAccess } from "./ingress/access.js";
import { hookAnthropicModule } from "./hooks/anthropic.js";
import { hookBedrockModule } from "./hooks/bedrock.js";
import { hookBetterSqlite3Module } from "./hooks/better-sqlite3.js";
import { hookGoogleGenAIModule } from "./hooks/google-genai.js";
import { hookLangChainToolsModule } from "./hooks/langchain.js";
import {
  HOOK_COMPATIBILITY_TABLE,
  type HookCompatCheckOptions,
  type HookCompatResult,
  type HookCompatibility,
  checkHookCompatibility,
  detectPackageVersion,
  parseSemver,
} from "./hooks/compatibility.js";
import { installNodeModuleHooks } from "./hooks/loader.js";
import { hookMcpClientModule } from "./hooks/mcp-client.js";
import { hookMcpServerModule } from "./hooks/mcp-server.js";
import { hookMistralModule } from "./hooks/mistral.js";
import { hookMysql2Module } from "./hooks/mysql2.js";
import { hookOpenAIModule } from "./hooks/openai.js";
import { hookPgModule } from "./hooks/pg.js";
import { hookPrismaModule } from "./hooks/prisma.js";
import {
  hookExpressModule,
  zaspExpressErrorMiddleware,
  zaspExpressMiddleware,
} from "./middleware/express.js";
import {
  attachFastifyHooks,
  hookFastifyModule,
  zaspFastifyPlugin,
} from "./middleware/fastify.js";
import {
  type BlockHandler,
  type HookState,
  type HookStatus,
  getRuntime,
} from "./runtime.js";
import {
  type CoreVerdict,
  WasmCoreEngine,
  type WireMlScoreRequest,
  validatePolicyToml,
} from "./wasm.js";
import {
  CompositeExporter,
  type ExportResult,
  type ExportStatus,
  type Exporter,
  type ExporterFactory,
  ExporterRegistry,
  FirewallHttpExporter,
  type FirewallHttpExporterOptions,
  JsonlFileExporter,
  type JsonlFileExporterOptions,
  buildDefaultExporter,
} from "./exporters/index.js";
import {
  type DoctorOptions,
  type DoctorReport,
  formatDoctorReport,
  runDoctor,
} from "./doctor.js";
import { type HeartbeatPayload } from "./heartbeat.js";
import { type DiscoveredRoute, DiscoveryTracker } from "./discovery.js";
import { PolicyWatcher } from "./policy-watcher.js";
import {
  RemotePolicyPoller,
  type RemotePolicyPollerOptions,
  type RemotePollResult,
} from "./remote-policy.js";

export {
  CompositeExporter,
  DiscoveryTracker,
  ExporterRegistry,
  FirewallBlockedError,
  FirewallHttpExporter,
  HOOK_COMPATIBILITY_TABLE,
  HookCircuitBreaker,
  JsonlFileExporter,
  PolicyWatcher,
  RemotePolicyPoller,
  WasmCoreEngine,
  attachFastifyHooks,
  buildDefaultExporter,
  checkHookCompatibility,
  detectPackageVersion,
  formatDoctorReport,
  getRuntime,
  hookAnthropicModule,
  hookBedrockModule,
  hookBetterSqlite3Module,
  hookExpressModule,
  hookFastifyModule,
  hookGoogleGenAIModule,
  hookLangChainToolsModule,
  hookMcpClientModule,
  hookMcpServerModule,
  hookMistralModule,
  hookMysql2Module,
  hookOpenAIModule,
  hookPgModule,
  hookPrismaModule,
  parseSemver,
  runDoctor,
  runWithContext,
  setFaultInjector,
  validatePolicyToml,
  zaspExpressErrorMiddleware,
  zaspExpressMiddleware,
  zaspFastifyPlugin,
};
export type {
  BlockHandler,
  CircuitBreakerOptions,
  CoreVerdict,
  DiscoveredRoute,
  DoctorOptions,
  DoctorReport,
  ExportResult,
  ExportStatus,
  Exporter,
  ExporterFactory,
  FaultInjector,
  FirewallHttpExporterOptions,
  HeartbeatPayload,
  HookCompatCheckOptions,
  HookCompatResult,
  HookCompatibility,
  HookState,
  HookStatus,
  JsonlFileExporterOptions,
  RemotePolicyPollerOptions,
  RemotePollResult,
  RequestContextInit,
  WireMlScoreRequest,
};

export const VERSION = "0.1.0";

export function protect(): void {
  const runtime = getRuntime();
  if (runtime.protected) {
    installNodeModuleHooks();
    return;
  }
  runtime.reloadEnvConfig();
  installNodeModuleHooks();
  runtime.startPolicyWatcher();
  runtime.startRemotePolicyPoller();
  runtime.startReporter();
  runtime.protected = true;
  runtime.logStartup();
}

export function setUser(id: string, role?: string): void {
  const ctx = getRequestContext();
  if (ctx) {
    const newId = String(id);
    const changed = ctx.userId !== newId;
    ctx.userId = newId;
    ctx.userRole = role !== undefined ? String(role) : undefined;
    if (changed) {
      checkIngressAccess(ctx, "ingress", { userOnly: true });
    }
  }
}

export function setAgent(id: string): void {
  const ctx = getRequestContext();
  if (ctx) {
    ctx.agentId = String(id);
  }
}

export function setTenant(id: string): void {
  const ctx = getRequestContext();
  if (ctx) {
    ctx.tenantId = String(id);
  }
}

export function onBlock(handler: BlockHandler | undefined): void {
  getRuntime().blockHandler = handler;
}

export function getBlockHandler(): BlockHandler | undefined {
  return getRuntime().blockHandler;
}

export async function shutdown(timeoutMs = 500): Promise<boolean> {
  return getRuntime().shutdown(timeoutMs);
}
