import {
  type RequestContextInit,
  getRequestContext,
  runWithContext,
} from "./context.js";
import { FirewallBlockedError } from "./errors.js";
import { type FaultInjector, setFaultInjector } from "./fail-open.js";
import { installNodeModuleHooks } from "./hooks/loader.js";
import {
  zaspExpressErrorMiddleware,
  zaspExpressMiddleware,
} from "./middleware/express.js";
import {
  attachFastifyHooks,
  zaspFastifyPlugin,
} from "./middleware/fastify.js";
import { type BlockHandler, getRuntime } from "./runtime.js";

export {
  FirewallBlockedError,
  attachFastifyHooks,
  getRuntime,
  runWithContext,
  setFaultInjector,
  zaspExpressErrorMiddleware,
  zaspExpressMiddleware,
  zaspFastifyPlugin,
};
export type { BlockHandler, FaultInjector, RequestContextInit };

export const VERSION = "0.1.0";

export function protect(): void {
  const runtime = getRuntime();
  if (runtime.protected) {
    installNodeModuleHooks();
    return;
  }
  runtime.reloadEnvConfig();
  installNodeModuleHooks();
  runtime.startReporter();
  runtime.protected = true;
  runtime.logStartup();
}

export function setUser(id: string, role?: string): void {
  const ctx = getRequestContext();
  if (ctx) {
    ctx.userId = String(id);
    ctx.userRole = role !== undefined ? String(role) : undefined;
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
