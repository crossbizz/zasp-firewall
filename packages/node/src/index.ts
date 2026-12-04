import { FirewallBlockedError } from "./errors.js";

export { FirewallBlockedError };

export const VERSION = "0.1.0";

export type BlockHandler = (context: unknown) => unknown;

let isProtected = false;
let blockHandler: BlockHandler | undefined;

export function protect(): void {
  if (isProtected) {
    return;
  }
  isProtected = true;
}

export function setUser(_id: string, _role?: string): void {
  // Context attachment wired in Milestone M1.
}

export function setAgent(_id: string): void {
  // Context attachment wired in Milestone M1.
}

export function setTenant(_id: string): void {
  // Context attachment wired in Milestone M1.
}

export function onBlock(handler: BlockHandler): void {
  blockHandler = handler;
}

export function getBlockHandler(): BlockHandler | undefined {
  return blockHandler;
}
