import { getRequestContext, isBypassingHooks } from "../context.js";
import { checkSink } from "../fail-open.js";
import { getRuntime } from "../runtime.js";

const HOOKED_KEY = Symbol.for("zasp.firewall.fetch.hooked.v1");
const ORIG_FETCH_KEY = Symbol.for("zasp.firewall.origFetch.v1");
const MAX_REDIRECTS = 20;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

type FetchFn = typeof globalThis.fetch;

function extractFetchUrl(input: unknown): string {
  if (typeof input === "string") {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  if (input && typeof input === "object" && "url" in input) {
    const url = (input as { url?: unknown }).url;
    if (typeof url === "string") {
      return url;
    }
  }
  return "";
}

function resolveMethodOnRedirect(status: number, currentMethod: string): string {
  const upper = currentMethod.toUpperCase();
  if (status === 303 && upper !== "GET" && upper !== "HEAD") {
    return "GET";
  }
  if ((status === 301 || status === 302) && upper === "POST") {
    return "GET";
  }
  return upper;
}

export function installFetchHook(): void {
  const g = globalThis as Record<symbol, unknown>;
  if (g[HOOKED_KEY] || typeof globalThis.fetch !== "function") {
    return;
  }

  const origFetch: FetchFn = globalThis.fetch;
  g[ORIG_FETCH_KEY] = origFetch;

  globalThis.fetch = async function zaspFetch(
    input: Parameters<FetchFn>[0],
    init?: Parameters<FetchFn>[1],
  ): Promise<Response> {
    const activeOrigFetch = (g[ORIG_FETCH_KEY] as FetchFn | undefined) ?? origFetch;
    const ctx = getRequestContext();
    if (isBypassingHooks() || !ctx) {
      return activeOrigFetch(input, init);
    }

    const initialUrl = extractFetchUrl(input);
    if (initialUrl) {
      checkSink({
        sinkKind: "ssrf",
        sinkPackage: "fetch",
        sinkOperation: "fetch",
        payload: initialUrl,
        dialect: "fetch",
      });
    }

    let effectiveInit: RequestInit | undefined = init;
    if (ctx.agentId) {
      try {
        const merged = new Headers(
          init?.headers ??
            (input && typeof input === "object" && "headers" in input
              ? (input as Request).headers
              : undefined),
        );
        if (!merged.has("x-zasp-agent-id")) {
          merged.set("X-Zasp-Agent-Id", ctx.agentId);
        }
        effectiveInit = { ...(init ?? {}), headers: merged };
      } catch {
        // Fail open if headers cannot be cloned.
      }
    }

    const requestedRedirect =
      effectiveInit?.redirect ??
      (input && typeof input === "object" && "redirect" in input
        ? (input as Request).redirect
        : "follow");

    // If caller asked for manual or error redirects, let activeOrigFetch handle it directly.
    if (requestedRedirect === "manual" || requestedRedirect === "error") {
      return activeOrigFetch(input, effectiveInit);
    }

    // Intercept redirects manually so every Location hop is checked by zasp-core before connecting.
    let currentInput: Parameters<FetchFn>[0] = input;
    let currentUrl = initialUrl;
    let currentInit: RequestInit = { ...(effectiveInit ?? {}), redirect: "manual" };

    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      const response = await activeOrigFetch(currentInput, currentInit);
      if (!REDIRECT_STATUSES.has(response.status)) {
        return response;
      }

      const location = response.headers.get("location");
      if (!location) {
        return response;
      }

      if (hop === MAX_REDIRECTS) {
        throw new TypeError("fetch failed: redirect count exceeded");
      }

      let nextUrl: string;
      try {
        nextUrl = new URL(location, currentUrl || undefined).toString();
      } catch {
        return response;
      }

      checkSink({
        sinkKind: "ssrf",
        sinkPackage: "fetch",
        sinkOperation: "fetch.redirect",
        payload: nextUrl,
        dialect: "fetch",
      });

      // Drain body of redirect response to release underlying socket cleanly.
      try {
        await response.body?.cancel();
      } catch {
        // Ignore cancel errors.
      }

      const prevMethod =
        currentInit.method ??
        (currentInput && typeof currentInput === "object" && "method" in currentInput
          ? (currentInput as Request).method
          : "GET");
      const nextMethod = resolveMethodOnRedirect(response.status, prevMethod);

      currentInput = nextUrl;
      currentUrl = nextUrl;
      currentInit = {
        ...currentInit,
        method: nextMethod,
        redirect: "manual",
      };
      if (nextMethod === "GET" || nextMethod === "HEAD") {
        delete currentInit.body;
      }
    }

    return activeOrigFetch(currentInput, currentInit);
  };

  g[HOOKED_KEY] = true;
  getRuntime().registerHook("fetch", process.versions.node);
}
