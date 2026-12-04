import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { logSafe } from "../config.js";
import { runBypassingHooks } from "../context.js";
import { getRuntime } from "../runtime.js";

export type SemverTuple = readonly [number, number, number];

export interface VersionRange {
  minInclusive: SemverTuple;
  maxExclusive: SemverTuple;
  spec: string;
}

export interface HookCompatibility {
  package: string;
  kind: "sql" | "nosql" | "shell" | "path" | "ssrf" | "middleware" | "llm" | "mcp";
  versionRange: VersionRange;
  builtin?: boolean;
}

export interface HookCompatCheckOptions {
  mod?: unknown;
  resolvedPath?: string;
  versionOverride?: string;
}

export interface HookCompatResult {
  supported: boolean;
  version: string;
  spec?: string;
}

const SEMVER_RE = /(\d+)(?:\.(\d+))?(?:\.(\d+))?/;

export function parseSemver(raw: string | undefined): SemverTuple | undefined {
  if (!raw || typeof raw !== "string") {
    return undefined;
  }
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) {
    return undefined;
  }
  return [
    Number.parseInt(match[1] ?? "0", 10),
    Number.parseInt(match[2] ?? "0", 10),
    Number.parseInt(match[3] ?? "0", 10),
  ];
}

function compareTuples(a: SemverTuple, b: SemverTuple): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  return a[2] - b[2];
}

export function isVersionInRange(
  version: string | undefined,
  range: VersionRange,
): boolean {
  const parsed = parseSemver(version);
  if (!parsed) {
    return false;
  }
  return (
    compareTuples(parsed, range.minInclusive) >= 0 &&
    compareTuples(parsed, range.maxExclusive) < 0
  );
}

const NODE_BUILTIN_RANGE: VersionRange = {
  minInclusive: [18, 0, 0],
  maxExclusive: [25, 0, 0],
  spec: ">=18.0.0,<25.0.0",
};

export const HOOK_COMPATIBILITY_TABLE: Record<string, HookCompatibility> = {
  child_process: {
    package: "child_process",
    kind: "shell",
    versionRange: NODE_BUILTIN_RANGE,
    builtin: true,
  },
  fs: {
    package: "fs",
    kind: "path",
    versionRange: NODE_BUILTIN_RANGE,
    builtin: true,
  },
  dns: {
    package: "dns",
    kind: "ssrf",
    versionRange: NODE_BUILTIN_RANGE,
    builtin: true,
  },
  net: {
    package: "net",
    kind: "ssrf",
    versionRange: NODE_BUILTIN_RANGE,
    builtin: true,
  },
  fetch: {
    package: "fetch",
    kind: "ssrf",
    versionRange: NODE_BUILTIN_RANGE,
    builtin: true,
  },
  pg: {
    package: "pg",
    kind: "sql",
    versionRange: {
      minInclusive: [8, 0, 0],
      maxExclusive: [9, 0, 0],
      spec: ">=8.0.0,<9.0.0",
    },
  },
  mysql2: {
    package: "mysql2",
    kind: "sql",
    versionRange: {
      minInclusive: [3, 0, 0],
      maxExclusive: [4, 0, 0],
      spec: ">=3.0.0,<4.0.0",
    },
  },
  "better-sqlite3": {
    package: "better-sqlite3",
    kind: "sql",
    versionRange: {
      minInclusive: [9, 0, 0],
      maxExclusive: [14, 0, 0],
      spec: ">=9.0.0,<14.0.0",
    },
  },
  mongodb: {
    package: "mongodb",
    kind: "nosql",
    versionRange: {
      minInclusive: [5, 0, 0],
      maxExclusive: [8, 0, 0],
      spec: ">=5.0.0,<8.0.0",
    },
  },
  express: {
    package: "express",
    kind: "middleware",
    versionRange: {
      minInclusive: [4, 17, 0],
      maxExclusive: [6, 0, 0],
      spec: ">=4.17.0,<6.0.0",
    },
  },
  fastify: {
    package: "fastify",
    kind: "middleware",
    versionRange: {
      minInclusive: [4, 0, 0],
      maxExclusive: [6, 0, 0],
      spec: ">=4.0.0,<6.0.0",
    },
  },
  openai: {
    package: "openai",
    kind: "llm",
    versionRange: {
      minInclusive: [4, 0, 0],
      maxExclusive: [9, 0, 0],
      spec: ">=4.0.0,<9.0.0",
    },
  },
  "@anthropic-ai/sdk": {
    package: "@anthropic-ai/sdk",
    kind: "llm",
    versionRange: {
      minInclusive: [0, 20, 0],
      maxExclusive: [3, 0, 0],
      spec: ">=0.20.0,<3.0.0",
    },
  },
  "@modelcontextprotocol/sdk": {
    package: "@modelcontextprotocol/sdk",
    kind: "mcp",
    versionRange: {
      minInclusive: [1, 0, 0],
      maxExclusive: [3, 0, 0],
      spec: ">=1.0.0,<3.0.0",
    },
  },
  next: {
    package: "next",
    kind: "middleware",
    versionRange: {
      minInclusive: [14, 0, 0],
      maxExclusive: [17, 0, 0],
      spec: ">=14.0.0,<17.0.0",
    },
  },
  "@prisma/client": {
    package: "@prisma/client",
    kind: "sql",
    versionRange: {
      minInclusive: [5, 0, 0],
      maxExclusive: [8, 0, 0],
      spec: ">=5.0.0,<8.0.0",
    },
  },
  "@aws-sdk/client-bedrock-runtime": {
    package: "@aws-sdk/client-bedrock-runtime",
    kind: "llm",
    versionRange: {
      minInclusive: [3, 500, 0],
      maxExclusive: [4, 0, 0],
      spec: ">=3.500.0,<4.0.0",
    },
  },
  "@google/genai": {
    package: "@google/genai",
    kind: "llm",
    versionRange: {
      minInclusive: [0, 1, 0],
      maxExclusive: [5, 0, 0],
      spec: ">=0.1.0,<5.0.0",
    },
  },
  "@mistralai/mistralai": {
    package: "@mistralai/mistralai",
    kind: "llm",
    versionRange: {
      minInclusive: [1, 0, 0],
      maxExclusive: [6, 0, 0],
      spec: ">=1.0.0,<6.0.0",
    },
  },
  "@langchain/core": {
    package: "@langchain/core",
    kind: "mcp",
    versionRange: {
      minInclusive: [0, 1, 0],
      maxExclusive: [3, 0, 0],
      spec: ">=0.1.0,<3.0.0",
    },
  },
};

function readPackageJsonVersionFromPath(
  pkgName: string,
  resolvedPath: string,
): string | undefined {
  return runBypassingHooks(() => {
    let dir = path.dirname(resolvedPath);
    for (let depth = 0; depth < 6; depth += 1) {
      const candidate = path.join(dir, "package.json");
      try {
        if (fs.existsSync(candidate)) {
          const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as {
            name?: unknown;
            version?: unknown;
          };
          if (parsed.name === pkgName && typeof parsed.version === "string") {
            return parsed.version;
          }
        }
      } catch {
        // Continue walking up.
      }
      const parent = path.dirname(dir);
      if (parent === dir) {
        break;
      }
      dir = parent;
    }
    return undefined;
  });
}

function readPackageJsonVersionViaResolve(pkgName: string): string | undefined {
  return runBypassingHooks(() => {
    try {
      const req = createRequire(import.meta.url);
      try {
        const pkgJson = req(`${pkgName}/package.json`) as { version?: unknown };
        if (typeof pkgJson?.version === "string") {
          return pkgJson.version;
        }
      } catch {
        // Modern ESM packages often restrict "./package.json" in exports; fall back to req.resolve.
      }
      try {
        const entryPath = req.resolve(pkgName);
        const fromEntry = readPackageJsonVersionFromPath(pkgName, entryPath);
        if (fromEntry) {
          return fromEntry;
        }
      } catch {
        // Some ESM-only / subpath-only packages restrict root resolution in `exports`.
      }
      // Fallback: walk up from current module and cwd to locate `node_modules/<pkg>/package.json`.
      const starts = [path.dirname(new URL(import.meta.url).pathname), process.cwd()];
      for (const startDir of starts) {
        let dir = startDir;
        for (let depth = 0; depth < 8; depth += 1) {
          const candidate = path.join(dir, "node_modules", pkgName, "package.json");
          try {
            if (fs.existsSync(candidate)) {
              const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as {
                version?: unknown;
              };
              if (typeof parsed.version === "string") {
                return parsed.version;
              }
            }
          } catch {
            // Keep walking up.
          }
          const parent = path.dirname(dir);
          if (parent === dir) {
            break;
          }
          dir = parent;
        }
      }
    } catch {
      // Package may not be resolvable from this root.
    }
    return undefined;
  });
}

export function detectPackageVersion(
  pkg: string,
  opts: HookCompatCheckOptions = {},
): string | undefined {
  if (opts.versionOverride) {
    return opts.versionOverride;
  }

  const entry = HOOK_COMPATIBILITY_TABLE[pkg];
  if (entry?.builtin) {
    return process.versions.node;
  }

  if (opts.resolvedPath) {
    const fromPath = readPackageJsonVersionFromPath(pkg, opts.resolvedPath);
    if (fromPath) {
      return fromPath;
    }
  }

  if (opts.mod && (typeof opts.mod === "object" || typeof opts.mod === "function")) {
    const modVer = (opts.mod as { version?: unknown; __version__?: unknown }).__version__ ??
      (opts.mod as { version?: unknown }).version;
    if (typeof modVer === "string" && parseSemver(modVer)) {
      return modVer;
    }
  }

  return readPackageJsonVersionViaResolve(pkg);
}

export function checkHookCompatibility(
  pkg: string,
  opts: HookCompatCheckOptions = {},
): HookCompatResult {
  const runtime = getRuntime();
  const entry = HOOK_COMPATIBILITY_TABLE[pkg];
  const detected = detectPackageVersion(pkg, opts);
  const versionLabel = detected ?? "unknown";

  if (!entry) {
    runtime.recordHookStatus(pkg, versionLabel, "unsupported_version");
    logSafe(
      "warn",
      `zasp-firewall leaving ${pkg} (${versionLabel}) unhooked: not in hook table`,
      runtime.config.zaspToken,
    );
    return { supported: false, version: versionLabel };
  }

  if (!isVersionInRange(detected, entry.versionRange)) {
    runtime.recordHookStatus(
      pkg,
      versionLabel,
      "unsupported_version",
      entry.versionRange.spec,
    );
    logSafe(
      "warn",
      `zasp-firewall leaving ${pkg} (${versionLabel}) unhooked: unsupported version (supported ${entry.versionRange.spec})`,
      runtime.config.zaspToken,
    );
    return {
      supported: false,
      version: versionLabel,
      spec: entry.versionRange.spec,
    };
  }

  return {
    supported: true,
    version: versionLabel,
    spec: entry.versionRange.spec,
  };
}
