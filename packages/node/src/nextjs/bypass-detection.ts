import fs from "node:fs";
import path from "node:path";
import { logSafe } from "../config.js";
import { runBypassingHooks } from "../context.js";
import { getRuntime } from "../runtime.js";
import {
  type NextExternalizationManifest,
  ZASP_NEXT_MANIFEST_FILE,
} from "./config-plugin.js";

const NEXT_BYPASS_REPORT_KEY = Symbol.for("zasp.firewall.nextBypassReport.v1");

const MAX_CHUNKS_TO_SCAN = 80;
const MAX_CHUNK_BYTES = 512 * 1024;

interface BundledPackageSignature {
  pkg: string;
  patterns: readonly RegExp[];
}

const BUNDLED_SIGNATURES: readonly BundledPackageSignature[] = [
  {
    pkg: "pg",
    patterns: [
      /node_modules[\\/]+pg[\\/]+lib/i,
      /\bpg-protocol\b/,
      /\bConnectionParameters\b.*\bquery_timeout\b/s,
    ],
  },
  {
    pkg: "mysql2",
    patterns: [/node_modules[\\/]+mysql2[\\/]/i, /\bPacketParser\b.*\bnamedPlaceholders\b/s],
  },
  {
    pkg: "better-sqlite3",
    patterns: [/node_modules[\\/]+better-sqlite3[\\/]/i, /\bbetter_sqlite3\.node\b/],
  },
  {
    pkg: "@prisma/client",
    patterns: [/node_modules[\\/]+@prisma[\\/]+client[\\/]/i, /\bPrismaClientKnownRequestError\b/],
  },
  {
    pkg: "openai",
    patterns: [/node_modules[\\/]+openai[\\/]/i, /\bOpenAI-Organization\b/],
  },
  {
    pkg: "@anthropic-ai/sdk",
    patterns: [/node_modules[\\/]+@anthropic-ai[\\/]+sdk[\\/]/i, /\banthropic-version\b/],
  },
  {
    pkg: "@aws-sdk/client-bedrock-runtime",
    patterns: [
      /node_modules[\\/]+@aws-sdk[\\/]+client-bedrock-runtime[\\/]/i,
      /\bBedrockRuntimeClient\b/,
    ],
  },
  {
    pkg: "@modelcontextprotocol/sdk",
    patterns: [/node_modules[\\/]+@modelcontextprotocol[\\/]+sdk[\\/]/i],
  },
];

export interface DetectNextBypassOptions {
  cwd?: string;
  distDir?: string;
  /** Record bypassed status and emit startup warnings (default true). */
  reportToRuntime?: boolean;
}

export interface NextBypassReport {
  detected: boolean;
  nextBuildDetected: boolean;
  nextBuildDir: string;
  manifestFound: boolean;
  externalizedPackages: string[];
  bypassedPackages: string[];
  warnings: string[];
}

function readManifest(buildDir: string): NextExternalizationManifest | undefined {
  const manifestPath = path.join(buildDir, ZASP_NEXT_MANIFEST_FILE);
  if (!fs.existsSync(manifestPath)) {
    return undefined;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Partial<
      NextExternalizationManifest
    >;
    if (parsed.externalized === true && Array.isArray(parsed.packages)) {
      return {
        schema: "zasp.next.manifest/v1",
        externalized: true,
        packages: parsed.packages.filter((p): p is string => typeof p === "string"),
        generatedAt: typeof parsed.generatedAt === "string" ? parsed.generatedAt : "",
      };
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function hasNextProductionBuild(buildDir: string): boolean {
  if (!fs.existsSync(buildDir)) {
    return false;
  }
  const markers = ["BUILD_ID", "routes-manifest.json", "server"];
  return markers.some((m) => fs.existsSync(path.join(buildDir, m)));
}

function collectServerJsFiles(serverDir: string): string[] {
  const out: string[] = [];
  if (!fs.existsSync(serverDir)) {
    return out;
  }
  const stack: string[] = [serverDir];
  while (stack.length > 0 && out.length < MAX_CHUNKS_TO_SCAN) {
    const current = stack.pop();
    if (!current) {
      break;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (out.length >= MAX_CHUNKS_TO_SCAN) {
        break;
      }
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (
        entry.isFile() &&
        (entry.name.endsWith(".js") ||
          entry.name.endsWith(".cjs") ||
          entry.name.endsWith(".mjs"))
      ) {
        out.push(full);
      }
    }
  }
  return out;
}

function detectBundledPackagesInServerChunks(
  buildDir: string,
  externalizedSet: ReadonlySet<string>,
): string[] {
  const serverDir = path.join(buildDir, "server");
  const files = collectServerJsFiles(serverDir);
  const found = new Set<string>();

  for (const file of files) {
    let text: string;
    try {
      const stat = fs.statSync(file);
      if (stat.size === 0 || stat.size > MAX_CHUNK_BYTES) {
        continue;
      }
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const sig of BUNDLED_SIGNATURES) {
      if (externalizedSet.has(sig.pkg) || found.has(sig.pkg)) {
        continue;
      }
      if (sig.patterns.some((re) => re.test(text))) {
        found.add(sig.pkg);
      }
    }
  }

  return Array.from(found).sort();
}

export function getNextBypassReport(): NextBypassReport | undefined {
  const g = globalThis as Record<symbol, unknown>;
  return g[NEXT_BYPASS_REPORT_KEY] as NextBypassReport | undefined;
}

/**
 * Inspect the Next.js production build directory at startup to detect whether
 * hooked server packages were bundled instead of externalized.
 */
export function detectNextBundlerBypass(
  options: DetectNextBypassOptions = {},
): NextBypassReport {
  return runBypassingHooks(() => {
    const cwd = options.cwd ?? process.cwd();
    const distDir = options.distDir ?? process.env.ZASP_NEXT_DIST_DIR ?? ".next";
    const buildDir = path.resolve(cwd, distDir);
    const reportToRuntime = options.reportToRuntime !== false;

    const nextBuildDetected = hasNextProductionBuild(buildDir);
    const manifest = nextBuildDetected ? readManifest(buildDir) : undefined;
    const manifestFound = Boolean(manifest?.externalized);
    const externalizedPackages = manifest?.packages ?? [];
    const externalizedSet = new Set(externalizedPackages);

    const bypassedPackages = nextBuildDetected
      ? detectBundledPackagesInServerChunks(buildDir, externalizedSet)
      : [];

    const envMarkedExternalized = process.env.ZASP_NEXT_EXTERNALIZED === "1";
    const missingPlugin =
      nextBuildDetected && !manifestFound && !envMarkedExternalized;
    const detected = missingPlugin || bypassedPackages.length > 0;

    const warnings: string[] = [];
    if (missingPlugin) {
      warnings.push(
        `zasp-firewall detected Next.js production build at '${buildDir}' without withZaspFirewall() externalization; bundled server dependencies may bypass module hooks. Wrap next.config with withZaspFirewall() from '@zasp/firewall/next'.`,
      );
    }
    if (bypassedPackages.length > 0) {
      warnings.push(
        `zasp-firewall detected bundled hooked packages in Next.js server chunks (${bypassedPackages.join(", ")}) that bypass module hooks. Add them to serverExternalPackages via withZaspFirewall().`,
      );
    }

    const report: NextBypassReport = {
      detected,
      nextBuildDetected,
      nextBuildDir: buildDir,
      manifestFound,
      externalizedPackages,
      bypassedPackages,
      warnings,
    };

    const g = globalThis as Record<symbol, unknown>;
    g[NEXT_BYPASS_REPORT_KEY] = report;

    if (reportToRuntime && detected) {
      const runtime = getRuntime();
      if (bypassedPackages.length > 0) {
        for (const pkg of bypassedPackages) {
          runtime.recordHookStatus(pkg, "bundled", "bypassed");
        }
      } else {
        runtime.recordHookStatus("next:bundler", "unexternalized", "bypassed");
      }
      for (const warning of warnings) {
        logSafe("warn", warning, runtime.config.zaspToken);
      }
    }

    return report;
  });
}
