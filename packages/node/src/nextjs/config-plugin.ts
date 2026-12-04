import fs from "node:fs";
import path from "node:path";

export const ZASP_NEXT_MANIFEST_FILE = "zasp-next-manifest.json";

export const ZASP_EXTERNAL_PACKAGES: readonly string[] = Object.freeze([
  "@zasp/firewall",
  "@zasp/firewall-ml",
  "pg",
  "mysql2",
  "better-sqlite3",
  "mongodb",
  "@prisma/client",
  "@prisma/adapter-better-sqlite3",
  "@prisma/adapter-pg",
  "openai",
  "@anthropic-ai/sdk",
  "@aws-sdk/client-bedrock-runtime",
  "@google/genai",
  "@mistralai/mistralai",
  "@langchain/core",
  "@modelcontextprotocol/sdk",
  "express",
  "fastify",
]);

export interface WebpackExternalCallback {
  (err?: unknown, result?: string): void;
}

export type WebpackExternalEntry =
  | string
  | RegExp
  | Record<string, unknown>
  | ((
      data: { context?: string; request?: string },
      callback?: WebpackExternalCallback,
    ) => unknown);

export interface WebpackCompilerLike {
  outputPath?: string;
  hooks?: {
    afterEmit?: {
      tap: (name: string, fn: () => void) => void;
    };
    done?: {
      tap: (name: string, fn: () => void) => void;
    };
  };
}

export interface WebpackPluginLike {
  apply(compiler: WebpackCompilerLike): void;
}

export interface WebpackConfigLike {
  externals?: WebpackExternalEntry | WebpackExternalEntry[];
  plugins?: unknown[];
  [key: string]: unknown;
}

export interface WebpackContextLike {
  dir?: string;
  dev?: boolean;
  isServer?: boolean;
  nextRuntime?: "nodejs" | "edge" | string;
  [key: string]: unknown;
}

export interface NextConfigLike {
  distDir?: string;
  serverExternalPackages?: string[];
  experimental?: {
    serverComponentsExternalPackages?: string[];
    [key: string]: unknown;
  };
  webpack?: (
    config: WebpackConfigLike,
    context: WebpackContextLike,
  ) => WebpackConfigLike;
  [key: string]: unknown;
}

export interface WithZaspFirewallOptions {
  /** Extra package names to keep external on the Next.js server build. */
  additionalExternalPackages?: string[];
  /** Disable emitting the zasp-next-manifest.json verification file. */
  emitManifest?: boolean;
}

export interface NextExternalizationManifest {
  schema: "zasp.next.manifest/v1";
  externalized: true;
  packages: string[];
  generatedAt: string;
}

function mergeUnique(base: readonly string[] | undefined, extra: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of [...(base ?? []), ...extra]) {
    if (typeof item === "string" && item.length > 0 && !seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

function matchesExternalPackage(request: string, packages: readonly string[]): boolean {
  for (const pkg of packages) {
    if (request === pkg || request.startsWith(`${pkg}/`)) {
      return true;
    }
  }
  return false;
}

function createExternalsMatcher(packages: readonly string[]): WebpackExternalEntry {
  return function zaspNextExternals(
    data: { context?: string; request?: string },
    callback?: WebpackExternalCallback,
  ): unknown {
    const req = data?.request;
    if (typeof req === "string" && matchesExternalPackage(req, packages)) {
      const target = `commonjs ${req}`;
      if (typeof callback === "function") {
        callback(null, target);
        return undefined;
      }
      return Promise.resolve(target);
    }
    if (typeof callback === "function") {
      callback();
      return undefined;
    }
    return Promise.resolve(undefined);
  };
}

class ZaspNextManifestPlugin implements WebpackPluginLike {
  constructor(
    private readonly packages: readonly string[],
    private readonly projectDir: string | undefined,
    private readonly distDir: string,
  ) {}

  public apply(compiler: WebpackCompilerLike): void {
    const writeManifest = (): void => {
      try {
        const targetDir = this.resolveBuildDir(compiler.outputPath);
        if (!targetDir) {
          return;
        }
        fs.mkdirSync(targetDir, { recursive: true });
        const payload: NextExternalizationManifest = {
          schema: "zasp.next.manifest/v1",
          externalized: true,
          packages: [...this.packages],
          generatedAt: new Date().toISOString(),
        };
        fs.writeFileSync(
          path.join(targetDir, ZASP_NEXT_MANIFEST_FILE),
          `${JSON.stringify(payload, null, 2)}\n`,
          "utf8",
        );
      } catch {
        // Fail open: never break customer Next.js builds if manifest write fails.
      }
    };

    if (compiler.hooks?.afterEmit) {
      compiler.hooks.afterEmit.tap("ZaspNextManifestPlugin", writeManifest);
    } else if (compiler.hooks?.done) {
      compiler.hooks.done.tap("ZaspNextManifestPlugin", writeManifest);
    } else {
      writeManifest();
    }
  }

  private resolveBuildDir(outputPath: string | undefined): string | undefined {
    if (this.projectDir) {
      return path.resolve(this.projectDir, this.distDir);
    }
    if (outputPath) {
      return path.basename(outputPath) === "server"
        ? path.dirname(outputPath)
        : outputPath;
    }
    return undefined;
  }
}

/**
 * Wrap a Next.js config (`next.config.js` / `next.config.mjs`) so hooked server
 * drivers, AI SDKs, and MCP packages are never bundled into Next.js server chunks.
 */
export function withZaspFirewall<T extends NextConfigLike>(
  nextConfig: T = {} as T,
  options: WithZaspFirewallOptions = {},
): T {
  const packages = mergeUnique(
    ZASP_EXTERNAL_PACKAGES,
    options.additionalExternalPackages ?? [],
  );
  const mergedServerExternal = mergeUnique(
    nextConfig.serverExternalPackages,
    packages,
  );
  const distDir = nextConfig.distDir ?? ".next";
  const emitManifest = options.emitManifest !== false;

  const nextExperimental = nextConfig.experimental
    ? { ...nextConfig.experimental }
    : undefined;
  if (nextExperimental?.serverComponentsExternalPackages) {
    nextExperimental.serverComponentsExternalPackages = mergeUnique(
      nextExperimental.serverComponentsExternalPackages,
      packages,
    );
  }

  const userWebpack = nextConfig.webpack;

  const wrapped: NextConfigLike = {
    ...nextConfig,
    serverExternalPackages: mergedServerExternal,
    ...(nextExperimental ? { experimental: nextExperimental } : {}),
    webpack(config: WebpackConfigLike, context: WebpackContextLike): WebpackConfigLike {
      const nextCfg = userWebpack ? userWebpack(config, context) : config;
      if (context?.isServer && context.nextRuntime !== "edge") {
        const existingExternals = nextCfg.externals;
        const matcher = createExternalsMatcher(packages);
        if (Array.isArray(existingExternals)) {
          nextCfg.externals = [...existingExternals, matcher];
        } else if (existingExternals !== undefined) {
          nextCfg.externals = [existingExternals, matcher];
        } else {
          nextCfg.externals = [matcher];
        }

        if (emitManifest) {
          const plugins = Array.isArray(nextCfg.plugins) ? nextCfg.plugins : [];
          plugins.push(new ZaspNextManifestPlugin(packages, context.dir, distDir));
          nextCfg.plugins = plugins;
        }
      }
      return nextCfg;
    },
  };

  return wrapped as T;
}
