export type TargetPackage =
  | "express"
  | "fastify"
  | "pg"
  | "mysql2"
  | "better-sqlite3"
  | "mongodb"
  | "@prisma/client"
  | "openai"
  | "@anthropic-ai/sdk"
  | "@aws-sdk/client-bedrock-runtime"
  | "@google/genai"
  | "@mistralai/mistralai"
  | "@langchain/core/tools"
  | "@modelcontextprotocol/sdk/client"
  | "@modelcontextprotocol/sdk/server";

export interface EsmHookRule {
  readonly suffix: string;
  readonly pkg: TargetPackage;
  readonly exportExpr: string;
}

export const ESM_HOOK_RULES: readonly EsmHookRule[] = [
  {
    suffix: "/node_modules/openai/client.mjs",
    pkg: "openai",
    exportExpr: "{ OpenAI }",
  },
  {
    suffix: "/node_modules/@anthropic-ai/sdk/client.mjs",
    pkg: "@anthropic-ai/sdk",
    exportExpr: "{ Anthropic }",
  },
  {
    suffix: "/node_modules/@aws-sdk/client-bedrock-runtime/dist-es/BedrockRuntimeClient.js",
    pkg: "@aws-sdk/client-bedrock-runtime",
    exportExpr: "{ BedrockRuntimeClient }",
  },
  {
    suffix: "/node_modules/@google/genai/dist/node/index.mjs",
    pkg: "@google/genai",
    exportExpr: "{ Models, GoogleGenAI }",
  },
  {
    suffix: "/node_modules/@mistralai/mistralai/esm/sdk/chat.js",
    pkg: "@mistralai/mistralai",
    exportExpr: "{ Chat }",
  },
  {
    suffix: "/node_modules/@langchain/core/dist/tools/index.js",
    pkg: "@langchain/core/tools",
    exportExpr: "{ StructuredTool, Tool, DynamicTool, DynamicStructuredTool }",
  },
  {
    suffix: "/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js",
    pkg: "@modelcontextprotocol/sdk/client",
    exportExpr: "{ Client }",
  },
  {
    suffix: "/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js",
    pkg: "@modelcontextprotocol/sdk/server",
    exportExpr: "{ McpServer }",
  },
  {
    suffix: "/node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js",
    pkg: "@modelcontextprotocol/sdk/server",
    exportExpr: "{ Server }",
  },
];

export function normalizePath(specifier: string): string {
  return specifier.replace(/\\/g, "/");
}

export function matchTargetPackage(
  specifier: string,
): TargetPackage | undefined {
  const norm = normalizePath(specifier);
  if (
    norm === "express" ||
    norm.endsWith("/node_modules/express/index.js") ||
    norm.endsWith("/node_modules/express")
  ) {
    return "express";
  }
  if (
    norm === "fastify" ||
    norm.endsWith("/node_modules/fastify/fastify.js") ||
    norm.endsWith("/node_modules/fastify/index.js") ||
    norm.endsWith("/node_modules/fastify")
  ) {
    return "fastify";
  }
  if (
    norm === "pg" ||
    norm.endsWith("/node_modules/pg/lib/index.js") ||
    norm.endsWith("/node_modules/pg/index.js") ||
    norm.endsWith("/node_modules/pg")
  ) {
    return "pg";
  }
  if (
    norm === "mysql2" ||
    norm === "mysql2/promise" ||
    norm.endsWith("/node_modules/mysql2/index.js") ||
    norm.endsWith("/node_modules/mysql2/promise.js") ||
    norm.endsWith("/node_modules/mysql2")
  ) {
    return "mysql2";
  }
  if (
    norm === "better-sqlite3" ||
    norm.endsWith("/node_modules/better-sqlite3/lib/index.js") ||
    norm.endsWith("/node_modules/better-sqlite3/index.js") ||
    norm.endsWith("/node_modules/better-sqlite3")
  ) {
    return "better-sqlite3";
  }
  if (
    norm === "mongodb" ||
    norm.endsWith("/node_modules/mongodb/lib/index.js") ||
    norm.endsWith("/node_modules/mongodb/index.js") ||
    norm.endsWith("/node_modules/mongodb")
  ) {
    return "mongodb";
  }
  if (
    norm === "@prisma/client" ||
    norm === "@prisma/client/runtime/library.js" ||
    norm === "@prisma/client/runtime/client.js" ||
    norm === "@prisma/client/runtime/binary.js" ||
    norm.endsWith("/runtime/library.js") ||
    norm.endsWith("/runtime/client.js") ||
    norm.endsWith("/runtime/binary.js") ||
    norm.endsWith("/node_modules/@prisma/client/index.js") ||
    norm.endsWith("/node_modules/@prisma/client/default.js") ||
    norm.endsWith("/node_modules/.prisma/client/index.js") ||
    norm.endsWith("/node_modules/.prisma/client/default.js")
  ) {
    return "@prisma/client";
  }
  if (
    norm === "openai" ||
    norm.endsWith("/node_modules/openai/index.js") ||
    norm.endsWith("/node_modules/openai/index.mjs") ||
    norm.endsWith("/node_modules/openai")
  ) {
    return "openai";
  }
  if (
    norm === "@anthropic-ai/sdk" ||
    norm.endsWith("/node_modules/@anthropic-ai/sdk/index.js") ||
    norm.endsWith("/node_modules/@anthropic-ai/sdk/index.mjs") ||
    norm.endsWith("/node_modules/@anthropic-ai/sdk")
  ) {
    return "@anthropic-ai/sdk";
  }
  if (
    norm === "@aws-sdk/client-bedrock-runtime" ||
    norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime/dist-cjs/index.js") ||
    norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime/dist-es/index.js") ||
    norm.endsWith("/node_modules/@aws-sdk/client-bedrock-runtime")
  ) {
    return "@aws-sdk/client-bedrock-runtime";
  }
  if (
    norm === "@google/genai" ||
    norm.endsWith("/node_modules/@google/genai/dist/node/index.cjs") ||
    norm.endsWith("/node_modules/@google/genai/dist/node/index.mjs") ||
    norm.endsWith("/node_modules/@google/genai/dist/index.cjs") ||
    norm.endsWith("/node_modules/@google/genai")
  ) {
    return "@google/genai";
  }
  if (
    norm === "@mistralai/mistralai" ||
    norm.endsWith("/node_modules/@mistralai/mistralai/esm/index.js") ||
    norm.endsWith("/node_modules/@mistralai/mistralai/esm/sdk/chat.js") ||
    norm.endsWith("/node_modules/@mistralai/mistralai")
  ) {
    return "@mistralai/mistralai";
  }
  if (
    norm === "@langchain/core/tools" ||
    norm.endsWith("/node_modules/@langchain/core/dist/tools/index.js") ||
    norm.endsWith("/node_modules/@langchain/core/dist/tools/index.cjs")
  ) {
    return "@langchain/core/tools";
  }
  if (
    norm === "@modelcontextprotocol/sdk/client/index.js" ||
    norm === "@modelcontextprotocol/sdk/client" ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/cjs/client/index.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js")
  ) {
    return "@modelcontextprotocol/sdk/client";
  }
  if (
    norm === "@modelcontextprotocol/sdk/server/mcp.js" ||
    norm === "@modelcontextprotocol/sdk/server/index.js" ||
    norm === "@modelcontextprotocol/sdk/server" ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/cjs/server/mcp.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/cjs/server/index.js") ||
    norm.endsWith("/node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js")
  ) {
    return "@modelcontextprotocol/sdk/server";
  }
  return undefined;
}
