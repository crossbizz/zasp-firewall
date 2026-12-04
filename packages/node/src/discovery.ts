import path from "node:path";

const MAX_DISCOVERED_MODELS = 512;
const MAX_DISCOVERED_MCP_SERVERS = 256;
const MAX_TOOLS_PER_MCP_SERVER = 512;

export type McpTransport = "stdio" | "http" | "sse" | "streamable_http";

const VALID_TRANSPORTS = new Set<string>([
  "stdio",
  "http",
  "sse",
  "streamable_http",
]);

function normalizeTransport(transport?: string): McpTransport {
  const raw = typeof transport === "string" ? transport.trim().toLowerCase() : "stdio";
  return (VALID_TRANSPORTS.has(raw) ? raw : "stdio") as McpTransport;
}

function sanitizeMcpIdentity(identity: unknown, transport: McpTransport): string {
  const raw = typeof identity === "string" ? identity.trim() : "";
  if (!raw) {
    return "";
  }
  if (transport === "stdio") {
    const firstToken = raw.split(/\s+/)[0] ?? "";
    const normalized = firstToken.replace(/\\/g, "/");
    return path.posix.basename(normalized).trim();
  }
  if (
    raw.includes("://") ||
    raw.includes("/") ||
    raw.includes("?") ||
    raw.includes("@")
  ) {
    try {
      const candidate = raw.includes("://") ? raw : `http://${raw}`;
      const parsed = new URL(candidate);
      return parsed.host || "";
    } catch {
      return "";
    }
  }
  return raw;
}

export interface DiscoveredModel {
  provider: string;
  model: string;
  call_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface DiscoveredMcpServer {
  identity: string;
  transport: McpTransport;
  tools: string[];
  first_seen_at: string;
  last_seen_at: string;
}

interface InternalMcpServerRecord {
  identity: string;
  transport: McpTransport;
  tools: Set<string>;
  first_seen_at: string;
  last_seen_at: string;
}

export interface InventoryHookEntry {
  package: string;
  version: string;
  state: string;
}

export interface InventoryPayload {
  schema: "zasp.firewall.inventory/v1";
  instance_id: string;
  service: string;
  agent_id?: string;
  models: DiscoveredModel[];
  mcp_servers: DiscoveredMcpServer[];
  hooks?: InventoryHookEntry[];
}

export class DiscoveryTracker {
  private readonly maxModels: number;
  private readonly maxMcpServers: number;
  private readonly models = new Map<string, DiscoveredModel>();
  private readonly mcpServers = new Map<string, InternalMcpServerRecord>();
  private dirty = false;

  public constructor(
    maxModels = MAX_DISCOVERED_MODELS,
    maxMcpServers = MAX_DISCOVERED_MCP_SERVERS,
  ) {
    this.maxModels = Math.max(1, maxModels);
    this.maxMcpServers = Math.max(1, maxMcpServers);
  }

  public recordModelCall(provider?: string, model?: string): void {
    const prov = typeof provider === "string" ? provider.trim() : "";
    const mod = typeof model === "string" ? model.trim() : "";
    if (!prov || !mod) {
      return;
    }
    const now = new Date().toISOString();
    const key = `${prov}\0${mod}`;
    const existing = this.models.get(key);
    if (existing) {
      existing.call_count += 1;
      existing.last_seen_at = now;
    } else if (this.models.size < this.maxModels) {
      this.models.set(key, {
        provider: prov,
        model: mod,
        call_count: 1,
        first_seen_at: now,
        last_seen_at: now,
      });
    }
    this.dirty = true;
  }

  public recordMcpServer(
    identity?: string,
    transport?: McpTransport | string,
    tools?: Iterable<string>,
  ): void {
    const normTransport = normalizeTransport(transport);
    const cleanId = sanitizeMcpIdentity(identity, normTransport);
    if (!cleanId) {
      return;
    }
    const cleanTools: string[] = [];
    if (tools) {
      for (const t of tools) {
        if (typeof t === "string" && t.trim()) {
          cleanTools.push(t.trim());
        }
      }
    }
    const now = new Date().toISOString();
    const key = `${cleanId}\0${normTransport}`;
    const existing = this.mcpServers.get(key);
    if (existing) {
      existing.last_seen_at = now;
      for (const toolName of cleanTools) {
        if (existing.tools.size < MAX_TOOLS_PER_MCP_SERVER) {
          existing.tools.add(toolName);
        }
      }
      this.dirty = true;
    } else if (this.mcpServers.size < this.maxMcpServers) {
      const toolSet = new Set<string>();
      for (const toolName of cleanTools) {
        if (toolSet.size < MAX_TOOLS_PER_MCP_SERVER) {
          toolSet.add(toolName);
        }
      }
      this.mcpServers.set(key, {
        identity: cleanId,
        transport: normTransport,
        tools: toolSet,
        first_seen_at: now,
        last_seen_at: now,
      });
      this.dirty = true;
    }
  }

  public snapshotModels(): DiscoveredModel[] {
    return Array.from(this.models.values())
      .map((rec) => ({ ...rec }))
      .sort(
        (a, b) =>
          a.provider.localeCompare(b.provider) || a.model.localeCompare(b.model),
      );
  }

  public snapshotMcpServers(): DiscoveredMcpServer[] {
    return Array.from(this.mcpServers.values())
      .map((rec) => ({
        identity: rec.identity,
        transport: rec.transport,
        tools: Array.from(rec.tools).sort(),
        first_seen_at: rec.first_seen_at,
        last_seen_at: rec.last_seen_at,
      }))
      .sort(
        (a, b) =>
          a.identity.localeCompare(b.identity) ||
          a.transport.localeCompare(b.transport),
      );
  }

  public hasDirtyChanges(): boolean {
    return this.dirty && (this.models.size > 0 || this.mcpServers.size > 0);
  }

  public markFlushed(): void {
    this.dirty = false;
  }

  public reset(): void {
    this.models.clear();
    this.mcpServers.clear();
    this.dirty = false;
  }

  public buildInventoryPayload(opts: {
    instanceId: string;
    service: string;
    agentId?: string;
    hooks?: InventoryHookEntry[];
  }): InventoryPayload {
    const payload: InventoryPayload = {
      schema: "zasp.firewall.inventory/v1",
      instance_id: opts.instanceId,
      service: opts.service || "default",
      models: this.snapshotModels(),
      mcp_servers: this.snapshotMcpServers(),
    };
    if (opts.agentId !== undefined) {
      payload.agent_id = opts.agentId;
    }
    if (opts.hooks !== undefined) {
      payload.hooks = opts.hooks.map((h) => ({
        package: h.package,
        version: h.version,
        state: h.state,
      }));
    }
    return payload;
  }
}
