const MAX_DISCOVERED_MODELS = 512;

export interface DiscoveredModel {
  provider: string;
  model: string;
  call_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface InventoryPayload {
  schema: "zasp.firewall.inventory/v1";
  instance_id: string;
  service: string;
  agent_id?: string;
  models: DiscoveredModel[];
  mcp_servers: Array<Record<string, unknown>>;
}

export class DiscoveryTracker {
  private readonly maxModels: number;
  private readonly models = new Map<string, DiscoveredModel>();
  private dirty = false;

  public constructor(maxModels = MAX_DISCOVERED_MODELS) {
    this.maxModels = Math.max(1, maxModels);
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

  public snapshotModels(): DiscoveredModel[] {
    return Array.from(this.models.values())
      .map((rec) => ({ ...rec }))
      .sort(
        (a, b) =>
          a.provider.localeCompare(b.provider) || a.model.localeCompare(b.model),
      );
  }

  public hasDirtyChanges(): boolean {
    return this.dirty && this.models.size > 0;
  }

  public markFlushed(): void {
    this.dirty = false;
  }

  public reset(): void {
    this.models.clear();
    this.dirty = false;
  }

  public buildInventoryPayload(opts: {
    instanceId: string;
    service: string;
    agentId?: string;
  }): InventoryPayload {
    const payload: InventoryPayload = {
      schema: "zasp.firewall.inventory/v1",
      instance_id: opts.instanceId,
      service: opts.service || "default",
      models: this.snapshotModels(),
      mcp_servers: [],
    };
    if (opts.agentId !== undefined) {
      payload.agent_id = opts.agentId;
    }
    return payload;
  }
}
