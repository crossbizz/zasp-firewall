export class FirewallBlockedError extends Error {
  public readonly ruleId: string;
  public readonly requestId: string | undefined;

  constructor(ruleId: string, requestId?: string, message?: string) {
    super(message ?? `Request blocked by zasp-firewall (${ruleId})`);
    this.name = "FirewallBlockedError";
    this.ruleId = ruleId;
    this.requestId = requestId;
  }
}
