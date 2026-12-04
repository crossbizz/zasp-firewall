export class FirewallBlockedError extends Error {
  public readonly ruleId: string;
  public readonly requestId: string | undefined;
  public readonly statusCode: number;
  public readonly retryAfter: number | undefined;

  constructor(
    ruleId: string,
    requestId?: string,
    message?: string,
    statusCode = 403,
    retryAfter?: number,
  ) {
    super(message ?? `Request blocked by zasp-firewall (${ruleId})`);
    this.name = "FirewallBlockedError";
    this.ruleId = ruleId;
    this.requestId = requestId;
    this.statusCode = statusCode;
    this.retryAfter = retryAfter;
  }
}
