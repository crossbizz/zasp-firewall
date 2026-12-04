package io.zasp.firewall;

/**
 * Thrown when {@code zasp-core} instructs the firewall to block an operation.
 */
public final class FirewallBlockedError extends RuntimeException {
    private final String ruleId;
    private final String sink;

    public FirewallBlockedError(String ruleId, String sink) {
        super(buildMessage(ruleId, sink));
        this.ruleId = ruleId;
        this.sink = sink;
    }

    private static String buildMessage(String ruleId, String sink) {
        String r = (ruleId != null && !ruleId.isEmpty()) ? ruleId : "unknown";
        String s = (sink != null && !sink.isEmpty()) ? sink : "sink";
        return "Request blocked by zasp-firewall (" + r + " at " + s + ")";
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getSink() {
        return sink;
    }
}
