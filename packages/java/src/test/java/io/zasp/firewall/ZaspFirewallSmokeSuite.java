package io.zasp.firewall;

import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * Zero-dependency FFM verification suite shared by JUnit 5 ({@link ZaspFirewallTest}) and
 * offline {@code javac}/{@code java} execution inside {@code cargo test --workspace}.
 */
public final class ZaspFirewallSmokeSuite {
    private ZaspFirewallSmokeSuite() {}

    public static void main(String[] args) {
        assertCoreSinksAndPolicy();
        assertMissingLibraryAndClosedEngineFailOpen();
        System.out.println("ALL JAVA FFM CHECKS PASSED");
    }

    public static void assertCoreSinksAndPolicy() {
        try (ZaspFirewall fw = ZaspFirewall.create()) {
            checkTrue(fw.isActive(), "libzasp_ffi must be loaded via -Dzasp.ffi.library.path");
            checkFalse(fw.version().isBlank(), "zasp_version must not be blank");

            // SQL injection block + benign allow + enforceSql exception
            Verdict sqli = fw.checkSql(
                    "postgres",
                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                    List.of("1 OR 1=1"));
            checkEquals(Verdict.Action.BLOCK, sqli.getAction(), "sqli action");
            checkEquals("sql_injection", sqli.getRuleId(), "sqli ruleId");
            assertEnforceSqlThrows(fw);

            Verdict benignSql = fw.checkSql(
                    "postgres",
                    "SELECT * FROM users WHERE name = 'O''Brien'",
                    List.of("O'Brien"));
            checkEquals(Verdict.Action.ALLOW, benignSql.getAction(), "benign sql action");

            // Shell injection block + benign allow
            Verdict shellBlock = fw.checkShell("ls /tmp; id", List.of("/tmp; id"));
            checkEquals(Verdict.Action.BLOCK, shellBlock.getAction(), "shell block action");
            checkEquals("shell_injection", shellBlock.getRuleId(), "shell ruleId");

            Verdict shellAllow = fw.checkShell("ls /tmp/report.txt", List.of("report.txt"));
            checkEquals(Verdict.Action.ALLOW, shellAllow.getAction(), "shell allow action");

            // Path traversal block + benign allow
            Verdict pathBlock = fw.checkPath(
                    "/var/app/uploads/../../etc/passwd",
                    List.of("../../etc/passwd"));
            checkEquals(Verdict.Action.BLOCK, pathBlock.getAction(), "path block action");
            checkEquals("path_traversal", pathBlock.getRuleId(), "path ruleId");

            Verdict pathAllow = fw.checkPath(
                    "/var/app/uploads/invoice.pdf",
                    List.of("invoice.pdf"));
            checkEquals(Verdict.Action.ALLOW, pathAllow.getAction(), "path allow action");

            // SSRF metadata IP block + public IP allow
            Verdict ssrfBlock = fw.checkSsrf(
                    "http://169.254.169.254/latest/meta-data/",
                    List.of("http://169.254.169.254/latest/meta-data/"),
                    List.of("169.254.169.254"));
            checkEquals(Verdict.Action.BLOCK, ssrfBlock.getAction(), "ssrf block action");
            checkEquals("ssrf", ssrfBlock.getRuleId(), "ssrf ruleId");

            Verdict ssrfAllow = fw.checkSsrf(
                    "https://api.example.com/v1/items",
                    List.of("https://api.example.com/v1/items"),
                    List.of("93.184.216.34"));
            checkEquals(Verdict.Action.ALLOW, ssrfAllow.getAction(), "ssrf allow action");

            // Guardrails PII redaction
            Verdict pii = fw.scanGuardrails("input", "Customer SSN is 123-45-6789.");
            checkEquals(Verdict.Action.REDACT, pii.getAction(), "pii action");
            checkEquals("pii.us_ssn", pii.getRuleId(), "pii ruleId");
            checkTrue(pii.getRedactedText() != null, "pii redactedText must not be null");
            checkTrue(
                    pii.getRedactedText().contains("[REDACTED:pii.us_ssn]"),
                    "pii redactedText must contain [REDACTED:pii.us_ssn]");

            // Live policy TOML reload + MCP governance
            checkTrue(
                    fw.applyPolicyToml(
                            "[firewall]\nmode = \"block\"\n[rules]\nsql_injection = \"monitor\"\n"
                                    + "[mcp]\ndenied_tool_risks = [\"execute\"]\n"),
                    "applyPolicyToml must succeed");
            Verdict sqliMonitor = fw.checkSql(
                    "postgres",
                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                    List.of("1 OR 1=1"));
            checkEquals(Verdict.Action.MONITOR, sqliMonitor.getAction(), "sqli monitor action");

            Verdict mcpBlock = fw.checkMcpCall(
                    "{\"server_identity\":\"local-mcp\",\"tool_name\":\"run_shell\",\"tool_risk\":\"execute\"}");
            checkEquals(Verdict.Action.BLOCK, mcpBlock.getAction(), "mcp block action");

            // Remote JSON config kill switch toggles off then back on
            checkTrue(
                    fw.applyRemoteConfigJson(
                            "{\"schema\":\"zasp.firewall.config/v1\",\"version\":2,\"enabled\":true,"
                                    + "\"kill_switch\":true,\"default_mode\":\"block\","
                                    + "\"rules\":{\"sql_injection\":{\"mode\":\"block\"}}}"),
                    "applyRemoteConfigJson kill_switch=true must succeed");
            checkEquals(
                    Verdict.Action.ALLOW,
                    fw.checkSql(
                                    "postgres",
                                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                                    List.of("1 OR 1=1"))
                            .getAction(),
                    "kill switch allow action");
            checkTrue(
                    fw.applyRemoteConfigJson(
                            "{\"schema\":\"zasp.firewall.config/v1\",\"version\":3,\"enabled\":true,"
                                    + "\"kill_switch\":false,\"default_mode\":\"block\","
                                    + "\"rules\":{\"sql_injection\":{\"mode\":\"block\"}}}"),
                    "applyRemoteConfigJson kill_switch=false must succeed");
            checkEquals(
                    Verdict.Action.BLOCK,
                    fw.checkSql(
                                    "postgres",
                                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                                    List.of("1 OR 1=1"))
                            .getAction(),
                    "re-enabled block action");
        }
    }

    public static void assertMissingLibraryAndClosedEngineFailOpen() {
        try (ZaspFirewall inert = ZaspFirewall.create(Path.of("/nonexistent/libzasp_ffi.so"))) {
            checkFalse(inert.isActive(), "missing library must yield inert firewall");
            checkEquals("inert", inert.version(), "inert version");
            checkEquals(
                    Verdict.Action.ALLOW,
                    inert.checkSql(
                                    "postgres",
                                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                                    List.of("1 OR 1=1"))
                            .getAction(),
                    "inert sql fail-open");
            checkEquals(
                    Verdict.Action.ALLOW,
                    inert.scanGuardrails("input", "SSN 123-45-6789").getAction(),
                    "inert guardrail fail-open");
        }

        ZaspFirewall closedFw = ZaspFirewall.create();
        checkTrue(closedFw.isActive(), "engine must start active before close");
        closedFw.close();
        checkFalse(closedFw.isActive(), "closed engine must not be active");
        checkEquals("inert", closedFw.version(), "closed engine version");
        checkEquals(
                Verdict.Action.ALLOW,
                closedFw.checkSql(
                                "postgres",
                                "SELECT * FROM users WHERE id = 1 OR 1=1",
                                List.of("1 OR 1=1"))
                        .getAction(),
                "closed engine sql fail-open");
    }

    private static void assertEnforceSqlThrows(ZaspFirewall fw) {
        try {
            fw.enforceSql(
                    "postgres",
                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                    List.of("1 OR 1=1"));
        } catch (FirewallBlockedError expected) {
            checkEquals("sql_injection", expected.getRuleId(), "FirewallBlockedError ruleId");
            checkEquals("sql", expected.getSink(), "FirewallBlockedError sink");
            return;
        }
        throw new AssertionError("Expected FirewallBlockedError from enforceSql");
    }

    private static void checkTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Expected true: " + message);
        }
    }

    private static void checkFalse(boolean condition, String message) {
        if (condition) {
            throw new AssertionError("Expected false: " + message);
        }
    }

    private static void checkEquals(Object expected, Object actual, String message) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(message + " expected <" + expected + "> but was <" + actual + ">");
        }
    }
}
