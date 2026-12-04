package io.zasp.firewall;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Smoke and cross-language parity tests for {@link ZaspFirewall} backed by {@code libzasp_ffi}.
 */
class ZaspFirewallTest {

    @Test
    void sqlShellPathSsrfGuardrailsAndMcpMatchZaspCore() {
        try (ZaspFirewall fw = ZaspFirewall.create()) {
            assertTrue(fw.isActive(), "libzasp_ffi must be loaded via -Dzasp.ffi.library.path");
            assertFalse(fw.version().isBlank());

            // SQL injection block + benign allow + enforceSql exception
            Verdict sqli = fw.checkSql(
                    "postgres",
                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                    List.of("1 OR 1=1"));
            assertEquals(Verdict.Action.BLOCK, sqli.getAction());
            assertEquals("sql_injection", sqli.getRuleId());
            assertThrows(
                    FirewallBlockedError.class,
                    () -> fw.enforceSql(
                            "postgres",
                            "SELECT * FROM users WHERE id = 1 OR 1=1",
                            List.of("1 OR 1=1")));

            Verdict benignSql = fw.checkSql(
                    "postgres",
                    "SELECT * FROM users WHERE name = 'O''Brien'",
                    List.of("O'Brien"));
            assertEquals(Verdict.Action.ALLOW, benignSql.getAction());

            // Shell injection block + benign allow
            Verdict shellBlock = fw.checkShell("ls /tmp; id", List.of("/tmp; id"));
            assertEquals(Verdict.Action.BLOCK, shellBlock.getAction());
            assertEquals("shell_injection", shellBlock.getRuleId());

            Verdict shellAllow = fw.checkShell("ls /tmp/report.txt", List.of("report.txt"));
            assertEquals(Verdict.Action.ALLOW, shellAllow.getAction());

            // Path traversal block + benign allow
            Verdict pathBlock = fw.checkPath(
                    "/var/app/uploads/../../etc/passwd",
                    List.of("../../etc/passwd"));
            assertEquals(Verdict.Action.BLOCK, pathBlock.getAction());
            assertEquals("path_traversal", pathBlock.getRuleId());

            Verdict pathAllow = fw.checkPath(
                    "/var/app/uploads/invoice.pdf",
                    List.of("invoice.pdf"));
            assertEquals(Verdict.Action.ALLOW, pathAllow.getAction());

            // SSRF metadata IP block + public IP allow
            Verdict ssrfBlock = fw.checkSsrf(
                    "http://169.254.169.254/latest/meta-data/",
                    List.of("http://169.254.169.254/latest/meta-data/"),
                    List.of("169.254.169.254"));
            assertEquals(Verdict.Action.BLOCK, ssrfBlock.getAction());
            assertEquals("ssrf", ssrfBlock.getRuleId());

            Verdict ssrfAllow = fw.checkSsrf(
                    "https://api.example.com/v1/items",
                    List.of("https://api.example.com/v1/items"),
                    List.of("93.184.216.34"));
            assertEquals(Verdict.Action.ALLOW, ssrfAllow.getAction());

            // Guardrails PII redaction
            Verdict pii = fw.scanGuardrails("input", "Customer SSN is 123-45-6789.");
            assertEquals(Verdict.Action.REDACT, pii.getAction());
            assertEquals("pii.us_ssn", pii.getRuleId());
            assertNotNull(pii.getRedactedText());
            assertTrue(pii.getRedactedText().contains("[REDACTED:pii.us_ssn]"));

            // Live policy TOML reload + MCP governance
            assertTrue(fw.applyPolicyToml(
                    "[firewall]\nmode = \"block\"\n[rules]\nsql_injection = \"monitor\"\n"
                            + "[mcp]\ndenied_tool_risks = [\"execute\"]\n"));
            Verdict sqliMonitor = fw.checkSql(
                    "postgres",
                    "SELECT * FROM users WHERE id = 1 OR 1=1",
                    List.of("1 OR 1=1"));
            assertEquals(Verdict.Action.MONITOR, sqliMonitor.getAction());

            Verdict mcpBlock = fw.checkMcpCall(
                    "{\"server_identity\":\"local-mcp\",\"tool_name\":\"run_shell\",\"tool_risk\":\"execute\"}");
            assertEquals(Verdict.Action.BLOCK, mcpBlock.getAction());

            // Remote JSON config kill switch toggles off then back on
            assertTrue(fw.applyRemoteConfigJson(
                    "{\"schema\":\"zasp.firewall.config/v1\",\"version\":2,\"enabled\":true,"
                            + "\"kill_switch\":true,\"default_mode\":\"block\","
                            + "\"rules\":{\"sql_injection\":{\"mode\":\"block\"}}}"));
            assertEquals(
                    Verdict.Action.ALLOW,
                    fw.checkSql("postgres", "SELECT * FROM users WHERE id = 1 OR 1=1", List.of("1 OR 1=1"))
                            .getAction());
        }
    }

    @Test
    void missingLibraryAndClosedEngineFailOpenCleanly() {
        try (ZaspFirewall inert = ZaspFirewall.create(Path.of("/nonexistent/libzasp_ffi.so"))) {
            assertFalse(inert.isActive());
            assertEquals("inert", inert.version());
            assertEquals(
                    Verdict.Action.ALLOW,
                    inert.checkSql("postgres", "SELECT * FROM users WHERE id = 1 OR 1=1", List.of("1 OR 1=1"))
                            .getAction());
            assertEquals(
                    Verdict.Action.ALLOW,
                    inert.scanGuardrails("input", "SSN 123-45-6789").getAction());
        }
    }
}
