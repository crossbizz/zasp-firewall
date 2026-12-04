#include "zasp_firewall.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void assert_contains(const char *haystack, const char *needle, const char *label) {
    if (haystack == NULL || strstr(haystack, needle) == NULL) {
        fprintf(
            stderr,
            "FAIL [%s]: expected '%s' in '%s'\n",
            label,
            needle,
            haystack ? haystack : "(null)"
        );
        exit(1);
    }
}

static void assert_true(int cond, const char *label) {
    if (!cond) {
        fprintf(stderr, "FAIL [%s]\n", label);
        exit(1);
    }
}

int main(void) {
    /* 1. Version & engine lifecycle */
    const char *ver = zasp_version();
    assert_true(ver != NULL && strlen(ver) > 0, "zasp_version non-empty");

    ZaspEngine *engine = zasp_engine_new();
    assert_true(engine != NULL, "zasp_engine_new non-null");

    /* 2. SQL injection: attack blocked, benign allowed */
    char *sqli_block = zasp_engine_check_sql(
        engine,
        "postgres",
        "SELECT * FROM users WHERE id = 1 OR 1=1",
        "[\"1 OR 1=1\"]"
    );
    assert_contains(sqli_block, "\"action\":\"block\"", "sqli block action");
    assert_contains(sqli_block, "\"rule_id\":\"sql_injection\"", "sqli block rule_id");
    zasp_string_free(sqli_block);

    char *sqli_allow = zasp_engine_check_sql(
        engine,
        "postgres",
        "SELECT * FROM users WHERE name = 'O''Brien'",
        "[\"O'Brien\"]"
    );
    assert_contains(sqli_allow, "\"action\":\"allow\"", "sqli benign allow");
    zasp_string_free(sqli_allow);

    /* 3. Shell injection: attack blocked, benign allowed */
    char *shell_block = zasp_engine_check_shell(
        engine,
        "ls /tmp; id",
        "[\"/tmp; id\"]"
    );
    assert_contains(shell_block, "\"action\":\"block\"", "shell block action");
    assert_contains(shell_block, "\"rule_id\":\"shell_injection\"", "shell block rule_id");
    zasp_string_free(shell_block);

    char *shell_allow = zasp_engine_check_shell(
        engine,
        "ls /tmp/report.txt",
        "[\"report.txt\"]"
    );
    assert_contains(shell_allow, "\"action\":\"allow\"", "shell benign allow");
    zasp_string_free(shell_allow);

    /* 4. Path traversal: attack blocked, benign allowed */
    char *path_block = zasp_engine_check_path(
        engine,
        "/var/app/uploads/../../etc/passwd",
        "[\"../../etc/passwd\"]"
    );
    assert_contains(path_block, "\"action\":\"block\"", "path block action");
    assert_contains(path_block, "\"rule_id\":\"path_traversal\"", "path block rule_id");
    zasp_string_free(path_block);

    char *path_allow = zasp_engine_check_path(
        engine,
        "/var/app/uploads/invoice.pdf",
        "[\"invoice.pdf\"]"
    );
    assert_contains(path_allow, "\"action\":\"allow\"", "path benign allow");
    zasp_string_free(path_allow);

    /* 5. SSRF: metadata IP blocked, public IP allowed */
    char *ssrf_block = zasp_engine_check_ssrf(
        engine,
        "http://169.254.169.254/latest/meta-data/",
        "[\"http://169.254.169.254/latest/meta-data/\"]",
        "[\"169.254.169.254\"]"
    );
    assert_contains(ssrf_block, "\"action\":\"block\"", "ssrf block action");
    assert_contains(ssrf_block, "\"rule_id\":\"ssrf\"", "ssrf block rule_id");
    zasp_string_free(ssrf_block);

    char *ssrf_allow = zasp_engine_check_ssrf(
        engine,
        "https://api.example.com/v1/items",
        "[\"https://api.example.com/v1/items\"]",
        "[\"93.184.216.34\"]"
    );
    assert_contains(ssrf_allow, "\"action\":\"allow\"", "ssrf benign allow");
    zasp_string_free(ssrf_allow);

    /* 6. Guardrail PII redaction */
    char *pii = zasp_engine_scan_guardrails(
        engine,
        "input",
        "Customer SSN is 123-45-6789 for verification."
    );
    assert_contains(pii, "\"action\":\"redact\"", "guardrails redact action");
    assert_contains(pii, "\"rule_id\":\"pii.us_ssn\"", "guardrails pii rule_id");
    assert_contains(pii, "[REDACTED:pii.us_ssn]", "guardrails redacted marker");
    zasp_string_free(pii);

    /* 7. Policy TOML live reload + MCP governance */
    const char *policy_toml =
        "[firewall]\n"
        "mode = \"block\"\n"
        "[rules]\n"
        "sql_injection = \"monitor\"\n"
        "[mcp]\n"
        "denied_tool_risks = [\"execute\"]\n";
    int32_t rc_ok = zasp_engine_apply_policy_toml(engine, policy_toml, strlen(policy_toml));
    assert_true(rc_ok == 0, "apply valid policy TOML");

    char *sqli_monitor = zasp_engine_check_sql(
        engine,
        "postgres",
        "SELECT * FROM users WHERE id = 1 OR 1=1",
        "[\"1 OR 1=1\"]"
    );
    assert_contains(sqli_monitor, "\"action\":\"monitor\"", "sqli monitor after policy TOML");
    zasp_string_free(sqli_monitor);

    char *mcp_block = zasp_engine_check_mcp_call(
        engine,
        "{\"server_identity\":\"local-mcp\",\"tool_name\":\"run_shell\",\"tool_risk\":\"execute\"}"
    );
    assert_contains(mcp_block, "\"action\":\"block\"", "mcp denied risk block");
    zasp_string_free(mcp_block);

    char *mcp_allow = zasp_engine_check_mcp_call(
        engine,
        "{\"server_identity\":\"local-mcp\",\"tool_name\":\"list_docs\",\"tool_risk\":\"read\"}"
    );
    assert_contains(mcp_allow, "\"action\":\"allow\"", "mcp benign read allow");
    zasp_string_free(mcp_allow);

    /* Invalid TOML returns -1 and preserves active policy */
    const char *bad_toml = "[unknown_section]\nfoo = 1\n";
    int32_t rc_bad = zasp_engine_apply_policy_toml(engine, bad_toml, strlen(bad_toml));
    assert_true(rc_bad == -1, "invalid policy TOML rejected");

    /* 8. Null pointer handling fails open cleanly without crashing */
    assert_true(zasp_engine_apply_policy_toml(NULL, NULL, 0) == -1, "null toml returns -1");
    assert_true(zasp_engine_apply_remote_config_json(NULL, NULL, 0) == -1, "null json returns -1");

    char *null_sql = zasp_engine_check_sql(NULL, NULL, NULL, NULL);
    assert_contains(null_sql, "\"action\":\"allow\"", "null sql fails open");
    zasp_string_free(null_sql);

    char *null_guard = zasp_engine_scan_guardrails(NULL, NULL, NULL);
    assert_contains(null_guard, "\"action\":\"allow\"", "null guardrails fails open");
    zasp_string_free(null_guard);

    char *null_mcp = zasp_engine_check_mcp_call(NULL, NULL);
    assert_contains(null_mcp, "\"action\":\"allow\"", "null mcp fails open");
    zasp_string_free(null_mcp);

    zasp_string_free(NULL);
    zasp_engine_free(engine);
    zasp_engine_free(NULL);

    printf("c_smoke: ALL CHECKS PASSED (zasp_version=%s)\n", ver);
    return 0;
}
