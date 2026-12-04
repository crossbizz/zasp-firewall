#ifndef ZASP_FIREWALL_H
#define ZASP_FIREWALL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle to a thread-safe `zasp-core` detection engine. */
typedef struct ZaspEngine ZaspEngine;

/**
 * Return the static null-terminated semantic version string of `zasp-core`.
 * Caller MUST NOT free the returned pointer.
 */
const char *zasp_version(void);

/**
 * Create a new `ZaspEngine` configured with secure built-in defaults.
 * Returns NULL only on unrecoverable internal error.
 */
ZaspEngine *zasp_engine_new(void);

/**
 * Free a `ZaspEngine` created by `zasp_engine_new`. Safe to call with NULL.
 */
void zasp_engine_free(ZaspEngine *engine);

/**
 * Parse, validate, and atomically apply a `zasp-firewall.toml` document.
 * Returns 0 on success, -1 on validation error or NULL input (previous policy stays intact).
 */
int32_t zasp_engine_apply_policy_toml(
    ZaspEngine *engine,
    const char *toml_utf8,
    size_t len
);

/**
 * Strictly validate and atomically apply a remote `zasp.firewall.config/v1` JSON document.
 * Returns 0 on success, -1 on validation error or NULL input (previous policy stays intact).
 */
int32_t zasp_engine_apply_remote_config_json(
    ZaspEngine *engine,
    const char *json_utf8,
    size_t len
);

/**
 * Evaluate a SQL query against user inputs (`inputs_json` is a UTF-8 JSON array of strings).
 * Returns a heap-allocated UTF-8 JSON verdict object that MUST be freed with `zasp_string_free`.
 * Fails open (`{"action":"allow"}`) on NULL pointers or invalid JSON.
 */
char *zasp_engine_check_sql(
    const ZaspEngine *engine,
    const char *dialect,
    const char *sql,
    const char *inputs_json
);

/**
 * Evaluate a shell command string against user inputs (`inputs_json` is a JSON array of strings).
 * Returns a heap-allocated UTF-8 JSON verdict that MUST be freed with `zasp_string_free`.
 */
char *zasp_engine_check_shell(
    const ZaspEngine *engine,
    const char *command,
    const char *inputs_json
);

/**
 * Evaluate a filesystem path against user inputs (`inputs_json` is a JSON array of strings).
 * Returns a heap-allocated UTF-8 JSON verdict that MUST be freed with `zasp_string_free`.
 */
char *zasp_engine_check_path(
    const ZaspEngine *engine,
    const char *path,
    const char *inputs_json
);

/**
 * Evaluate an outbound URL + optional resolved IPs JSON array against user inputs.
 * Returns a heap-allocated UTF-8 JSON verdict that MUST be freed with `zasp_string_free`.
 */
char *zasp_engine_check_ssrf(
    const ZaspEngine *engine,
    const char *url,
    const char *inputs_json,
    const char *resolved_ips_json
);

/**
 * Scan AI prompt/response/tool-result text (`direction`: "input" | "output" | "tool_result").
 * Returns a heap-allocated UTF-8 JSON verdict (including `redacted_text` on redaction)
 * that MUST be freed with `zasp_string_free`.
 */
char *zasp_engine_scan_guardrails(
    const ZaspEngine *engine,
    const char *direction,
    const char *text
);

/**
 * Authorize an MCP tool call using a UTF-8 JSON request object:
 * `{ "server_identity": "...", "tool_name": "...", "role"?: "...",
 *    "tool_risk"?: "...", "tool_description"?: "...", "arguments_text"?: "..." }`.
 * Returns a heap-allocated UTF-8 JSON verdict that MUST be freed with `zasp_string_free`.
 */
char *zasp_engine_check_mcp_call(
    const ZaspEngine *engine,
    const char *request_json
);

/**
 * Free a heap-allocated string returned by any `zasp_engine_*` function.
 * Safe to call with NULL.
 */
void zasp_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* ZASP_FIREWALL_H */
