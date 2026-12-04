# Protection Rules

All detection logic lives in `crates/zasp-core` (pure Rust, zero I/O, zero threads). Both Python and Node.js agents send sink payloads and request inputs to the same core engine, so verdicts match across languages.

Classic sink rules are input-correlated: they act only when a value captured from the current HTTP request (query, path, headers, cookies, or body) appears in the sink argument and alters its structure. Static application code never triggers classic rules.

## Classic runtime rules

### SQL injection (`sql_injection`)

- **Default mode**: `block`
- **Dialects**: `postgres`, `mysql`, `sqlite`, `generic`

Uses a dialect-aware SQL lexer to check token boundaries where captured request inputs appear inside a SQL string. Blocks when user input:

1. Breaks out of a string literal or quoted identifier.
2. Introduces an unclosed quote, unclosed comment, statement terminator (`;`), or SQL comment (`--`, `/*`, `#` in MySQL).
3. Injects multi-token SQL structure (boolean operators, `UNION`, clauses, functions, subqueries) outside a single literal or identifier.

Allowed by design:

- Parameterized queries (`SELECT * FROM users WHERE name = $1` or `?`) with bound parameters.
- Pure single-scalar identifiers and integers.
- Benign values with apostrophes when properly escaped or parameterized (for example `O'Reilly` inside `'O''Reilly'` or as a bound parameter).

### Shell injection (`shell_injection`)

- **Default mode**: `block`
- **Modes**: shell strings (`sh`, `bash`, `cmd`, `powershell`) and argument vectors (`argv`)

Handles shell strings and argument arrays differently:

- **Shell mode** (`subprocess.run(..., shell=True)`, `os.system`, `child_process.exec`): tokenizes the command and blocks when user input breaks quoting, introduces pipes/operators/redirections/newlines/subshells/command substitutions, splits across tokens, or injects an unquoted CLI flag before `--`.
- **Argv mode** (`subprocess.run([...], shell=False)`, `execFile`, `spawn`): never blocks shell metacharacters (`;`, `|`, `$()`) inside positional data arguments because no shell interprets them. Blocks only when user input controls the executable (`argv[0]`), injects an option flag before `--`, or passes an injectable string to a shell interpreter (`sh -c`, `cmd /c`, `powershell -Command`).

### Path traversal (`path_traversal`)

- **Default mode**: `block`
- **Dialects**: `posix`, `windows`

Decodes multi-layer URL encodings (including double-encoded `%252e%252e%252f`), overlong UTF-8 sequences, fullwidth Unicode slash and dot homoglyphs, null-byte truncation, Windows backslashes, drive letters, UNC/device prefixes (`\\?\`, `\\server\share`), Tomcat `;` path parameters (`..;`), and paths pre-normalized by `path.join` or `path.resolve`. Blocks when user input escapes the intended base path or introduces an absolute/UNC target.

### SSRF (`ssrf`)

- **Default mode**: `block`

Blocks outbound requests correlated with user input when either:

1. The URL uses a dangerous non-HTTP(S) scheme (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`, etc.).
2. The target hostname or resolved IP belongs to loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, carrier-grade NAT (`100.64.0.0/10`), link-local and cloud metadata (`169.254.0.0/16`, `169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), IPv4-mapped IPv6 addresses, or multicast/reserved ranges.

Checks run both before DNS resolution (catching literal private IPs and internal hostnames) and after resolution / at TCP connect time and on HTTP redirects to prevent DNS rebinding and redirect bypasses.

### NoSQL injection (`nosql_injection`)

- **Default mode**: `block`
- **Sinks**: `pymongo`, `motor`, `mongodb`

Blocks when captured user input introduces MongoDB operator keys (`$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$regex`, `$or`, `$where`, `$expr`, `$function`, `$accumulator`, `$lookup`, `$merge`, `$out`, `$set`, etc.) into a query, update, or aggregation pipeline, or injects JavaScript syntax inside `$where` or `$function`. Static application operators and plain scalar values containing `$` (such as `"$100 price"`) are allowed.

### Prototype pollution (`prototype_pollution`)

- **Default mode**: `block`
- **Sinks**: Node.js ingress JSON bodies, query strings, and URL-encoded forms

Inspects object and parameter keys for JavaScript prototype mutation paths (`__proto__`, `constructor.prototype`, `Object.prototype`, bracket/dot `prototype[...]` paths, URL-encoded and Unicode-escaped variants). Ignores benign prose or scalar values that contain words like `"prototype"` or `"constructor"`.

## AI guardrails

`zasp-core` ships 11 linear-time guardrail rules applied to LLM prompts (`input`), model completions (`output`), and external tool/RAG outputs (`tool_result`).

| Rule ID | Category | Default (`input` / `output`) | Default (`tool_result`) |
| --- | --- | --- | --- |
| `secret.private_key` | Secret | `block` | `block` |
| `secret.aws_access_key` | Secret | `block` | `block` |
| `secret.generic_api_key` | Secret | `redact` | `redact` |
| `pii.us_ssn` | PII | `redact` | `redact` |
| `pii.credit_card` | PII | `redact` | `redact` |
| `pii.email` | PII | `redact` | `redact` |
| `pii.phone` | PII | `redact` | `redact` |
| `injection.instruction_override` | Prompt injection | `monitor` | `block` |
| `injection.role_switch` | Prompt injection | `monitor` | `block` |
| `injection.prompt_extraction` | Prompt injection | `monitor` | `block` |
| `injection.jailbreak` | Prompt injection | `monitor` | `block` |

- **Precedence**: When multiple rules match the same text, `block` overrides `redact`, and `redact` overrides `monitor`.
- **Deterministic redaction**: Matched spans are replaced with `[REDACTED:<rule id>]` (for example `[REDACTED:pii.us_ssn]` or `[REDACTED:secret.generic_api_key]`). Existing `[REDACTED:...]` tokens are skipped so repeated scans are idempotent.
- **Credit card validation**: `pii.credit_card` validates candidates with the Luhn algorithm to avoid redacting arbitrary 16-digit IDs.

### Cross-chunk streaming redaction

Streaming LLM hooks wrap response streams with the Rust `StreamScanner`, which holds back up to 256 bytes at UTF-8 character boundaries before emitting each chunk and flushes remaining text on stream finish. If a secret, SSN, or credit card number is split across two or more SSE chunks, the emitted stream is redacted identically to a non-streaming response.

### Indirect prompt injection on tool results

Prompt-injection heuristics default to `monitor` on direct user prompts to avoid blocking legitimate discussion about prompts or security. When text arrives in a `tool_result` role or block (OpenAI `tool`/`function` messages, Anthropic `tool_result`/`document`/`search_result` blocks, Bedrock/Gemini/Mistral tool outputs, LangChain tool outputs, or untrusted `<tool_output>` / `<retrieved_context>` tags), `injection.*` rules automatically escalate to `block` (unless global mode is `monitor` or overridden via `[guardrails].tool_result_injection_mode`).

### Optional ONNX prompt-injection classifier

For teams that want ML scoring alongside heuristics, optional packages bundle a SHA-256-pinned offline ONNX model (`prompt_injection_v1.onnx`):

- Python: `pip install "zasp-firewall[ml]"` (`zasp_firewall.ml.OnnxPromptInjectionClassifier`)
- Node.js: `npm install @zasp/firewall-ml` (`OnnxPromptInjectionClassifier`, runs inference in `worker_threads` off the event loop)

The classifier computes a score in `[0.0, 1.0]` within a 20 ms default deadline and passes the score to `zasp-core` (`ml.prompt_injection`, default mode `monitor`, default threshold `0.50`, escalates to `block` on `tool_result`). Timeouts or runtime errors fail open.

## MCP governance

MCP hooks inspect `tools/list` responses and `tools/call` invocations across stdio, Streamable HTTP, and SSE transports (plus LangChain tools under server identity `"langchain"`).

| Rule ID | Default mode | Trigger |
| --- | --- | --- |
| `mcp.server_blocked` | `block` | Server matches a `status = "blocked"` entry in `[[mcp.registry]]` |
| `mcp.server_unapproved` | `block` | Server is not `approved` and `unapproved_servers = "refuse"` |
| `mcp.tool_risk_denied` | `block` | Tool risk class is in `denied_tool_risks` or exceeds `max_risk` |
| `mcp.tool_role_denied` | `block` | Caller role (from `set_user`/`setUser`) is denied by `deny_tools`, missing from `allow_tools` under `default_deny`, or violates role risk limits |
| `mcp.tool_description_poisoned` | `block` | Tool description or JSON Schema field description contains hidden prompt-injection or credential-exfiltration instructions |

### Tool risk classification

Each tool is classified into one of 7 risk classes (ordered low to high): `read`, `network`, `write`, `destructive`, `credentials`, `execute`, and `unclassified`.

Classification precedence:

1. Explicit policy override in `[mcp.tool_risks]` (`"server:tool"` then `"tool"`) or `[[mcp.registry]].tool_risks`.
2. Tool name tokenization (`exec_shell` -> `execute`, `get_credentials` -> `credentials`, `delete_note` -> `destructive`, `write_file` -> `write`, `http_fetch` -> `network`, `read_note` -> `read`) combined with MCP `ToolAnnotations` (`destructiveHint`, `openWorldHint`, `readOnlyHint`). An untrusted server's `readOnlyHint = true` cannot downgrade a dangerous tool name.

### Graceful MCP errors and `tools/list` filtering

- When `tools/call` is blocked on an MCP client or server, the hook returns a standard MCP `CallToolResult` with `isError=True` and the request ID (never the rule ID or policy details) so the LLM can continue instead of crashing the agent loop.
- When `tools/list` runs, denied tools and tools with poisoned descriptions or schema fields are removed from the list before the model sees them.
- When `scan_arguments = true` (default), tool call arguments are also scanned by AI guardrails.

## Ingress controls and attack waves

All ingress controls run in middleware before route handlers and use zero-cost fast paths when unconfigured:

- **IP/CIDR blocking (`ingress.blocked_ip`)**: strict IPv4/IPv6 CIDR matching. Only trusts `X-Forwarded-For` when `trust_forwarded_headers = true` and the immediate peer IP matches `trusted_proxies`.
- **Bot and scanner blocking (`ingress.blocked_bot`)**: case-insensitive User-Agent substring matching against `blocked_bots`, plus 16 built-in scanner signatures (`sqlmap`, `nikto`, `acunetix`, `masscan`, `nessus`, `nmap`, `zgrab`, `gobuster`, `dirbuster`, `wfuzz`, `ffuf`, `nuclei`, `wpscan`, `burpsuite`, `havij`, `openvas`) when `block_known_scanners = true`.
- **User blocking (`ingress.blocked_user`)**: checked immediately when application code calls `set_user(id)` / `setUser(id)`.
- **Per-route rate limiting (`ingress.rate_limit`)**: deterministic fixed-window counters keyed by `ip`, `user`, or `ip_or_user` with a 10,000-bucket ceiling and oldest-bucket eviction (preventing memory growth under IP rotation). Returns HTTP `429 Too Many Requests` with a `Retry-After` header.
- **Attack waves (`ingress.attack_wave`)**: sliding-window correlator per source (default: 5 detections in 60 seconds, 300-second cooldown). Defaults to `monitor` mode so shared NAT IPs are not blocked unexpectedly; emits one correlated event per wave. Opt into blocking with `[attack_wave] mode = "block"`.

## Multi-tenant SQL IDOR (`tenant_idor`)

When `[tenant_idor].protected_tables` is configured and the request calls `set_tenant(tenant_id)` / `setTenant(tenantId)`, `zasp-core` parses SQL statements referencing a protected table into an AST (`sqlparser`) and verifies that `SELECT`, `UPDATE`, and `DELETE` queries constrain the table's tenant column (default `tenant_id`) to the active tenant (supporting literals, positional `$1`/`?` parameters, and named parameters).

- Defaults to `monitor` mode so teams can roll out safely before switching to `mode = "block"`.
- Queries not mentioning a protected table skip parsing via a fast substring check.
- Unparseable SQL always fails open (allowed) and increments the core `unparseable_sql_count` metric.
