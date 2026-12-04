# MCP Governance Example

Self-contained Python demo showing MCP role-based tool authorization and `tools/list` description-poisoning filtering using a local stdio MCP server and `zasp-firewall.toml`.

What it shows:

1. `tools/list` for a `viewer` strips `delete_note` (denied by role and risk) and `poisoned_helper` (hidden prompt-injection instructions in its docstring), leaving only `read_note`.
2. `viewer` calling `read_note` succeeds (`isError=False`).
3. `viewer` calling `delete_note` is blocked with a normal MCP `CallToolResult(isError=True)` so the agent loop stays intact.
4. `admin` calling `delete_note` succeeds (`isError=False`).

## Run

From a repository checkout:

```bash
.venv/bin/python examples/mcp-governance/demo.py
```

With installed packages (`pip install zasp-firewall mcp`):

```bash
python examples/mcp-governance/demo.py
```
