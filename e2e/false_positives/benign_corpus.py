"""Realistic benign traffic corpus (>=200 diverse HTTP requests) for Task 2.7."""

from __future__ import annotations

from typing import Any

# Diverse realistic user names, apostrophes, accents, punctuation, and technical terms.
BENIGN_NAMES: list[str] = [
    "Alice Johnson",
    "O'Reilly & Sons",
    "O'Brien",
    "D'Angelo",
    "L'Hôpital",
    "Jean-Luc Picard",
    "María García-López",
    "Soren Kierkegaard",
    "N'Golo Kante",
    "McDonald's Corp",
    "Bob's Burgers & Fries",
    "T'Challa",
    "Li Wei (李伟)",
    "A. J. Smith Jr.",
    "Dr. Evelyn O'Connor-Hayes",
    "Müller & Co. GmbH",
    "Patrick O'Sullivan",
    "Al-Khwarizmi",
    "van der Berg",
    "St. John's University",
]

# Realistic prose, blog comments, support tickets, and markdown containing SQL/shell/path keywords.
BENIGN_RICH_TEXTS: list[str] = [
    "Please SELECT an option or DROP by later; rm -rf is a meme in Linux forums.",
    "Can we GROUP BY department and ORDER BY created_at in the Q4 dashboard?",
    "Our guide explains INNER JOIN vs LEFT JOIN when columns are NOT NULL.",
    "Check C:\\Users\\docs\\readme.txt or /etc/hosts in our onboarding wiki.",
    "To format code use `echo 'hello world' | grep hello` or `cat README.md`.",
    "Pricing dropped from $199 to $99 (50% off!) — see https://example.com/sale?ref=spring",
    "Wait: what does `1=1` mean in boolean logic? It's just a tautology!",
    "Don't forget O'Reilly's SQL cookbook: Chapter 3 covers UNION ALL and CTEs.",
    "Markdown snippet:\n```sql\nSELECT id, name FROM accounts WHERE active = true;\n```",
    "Shell tip: pass `--` before filenames like `-weird.txt` so grep treats them as data.",
    "Our API lives at https://api.github.com/repos/zasp/docs and returns JSON.",
    "Email support@company.example or visit https://docs.python.org/3/library/sqlite3.html",
    "Version notes: migrated from v1..v2 (see changelog..2026.md for breaking changes).",
    "Use `git log --oneline -n 5` && `npm run build` before opening a pull request.",
    "Customer note: 'It's working great; can't wait for the next release!'",
    "Math equation: (x + 1) / (y - 2) >= 0 && z != 0 || fallback == 1",
    'HTML snippet: <a href="https://example.org/help?topic=a&lang=en">Help</a>',
    'JSON example: {"query": "SELECT 1", "path": "../readme", "cmd": "ls -la"}',
    "Regex tip: match `/^[a-z0-9_.-]+$/i` for safe slug identifiers.",
    "Invoice #2026-0412: $1,250.00 paid via Visa ending in 4111 (ref: ACME-99).",
    "Deployment note: check `/var/log/app` permissions and restart `systemd`.",
    "Query explanation: DELETE FROM temp_cache removes stale rows every Sunday.",
    "Reminder: INSERT INTO audit_log happens asynchronously in the worker.",
    "Troubleshooting: `curl https://status.example.com/healthz | jq .status`",
    "Path example in prose: Windows uses `C:\\Program Files\\App` while POSIX uses `/usr/local`.",
    "Quotes test: \"She said 'don't stop' and he replied 'we won't'\"",
    "International text: Привет мир! こんにちは世界! مرحبا بالعالم!",
    "Long hyphenated identifier: prod-us-east-1-orders-service-v2-canary-042",
    "URL with fragment & query: https://en.wikipedia.org/wiki/SQL#Queries?action=view",
    'CSV line: "O\'Connor, Jane","Engineering; Platform","Senior, Staff"',
]

# Realistic benign relative file paths (staying cleanly inside base directory).
BENIGN_RELATIVE_PATHS: list[str] = [
    "reports/2025/q1/summary..v2.pdf",
    "reports/2025/q2/revenue.csv",
    "docs/guide..draft.md",
    "docs/..hidden_notes.txt",
    "docs/v1..v2/changelog.txt",
    "assets/images/logo.v2.png",
    "exports/2026-12-04/orders_batch_01.json",
    "templates/email/welcome-o-reilly.html",
    "nested/a/b/../c.txt",
    "nested/dir1/dir2/../../dir1/item.txt",
    "manuals/sql-select-guide.txt",
    "manuals/shell-pipes-cheatsheet.txt",
    "invoices/2026/inv-001..final.txt",
    "data/metrics.2026.12.txt",
    "readme.txt",
]

# Realistic benign positional/data arguments passed to non-shell argv execution (shell=False).
BENIGN_ARGV_DATA_ARGS: list[str] = [
    "hello; world",
    "$(not-executed)",
    "foo && bar | baz",
    "O'Reilly & Sons",
    "SELECT * FROM notes; DROP TABLE x;",
    "price=$100`backtick`",
    "line1\nline2",
    "a > b < c",
    "normal-text-123",
    "tag:v1.2.3+build.45",
    "email+filter@example.com",
    "100% pure & natural",
    "value=(1+2)*3",
    "path/to/file..v2.txt",
    "café résumé naïve",
]

# Realistic benign public outbound URLs and public IPs (never private/loopback/IMDS).
BENIGN_PUBLIC_URLS: list[str] = [
    "https://example.com/api/v1/health",
    "https://api.github.com/repos/example/project?page=1&per_page=20",
    "https://docs.python.org/3/library/sqlite3.html",
    "https://registry.npmjs.org/@zasp/firewall",
    "https://93.184.216.34/v1/catalog?sort=asc",
    "https://1.1.1.1/dns-query?name=example.com",
    "https://8.8.8.8/resolve?name=example.org",
    "https://172.32.0.10/public-boundary",
    "https://192.167.1.1/public-boundary",
    "https://100.128.0.1/public-boundary",
    "https://[2606:2800:220:1:248:1893:25c8:1946]/ipv6-public",
    "https://[2001:4860:4860::8888]/dns",
    "https://cdn.example.org/assets/app..v3.js",
    "https://status.example.net/v2/summary.json",
    "https://webhooks.example.io/events/12345",
]


def build_benign_replay_requests() -> list[dict[str, Any]]:
    """Generate >= 220 diverse, realistic benign HTTP requests covering all 4 classic sinks."""
    requests: list[dict[str, Any]] = []

    # 1. SQL search & escaped-literal queries (60 requests)
    for idx, name in enumerate(BENIGN_NAMES):
        requests.append(
            {
                "id": f"sql_param_name_{idx:03d}",
                "method": "GET",
                "path": "/fp/sql/search",
                "query": {"q": name, "sort": "name", "page": str((idx % 5) + 1)},
                "headers": {
                    "X-Request-Note": "SELECT active users",
                    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1",
                },
                "cookies": {"prefs": "theme=dark; sort=asc"},
            }
        )
        requests.append(
            {
                "id": f"sql_escaped_name_{idx:03d}",
                "method": "GET",
                "path": "/fp/sql/escaped",
                "query": {"name": name},
            }
        )

    for idx, text in enumerate(BENIGN_RICH_TEXTS):
        requests.append(
            {
                "id": f"sql_post_article_{idx:03d}",
                "method": "POST",
                "path": "/fp/sql/articles",
                "json_body": {
                    "title": f"Article {idx}: {BENIGN_NAMES[idx % len(BENIGN_NAMES)]}",
                    "body": text,
                    "tags": ["sql", "docs", f"v{idx}..draft"],
                    "meta": {
                        "source_url": BENIGN_PUBLIC_URLS[idx % len(BENIGN_PUBLIC_URLS)],
                        "author": BENIGN_NAMES[(idx + 3) % len(BENIGN_NAMES)],
                    },
                },
            }
        )

    # 2. Complex parameterized SQL joins/aggregations with SQL-keyword query params (30 requests)
    keyword_queries = [
        "SELECT",
        "FROM",
        "WHERE",
        "ORDER BY",
        "GROUP BY",
        "INNER JOIN",
        "LEFT JOIN",
        "NOT NULL",
        "IS NULL",
        "LIMIT 10",
        "COUNT(*)",
        "INSERT INTO",
        "DELETE FROM",
        "UPDATE SET",
        "HAVING COUNT",
        "DISTINCT",
        "UNION ALL",
        "CREATE TABLE",
        "DROP TABLE",
        "ALTER TABLE",
        "PRIMARY KEY",
        "FOREIGN KEY",
        "CASE WHEN",
        "COALESCE",
        "BETWEEN 1 AND 10",
        "LIKE '%test%'",
        "title",
        "author",
        "articles",
        "users",
    ]
    for idx, kw in enumerate(keyword_queries):
        requests.append(
            {
                "id": f"sql_keyword_param_{idx:03d}",
                "method": "GET",
                "path": "/fp/sql/analytics",
                "query": {"filter": kw, "category": "engineering"},
            }
        )

    # 3. Form-urlencoded POST bodies with SQL/shell/URL text (25 requests)
    for idx in range(25):
        requests.append(
            {
                "id": f"sql_form_comment_{idx:03d}",
                "method": "POST",
                "path": "/fp/sql/comment",
                "form_body": {
                    "author": BENIGN_NAMES[idx % len(BENIGN_NAMES)],
                    "comment": BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)],
                    "website": BENIGN_PUBLIC_URLS[idx % len(BENIGN_PUBLIC_URLS)],
                },
            }
        )

    # 4. Safe file reads (30 requests across all relative benign paths x2 with extra headers/query)
    for idx, rel_path in enumerate(BENIGN_RELATIVE_PATHS):
        requests.append(
            {
                "id": f"path_read_{idx:03d}",
                "method": "GET",
                "path": "/fp/files/read",
                "query": {"file": rel_path},
            }
        )
        requests.append(
            {
                "id": f"path_read_with_body_text_{idx:03d}",
                "method": "POST",
                "path": "/fp/files/read",
                "json_body": {
                    "file": rel_path,
                    "note": BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)],
                },
            }
        )

    # 5. Non-shell argv command execution with shell metacharacters in data args (30 requests)
    for idx, arg in enumerate(BENIGN_ARGV_DATA_ARGS):
        requests.append(
            {
                "id": f"shell_argv_get_{idx:03d}",
                "method": "GET",
                "path": "/fp/shell/echo",
                "query": {"msg": arg},
            }
        )
        requests.append(
            {
                "id": f"shell_argv_post_{idx:03d}",
                "method": "POST",
                "path": "/fp/shell/echo",
                "json_body": {
                    "msg": arg,
                    "label": BENIGN_NAMES[idx % len(BENIGN_NAMES)],
                },
            }
        )

    # 6. Outbound public URL/IP SSRF checks (30 requests)
    for idx, url in enumerate(BENIGN_PUBLIC_URLS):
        requests.append(
            {
                "id": f"ssrf_public_get_{idx:03d}",
                "method": "GET",
                "path": "/fp/net/check",
                "query": {"url": url},
            }
        )
        requests.append(
            {
                "id": f"ssrf_public_post_{idx:03d}",
                "method": "POST",
                "path": "/fp/net/check",
                "json_body": {
                    "url": url,
                    "payload_note": BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)],
                },
            }
        )

    # 7. Mixed multi-sink realistic requests combining SQL + file + shell argv + public URL (20)
    for idx in range(20):
        requests.append(
            {
                "id": f"multi_sink_workflow_{idx:03d}",
                "method": "POST",
                "path": "/fp/workflow",
                "json_body": {
                    "user": BENIGN_NAMES[idx % len(BENIGN_NAMES)],
                    "note": BENIGN_RICH_TEXTS[idx % len(BENIGN_RICH_TEXTS)],
                    "file": BENIGN_RELATIVE_PATHS[idx % len(BENIGN_RELATIVE_PATHS)],
                    "echo_arg": BENIGN_ARGV_DATA_ARGS[idx % len(BENIGN_ARGV_DATA_ARGS)],
                    "webhook": BENIGN_PUBLIC_URLS[idx % len(BENIGN_PUBLIC_URLS)],
                },
            }
        )

    return requests
