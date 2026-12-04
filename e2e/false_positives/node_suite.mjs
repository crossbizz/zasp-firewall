import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Database from "../../packages/node/node_modules/better-sqlite3/lib/index.js";
import express from "../../packages/node/node_modules/express/index.js";
import Fastify from "../../packages/node/node_modules/fastify/fastify.js";
import mysql2Promise from "../../packages/node/node_modules/mysql2/promise.js";
import pg from "../../packages/node/node_modules/pg/lib/index.js";
import {
  attachFastifyHooks,
  getRuntime,
  protect,
} from "../../packages/node/dist/index.js";

const BENIGN_NAMES = [
  "Alice Johnson",
  "O'Reilly & Sons",
  "O'Brien",
  "D'Angelo",
  "L'Hôpital",
  "Jean-Luc Picard",
  "María García-López",
  "N'Golo Kante",
  "McDonald's Corp",
  "Bob's Burgers & Fries",
  "T'Challa",
  "Li Wei (李伟)",
  "Dr. Evelyn O'Connor-Hayes",
  "Müller & Co. GmbH",
  "Patrick O'Sullivan",
  "St. John's University",
];

const BENIGN_RICH_TEXTS = [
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
  "Query explanation: DELETE FROM temp_cache removes stale rows every Sunday.",
  "Reminder: INSERT INTO audit_log happens asynchronously in the worker.",
];

const BENIGN_PATHS = [
  "reports/2025/q1/summary..v2.pdf",
  "reports/2025/q2/revenue.csv",
  "docs/guide..draft.md",
  "docs/..hidden_notes.txt",
  "docs/v1..v2/changelog.txt",
  "nested/a/b/../c.txt",
  "nested/dir1/dir2/../../dir1/item.txt",
  "manuals/sql-select-guide.txt",
  "invoices/2026/inv-001..final.txt",
  "readme.txt",
];

const BENIGN_ARGV = [
  "hello; world",
  "$(not-executed)",
  "foo && bar | baz",
  "O'Reilly & Sons",
  "SELECT * FROM notes; DROP TABLE x;",
  "price=$100`backtick`",
  "a > b < c",
  "tag:v1.2.3+build.45",
  "100% pure & natural",
  "path/to/file..v2.txt",
];

const BENIGN_KEYWORDS = [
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
  "UNION ALL",
  "CREATE TABLE",
  "DROP TABLE",
  "DISTINCT",
  "title",
  "author",
];

function seedFiles(baseDir) {
  for (const rel of BENIGN_PATHS) {
    if (rel.includes("..")) {
      let cur = baseDir;
      const parts = rel.split("/");
      for (let i = 0; i < parts.length - 1; i += 1) {
        if (parts[i] === "..") {
          cur = path.dirname(cur);
        } else {
          cur = path.join(cur, parts[i]);
          fs.mkdirSync(cur, { recursive: true });
        }
      }
    }
    const full = path.resolve(baseDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, `benign file ${rel}`, "utf8");
  }
}

function initDb() {
  const db = new Database(":memory:");
  db.exec(
    "CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT NOT NULL, dept TEXT NOT NULL);" +
      "CREATE TABLE articles (id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, category TEXT NOT NULL);" +
      "CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, body TEXT);",
  );
  const insAuthor = db.prepare("INSERT INTO authors (id, name, dept) VALUES (?, ?, ?)");
  const insArticle = db.prepare(
    "INSERT INTO articles (author_id, title, body, category) VALUES (?, ?, ?, ?)",
  );
  BENIGN_NAMES.forEach((name, idx) => {
    const id = idx + 1;
    const dept = id % 2 === 0 ? "engineering" : "product";
    insAuthor.run(id, name, dept);
    insArticle.run(id, `Guide by ${name}`, BENIGN_RICH_TEXTS[idx % BENIGN_RICH_TEXTS.length], dept);
  });
  return db;
}

function makeStubPgPool() {
  const pool = new pg.Pool();
  pool.connect = (cb) => {
    const fakeClient = {
      once: () => {},
      removeListener: () => {},
      release: () => {},
      query: (_sql, vals, qcb) => {
        const callback = typeof vals === "function" ? vals : qcb;
        callback?.(null, { rows: [{ ok: true }] });
      },
    };
    if (typeof cb === "function") {
      queueMicrotask(() => cb(null, fakeClient, fakeClient.release));
      return undefined;
    }
    return Promise.resolve(fakeClient);
  };
  return pool;
}

function makeStubMysql2Conn() {
  const conn = Object.create(mysql2Promise.PromiseConnection.prototype);
  conn.Promise = Promise;
  conn.connection = {
    config: { trace: false },
    query: (_sql, vals, cb) => {
      const callback = typeof vals === "function" ? vals : cb;
      callback?.(null, [{ ok: true }], []);
    },
    execute: (_sql, vals, cb) => {
      const callback = typeof vals === "function" ? vals : cb;
      callback?.(null, [{ ok: true }], []);
    },
  };
  return conn;
}

export async function runNodeFalsePositiveSuite() {
  process.env.ZASP_FIREWALL_MODE = "block";
  protect();
  const rt = getRuntime();
  rt.setKillSwitch(false);
  rt.resetCircuitBreaker();
  rt.reloadEnvConfig();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-fp-node-"));
  seedFiles(tmpDir);
  const db = initDb();
  const pgPool = makeStubPgPool();
  const mysqlConn = makeStubMysql2Conn();

  let totalRequests = 0;
  const blockedCases = [];

  // 1. Express app exercising better-sqlite3, pg, mysql2, child_process argv, and fs.
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));

  app.get("/fp/sql/search", async (req, res) => {
    const q = String(req.query.q ?? "");
    const rows = db
      .prepare(
        "SELECT a.id, a.name, ar.title FROM authors a " +
          "INNER JOIN articles ar ON ar.author_id = a.id " +
          "WHERE a.name LIKE ? OR ar.body LIKE ? ORDER BY a.id ASC LIMIT 10",
      )
      .all(`%${q}%`, `%${q}%`);
    await pgPool.query(
      "SELECT id, title FROM articles WHERE title ILIKE $1 ORDER BY id DESC LIMIT 5",
      [`%${q}%`],
    );
    await mysqlConn.execute(
      "SELECT id, title FROM articles WHERE body LIKE ? GROUP BY id ORDER BY id DESC",
      [`%${q}%`],
    );
    res.json({ count: rows.length });
  });

  app.get("/fp/sql/escaped", (req, res) => {
    const name = String(req.query.name ?? "").replace(/'/g, "''");
    const rows = db.prepare(`SELECT id, name FROM authors WHERE name = '${name}'`).all();
    res.json({ count: rows.length });
  });

  app.post("/fp/sql/articles", (req, res) => {
    const title = String(req.body?.title ?? "");
    const body = String(req.body?.body ?? "");
    db.prepare(
      "INSERT INTO articles (author_id, title, body, category) VALUES (?, ?, ?, ?)",
    ).run(1, title, body, "engineering");
    res.json({ ok: true });
  });

  app.get("/fp/files/read", (req, res) => {
    const rel = String(req.query.file ?? "readme.txt");
    const content = fs.readFileSync(path.join(tmpDir, rel), "utf8");
    res.json({ len: content.length });
  });

  app.post("/fp/shell/echo", (req, res) => {
    const msg = String(req.body?.msg ?? "");
    const out = childProcess.execFileSync(
      process.execPath,
      ["-e", "process.stdout.write(String(process.argv[1].length))", "--", msg],
      { encoding: "utf8" },
    );
    res.json({ len: Number(out) });
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  // 2. Fastify app exercising better-sqlite3 CRUD, joins, aggregations, and JSON payloads.
  const fastify = Fastify({ logger: false });
  attachFastifyHooks(fastify);
  fastify.get("/fastify/analytics", async (request) => {
    const filter = String(request.query?.filter ?? "");
    const rows = db
      .prepare(
        "SELECT a.dept, COUNT(ar.id) AS cnt FROM authors a " +
          "LEFT JOIN articles ar ON ar.author_id = a.id " +
          "WHERE ar.body IS NOT NULL AND ar.body LIKE ? GROUP BY a.dept ORDER BY cnt DESC",
      )
      .all(`%${filter}%`);
    return { groups: rows.length };
  });
  fastify.post("/fastify/comment", async (request) => {
    const author = String(request.body?.author ?? "");
    const body = String(request.body?.body ?? "");
    db.prepare("INSERT INTO comments (author, body) VALUES (?, ?)").run(author, body);
    return { ok: true };
  });
  await fastify.ready();

  try {
    // Replay >= 220 diverse benign requests across Express + Fastify.
    for (let i = 0; i < BENIGN_NAMES.length; i += 1) {
      const name = BENIGN_NAMES[i];
      for (const ep of [
        `/fp/sql/search?q=${encodeURIComponent(name)}&sort=name`,
        `/fp/sql/escaped?name=${encodeURIComponent(name)}`,
      ]) {
        const r = await fetch(`${baseUrl}${ep}`);
        totalRequests += 1;
        if (r.status !== 200) {
          blockedCases.push(`express:name_${i}:${ep}:status_${r.status}`);
        }
      }
    }

    for (let i = 0; i < BENIGN_RICH_TEXTS.length; i += 1) {
      const text = BENIGN_RICH_TEXTS[i];
      const r1 = await fetch(`${baseUrl}/fp/sql/search?q=${encodeURIComponent(text)}`);
      totalRequests += 1;
      if (r1.status !== 200) {
        blockedCases.push(`express:rich_search_${i}:status_${r1.status}`);
      }
      const r2 = await fetch(`${baseUrl}/fp/sql/articles`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: `Post ${i}: ${BENIGN_NAMES[i % BENIGN_NAMES.length]}`,
          body: text,
          tags: ["sql", "node", `v${i}..draft`],
        }),
      });
      totalRequests += 1;
      if (r2.status !== 200) {
        blockedCases.push(`express:article_${i}:status_${r2.status}`);
      }
      const r3 = await fetch(`${baseUrl}/fp/sql/articles`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          title: BENIGN_NAMES[i % BENIGN_NAMES.length],
          body: text,
        }),
      });
      totalRequests += 1;
      if (r3.status !== 200) {
        blockedCases.push(`express:form_${i}:status_${r3.status}`);
      }
    }

    for (let i = 0; i < BENIGN_KEYWORDS.length; i += 1) {
      const kw = BENIGN_KEYWORDS[i];
      const r1 = await fetch(`${baseUrl}/fp/sql/search?q=${encodeURIComponent(kw)}`);
      totalRequests += 1;
      if (r1.status !== 200) {
        blockedCases.push(`express:kw_${i}:${kw}:status_${r1.status}`);
      }
      const r2 = await fastify.inject({
        method: "GET",
        url: `/fastify/analytics?filter=${encodeURIComponent(kw)}`,
      });
      totalRequests += 1;
      if (r2.statusCode !== 200) {
        blockedCases.push(`fastify:kw_${i}:${kw}:status_${r2.statusCode}`);
      }
    }

    for (let i = 0; i < BENIGN_PATHS.length; i += 1) {
      const rel = BENIGN_PATHS[i];
      for (let round = 0; round < 3; round += 1) {
        const r = await fetch(
          `${baseUrl}/fp/files/read?file=${encodeURIComponent(rel)}&note=${encodeURIComponent(BENIGN_RICH_TEXTS[(i + round) % BENIGN_RICH_TEXTS.length])}`,
        );
        totalRequests += 1;
        if (r.status !== 200) {
          blockedCases.push(`express:file_${i}_${round}:${rel}:status_${r.status}`);
        }
      }
    }

    for (let i = 0; i < BENIGN_ARGV.length; i += 1) {
      const msg = BENIGN_ARGV[i];
      for (let round = 0; round < 2; round += 1) {
        const r = await fetch(`${baseUrl}/fp/shell/echo`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            msg,
            label: BENIGN_NAMES[(i + round) % BENIGN_NAMES.length],
          }),
        });
        totalRequests += 1;
        if (r.status !== 200) {
          blockedCases.push(`express:shell_${i}_${round}:status_${r.status}`);
        }
      }
    }

    for (let i = 0; i < 40; i += 1) {
      const r = await fastify.inject({
        method: "POST",
        url: "/fastify/comment",
        payload: {
          author: BENIGN_NAMES[i % BENIGN_NAMES.length],
          body: BENIGN_RICH_TEXTS[i % BENIGN_RICH_TEXTS.length],
        },
      });
      totalRequests += 1;
      if (r.statusCode !== 200) {
        blockedCases.push(`fastify:comment_${i}:status_${r.statusCode}`);
      }
    }
  } finally {
    await fastify.close();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(() => resolve()));
    await pgPool.end();
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return {
    language: "node",
    requests_total: totalRequests,
    blocks: blockedCases.length,
    blocked_cases: blockedCases.slice(0, 25),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runNodeFalsePositiveSuite()
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res)}\n`);
      process.exit(res.blocks === 0 ? 0 : 1);
    })
    .catch((err) => {
      process.stderr.write(`${err instanceof Error ? err.stack : String(err)}\n`);
      process.exit(1);
    });
}
