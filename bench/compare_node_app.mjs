import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import express from "../packages/node/node_modules/express/index.js";
import Database from "../packages/node/node_modules/better-sqlite3/lib/index.js";
import { scanText } from "../packages/node/dist/guardrail-scan.js";

const db = new Database(":memory:");
db.exec(
  "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT);" +
    "INSERT INTO users (name, role) VALUES ('alice', 'user');" +
    "INSERT INTO users (name, role) VALUES ('O''Brien', 'admin');",
);

const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-cmp-node-"));
fs.writeFileSync(path.join(sandboxDir, "welcome.txt"), "hello from sandbox", "utf8");
fs.writeFileSync(path.join(sandboxDir, "report-2026.txt"), "quarterly summary ok", "utf8");

const app = express();
app.use(express.json());

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.get("/sqli", (req, res) => {
  const name = String(req.query.name ?? "");
  const rows = db.prepare(`SELECT id, name, role FROM users WHERE name = '${name}'`).all();
  res.json({ users: rows });
});

app.get("/sqli-safe", (req, res) => {
  const name = String(req.query.name ?? "");
  const rows = db.prepare("SELECT id, name, role FROM users WHERE name = ?").all(name);
  res.json({ users: rows });
});

app.get("/shell", (req, res) => {
  const arg = String(req.query.arg ?? "hello");
  const out = execSync(`echo ${arg}`, { encoding: "utf8", timeout: 3000 });
  res.json({ out: out.trim() });
});

app.get("/files", (req, res) => {
  const name = String(req.query.name ?? "welcome.txt");
  const target = path.join(sandboxDir, name);
  const content = fs.readFileSync(target, "utf8");
  res.json({ content: content.slice(0, 128) });
});

app.get("/fetch", async (req, res) => {
  const url = String(req.query.url ?? "");
  const resp = await fetch(url, { signal: AbortSignal.timeout(1000) });
  res.json({ status: resp.status });
});

app.get("/fetch-static", (_req, res) => {
  res.json({ status: "ok", source: "static" });
});

app.post("/ai/chat", (req, res) => {
  const prompt = String(req.body?.prompt ?? "");
  const outcome = scanText({
    direction: "input",
    text: prompt,
    sinkPackage: "openai",
    sinkOperation: "chat.completions.create",
    provider: "openai",
    model: "gpt-4o-mini",
  });
  const action = outcome.verdict.action;
  res.json({ action, redacted: action === "redact" });
});

const port = Number.parseInt(process.env.PORT ?? "0", 10);
const server = app.listen(port, "127.0.0.1", () => {
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  process.stdout.write(`LISTENING:${actualPort}\n`);
});

process.on("SIGTERM", () => {
  server.closeAllConnections?.();
  server.close(() => {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
    process.exit(0);
  });
});
