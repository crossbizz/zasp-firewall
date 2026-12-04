import { createRequire } from "node:module";

// Zero firewall imports in application code.
// Start with: node --import @zasp/firewall/register app.mjs
const require = createRequire(import.meta.url);
const express = require("express");
const Database = require("better-sqlite3");

const db = new Database(":memory:");
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
db.exec("INSERT INTO users (name) VALUES ('alice')");
db.exec("INSERT INTO users (name) VALUES ('O''Reilly')");

const app = express();
app.use(express.json());

app.get("/users", (req, res) => {
  const name = String(req.query.name ?? "");
  const rows = db
    .prepare(`SELECT id, name FROM users WHERE name = '${name}'`)
    .all();
  res.json({ rows });
});

app.get("/users/safe", (req, res) => {
  const name = String(req.query.name ?? "");
  const rows = db.prepare("SELECT id, name FROM users WHERE name = ?").all(name);
  res.json({ rows });
});

app.post("/profile", (req, res) => {
  res.json({ updated: req.body });
});

app.post("/login", (_req, res) => {
  res.json({ status: "ok" });
});

const port = Number(process.env.PORT ?? 3000);
app.listen(port, "127.0.0.1", () => {
  console.log(`Listening on http://127.0.0.1:${port}`);
});
