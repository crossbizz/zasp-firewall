import Database from "better-sqlite3";

const DB_KEY = Symbol.for("zasp.e2e.nextjs.sqlite.v1");

export function getOrdersDb() {
  const g = globalThis;
  if (!g[DB_KEY]) {
    const db = new Database(":memory:");
    db.exec(
      "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, total INTEGER);" +
        "INSERT INTO orders (customer, total) VALUES ('alice', 120), ('O''Brien', 240);",
    );
    g[DB_KEY] = db;
  }
  return g[DB_KEY];
}
