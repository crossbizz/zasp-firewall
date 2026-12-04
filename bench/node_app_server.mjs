import express from "../packages/node/node_modules/express/index.js";
import Database from "../packages/node/node_modules/better-sqlite3/lib/index.js";

function initDb() {
  const db = new Database(":memory:");
  db.exec(
    "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT, region TEXT, email TEXT);" +
      "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, customer TEXT, " +
      "sku TEXT, total_cents INTEGER, status TEXT, notes TEXT);",
  );
  const insertUser = db.prepare(
    "INSERT INTO users (name, role, region, email) VALUES (?, ?, ?, ?)",
  );
  const users = [
    ["alice", "user", "us-west-2", "alice@example.org"],
    ["O'Brien", "admin", "us-east-1", "obrien@example.org"],
    ["bob", "user", "eu-west-1", "bob@example.org"],
  ];
  for (let i = 4; i <= 120; i += 1) {
    users.push([
      `customer_${String(i).padStart(3, "0")}`,
      "user",
      `region-${i % 5}`,
      `c${i}@example.org`,
    ]);
  }
  const insertManyUsers = db.transaction((rows) => {
    for (const r of rows) insertUser.run(...r);
  });
  insertManyUsers(users);

  const insertOrder = db.prepare(
    "INSERT INTO orders (user_id, customer, sku, total_cents, status, notes) VALUES (?, ?, ?, ?, ?, ?)",
  );
  const orders = [];
  for (let i = 1; i <= 10000; i += 1) {
    const uid = (i % 120) + 1;
    const cust = users[uid - 1][0];
    orders.push([
      uid,
      cust,
      `SKU-${(i % 40) + 100}`,
      1000 + ((i * 37) % 9000),
      i % 3 !== 0 ? "paid" : "shipped",
      `Quarterly order batch #${i} processed via standard fulfillment pipeline`,
    ]);
  }
  const insertManyOrders = db.transaction((rows) => {
    for (const r of rows) insertOrder.run(...r);
  });
  insertManyOrders(orders);
  return db;
}

const db = initDb();
const app = express();
app.use(express.json());

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.get("/users/search", (req, res) => {
  const name = String(req.query.name ?? "");
  const rows = db
    .prepare(
      "SELECT u.id, u.name, u.role, u.region, o.id AS order_id, o.sku, o.total_cents, o.status, o.notes " +
        `FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE u.name = '${name}' ` +
        "ORDER BY o.id DESC LIMIT 25",
    )
    .all();
  res.json({ results: rows });
});

app.get("/users/safe", (req, res) => {
  const name = String(req.query.name ?? "");
  const rows = db
    .prepare(
      "SELECT u.id, u.name, u.role, u.region, o.id AS order_id, o.sku, o.total_cents, o.status, o.notes " +
        "FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE u.name = ? " +
        "ORDER BY o.id DESC LIMIT 25",
    )
    .all(name);
  res.json({ results: rows });
});

app.post("/orders/search", (req, res) => {
  const name = String(req.body?.filters?.name ?? "");
  const rows = db
    .prepare(
      "SELECT o.id, o.customer, o.sku, o.total_cents, o.status, o.notes, u.region " +
        "FROM orders o JOIN users u ON u.id = o.user_id WHERE o.customer = ? " +
        "ORDER BY o.total_cents DESC LIMIT 25",
    )
    .all(name);
  res.json({ orders: rows });
});

const port = Number.parseInt(process.env.PORT ?? "0", 10);
const server = app.listen(port, "127.0.0.1", () => {
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  process.stdout.write(`LISTENING:${actualPort}\n`);
});

process.on("SIGTERM", () => {
  server.closeAllConnections?.();
  server.close(() => process.exit(0));
});
