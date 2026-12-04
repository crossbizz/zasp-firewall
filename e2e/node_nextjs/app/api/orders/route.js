import fs from "node:fs";
import path from "node:path";
import { setFaultInjector, setUser } from "@zasp/firewall";
import { withZaspRoute } from "@zasp/firewall/next";
import { getOrdersDb } from "../../../lib/db.js";

export const dynamic = "force-dynamic";

export const GET = withZaspRoute(
  async (request) => {
    setUser("usr_next_app", "member");
    const url = new URL(request.url);
    const fault = url.searchParams.get("__fault") === "1";
    const file = url.searchParams.get("file");

    if (fault) {
      setFaultInjector(() => {
        throw new Error("injected next app router fault");
      });
    }

    try {
      if (file) {
        const target = path.join(process.cwd(), "data", file);
        const content = fs.readFileSync(target, "utf8");
        return Response.json({ file, content });
      }

      const customer = url.searchParams.get("customer") ?? "alice";
      const db = getOrdersDb();
      const rows = db
        .prepare(`SELECT id, customer, total FROM orders WHERE customer = '${customer}'`)
        .all();
      return Response.json({ orders: rows });
    } finally {
      if (fault) {
        setFaultInjector(undefined);
      }
    }
  },
  { route: "/api/orders" },
);

export const POST = withZaspRoute(
  async (request) => {
    setUser("usr_next_app", "member");
    const body = await request.json();
    const customer = String(body?.customer ?? "");
    const db = getOrdersDb();
    const rows = db
      .prepare(`SELECT id, customer, total FROM orders WHERE customer = '${customer}'`)
      .all();
    return Response.json({ orders: rows });
  },
  { route: "/api/orders" },
);
