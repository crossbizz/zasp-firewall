import OpenAI from "openai";
import { setUser } from "@zasp/firewall";
import { withZaspPagesApi } from "@zasp/firewall/next";
import { getOrdersDb } from "../../lib/db.js";

export default withZaspPagesApi(
  async function handler(req, res) {
    setUser("usr_next_pages", "member");
    const customer =
      req.method === "POST"
        ? String(req.body?.customer ?? "")
        : String(req.query?.customer ?? "alice");
    const db = getOrdersDb();
    const rows = db
      .prepare(`SELECT id, customer, total FROM orders WHERE customer = '${customer}'`)
      .all();
    res.status(200).json({
      orders: rows,
      openaiLoaded: typeof OpenAI === "function",
    });
  },
  { route: "/api/legacy-orders" },
);
