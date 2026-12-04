import assert from "node:assert/strict";
import test from "node:test";
import {
  FirewallBlockedError,
  VERSION,
  onBlock,
  protect,
  setAgent,
  setTenant,
  setUser,
} from "../dist/index.js";

test("protect is idempotent", () => {
  protect();
  protect();
  assert.equal(VERSION, "0.1.0");
});

test("public API helpers accept expected arguments", () => {
  setUser("usr_1", "guest");
  setAgent("agent_1");
  setTenant("tenant_1");
  onBlock((ctx) => ctx);
});

test("FirewallBlockedError stores ruleId and requestId", () => {
  const err = new FirewallBlockedError("sql_injection", "req_42");
  assert.equal(err.ruleId, "sql_injection");
  assert.equal(err.requestId, "req_42");
  assert.equal(err.name, "FirewallBlockedError");
});
