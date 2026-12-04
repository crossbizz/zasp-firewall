/**
 * Task 2.7 false-positive regression test for Express, Fastify, pg, mysql2, better-sqlite3,
 * child_process argv, and fs reads under ZASP_FIREWALL_MODE=block.
 */
import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { runNodeFalsePositiveSuite } from "../../../e2e/false_positives/node_suite.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
void __dirname;

test("Node false-positive suite produces zero blocks across >=200 benign requests in block mode", async () => {
  const report = await runNodeFalsePositiveSuite();
  assert.ok(
    report.requests_total >= 200,
    `expected >=200 benign requests, got ${report.requests_total}`,
  );
  assert.equal(
    report.blocks,
    0,
    `unexpected false-positive blocks: ${JSON.stringify(report.blocked_cases)}`,
  );
});
