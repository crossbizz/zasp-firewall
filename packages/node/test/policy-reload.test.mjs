import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import Database from "better-sqlite3";
import {
  FirewallBlockedError,
  getRuntime,
  hookBetterSqlite3Module,
  protect,
  runWithContext,
  validatePolicyToml,
} from "../dist/index.js";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return true;
    }
    await sleep(25);
  }
  return predicate();
}

test("policy file live reload: block -> monitor -> invalid (kept) -> block", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-policy-node-"));
  const policyPath = path.join(tmpDir, "zasp-firewall.toml");
  fs.writeFileSync(policyPath, '[firewall]\nmode = "block"\n', "utf8");

  const prevPolicyEnv = process.env.ZASP_FIREWALL_POLICY_FILE;
  const prevPollEnv = process.env.ZASP_POLICY_POLL_INTERVAL_MS;
  const prevModeEnv = process.env.ZASP_FIREWALL_MODE;

  process.env.ZASP_FIREWALL_POLICY_FILE = policyPath;
  process.env.ZASP_POLICY_POLL_INTERVAL_MS = "30";
  delete process.env.ZASP_FIREWALL_MODE;

  protect();
  hookBetterSqlite3Module(Database);
  const rt = getRuntime();
  rt.reloadEnvConfig();
  rt.startPolicyWatcher();

  const db = new Database(":memory:");
  db.exec("CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('alice');");
  const attack = "' OR '1'='1";

  const runAttack = () =>
    runWithContext(
      {
        method: "GET",
        route: "/users/search",
        inputs: [{ source: "query", path: "name", value: attack }],
      },
      () => db.prepare(`SELECT name FROM users WHERE name = '${attack}'`).all(),
    );

  try {
    // 1. Initial block mode blocks SQLi.
    assert.throws(runAttack, FirewallBlockedError);
    assert.equal(rt.effectiveMode, "block");
    assert.equal(rt.policyLastError, undefined);

    // 2. Edit to monitor mode -> takes effect live without restart.
    fs.writeFileSync(policyPath, '[firewall]\nmode = "monitor"\n', "utf8");
    assert.equal(await waitFor(() => rt.effectiveMode === "monitor"), true);
    assert.doesNotThrow(runAttack);

    // 3. Edit to invalid TOML -> rejected cleanly, previous monitor mode kept!
    const prevErrCount = rt.policyErrorCount;
    fs.writeFileSync(policyPath, '[firewall]\nmode = "not_a_real_mode"\n', "utf8");
    assert.equal(await waitFor(() => rt.policyErrorCount > prevErrCount), true);
    assert.ok(rt.policyLastError);
    assert.equal(rt.effectiveMode, "monitor");
    assert.doesNotThrow(runAttack);

    // 4. Edit back to block mode -> blocks again and clears error.
    fs.writeFileSync(policyPath, '[firewall]\nmode = "block"\n', "utf8");
    assert.equal(await waitFor(() => rt.effectiveMode === "block"), true);
    assert.equal(rt.policyLastError, undefined);
    assert.throws(runAttack, FirewallBlockedError);
  } finally {
    rt.stopPolicyWatcher();
    db.close();
    if (prevPolicyEnv === undefined) delete process.env.ZASP_FIREWALL_POLICY_FILE;
    else process.env.ZASP_FIREWALL_POLICY_FILE = prevPolicyEnv;
    if (prevPollEnv === undefined) delete process.env.ZASP_POLICY_POLL_INTERVAL_MS;
    else process.env.ZASP_POLICY_POLL_INTERVAL_MS = prevPollEnv;
    if (prevModeEnv === undefined) delete process.env.ZASP_FIREWALL_MODE;
    else process.env.ZASP_FIREWALL_MODE = prevModeEnv;
    rt.reloadEnvConfig();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("validatePolicyToml validates good and rejects bad TOML identically to Rust core", () => {
  const ok = validatePolicyToml('[firewall]\nmode = "block"\n[limits]\ncheck_deadline_ms = 20\n');
  assert.equal(ok.ok, true);
  const bad = validatePolicyToml('[limits]\ncheck_deadline_ms = -10\n');
  assert.equal(bad.ok, false);
});
