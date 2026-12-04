import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(here, "..");
const repoRoot = path.resolve(pkgDir, "..", "..");
const registerUrl = pathToFileURL(path.join(pkgDir, "dist", "register.js")).href;

async function startSampleServer(args) {
  const child = spawn(process.execPath, args, {
    cwd: repoRoot,
    env: { ...process.env, PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });

  const stopChild = () =>
    new Promise((resolve) => {
      if (child.exitCode !== null) {
        child.stdout?.destroy();
        child.stderr?.destroy();
        resolve();
        return;
      }
      const killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // already exited
        }
        child.stdout?.destroy();
        child.stderr?.destroy();
        resolve();
      }, 2000);
      killTimer.unref?.();
      child.once("exit", () => {
        clearTimeout(killTimer);
        child.stdout?.destroy();
        child.stderr?.destroy();
        resolve();
      });
      try {
        child.kill("SIGTERM");
      } catch {
        clearTimeout(killTimer);
        resolve();
      }
    });

  let port;
  try {
    port = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => {
        reject(new Error(`Server failed to start within 10s. stderr:\n${stderr}`));
      }, 10_000);

      child.stdout.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        const match = /LISTENING:(\d+)/.exec(buf);
        if (match) {
          clearTimeout(timer);
          resolve(Number.parseInt(match[1], 10));
        }
      });
      child.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`Server exited early with code ${code}. stderr:\n${stderr}`));
      });
    });
  } catch (err) {
    await stopChild();
    throw err;
  }

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    stop: stopChild,
  };
}

async function verifyThreeAssertions(baseUrl) {
  // 1. SQL injection attack (query param) -> 403, no rule leaked.
  const atk = await fetch(
    `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
  );
  assert.equal(atk.status, 403);
  const atkBody = await atk.json();
  assert.equal(atkBody.error, "request_blocked");
  assert.equal(typeof atkBody.request_id, "string");
  assert.ok(atkBody.request_id.length > 0);
  assert.ok(!JSON.stringify(atkBody).includes("sql_injection"));

  // JSON POST body attack -> 403.
  const postAtk = await fetch(`${baseUrl}/orders/search`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ filters: { name: "' OR '1'='1" } }),
  });
  assert.equal(postAtk.status, 403);
  const postBody = await postAtk.json();
  assert.equal(postBody.error, "request_blocked");

  // 2. Benign requests (normal + apostrophe parameterized) -> 200.
  const ok = await fetch(`${baseUrl}/users/search?name=alice`);
  assert.equal(ok.status, 200);
  const okBody = await ok.json();
  assert.equal(okBody.users.length, 1);
  assert.equal(okBody.users[0].name, "alice");

  const safe = await fetch(
    `${baseUrl}/users/safe?name=${encodeURIComponent("O'Brien")}`,
  );
  assert.equal(safe.status, 200);
  const safeBody = await safe.json();
  assert.equal(safeBody.users[0].name, "O'Brien");

  // 3. Injected panic/fault in detector -> 200 (fail-open!).
  const arm = await fetch(`${baseUrl}/__test/fault?enabled=1`, { method: "POST" });
  assert.equal(arm.status, 200);
  try {
    const failOpen = await fetch(
      `${baseUrl}/users/search?name=${encodeURIComponent("' OR '1'='1")}`,
    );
    assert.equal(failOpen.status, 200);
  } finally {
    await fetch(`${baseUrl}/__test/fault?enabled=0`, { method: "POST" });
  }

  // Verify buffered events carry route, actor, and metadata_only payload (no raw SQL).
  const evResp = await fetch(`${baseUrl}/__test/events`);
  assert.equal(evResp.status, 200);
  const batch = await evResp.json();
  assert.ok(Array.isArray(batch.events));
  assert.equal(batch.events.length, 2);
  const [ev1, ev2] = batch.events;
  assert.equal(ev1.rule_id, "sql_injection");
  assert.equal(ev1.request.route, "/users/search");
  assert.equal(ev1.actor.user_id, "usr_demo");
  assert.equal(ev1.actor.role, "guest");
  assert.equal(ev2.request.route, "/orders/search");
  assert.ok(!JSON.stringify(batch).includes("SELECT name, role"));
  assert.ok(!JSON.stringify(batch).includes("' OR '1'='1"));
}

test("Express sample app enforces SQLi block/benign/fail-open under ESM (--import)", async () => {
  const srv = await startSampleServer([
    "--import",
    registerUrl,
    path.join(repoRoot, "e2e", "node_express", "app.mjs"),
  ]);
  try {
    await verifyThreeAssertions(srv.baseUrl);
  } finally {
    await srv.stop();
  }
});

test("Express sample app enforces SQLi block/benign/fail-open under CommonJS (require)", async () => {
  const srv = await startSampleServer([
    path.join(repoRoot, "e2e", "node_express", "app.cjs"),
  ]);
  try {
    await verifyThreeAssertions(srv.baseUrl);
  } finally {
    await srv.stop();
  }
});
