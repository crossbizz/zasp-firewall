import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const CLI_PATH = path.resolve(__dirname, "../dist/cli.js");

function findPython() {
  const candidates = [
    path.join(REPO_ROOT, ".venv/bin/python"),
    path.join(REPO_ROOT, ".venv/Scripts/python.exe"),
    process.env.PYTHON,
    process.platform === "win32" ? "python" : "python3",
  ].filter(Boolean);
  for (const cand of candidates) {
    if (!cand.includes(path.sep) && !cand.includes("/")) return cand;
    if (fs.existsSync(cand)) return cand;
  }
  return process.platform === "win32" ? "python" : "python3";
}

function startMockZasp(token) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      findPython(),
      [
        "-c",
        `
import json, time
from tools.mock_zasp.server import MockZaspServer
with MockZaspServer(valid_tokens={${JSON.stringify(token)}}) as srv:
    print(json.dumps({"url": srv.url}), flush=True)
    try:
        while True:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
`,
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, PYTHONPATH: REPO_ROOT },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let buf = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      proc.kill("SIGKILL");
      reject(new Error(`mock_zasp timeout: ${stderr}`));
    }, 10_000);
    proc.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    proc.once("exit", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`mock_zasp exited early (${code}): ${stderr}`));
    });
    proc.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const idx = buf.indexOf("\n");
      if (idx !== -1 && !settled) {
        settled = true;
        clearTimeout(timer);
        const { url } = JSON.parse(buf.slice(0, idx));
        resolve({
          url,
          stop: () =>
            new Promise((res) => {
              if (proc.exitCode !== null) {
                res();
                return;
              }
              const killTimer = setTimeout(() => {
                try {
                  proc.kill("SIGKILL");
                } catch {}
                res();
              }, 3000);
              killTimer.unref?.();
              proc.once("exit", () => {
                clearTimeout(killTimer);
                res();
              });
              try {
                proc.kill("SIGTERM");
              } catch {
                clearTimeout(killTimer);
                res();
              }
            }),
        });
      }
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
  });
}

function runDoctor(envOverrides = {}, cwd = undefined) {
  const env = { ...process.env };
  delete env.ZASP_URL;
  delete env.ZASP_TOKEN;
  delete env.ZASP_FIREWALL_POLICY_FILE;
  delete env.ZASP_FIREWALL_MODE;
  delete env.ZASP_FIREWALL_DISABLED;
  delete env.ZASP_DOCTOR_VERSION_OVERRIDES;
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) {
      delete env[k];
    } else {
      env[k] = v;
    }
  }
  return spawnSync(process.execPath, [CLI_PATH, "doctor"], {
    cwd: cwd ?? REPO_ROOT,
    env,
    encoding: "utf8",
    timeout: 15_000,
  });
}

function lastLine(text) {
  const lines = String(text ?? "")
    .trim()
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  return lines[lines.length - 1] ?? "";
}

test("Node doctor healthy standalone exits 0 and ends with All good", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-doc-standalone-"));
  const guardPath = path.join(REPO_ROOT, "e2e/standalone/node_outbound_guard.mjs");
  try {
    const env = { ...process.env };
    delete env.ZASP_URL;
    delete env.ZASP_TOKEN;
    delete env.ZASP_FIREWALL_POLICY_FILE;
    const res = spawnSync(
      process.execPath,
      ["--import", pathToFileURL(guardPath).href, CLI_PATH, "doctor"],
      {
        cwd: tmp,
        env,
        encoding: "utf8",
        timeout: 15_000,
      },
    );
    assert.equal(res.status, 0, `stderr=${res.stderr}\nstdout=${res.stdout}`);
    assert.ok(res.stdout.toLowerCase().includes("hooked:"));
    assert.ok(res.stderr.includes("OUTBOUND_COUNT:0"));
    assert.equal(lastLine(res.stdout), "All good");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Node doctor with MockZaspServer delivers schema-valid test event and never prints token", async () => {
  const token = "zasp_sensor_v1.doctor_secret_node_888";
  const mock = await startMockZasp(token);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-doc-zasp-"));
  try {
    const res = runDoctor({ ZASP_URL: mock.url, ZASP_TOKEN: token }, tmp);
    assert.equal(res.status, 0, `stderr=${res.stderr}\nstdout=${res.stdout}`);
    assert.equal(lastLine(res.stdout), "All good");
    assert.ok(!res.stdout.includes(token));
    assert.ok(!res.stderr.includes(token));

    const state = await (await fetch(`${mock.url}/_mock/state`)).json();
    assert.equal(state.events_count, 1);
    assert.deepEqual(state.schema_violations, []);
    assert.deepEqual(state.canary_hits, []);
  } finally {
    await mock.stop();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Node doctor reports invalid policy file with one Fix and exit 1", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-doc-badpol-"));
  try {
    fs.writeFileSync(
      path.join(tmp, "zasp-firewall.toml"),
      '[firewall]\nmode = "nonsense_mode"\n',
      "utf8",
    );
    const res = runDoctor({}, tmp);
    assert.equal(res.status, 1);
    assert.ok(lastLine(res.stdout).startsWith("Fix: "));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Node doctor reports partial env, 401 auth failure, unreachable server, and unsupported driver", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-doc-errs-"));
  try {
    // 1. Token without URL
    const rNoUrl = runDoctor({ ZASP_TOKEN: "tok-only-node-secret" }, tmp);
    assert.equal(rNoUrl.status, 1);
    assert.ok(!rNoUrl.stdout.includes("tok-only-node-secret"));
    assert.ok(lastLine(rNoUrl.stdout).startsWith("Fix: "));
    assert.ok(lastLine(rNoUrl.stdout).includes("ZASP_URL"));

    // 2. URL without token
    const rNoTok = runDoctor({ ZASP_URL: "http://127.0.0.1:9999" }, tmp);
    assert.equal(rNoTok.status, 1);
    assert.ok(lastLine(rNoTok.stdout).startsWith("Fix: "));
    assert.ok(lastLine(rNoTok.stdout).includes("ZASP_TOKEN"));

    // 3. Auth failure (401)
    const mock = await startMockZasp("expected-valid-node-token");
    try {
      const wrongTok = "wrong-secret-token-node";
      const rAuth = runDoctor({ ZASP_URL: mock.url, ZASP_TOKEN: wrongTok }, tmp);
      assert.equal(rAuth.status, 1);
      assert.ok(!rAuth.stdout.includes(wrongTok));
      assert.ok(!rAuth.stderr.includes(wrongTok));
      assert.ok(lastLine(rAuth.stdout).startsWith("Fix: "));
      assert.ok(
        lastLine(rAuth.stdout).includes("401") ||
          lastLine(rAuth.stdout).includes("ZASP_TOKEN"),
      );
    } finally {
      await mock.stop();
    }

    // 4. Connectivity failure
    const rConn = runDoctor(
      { ZASP_URL: "http://127.0.0.1:1", ZASP_TOKEN: "some-node-tok" },
      tmp,
    );
    assert.equal(rConn.status, 1);
    assert.ok(!rConn.stdout.includes("some-node-tok"));
    assert.ok(lastLine(rConn.stdout).startsWith("Fix: "));
    assert.ok(lastLine(rConn.stdout).includes("ZASP_URL"));

    // 5. Unsupported driver version
    const rUnsup = runDoctor(
      { ZASP_DOCTOR_VERSION_OVERRIDES: JSON.stringify({ pg: "6.0.0" }) },
      tmp,
    );
    assert.equal(rUnsup.status, 1);
    assert.ok(rUnsup.stdout.includes("pg@6.0.0"));
    assert.ok(rUnsup.stdout.includes(">=8.0.0,<9.0.0"));
    assert.ok(lastLine(rUnsup.stdout).startsWith("Fix: "));
    assert.ok(lastLine(rUnsup.stdout).includes("pg"));

    // 6. Next.js bundler bypass detection
    const nextDir = path.join(tmp, ".next");
    fs.mkdirSync(path.join(nextDir, "server"), { recursive: true });
    fs.writeFileSync(path.join(nextDir, "BUILD_ID"), "build-test", "utf8");
    const rNext = runDoctor({}, tmp);
    assert.equal(rNext.status, 1);
    assert.ok(rNext.stdout.toLowerCase().includes("next.js"));
    assert.ok(lastLine(rNext.stdout).startsWith("Fix: "));
    assert.ok(lastLine(rNext.stdout).includes("withZaspFirewall"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
