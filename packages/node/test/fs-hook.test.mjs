import assert from "node:assert/strict";
import fs, { readFile, readFileSync } from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  FirewallBlockedError,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

test("fs and fs/promises block path traversal attacks across sync, callback, and promise APIs", async () => {
  protect();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-fs-test-"));
  try {
    const secretFile = path.join(tmpDir, "secret.txt");
    const subDir = path.join(tmpDir, "uploads");
    fs.mkdirSync(subDir);
    fs.writeFileSync(secretFile, "TOP_SECRET", "utf8");

    // 1. readFileSync traversal
    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_fs_sync_atk",
            method: "GET",
            route: "/files",
            inputs: [{ source: "query", path: "file", value: "../secret.txt" }],
          },
          () => {
            readFileSync(`${subDir}/../secret.txt`, "utf8");
          },
        );
      },
      (err) =>
        err instanceof FirewallBlockedError &&
        err.ruleId === "path_traversal" &&
        err.requestId === "req_fs_sync_atk",
    );

    // 2. fs.promises.readFile traversal (including URL-encoded traversal)
    await assert.rejects(
      async () => {
        await runWithContext(
          {
            requestId: "req_fs_prom_atk",
            method: "GET",
            route: "/files",
            inputs: [
              { source: "query", path: "file", value: "%2e%2e%2fsecret.txt" },
            ],
          },
          async () => {
            await fsp.readFile(`${subDir}/%2e%2e%2fsecret.txt`, "utf8");
          },
        );
      },
      (err) =>
        err instanceof FirewallBlockedError && err.ruleId === "path_traversal",
    );

    // 3. callback fs.readFile passes FirewallBlockedError to callback
    await new Promise((resolve, reject) => {
      runWithContext(
        {
          requestId: "req_fs_cb_atk",
          method: "GET",
          route: "/files",
          inputs: [{ source: "query", path: "file", value: "../../etc/passwd" }],
        },
        () => {
          readFile(`${subDir}/../../etc/passwd`, "utf8", (err) => {
            try {
              assert.ok(err instanceof FirewallBlockedError);
              assert.equal(err.ruleId, "path_traversal");
              resolve();
            } catch (e) {
              reject(e);
            }
          });
        },
      );
    });

    // 4. createReadStream blocks synchronously before opening fd
    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_fs_stream_atk",
            method: "GET",
            route: "/files",
            inputs: [{ source: "query", path: "file", value: "../secret.txt" }],
          },
          () => {
            fs.createReadStream(`${subDir}/../secret.txt`);
          },
        );
      },
      (err) =>
        err instanceof FirewallBlockedError && err.ruleId === "path_traversal",
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("fs allows benign files, double-dots inside filenames, and fails open on fault", async () => {
  protect();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zasp-fs-ok-"));
  try {
    const subDir = path.join(tmpDir, "uploads");
    fs.mkdirSync(subDir);
    const benignFile = path.join(subDir, "report..v2.txt");
    const secretFile = path.join(tmpDir, "secret.txt");
    fs.writeFileSync(benignFile, "Q1_REPORT", "utf8");
    fs.writeFileSync(secretFile, "ALLOWED_ON_FAULT", "utf8");

    // 1. Benign filename containing `..` inside basename (not a segment) succeeds
    const content = await runWithContext(
      {
        requestId: "req_fs_ok",
        method: "GET",
        route: "/files",
        inputs: [{ source: "query", path: "file", value: "report..v2.txt" }],
      },
      async () => {
        const s = readFileSync(path.join(subDir, "report..v2.txt"), "utf8");
        const a = await fsp.readFile(path.join(subDir, "report..v2.txt"), "utf8");
        return [s, a];
      },
    );
    assert.deepEqual(content, ["Q1_REPORT", "Q1_REPORT"]);

    // 2. Non-user-controlled traversal path succeeds
    const internalRead = runWithContext(
      {
        requestId: "req_fs_internal",
        method: "GET",
        route: "/files",
        inputs: [{ source: "query", path: "tab", value: "summary" }],
      },
      () => readFileSync(`${subDir}/../secret.txt`, "utf8"),
    );
    assert.equal(internalRead, "ALLOWED_ON_FAULT");

    // 3. Fault injection fails open
    setFaultInjector(() => {
      throw new Error("fs hook fault");
    });
    try {
      const faultContent = runWithContext(
        {
          requestId: "req_fs_fault",
          method: "GET",
          route: "/files",
          inputs: [{ source: "query", path: "file", value: "../secret.txt" }],
        },
        () => readFileSync(`${subDir}/../secret.txt`, "utf8"),
      );
      assert.equal(faultContent, "ALLOWED_ON_FAULT");
    } finally {
      setFaultInjector(undefined);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
