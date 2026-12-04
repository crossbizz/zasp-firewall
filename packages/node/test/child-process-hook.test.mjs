import assert from "node:assert/strict";
import childProcess, {
  exec,
  execFileSync,
  execSync,
  spawnSync,
} from "node:child_process";
import test from "node:test";
import {
  FirewallBlockedError,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

test("child_process blocks shell injection in exec/execSync and argv option injection", async () => {
  protect();

  // 1. execSync with command separator
  assert.throws(
    () => {
      runWithContext(
        {
          requestId: "req_cp_execsync_atk",
          method: "GET",
          route: "/ping",
          inputs: [{ source: "query", path: "host", value: "127.0.0.1 && id" }],
        },
        () => {
          execSync("echo 127.0.0.1 && id", { encoding: "utf8" });
        },
      );
    },
    (err) =>
      err instanceof FirewallBlockedError &&
      err.ruleId === "shell_injection" &&
      err.requestId === "req_cp_execsync_atk",
  );

  // 2. async exec callback receives FirewallBlockedError
  await new Promise((resolve, reject) => {
    runWithContext(
      {
        requestId: "req_cp_exec_atk",
        method: "POST",
        route: "/convert",
        inputs: [{ source: "body", path: "name", value: "foo && whoami" }],
      },
      () => {
        exec("echo foo && whoami", (err) => {
          try {
            assert.ok(err instanceof FirewallBlockedError);
            assert.equal(err.ruleId, "shell_injection");
            resolve();
          } catch (e) {
            reject(e);
          }
        });
      },
    );
  });

  // 3. spawnSync with shell: true blocks injection
  assert.throws(
    () => {
      runWithContext(
        {
          requestId: "req_cp_spawn_shell_atk",
          method: "GET",
          route: "/run",
          inputs: [{ source: "query", path: "arg", value: "hi && id" }],
        },
        () => {
          spawnSync("echo", ["hi && id"], { shell: true, encoding: "utf8" });
        },
      );
    },
    (err) =>
      err instanceof FirewallBlockedError && err.ruleId === "shell_injection",
  );

  // 4. execFileSync argv mode blocks CWE-88 option injection before `--`
  assert.throws(
    () => {
      runWithContext(
        {
          requestId: "req_cp_argv_opt_atk",
          method: "GET",
          route: "/git",
          inputs: [
            {
              source: "query",
              path: "ref",
              value: "--upload-pack=touch /tmp/pwn",
            },
          ],
        },
        () => {
          execFileSync("git", ["ls-remote", "--upload-pack=touch /tmp/pwn"]);
        },
      );
    },
    (err) =>
      err instanceof FirewallBlockedError && err.ruleId === "shell_injection",
  );
});

test("child_process allows shell metacharacters in argv data args and benign shell commands", () => {
  protect();
  const nasty = "hello; id | $(whoami) `uname`";

  // 1. execFileSync / spawnSync with shell: false NEVER blocks metachars in positional arg
  const out1 = runWithContext(
    {
      requestId: "req_cp_argv_ok",
      method: "GET",
      route: "/echo",
      inputs: [{ source: "query", path: "msg", value: nasty }],
    },
    () =>
      execFileSync(
        process.execPath,
        ["-e", "process.stdout.write(process.argv[1])", nasty],
        { encoding: "utf8" },
      ),
  );
  assert.equal(out1.trim(), nasty);

  const out2 = runWithContext(
    {
      requestId: "req_cp_spawn_argv_ok",
      method: "GET",
      route: "/echo",
      inputs: [{ source: "query", path: "msg", value: nasty }],
    },
    () =>
      spawnSync(
        process.execPath,
        ["-e", "process.stdout.write(process.argv[1])", nasty],
        { shell: false, encoding: "utf8" },
      ),
  );
  assert.equal(out2.stdout.trim(), nasty);

  // 2. Benign single-quoted shell command with safe input
  const out3 = runWithContext(
    {
      requestId: "req_cp_shell_ok",
      method: "GET",
      route: "/echo",
      inputs: [{ source: "query", path: "word", value: "report_2025" }],
    },
    () => childProcess.execSync("echo 'report_2025'", { encoding: "utf8" }),
  );
  assert.equal(out3.trim().replace(/^'|'$/g, ""), "report_2025");
});

test("child_process fails open when core throws unexpected error", () => {
  protect();
  setFaultInjector(() => {
    throw new Error("child_process fault");
  });
  try {
    const out = runWithContext(
      {
        requestId: "req_cp_fault",
        method: "GET",
        route: "/echo",
        inputs: [{ source: "query", path: "host", value: "ok && echo injected" }],
      },
      () => execSync("echo ok && echo injected", { encoding: "utf8" }),
    );
    assert.ok(out.includes("injected"));
  } finally {
    setFaultInjector(undefined);
  }
});
