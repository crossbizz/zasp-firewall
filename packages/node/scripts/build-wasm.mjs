import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(here, "..");
const repoRoot = path.resolve(pkgDir, "..", "..");
const distDir = path.join(pkgDir, "dist");
const targetWasm = path.join(
  repoRoot,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "zasp_core_wasm.wasm",
);
const distWasm = path.join(distDir, "zasp_core_wasm.wasm");

fs.mkdirSync(distDir, { recursive: true });

execFileSync(
  "cargo",
  [
    "build",
    "--target",
    "wasm32-unknown-unknown",
    "--release",
    "-p",
    "zasp-core-wasm",
  ],
  {
    cwd: repoRoot,
    stdio: "inherit",
  },
);

fs.copyFileSync(targetWasm, distWasm);

const cliJs = path.join(distDir, "cli.js");
if (fs.existsSync(cliJs)) {
  fs.chmodSync(cliJs, 0o755);
}
