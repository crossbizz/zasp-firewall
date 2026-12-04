#!/usr/bin/env node
import { formatDoctorReport, runDoctor } from "./doctor.js";

function parseDoctorArgs(args: readonly string[]): {
  cwd?: string;
  policyPath?: string;
} {
  let cwd: string | undefined;
  let policyPath: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--cwd" && i + 1 < args.length) {
      cwd = args[i + 1];
      i += 1;
    } else if (arg === "--policy" && i + 1 < args.length) {
      policyPath = args[i + 1];
      i += 1;
    }
  }
  return { cwd, policyPath };
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command === "doctor") {
    const opts = parseDoctorArgs(rest);
    const report = await runDoctor(opts);
    process.stdout.write(formatDoctorReport(report));
    return report.ok ? 0 : 1;
  }

  process.stderr.write(
    "Usage: zasp-firewall doctor [--policy <path>] [--cwd <dir>]\n",
  );
  return 2;
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("/cli.js") ||
    process.argv[1].endsWith("\\cli.js") ||
    process.argv[1].endsWith("zasp-firewall"));

if (isDirectExecution) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`zasp-firewall error: ${msg}\n`);
      process.exitCode = 1;
    });
}
