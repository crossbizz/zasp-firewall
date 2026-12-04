import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { FirewallHttpExporter } from "./exporters/http-exporter.js";
import {
  HOOK_COMPATIBILITY_TABLE,
  detectPackageVersion,
  isVersionInRange,
} from "./hooks/compatibility.js";
import { detectNextBundlerBypass } from "./nextjs/bypass-detection.js";
import { DEFAULT_POLICY_FILENAME } from "./policy-watcher.js";
import { formatZaspDestination } from "./ux.js";
import {
  type CoreEventBatch,
  coreVersion,
  validatePolicyToml,
} from "./wasm.js";

const EMPTY_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const AGENT_VERSION = "0.1.0";

export interface DoctorOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  policyPath?: string;
  timeoutMs?: number;
}

export interface DoctorReport {
  ok: boolean;
  lines: string[];
  fixes: string[];
  hooked: string[];
  unsupported: string[];
  nextBypassDetected: boolean;
  policyValid: boolean;
  zaspChecked: boolean;
  zaspOk: boolean;
}

export function formatDoctorReport(report: DoctorReport): string {
  const out = [...report.lines];
  if (report.ok || report.fixes.length === 0) {
    out.push("All good");
  } else {
    out.push(`Fix: ${report.fixes[0]}`);
  }
  return `${out.join("\n")}\n`;
}

function parseVersionOverrides(
  env: NodeJS.ProcessEnv,
): Record<string, string> {
  const raw = env.ZASP_DOCTOR_VERSION_OVERRIDES?.trim();
  if (!raw) {
    return {};
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v === "string") {
          out[k] = v;
        }
      }
      return out;
    }
  } catch {
    // Ignore malformed override JSON safely.
  }
  return {};
}

function buildDoctorTestBatch(instanceId: string): CoreEventBatch {
  return {
    schema: "zasp.firewall.events/v1",
    instance_id: instanceId,
    events: [
      {
        event_id: crypto.randomUUID(),
        at: new Date().toISOString(),
        rule_id: "doctor.test",
        category: "injection",
        severity: "info",
        action: "monitor",
        sink: {
          kind: "ingress",
          package: "zasp-firewall",
          operation: "doctor.test",
        },
        payload: {
          bytes: 0,
          sha256: EMPTY_SHA256,
        },
        request: {
          id: `req_doctor_${crypto.randomBytes(6).toString("hex")}`,
          method: "DOCTOR",
          route: "/_zasp/doctor",
        },
      },
    ],
  };
}

function inspectPackages(overrides: Record<string, string>): {
  hooked: string[];
  unsupported: Array<{ pkg: string; version: string; spec: string }>;
} {
  const hooked: string[] = [];
  const unsupported: Array<{ pkg: string; version: string; spec: string }> = [];

  for (const [pkg, entry] of Object.entries(HOOK_COMPATIBILITY_TABLE)) {
    const detected =
      overrides[pkg] ??
      detectPackageVersion(pkg);
    if (!detected) {
      continue;
    }
    if (isVersionInRange(detected, entry.versionRange)) {
      hooked.push(`${pkg}@${detected}`);
    } else {
      unsupported.push({
        pkg,
        version: detected,
        spec: entry.versionRange.spec,
      });
    }
  }
  return { hooked, unsupported };
}

function inspectPolicy(
  cwd: string,
  env: NodeJS.ProcessEnv,
  policyPath?: string,
): { line: string; fix?: string; valid: boolean } {
  const explicit = policyPath?.trim() || env.ZASP_FIREWALL_POLICY_FILE?.trim();
  let target: string;
  if (explicit) {
    target = path.isAbsolute(explicit) ? explicit : path.resolve(cwd, explicit);
    if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
      return {
        line: `policy: missing (${target})`,
        fix: `Create the policy file at ${target} or unset ZASP_FIREWALL_POLICY_FILE.`,
        valid: false,
      };
    }
  } else {
    const candidate = path.resolve(cwd, DEFAULT_POLICY_FILENAME);
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
      const mode = (env.ZASP_FIREWALL_MODE?.trim() || "block").toLowerCase();
      return {
        line: `policy: built-in defaults (mode=${mode})`,
        valid: true,
      };
    }
    target = candidate;
  }

  let raw: string;
  try {
    raw = fs.readFileSync(target, "utf8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      line: `policy: unreadable (${path.basename(target)}: ${msg})`,
      fix: `Check read permissions on ${target}.`,
      valid: false,
    };
  }

  const res = validatePolicyToml(raw);
  if (res.ok) {
    let mode = "block";
    try {
      const cfg = JSON.parse(res.configJson) as { mode?: string };
      if (typeof cfg.mode === "string") {
        mode = cfg.mode;
      }
    } catch {
      // Fallback to default mode label.
    }
    return {
      line: `policy: ${path.basename(target)} valid (mode=${mode})`,
      valid: true,
    };
  }
  const errText = res.error.trim() || "invalid policy file";
  return {
    line: `policy: invalid (${path.basename(target)}: ${errText})`,
    fix: `Fix syntax or schema error in ${target}: ${errText}`,
    valid: false,
  };
}

async function inspectZasp(
  env: NodeJS.ProcessEnv,
  timeoutMs: number,
): Promise<{
  line: string;
  fix?: string;
  checked: boolean;
  ok: boolean;
}> {
  const zaspUrl = env.ZASP_URL?.trim() || undefined;
  const zaspToken = env.ZASP_TOKEN?.trim() || undefined;

  if (!zaspUrl && !zaspToken) {
    return {
      line: "zasp: not configured (standalone mode — 0 outbound connections)",
      checked: false,
      ok: true,
    };
  }
  if (zaspToken && !zaspUrl) {
    return {
      line: "zasp: misconfigured (ZASP_TOKEN set without ZASP_URL)",
      fix: "Set ZASP_URL alongside ZASP_TOKEN (or unset ZASP_TOKEN for standalone mode).",
      checked: true,
      ok: false,
    };
  }
  if (zaspUrl && !zaspToken) {
    return {
      line: "zasp: misconfigured (ZASP_URL set without ZASP_TOKEN)",
      fix: "Set ZASP_TOKEN alongside ZASP_URL (or unset ZASP_URL for standalone mode).",
      checked: true,
      ok: false,
    };
  }

  const dest = formatZaspDestination(zaspUrl, zaspToken);
  const exporter = new FirewallHttpExporter({
    baseUrl: zaspUrl!,
    token: zaspToken!,
    timeoutMs,
  });
  let res;
  try {
    res = await exporter.exportEvents(buildDoctorTestBatch(crypto.randomUUID()));
  } finally {
    exporter.close();
  }

  if (res.status === "ok") {
    const code = res.httpStatus ?? 200;
    return {
      line: `zasp: ${dest} · connected, auth ok, test event accepted (HTTP ${code})`,
      checked: true,
      ok: true,
    };
  }
  if (res.httpStatus === 401 || res.httpStatus === 403) {
    return {
      line: `zasp: ${dest} · authentication failed (HTTP ${res.httpStatus})`,
      fix: `Check ZASP_TOKEN — Zasp server at ${dest} rejected authentication (HTTP ${res.httpStatus}).`,
      checked: true,
      ok: false,
    };
  }
  if (res.httpStatus !== undefined) {
    return {
      line: `zasp: ${dest} · test event rejected (HTTP ${res.httpStatus})`,
      fix: `Check Zasp endpoint at ${dest} (returned HTTP ${res.httpStatus}).`,
      checked: true,
      ok: false,
    };
  }
  const reason = res.error ?? "connection error";
  return {
    line: `zasp: ${dest} · unreachable (${reason})`,
    fix: `Verify ZASP_URL (${dest}) is reachable from this host (${reason}).`,
    checked: true,
    ok: false,
  };
}

export async function runDoctor(
  options: DoctorOptions = {},
): Promise<DoctorReport> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const env = options.env ?? process.env;
  const timeoutMs = options.timeoutMs ?? 5000;
  const lines: string[] = [];
  const fixes: string[] = [];

  try {
    const coreVer = coreVersion();
    lines.push(
      `zasp-firewall doctor · node ${process.versions.node} · agent ${AGENT_VERSION} · core ${coreVer}`,
    );
  } catch {
    lines.push(
      `zasp-firewall doctor · node ${process.versions.node} · agent ${AGENT_VERSION} · core unavailable`,
    );
    fixes.push(
      "Reinstall @zasp/firewall so the WebAssembly Rust core loads cleanly.",
    );
  }

  const overrides = parseVersionOverrides(env);
  const { hooked, unsupported } = inspectPackages(overrides);
  lines.push(`hooked: ${hooked.length > 0 ? hooked.join(", ") : "none"}`);
  if (unsupported.length > 0) {
    const labels = unsupported.map(
      (u) => `${u.pkg}@${u.version} (supported ${u.spec})`,
    );
    lines.push(`unsupported: ${labels.join(", ")}`);
    const first = unsupported[0]!;
    fixes.push(
      `Upgrade or pin ${first.pkg} (${first.version}) to a supported version (${first.spec}).`,
    );
  } else {
    lines.push("unsupported: none");
  }

  const nextReport = detectNextBundlerBypass({
    cwd,
    reportToRuntime: false,
  });
  if (nextReport.nextBuildDetected) {
    if (nextReport.detected) {
      const detail =
        nextReport.bypassedPackages.length > 0
          ? `bypassed: ${nextReport.bypassedPackages.join(", ")}`
          : "missing withZaspFirewall() externalization manifest";
      lines.push(`next.js: bundler bypass detected (${detail})`);
      fixes.push(
        "Wrap next.config with withZaspFirewall() from '@zasp/firewall/next' and rebuild.",
      );
    } else {
      lines.push("next.js: externalized via withZaspFirewall()");
    }
  }

  const policy = inspectPolicy(cwd, env, options.policyPath);
  lines.push(policy.line);
  if (policy.fix) {
    fixes.push(policy.fix);
  }

  const zasp = await inspectZasp(env, timeoutMs);
  lines.push(zasp.line);
  if (zasp.fix) {
    fixes.push(zasp.fix);
  }

  return {
    ok: fixes.length === 0,
    lines,
    fixes,
    hooked,
    unsupported: unsupported.map((u) => `${u.pkg}@${u.version}`),
    nextBypassDetected: nextReport.detected,
    policyValid: policy.valid,
    zaspChecked: zasp.checked,
    zaspOk: zasp.ok,
  };
}
