import fs from "node:fs";
import { WasmCoreEngine } from "./wasm.js";

interface CorpusCase {
  id: string;
  sink: string;
  dialect?: string | null;
  inputs?: string[];
  payload: string;
  argv?: string[] | null;
  resolved_ip?: string | null;
  resolved_ips?: string[] | null;
}

interface ParityOutput {
  id: string;
  action: string;
  rule_id: string | null;
  redacted_text: string | null;
}

function main(): void {
  const raw = fs.readFileSync(0, "utf8");
  const cases = JSON.parse(raw) as CorpusCase[];
  const engine = new WasmCoreEngine();

  try {
    const out: ParityOutput[] = cases.map((c) => {
      const verdict = engine.check({
        raw_inputs: c.inputs ?? [],
        sink_kind: c.sink,
        dialect: c.dialect ?? undefined,
        payload: c.payload,
        argv: c.argv ?? undefined,
        resolved_ip: c.resolved_ip ?? undefined,
        resolved_ips: c.resolved_ips ?? undefined,
      });
      return {
        id: c.id,
        action: verdict.action,
        rule_id: verdict.rule_id ?? null,
        redacted_text: verdict.redacted_text ?? null,
      };
    });
    process.stdout.write(`${JSON.stringify(out)}\n`);
  } finally {
    engine.free();
  }
}

main();
