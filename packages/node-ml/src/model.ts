import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const MODEL_FILENAME = "prompt_injection_v1.onnx";
export const PINNED_MODEL_SHA256 =
  "f55f1df24d1b1575f3dbe99fe59ea32c3118bc39ca31836dabb68d3126729ead";

export function defaultModelPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "../model", MODEL_FILENAME);
}

/** Read local ONNX model bytes and verify exact SHA-256 digest before loading. */
export function verifyModelSha256(
  modelPath: string,
  expectedSha256: string = PINNED_MODEL_SHA256,
): Buffer {
  if (!fs.existsSync(modelPath)) {
    throw new Error(`ONNX model file not found: ${modelPath}`);
  }
  const bytes = fs.readFileSync(modelPath);
  const actual = crypto.createHash("sha256").update(bytes).digest("hex").toLowerCase();
  const expected = expectedSha256.trim().toLowerCase();
  if (actual !== expected) {
    throw new Error(`ONNX model SHA256 mismatch: expected ${expected}, got ${actual}`);
  }
  return bytes;
}
