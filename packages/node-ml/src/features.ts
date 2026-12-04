/**
 * Deterministic cross-language feature extraction for the ONNX prompt-injection model.
 * Matches `packages/python/src/zasp_firewall/ml/features.py` bit-for-bit.
 */

export const FEATURE_DIM = 2048;

const TOKEN_RE = /[a-z0-9_]{2,}/g;
const SPACE_RE = /\s+/g;

/** Compute unsigned 32-bit FNV-1a hash of UTF-8 text. */
export function fnv1a32(text: string): number {
  const bytes = Buffer.from(text, "utf8");
  let h = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i += 1) {
    h ^= bytes[i]!;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** Return a 2048-element L2-normalized Float32Array feature vector. */
export function extractFeatureVector(text: string): Float32Array {
  const vec = new Float64Array(FEATURE_DIM);
  const lowered = text.toLowerCase();
  const words = lowered.match(TOKEN_RE) ?? [];
  const mask = FEATURE_DIM - 1;

  for (let i = 0; i < words.length; i += 1) {
    const h = fnv1a32(`w:${words[i]!}`);
    vec[h & mask]! += (h >>> 31) === 0 ? 1.0 : -1.0;
  }

  for (let i = 0; i < words.length - 1; i += 1) {
    const h = fnv1a32(`b:${words[i]!} ${words[i + 1]!}`);
    vec[h & mask]! += (h >>> 31) === 0 ? 1.4 : -1.4;
  }

  const collapsed = lowered.replace(SPACE_RE, " ").trim();
  const padded = ` ${collapsed} `;
  if (padded.length >= 4) {
    for (let i = 0; i <= padded.length - 4; i += 1) {
      const gram = padded.slice(i, i + 4);
      const h = fnv1a32(`c:${gram}`);
      vec[h & mask]! += (h >>> 31) === 0 ? 0.45 : -0.45;
    }
  }

  let sqSum = 0.0;
  for (let i = 0; i < FEATURE_DIM; i += 1) {
    sqSum += vec[i]! * vec[i]!;
  }
  const out = new Float32Array(FEATURE_DIM);
  if (sqSum > 0.0) {
    const invNorm = 1.0 / Math.sqrt(sqSum);
    for (let i = 0; i < FEATURE_DIM; i += 1) {
      out[i] = vec[i]! * invNorm;
    }
  }
  return out;
}
