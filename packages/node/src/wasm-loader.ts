import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ZaspWasmExports } from "./wasm-types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const SCRATCH_CAP = 64 * 1024;

let cachedExports: ZaspWasmExports | undefined;
let scratchPtr = 0;
let scratchInUse = false;
let scratchBufRef: ArrayBuffer | null = null;
let scratchMemView: Uint8Array | null = null;
let scratchDvView: DataView | null = null;

export function getWasmScratchCap(): number {
  return SCRATCH_CAP;
}

export function isWasmScratchInUse(): boolean {
  return scratchInUse;
}

export function writeUtf8Fast(str: string, mem: Uint8Array, startOff: number): number {
  const len = str.length;
  let off = startOff;
  for (let i = 0; i < len; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0x80) {
      return off - startOff + encoder.encodeInto(str.slice(i), mem.subarray(off)).written;
    }
    mem[off] = code;
    off += 1;
  }
  return off - startOff;
}

export function withWasmScratch<T>(
  exp: ZaspWasmExports,
  fn: (ptr: number, mem: Uint8Array, dv: DataView, enc: TextEncoder) => T,
): T {
  if (scratchPtr === 0) {
    scratchPtr = exp.zasp_alloc(SCRATCH_CAP);
  }
  const buf = exp.memory.buffer;
  if (buf !== scratchBufRef || scratchMemView === null || scratchDvView === null) {
    scratchBufRef = buf;
    scratchMemView = new Uint8Array(buf, scratchPtr, SCRATCH_CAP);
    scratchDvView = new DataView(buf, scratchPtr, SCRATCH_CAP);
  }
  scratchInUse = true;
  try {
    return fn(scratchPtr, scratchMemView, scratchDvView, encoder);
  } finally {
    scratchInUse = false;
  }
}

function resolveWasmPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(here, "zasp_core_wasm.wasm"),
    path.resolve(here, "..", "dist", "zasp_core_wasm.wasm"),
    path.resolve(
      here,
      "..",
      "..",
      "..",
      "target",
      "wasm32-unknown-unknown",
      "release",
      "zasp_core_wasm.wasm",
    ),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `zasp_core_wasm.wasm not found; searched: ${candidates.join(", ")}`,
  );
}

export function getWasmExports(): ZaspWasmExports {
  if (cachedExports) {
    return cachedExports;
  }
  const bytes = fs.readFileSync(resolveWasmPath());
  const mod = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(mod, {});
  cachedExports = instance.exports as ZaspWasmExports;
  return cachedExports;
}

export function readLastWasmResult(exp: ZaspWasmExports): string {
  const ptr = exp.zasp_result_ptr();
  const len = exp.zasp_result_len();
  if (len === 0) {
    return "";
  }
  const view = new Uint8Array(exp.memory.buffer, ptr, len);
  return decoder.decode(view);
}

export function withUtf8Buffer<T>(
  exp: ZaspWasmExports,
  value: string,
  fn: (ptr: number, len: number) => T,
): T {
  if (!scratchInUse && value.length * 3 <= SCRATCH_CAP) {
    return withWasmScratch(exp, (ptr, mem, _dv, enc) => {
      const { written } = enc.encodeInto(value, mem);
      return fn(ptr, written);
    });
  }
  const bytes = encoder.encode(value);
  const ptr = exp.zasp_alloc(bytes.length);
  try {
    const view = new Uint8Array(exp.memory.buffer, ptr, bytes.length);
    view.set(bytes);
    return fn(ptr, bytes.length);
  } finally {
    exp.zasp_dealloc(ptr, bytes.length);
  }
}
