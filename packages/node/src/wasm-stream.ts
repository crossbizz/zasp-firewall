import type { StreamChunkResult, ZaspWasmExports } from "./wasm-types.js";

export type WithUtf8BufferFn = <T>(
  exp: ZaspWasmExports,
  value: string,
  fn: (ptr: number, len: number) => T,
) => T;

export type ReadLastResultFn = (exp: ZaspWasmExports) => string;

export class WasmStreamScanner {
  private readonly exp: ZaspWasmExports;
  private readonly withUtf8: WithUtf8BufferFn;
  private readonly readResult: ReadLastResultFn;
  private handle: number;

  public constructor(
    exp: ZaspWasmExports,
    handle: number,
    withUtf8: WithUtf8BufferFn,
    readResult: ReadLastResultFn,
  ) {
    this.exp = exp;
    this.handle = handle;
    this.withUtf8 = withUtf8;
    this.readResult = readResult;
  }

  public pushChunk(chunk: string): StreamChunkResult {
    this.ensureOpen();
    this.withUtf8(this.exp, chunk, (ptr, len) =>
      this.exp.zasp_stream_push(this.handle, ptr, len),
    );
    const raw = this.readResult(this.exp);
    return JSON.parse(raw) as StreamChunkResult;
  }

  public finish(): StreamChunkResult {
    this.ensureOpen();
    this.exp.zasp_stream_finish(this.handle);
    const raw = this.readResult(this.exp);
    return JSON.parse(raw) as StreamChunkResult;
  }

  public free(): void {
    if (this.handle !== 0) {
      this.exp.zasp_stream_free(this.handle);
      this.handle = 0;
    }
  }

  private ensureOpen(): void {
    if (this.handle === 0) {
      throw new Error("WasmStreamScanner has already been freed");
    }
  }
}
