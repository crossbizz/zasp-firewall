import http2 from "node:http2";
import zlib from "node:zlib";

export function encodeEventStreamFrame(headers, payloadBuffer) {
  const headerChunks = [];
  for (const [name, value] of Object.entries(headers)) {
    const nameBuf = Buffer.from(name, "utf8");
    const valBuf = Buffer.from(value, "utf8");
    const part = Buffer.alloc(1 + nameBuf.length + 1 + 2 + valBuf.length);
    let offset = 0;
    part.writeUInt8(nameBuf.length, offset);
    offset += 1;
    nameBuf.copy(part, offset);
    offset += nameBuf.length;
    part.writeUInt8(7, offset); // string header type
    offset += 1;
    part.writeUInt16BE(valBuf.length, offset);
    offset += 2;
    valBuf.copy(part, offset);
    headerChunks.push(part);
  }
  const headersBuf = Buffer.concat(headerChunks);
  const totalLen = 12 + headersBuf.length + payloadBuffer.length + 4;
  const prelude = Buffer.alloc(8);
  prelude.writeUInt32BE(totalLen, 0);
  prelude.writeUInt32BE(headersBuf.length, 4);

  const preludeCrc = Buffer.alloc(4);
  preludeCrc.writeUInt32BE(zlib.crc32(prelude) >>> 0, 0);

  const withoutMsgCrc = Buffer.concat([prelude, preludeCrc, headersBuf, payloadBuffer]);
  const msgCrc = Buffer.alloc(4);
  msgCrc.writeUInt32BE(zlib.crc32(withoutMsgCrc) >>> 0, 0);
  return Buffer.concat([withoutMsgCrc, msgCrc]);
}

function splitChunks(text, size) {
  if (!text) return [""];
  const step = Math.max(1, size);
  const out = [];
  for (let i = 0; i < text.length; i += step) {
    out.push(text.slice(i, i + step));
  }
  return out;
}

export class StubBedrockServer {
  constructor() {
    this.requests = [];
    this.responseText = "Hello from local Bedrock stub.";
    this.streamChunkSize = 4;
    this.server = null;
    this.port = 0;
  }

  get endpointUrl() {
    return `http://127.0.0.1:${this.port}`;
  }

  reset({ responseText, streamChunkSize = 4 } = {}) {
    this.requests = [];
    if (responseText !== undefined) {
      this.responseText = responseText;
    }
    this.streamChunkSize = streamChunkSize;
  }

  async start() {
    this.server = http2.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        let parsed = {};
        try {
          parsed = raw ? JSON.parse(raw) : {};
        } catch {
          parsed = {};
        }
        const decodedPath = decodeURIComponent(req.url || "");
        this.requests.push({
          path: decodedPath,
          raw,
          json: parsed,
          headers: req.headers,
        });

        if (decodedPath.endsWith("/converse-stream")) {
          const frames = [
            encodeEventStreamFrame(
              {
                ":message-type": "event",
                ":event-type": "messageStart",
                ":content-type": "application/json",
              },
              Buffer.from(JSON.stringify({ role: "assistant" }), "utf8"),
            ),
          ];
          for (const piece of splitChunks(this.responseText, this.streamChunkSize)) {
            frames.push(
              encodeEventStreamFrame(
                {
                  ":message-type": "event",
                  ":event-type": "contentBlockDelta",
                  ":content-type": "application/json",
                },
                Buffer.from(
                  JSON.stringify({ contentBlockIndex: 0, delta: { text: piece } }),
                  "utf8",
                ),
              ),
            );
          }
          frames.push(
            encodeEventStreamFrame(
              {
                ":message-type": "event",
                ":event-type": "contentBlockStop",
                ":content-type": "application/json",
              },
              Buffer.from(JSON.stringify({ contentBlockIndex: 0 }), "utf8"),
            ),
            encodeEventStreamFrame(
              {
                ":message-type": "event",
                ":event-type": "messageStop",
                ":content-type": "application/json",
              },
              Buffer.from(JSON.stringify({ stopReason: "end_turn" }), "utf8"),
            ),
          );
          const wire = Buffer.concat(frames);
          res.writeHead(200, {
            "content-type": "application/vnd.amazon.eventstream",
            "content-length": String(wire.length),
          });
          res.end(wire);
          return;
        }

        if (decodedPath.endsWith("/converse")) {
          const body = JSON.stringify({
            output: {
              message: {
                role: "assistant",
                content: [{ text: this.responseText }],
              },
            },
            stopReason: "end_turn",
            usage: { inputTokens: 10, outputTokens: 10, totalTokens: 20 },
            metrics: { latencyMs: 1 },
          });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(body);
          return;
        }

        if (decodedPath.endsWith("/invoke-with-response-stream")) {
          const lower = decodedPath.toLowerCase();
          const frames = [];
          for (const piece of splitChunks(this.responseText, this.streamChunkSize)) {
            let inner;
            if (lower.includes("titan") || "inputText" in parsed) {
              inner = Buffer.from(JSON.stringify({ outputText: piece }), "utf8");
            } else if (lower.includes("llama") || "prompt" in parsed) {
              inner = Buffer.from(JSON.stringify({ generation: piece }), "utf8");
            } else {
              inner = Buffer.from(
                JSON.stringify({
                  type: "content_block_delta",
                  index: 0,
                  delta: { type: "text_delta", text: piece },
                }),
                "utf8",
              );
            }
            const envelope = Buffer.from(
              JSON.stringify({ bytes: inner.toString("base64") }),
              "utf8",
            );
            frames.push(
              encodeEventStreamFrame(
                {
                  ":message-type": "event",
                  ":event-type": "chunk",
                  ":content-type": "application/json",
                },
                envelope,
              ),
            );
          }
          if (!lower.includes("titan") && !lower.includes("llama") && !("inputText" in parsed)) {
            const stopInner = Buffer.from(JSON.stringify({ type: "message_stop" }), "utf8");
            const stopEnv = Buffer.from(
              JSON.stringify({ bytes: stopInner.toString("base64") }),
              "utf8",
            );
            frames.push(
              encodeEventStreamFrame(
                {
                  ":message-type": "event",
                  ":event-type": "chunk",
                  ":content-type": "application/json",
                },
                stopEnv,
              ),
            );
          }
          const wire = Buffer.concat(frames);
          res.writeHead(200, {
            "content-type": "application/vnd.amazon.eventstream",
            "content-length": String(wire.length),
          });
          res.end(wire);
          return;
        }

        if (decodedPath.endsWith("/invoke")) {
          const lower = decodedPath.toLowerCase();
          let payload;
          if (lower.includes("titan") || "inputText" in parsed) {
            payload = { inputTextTokenCount: 5, results: [{ outputText: this.responseText }] };
          } else if (lower.includes("llama") || "prompt" in parsed) {
            payload = { generation: this.responseText, stop_reason: "stop" };
          } else if (lower.includes("nova")) {
            payload = {
              output: {
                message: { role: "assistant", content: [{ text: this.responseText }] },
              },
              stopReason: "end_turn",
            };
          } else {
            payload = {
              id: "msg_bedrock_1",
              type: "message",
              role: "assistant",
              content: [{ type: "text", text: this.responseText }],
              stop_reason: "end_turn",
            };
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(payload));
          return;
        }

        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "not_found" }));
      });
    });

    this.sessions = new Set();
    this.server.on("session", (session) => {
      this.sessions.add(session);
      session.on("close", () => this.sessions.delete(session));
    });

    await new Promise((resolve) => {
      this.server.listen(0, "127.0.0.1", () => {
        this.port = this.server.address().port;
        resolve();
      });
    });
  }

  async stop() {
    if (!this.server) return;
    for (const session of this.sessions ?? []) {
      try {
        session.destroy();
      } catch {
        // Ignore teardown errors.
      }
    }
    await new Promise((resolve) => {
      this.server.close(() => resolve());
    });
    this.server = null;
  }
}
