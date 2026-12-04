import http from "node:http";

function makeResponseObj(model, text, status = "completed") {
  return {
    id: "resp_stub_node_1",
    object: "response",
    created_at: 1700000000,
    status,
    error: null,
    incomplete_details: null,
    instructions: null,
    max_output_tokens: null,
    model,
    output: [
      {
        id: "msg_stub_1",
        type: "message",
        status: "completed",
        role: "assistant",
        content: [{ type: "output_text", text, annotations: [] }],
      },
    ],
    parallel_tool_calls: true,
    temperature: 1.0,
    tool_choice: "auto",
    tools: [],
    top_p: 1.0,
  };
}

export async function startStubLlmServer() {
  const state = {
    requests: [],
    nextResponseText: "Hello! Everything looks good.",
    streamChunkSize: 4,
    reset(responseText = "Hello! Everything looks good.", streamChunkSize = 4) {
      state.requests.length = 0;
      state.nextResponseText = responseText;
      state.streamChunkSize = streamChunkSize;
    },
  };

  const server = http.createServer((req, res) => {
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
      state.requests.push({ path: req.url ?? "", body: parsed, raw });

      const model = String(parsed.model ?? "stub-model");
      const stream = Boolean(parsed.stream);
      const text = state.nextResponseText;
      const step = Math.max(1, state.streamChunkSize);

      if ((req.url ?? "").endsWith("/chat/completions")) {
        if (stream) {
          const events = [];
          for (let i = 0; i < text.length; i += step) {
            const piece = text.slice(i, i + step);
            events.push(
              `data: ${JSON.stringify({
                id: "chatcmpl-node-stream",
                object: "chat.completion.chunk",
                created: 1700000000,
                model,
                choices: [
                  {
                    index: 0,
                    delta: { role: "assistant", content: piece },
                    finish_reason: null,
                  },
                ],
              })}\n\n`,
            );
          }
          events.push(
            `data: ${JSON.stringify({
              id: "chatcmpl-node-stream",
              object: "chat.completion.chunk",
              created: 1700000000,
              model,
              choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
            })}\n\n`,
          );
          events.push("data: [DONE]\n\n");
          res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
          res.end(events.join(""));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: "chatcmpl-node-1",
            object: "chat.completion",
            created: 1700000000,
            model,
            choices: [
              {
                index: 0,
                message: { role: "assistant", content: text },
                finish_reason: "stop",
              },
            ],
            usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 },
          }),
        );
        return;
      }

      if ((req.url ?? "").endsWith("/responses")) {
        if (stream) {
          const events = [];
          let seq = 0;
          events.push(
            `event: response.created\ndata: ${JSON.stringify({
              type: "response.created",
              sequence_number: seq++,
              response: makeResponseObj(model, "", "in_progress"),
            })}\n\n`,
          );
          for (let i = 0; i < text.length; i += step) {
            events.push(
              `event: response.output_text.delta\ndata: ${JSON.stringify({
                type: "response.output_text.delta",
                sequence_number: seq++,
                item_id: "msg_stub_1",
                output_index: 0,
                content_index: 0,
                delta: text.slice(i, i + step),
                logprobs: [],
              })}\n\n`,
            );
          }
          events.push(
            `event: response.output_text.done\ndata: ${JSON.stringify({
              type: "response.output_text.done",
              sequence_number: seq++,
              item_id: "msg_stub_1",
              output_index: 0,
              content_index: 0,
              text,
              logprobs: [],
            })}\n\n`,
          );
          events.push(
            `event: response.completed\ndata: ${JSON.stringify({
              type: "response.completed",
              sequence_number: seq++,
              response: makeResponseObj(model, text, "completed"),
            })}\n\n`,
          );
          res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
          res.end(events.join(""));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(makeResponseObj(model, text, "completed")));
        return;
      }

      if ((req.url ?? "").endsWith("/messages")) {
        if (stream) {
          const events = [];
          events.push(
            `event: message_start\ndata: ${JSON.stringify({
              type: "message_start",
              message: {
                id: "msg_node_stream",
                type: "message",
                role: "assistant",
                model,
                content: [],
                stop_reason: null,
                stop_sequence: null,
                usage: { input_tokens: 5, output_tokens: 1 },
              },
            })}\n\n`,
          );
          events.push(
            `event: content_block_start\ndata: ${JSON.stringify({
              type: "content_block_start",
              index: 0,
              content_block: { type: "text", text: "" },
            })}\n\n`,
          );
          for (let i = 0; i < text.length; i += step) {
            events.push(
              `event: content_block_delta\ndata: ${JSON.stringify({
                type: "content_block_delta",
                index: 0,
                delta: { type: "text_delta", text: text.slice(i, i + step) },
              })}\n\n`,
            );
          }
          events.push(
            `event: content_block_stop\ndata: ${JSON.stringify({
              type: "content_block_stop",
              index: 0,
            })}\n\n`,
          );
          events.push(
            `event: message_delta\ndata: ${JSON.stringify({
              type: "message_delta",
              delta: { stop_reason: "end_turn", stop_sequence: null },
              usage: { output_tokens: 5 },
            })}\n\n`,
          );
          events.push('event: message_stop\ndata: {"type":"message_stop"}\n\n');
          res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
          res.end(events.join(""));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id: "msg_node_1",
            type: "message",
            role: "assistant",
            model,
            content: [{ type: "text", text }],
            stop_reason: "end_turn",
            stop_sequence: null,
            usage: { input_tokens: 5, output_tokens: 5 },
          }),
        );
        return;
      }

      const urlPath = req.url ?? "";
      if (urlPath.includes(":streamGenerateContent")) {
        const events = [];
        for (let i = 0; i < text.length; i += step) {
          const piece = text.slice(i, i + step);
          const isLast = i + step >= text.length;
          events.push(
            `data: ${JSON.stringify({
              candidates: [
                {
                  content: {
                    role: "model",
                    parts: [{ text: piece }],
                  },
                  index: 0,
                  ...(isLast ? { finishReason: "STOP" } : {}),
                },
              ],
            })}\n\n`,
          );
        }
        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
        res.end(events.join(""));
        return;
      }

      if (urlPath.includes(":generateContent")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            candidates: [
              {
                content: {
                  role: "model",
                  parts: [{ text }],
                },
                finishReason: "STOP",
                index: 0,
              },
            ],
          }),
        );
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: "not found" } }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    openaiBaseUrl: `${baseUrl}/v1`,
    state,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
}
