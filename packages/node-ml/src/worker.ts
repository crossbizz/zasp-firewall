/**
 * Dedicated Node worker_threads runner for ONNX Runtime inference.
 * Keeps CPU-bound ONNX inference strictly off the application's main event loop.
 */

import { parentPort, workerData } from "node:worker_threads";
import * as ort from "onnxruntime-node";
import { FEATURE_DIM, extractFeatureVector } from "./features.js";
import { verifyModelSha256 } from "./model.js";

interface WorkerInitData {
  modelPath: string;
  expectedSha256: string;
  simulatedDelayMs?: number;
}

interface ScoreRequestMsg {
  type: "score";
  id: number;
  text: string;
}

const port = parentPort;
if (!port) {
  throw new Error("ONNX worker must run inside worker_threads");
}

const initData = workerData as WorkerInitData;
let session: ort.InferenceSession | null = null;

async function start(): Promise<void> {
  try {
    const modelBytes = verifyModelSha256(initData.modelPath, initData.expectedSha256);
    session = await ort.InferenceSession.create(modelBytes, {
      executionProviders: ["cpu"],
      intraOpNumThreads: 1,
      interOpNumThreads: 1,
      enableCpuMemArena: true,
      enableMemPattern: true,
    });
    port!.postMessage({
      type: "ready",
      sha256: initData.expectedSha256.trim().toLowerCase(),
    });
  } catch (err) {
    port!.postMessage({
      type: "init_error",
      error: err instanceof Error ? err.message : String(err),
    });
    return;
  }

  port!.on("message", async (msg: ScoreRequestMsg) => {
    if (!msg || msg.type !== "score") {
      return;
    }
    try {
      if (initData.simulatedDelayMs && initData.simulatedDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, initData.simulatedDelayMs));
      }
      if (!session) {
        port!.postMessage({ type: "error", id: msg.id, error: "session_not_ready" });
        return;
      }
      const vec = extractFeatureVector(msg.text);
      const inputTensor = new ort.Tensor("float32", vec, [1, FEATURE_DIM]);
      const outputs = await session.run({ features: inputTensor });
      const probTensor = outputs["probability"];
      const score = probTensor ? Number(probTensor.data[0]) : 0.0;
      port!.postMessage({ type: "result", id: msg.id, score });
    } catch (err) {
      port!.postMessage({
        type: "error",
        id: msg.id,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}

void start();
