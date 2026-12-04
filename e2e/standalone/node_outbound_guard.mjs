import net from "node:net";

let outboundCount = 0;

const origConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function guardedConnect(...args) {
  outboundCount += 1;
  process.stderr.write(`OUTBOUND_BLOCKED:socket_connect\n`);
  const err = new Error("outbound network disabled in standalone test");
  err.code = "ENETUNREACH";
  throw err;
};

if (typeof globalThis.fetch === "function") {
  globalThis.fetch = async function guardedFetch(input) {
    outboundCount += 1;
    process.stderr.write(`OUTBOUND_BLOCKED:fetch:${String(input)}\n`);
    throw new Error("outbound network disabled in standalone test");
  };
}

function reportCount() {
  process.stderr.write(`OUTBOUND_COUNT:${outboundCount}\n`);
}

process.on("exit", reportCount);
process.on("SIGTERM", () => {
  reportCount();
  process.exit(0);
});
