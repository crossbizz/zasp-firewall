import http from "node:http";
import next from "next";
import { registerZaspNext } from "@zasp/firewall/next";

const distDir = process.env.ZASP_NEXT_DIST_DIR || ".next";
const bypassReport = registerZaspNext({
  cwd: process.cwd(),
  distDir,
});

const app = next({
  dev: false,
  dir: process.cwd(),
  conf: { distDir },
});
const handle = app.getRequestHandler();

await app.prepare();

const server = http.createServer((req, res) => {
  handle(req, res);
});

const port = Number.parseInt(process.env.PORT ?? "0", 10);
server.listen(port, "127.0.0.1", () => {
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  process.stdout.write(
    `BYPASS_DETECTED:${bypassReport.detected}\nLISTENING:${actualPort}\n`,
  );
});

process.on("SIGTERM", () => {
  server.closeAllConnections?.();
  server.close(() => process.exit(0));
});
