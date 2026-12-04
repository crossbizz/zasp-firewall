import assert from "node:assert/strict";
import dns from "node:dns";
import http from "node:http";
import net from "node:net";
import test from "node:test";
import {
  FirewallBlockedError,
  protect,
  runWithContext,
  setFaultInjector,
} from "../dist/index.js";

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

test("dns blocks private/metadata hostname and DNS rebinding, allows benign, and fails open", async () => {
  protect();

  // 1. Metadata hostname blocked offline before OS resolver
  await new Promise((resolve, reject) => {
    runWithContext(
      {
        requestId: "req_dns_meta_atk",
        method: "GET",
        route: "/proxy",
        inputs: [
          {
            source: "query",
            path: "url",
            value: "http://metadata.google.internal/computeMetadata/v1/",
          },
        ],
      },
      () => {
        dns.lookup("metadata.google.internal", (err) => {
          try {
            assert.ok(err instanceof FirewallBlockedError);
            assert.equal(err.ruleId, "ssrf");
            resolve();
          } catch (e) {
            reject(e);
          }
        });
      },
    );
  });

  // 2. dns.promises.lookup blocks loopback localhost when user-controlled
  await assert.rejects(
    async () => {
      await runWithContext(
        {
          requestId: "req_dns_local_atk",
          method: "GET",
          route: "/proxy",
          inputs: [{ source: "query", path: "host", value: "localhost" }],
        },
        async () => {
          await dns.promises.lookup("localhost");
        },
      );
    },
    (err) => err instanceof FirewallBlockedError && err.ruleId === "ssrf",
  );

  // 3. Benign: non-user-controlled lookup of localhost succeeds
  const benignRes = await runWithContext(
    {
      requestId: "req_dns_benign",
      method: "GET",
      route: "/health",
      inputs: [{ source: "query", path: "q", value: "status" }],
    },
    async () => dns.promises.lookup("127.0.0.1"),
  );
  assert.equal(benignRes.address, "127.0.0.1");

  // 4. Fault injection fails open
  setFaultInjector(() => {
    throw new Error("dns fault");
  });
  try {
    const faultRes = await runWithContext(
      {
        requestId: "req_dns_fault",
        method: "GET",
        route: "/proxy",
        inputs: [{ source: "query", path: "host", value: "127.0.0.1" }],
      },
      async () => dns.promises.lookup("127.0.0.1"),
    );
    assert.equal(faultRes.address, "127.0.0.1");
  } finally {
    setFaultInjector(undefined);
  }
});

test("net blocks connect to user-controlled loopback IP before TCP connect, allows benign, fails open", async () => {
  protect();
  let accepted = 0;
  const tcpServer = net.createServer((sock) => {
    accepted += 1;
    sock.end("OK");
  });
  await new Promise((resolve) => tcpServer.listen(0, "127.0.0.1", resolve));
  const port = tcpServer.address().port;

  try {
    // 1. User-controlled 127.0.0.1 blocked BEFORE connecting
    assert.throws(
      () => {
        runWithContext(
          {
            requestId: "req_net_atk",
            method: "POST",
            route: "/webhook",
            inputs: [
              { source: "body", path: "target", value: `http://127.0.0.1:${port}` },
            ],
          },
          () => {
            net.createConnection({ host: "127.0.0.1", port });
          },
        );
      },
      (err) =>
        err instanceof FirewallBlockedError &&
        err.ruleId === "ssrf" &&
        err.requestId === "req_net_atk",
    );
    assert.equal(accepted, 0);

    // 1b. DNS rebinding via custom lookup resolving public hostname -> 169.254.169.254 is blocked!
    await new Promise((resolve, reject) => {
      runWithContext(
        {
          requestId: "req_net_rebind_atk",
          method: "POST",
          route: "/webhook",
          inputs: [
            {
              source: "body",
              path: "target",
              value: "http://rebind.attacker.example/hook",
            },
          ],
        },
        () => {
          const sock = net.createConnection({
            host: "rebind.attacker.example",
            port,
            lookup: (_hostname, _opts, cb) => {
              const callback = typeof _opts === "function" ? _opts : cb;
              callback(null, "169.254.169.254", 4);
            },
          });
          sock.on("error", (err) => {
            try {
              assert.ok(err instanceof FirewallBlockedError);
              assert.equal(err.ruleId, "ssrf");
              resolve();
            } catch (e) {
              reject(e);
            }
          });
          sock.on("connect", () => {
            sock.destroy();
            reject(new Error("expected DNS rebinding connect to be blocked"));
          });
        },
      );
    });
    assert.equal(accepted, 0);

    // 2. Benign non-user-controlled internal connection succeeds
    const data = await new Promise((resolve, reject) => {
      runWithContext(
        {
          requestId: "req_net_ok",
          method: "GET",
          route: "/sidecar",
          inputs: [{ source: "query", path: "user", value: "alice" }],
        },
        () => {
          const sock = net.createConnection({ host: "127.0.0.1", port });
          let chunks = "";
          sock.on("data", (d) => {
            chunks += d.toString("utf8");
          });
          sock.on("end", () => resolve(chunks));
          sock.on("error", reject);
        },
      );
    });
    assert.equal(data, "OK");
    assert.equal(accepted, 1);

    // 3. Fault injection fails open
    setFaultInjector(() => {
      throw new Error("net fault");
    });
    try {
      const faultData = await new Promise((resolve, reject) => {
        runWithContext(
          {
            requestId: "req_net_fault",
            method: "POST",
            route: "/webhook",
            inputs: [
              {
                source: "body",
                path: "target",
                value: `http://127.0.0.1:${port}`,
              },
            ],
          },
          () => {
            const sock = net.createConnection({ host: "127.0.0.1", port });
            let chunks = "";
            sock.on("data", (d) => {
              chunks += d.toString("utf8");
            });
            sock.on("end", () => resolve(chunks));
            sock.on("error", reject);
          },
        );
      });
      assert.equal(faultData, "OK");
      assert.equal(accepted, 2);
    } finally {
      setFaultInjector(undefined);
    }
  } finally {
    await closeServer(tcpServer);
  }
});

test("fetch blocks SSRF including HTTP redirects to private/metadata IPs, allows benign, fails open", async () => {
  protect();
  let secretHits = 0;
  let redirectServerPort = 0;
  const { server, port } = await startLocalServer((req, res) => {
    if (req.url === "/secret") {
      secretHits += 1;
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("TOP_SECRET");
      return;
    }
    if (req.url === "/redir-meta") {
      res.writeHead(302, {
        Location: "http://169.254.169.254/latest/meta-data/",
      });
      res.end();
      return;
    }
    if (req.url === "/redir-local") {
      res.writeHead(302, {
        Location: `http://127.0.0.1:${redirectServerPort}/secret`,
      });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("PUBLIC_OK");
  });
  redirectServerPort = port;

  try {
    // 1. Direct SSRF to cloud metadata IP blocked before network
    await assert.rejects(
      async () => {
        await runWithContext(
          {
            requestId: "req_fetch_imds_atk",
            method: "GET",
            route: "/fetch",
            inputs: [
              {
                source: "query",
                path: "url",
                value: "http://169.254.169.254/latest/meta-data/",
              },
            ],
          },
          async () => {
            await fetch("http://169.254.169.254/latest/meta-data/");
          },
        );
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "ssrf",
    );

    // 2. Direct SSRF to localhost server blocked before reaching /secret
    await assert.rejects(
      async () => {
        await runWithContext(
          {
            requestId: "req_fetch_local_atk",
            method: "GET",
            route: "/fetch",
            inputs: [
              {
                source: "query",
                path: "url",
                value: `http://127.0.0.1:${port}/secret`,
              },
            ],
          },
          async () => {
            await fetch(`http://127.0.0.1:${port}/secret`);
          },
        );
      },
      (err) => err instanceof FirewallBlockedError && err.ruleId === "ssrf",
    );
    assert.equal(secretHits, 0);

    // 3. HTTP redirect from a public URL -> 302 Location: http://169.254.169.254/latest/meta-data/
    // proves hop 0 (public URL) is allowed and hop 1 (redirect to IMDS) is blocked before connecting!
    const origFetchKey = Symbol.for("zasp.firewall.origFetch.v1");
    const savedOrigFetch = globalThis[origFetchKey];
    const requestedHops = [];
    globalThis[origFetchKey] = async (input) => {
      const urlStr = typeof input === "string" ? input : String(input);
      requestedHops.push(urlStr);
      if (urlStr === "https://public.attacker.example/start") {
        return new Response(null, {
          status: 302,
          headers: {
            location: "http://169.254.169.254/latest/meta-data/",
          },
        });
      }
      throw new Error(`unexpected fetch to blocked redirect target: ${urlStr}`);
    };
    try {
      await assert.rejects(
        async () => {
          await runWithContext(
            {
              requestId: "req_fetch_redir_atk",
              method: "GET",
              route: "/preview",
              inputs: [
                {
                  source: "query",
                  path: "url",
                  value: "https://public.attacker.example/start",
                },
              ],
            },
            async () => {
              await fetch("https://public.attacker.example/start");
            },
          );
        },
        (err) => err instanceof FirewallBlockedError && err.ruleId === "ssrf",
      );
      assert.deepEqual(requestedHops, ["https://public.attacker.example/start"]);
    } finally {
      globalThis[origFetchKey] = savedOrigFetch;
    }

    // 4. Benign internal service fetch (URL not from user input) succeeds
    const okText = await runWithContext(
      {
        requestId: "req_fetch_ok",
        method: "GET",
        route: "/items",
        inputs: [{ source: "query", path: "page", value: "1" }],
      },
      async () => {
        const resp = await fetch(`http://127.0.0.1:${port}/ok`);
        return resp.text();
      },
    );
    assert.equal(okText, "PUBLIC_OK");

    // 5. Fault injection fails open
    setFaultInjector(() => {
      throw new Error("fetch fault");
    });
    try {
      const faultText = await runWithContext(
        {
          requestId: "req_fetch_fault",
          method: "GET",
          route: "/fetch",
          inputs: [
            {
              source: "query",
              path: "url",
              value: `http://127.0.0.1:${port}/secret`,
            },
          ],
        },
        async () => {
          const resp = await fetch(`http://127.0.0.1:${port}/secret`);
          return resp.text();
        },
      );
      assert.equal(faultText, "TOP_SECRET");
      assert.equal(secretHits, 1);
    } finally {
      setFaultInjector(undefined);
    }
  } finally {
    await closeServer(server);
  }
});
