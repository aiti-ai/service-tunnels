import assert from "node:assert/strict";
import test from "node:test";
import { request as httpRequest } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { listenHttps, key, cert } from "./tls-test-helpers.mjs";
import { createServer as createHttpsServer } from "node:https";

/** Raw HTTP GET through the proxy transport with a custom Host header. */
function rawGet(port, host, path) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path, headers: { host, connection: "close" } },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (body += c));
        res.on("end", () => resolve({ status: res.statusCode, body }));
      },
    );
    req.on("error", reject);
    req.end();
  });
}

async function startProxy(opts) {
  const { createProxyServer } = await import("../src/proxy.ts");
  const server = createProxyServer({ port: 0, suffixes: [".st.localhost"], ...opts });
  await new Promise((r) => server.once("listening", r));
  return {
    port: server.address().port,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
  };
}

test("open vhost + protocol https: forward decision targets https and proxies over TLS", async () => {
  const seen = {};
  const backend = await listenHttps((req, res) => {
    seen.host = req.headers.host;
    seen.url = req.url;
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`secure:${req.url}`);
  });
  const proxy = await startProxy({ resolveSite: async () => ({ protocol: "https" }) });
  try {
    const r = await rawGet(proxy.port, `${backend.port}.st.localhost`, "/x?q=1");
    assert.equal(r.status, 200);
    assert.equal(r.body, "secure:/x?q=1");
    assert.equal(seen.host, `${backend.port}.st.localhost`, "vhost Host reaches the app unchanged (no upstream override)");
  } finally {
    await proxy.close();
    await backend.close();
  }
});

test("labeled vhost + protocol https: pipe decision pipes over TLS", async () => {
  const backend = await listenHttps((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`piped:${req.url}:${req.headers.host}`);
  });
  const proxy = await startProxy({
    resolveLabel: () => "default",
    resolveSite: async (_port, site) => (site ? { protocol: "https" } : null),
  });
  try {
    const r = await rawGet(proxy.port, `${backend.port}-auth.st.localhost`, "/p?z=2");
    assert.equal(r.status, 200);
    assert.equal(r.body, `piped:/p?z=2:${backend.port}-auth.st.localhost`);
  } finally {
    await proxy.close();
    await backend.close();
  }
});

test("ProxyManager: binding protocol persisted and resolved decision carries https", async () => {
  const { ProxyManager } = await import("../src/proxy-manager.ts");
  const pm = new ProxyManager({});
  pm.addBinding({ port: 9443, label: "", site: "default", provider: "", protocol: "https" });
  assert.equal(pm.binding(9443, "")?.protocol, "https");
  assert.equal(pm.persisted().find((b) => b.port === 9443)?.protocol, "https");

  const d = await pm.resolve({ host: "9443.st.localhost", url: "/", method: "GET" });
  assert.equal(d.kind, "forward");
  if (d.kind === "forward") assert.match(d.target, /^https:\/\/127\.0\.0\.1:9443\//);

  // restore keeps protocol (daemon restart semantics)
  const pm2 = new ProxyManager({});
  pm2.restore(pm.persisted());
  assert.equal(pm2.binding(9443, "")?.protocol, "https");
});

test("expose --mode proxy detects an https upstream (result + binding protocol + forwarding)", { timeout: 30_000 }, async () => {
  const base = mkdtempSync(join(tmpdir(), "st-proxy-https-"));
  const { createServiceTunnels } = await import("../src/index.ts");
  const st = createServiceTunnels({ configDir: join(base, "config"), cacheDir: join(base, "cache"), guardian: false });
  const backend = await listenHttps((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`tls:${req.url}`);
  });
  try {
    const r = await st.auth.expose(backend.port, { mode: "proxy", auth: "none", proxyPort: 0 });
    assert.equal(r.error, undefined, `expose error: ${r.error}`);
    assert.equal(r.protocol, "https", "detected upstream scheme is surfaced on the result");
    assert.equal(st.proxy.bindings().find((b) => b.port === backend.port && b.label === "")?.protocol, "https");

    const u = new URL(r.localUrl);
    const res = await rawGet(Number(u.port), u.hostname, "/hello?x=1");
    assert.equal(res.status, 200);
    assert.equal(res.body, "tls:/hello?x=1");
  } finally {
    await st.shutdown();
    await backend.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("labeled vhost + protocol https: WebSocket upgrade pipes over TLS", async () => {
  const backend = createHttpsServer({ key, cert }, (_req, res) => { res.writeHead(200); res.end("http"); });
  backend.on("upgrade", (req, socket) => {
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    socket.on("data", (d) => socket.write(d));
  });
  await new Promise((r) => backend.listen(0, "127.0.0.1", r));
  const backendPort = backend.address().port;

  const proxy = await startProxy({
    resolveLabel: () => "default",
    resolveSite: async (_port, site) => (site ? { protocol: "https" } : null),
  });
  try {
    const result = await new Promise((resolve, reject) => {
      const req = httpRequest({
        host: "127.0.0.1",
        port: proxy.port,
        path: "/ws",
        headers: {
          host: `${backendPort}-auth.st.localhost`,
          connection: "Upgrade",
          upgrade: "websocket",
          "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
          "sec-websocket-version": "13",
        },
      });
      req.on("upgrade", (res, socket) => resolve({ status: res.statusCode, socket }));
      req.on("error", reject);
      req.end();
    });
    assert.equal(result.status, 101);
    const echoed = await new Promise((resolve) => {
      result.socket.once("data", (d) => resolve(d.toString()));
      result.socket.write("ping");
    });
    assert.equal(echoed, "ping");
    result.socket.destroy();
  } finally {
    await proxy.close();
    await new Promise((r) => { backend.closeAllConnections?.(); backend.close(() => r()); });
  }
});
