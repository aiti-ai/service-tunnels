/**
 * Security regression — proxy boundary (audit 802a37c, round 1 groups A–D):
 *   - D4: a virtual host is served ONLY after explicit enrollment (403 otherwise)
 *   - the discovery cache is the allow-list on the low-level transport
 *   - the Host header grammar doubles as the host allow-list (no cross-port/site routing)
 *   - the upstream authority is fixed (no SSRF through //host, backslashes, dot segments)
 *   - WebSocket upgrades go through the same decision (no unauthenticated relay)
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { rmSync } from "node:fs";
import { spawn } from "node:child_process";
import {
  sandbox, makeSt, req, raw, listenApp, spawnChildApp, spawnForeignApp, killQuietly,
} from "./helpers.mjs";

const SUFFIX = "st.localhost";
let dir, st, app, app2, desc, foreign, proxyPort, lowSrv, lowPort, wsApp;

const vhost = (port) => `${port}.${SUFFIX}`;

before(async () => {
  dir = sandbox("st-sec-proxy-");
  st = await makeSt(dir);
  app = await listenApp("app");
  app2 = await listenApp("app2");
  desc = await spawnChildApp();
  foreign = await spawnForeignApp();
  await new Promise((r) => setTimeout(r, 900)); // let the intermediate fork exit (true re-parent)
  proxyPort = await st.proxy.start(0);
  const ex = await st.auth.expose(app.port, { mode: "proxy", auth: false });
  assert.equal(ex.error, undefined);
  lowSrv = st.proxy.create({ port: 0 });
  await new Promise((r) => lowSrv.once("listening", r));
  lowPort = lowSrv.address().port;
  wsApp = await spawnWsApp();
});

after(async () => {
  const bounded = (fn, ms = 2500) => Promise.race([fn(), new Promise((r) => setTimeout(r, ms))]);
  try { lowSrv?.close(); } catch {}
  await bounded(() => st?.shutdown());
  await bounded(() => Promise.all([app?.close(), app2?.close()]));
  killQuietly(desc?.child);
  killQuietly(wsApp?.child);
  killQuietly(foreign?.listenerPid);
  killQuietly(foreign?.midChild);
  rmSync(dir, { recursive: true, force: true });
});

function wsHandshake(host) {
  return `GET /ws HTTP/1.1\r\nHost: ${host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`;
}

function spawnWsApp() {
  const code = `
const CRLF = String.fromCharCode(13, 10);
const h = require("http").createServer((q, s) => s.end("plain"));
h.on("upgrade", (q, socket) => {
  socket.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "", ""].join(CRLF));
  socket.end();
});
h.listen(0, "127.0.0.1", () => require("fs").writeSync(1, h.address().port + String.fromCharCode(10)));
setTimeout(() => {}, 1e9);
`;
  const child = spawn(process.execPath, ["-e", code], { stdio: ["ignore", "pipe", "ignore"] });
  return new Promise((resolve, reject) => {
    let out = "";
    child.stdout.on("data", (c) => {
      out += c.toString();
      const m = /^(\d+)\n/.exec(out);
      if (m) resolve({ port: Number(m[1]), child });
    });
    child.on("error", reject);
    setTimeout(() => reject(new Error("ws app did not report a port")), 8000);
  });
}

test("D4: the enrolled open vhost forwards to the app", async () => {
  const r = await req(proxyPort, { host: vhost(app.port), path: "/hello?x=1" });
  assert.equal(r.status, 200);
  assert.equal(r.body, "app:GET:/hello?x=1");
});

test("D4: un-enrolled ports are 403 (discovered, in-process, unrelated)", async () => {
  for (const [label, port] of [["descendant", desc.port], ["same-process", app2.port], ["unrelated", foreign.port]]) {
    const r = await req(proxyPort, { host: vhost(port), path: "/" });
    assert.equal(r.status, 403, `${label} port ${port} must not be proxied`);
    assert.match(r.body, /not enrolled/);
  }
});

test("allow-list: the discovery cache gates the low-level transport", async () => {
  const ok = await req(lowPort, { host: vhost(desc.port), path: "/x" });
  assert.equal(ok.status, 200, "a discovered descendant port is allowed");
  for (const [label, port] of [["in-process", app2.port], ["unrelated", foreign.port], ["arbitrary", 6379]]) {
    const r = await req(lowPort, { host: vhost(port), path: "/x" });
    assert.equal(r.status, 403, `${label} port ${port} must be denied`);
    assert.match(r.body, /not allowed/);
  }
});

test("host grammar: malformed / foreign virtual hosts are 403", async () => {
  const cases = [
    `${vhost(app.port)}.`,            // trailing dot
    `${app.port}-zzz.${SUFFIX}`,      // unknown label
    `99999.${SUFFIX}`,                // port out of range
    `0.${SUFFIX}`,                    // single digit
    `evil.com@${vhost(app.port)}`,    // userinfo
    `\\evil.com`,                     // backslash authority
    `//evil.com`,                     // protocol-relative authority
    `a b`,                            // space
    `[::1]:${proxyPort}`,             // IPv6 literal (IP-direct is off here)
    `127.0.0.1:${proxyPort}`,         // IP literal
    `localhost:${proxyPort}`,
    `${app.port}.evil.com`,           // foreign suffix
    `${app.port}.attacker.test`,
  ];
  for (const host of cases) {
    const r = await req(proxyPort, { host, path: "/h" });
    assert.equal(r.status, 403, `Host ${JSON.stringify(host)} must be rejected`);
  }
});

test("host grammar: case-insensitive match; a Host port does not change routing", async () => {
  assert.equal((await req(proxyPort, { host: vhost(app.port).toUpperCase(), path: "/h" })).status, 200);
  const withPort = await req(proxyPort, { host: `${vhost(app.port)}:9999`, path: "/h" });
  assert.equal(withPort.status, 200, "the Host port is not an upstream selector");
  assert.equal(withPort.body, "app:GET:/h");
});

test("missing / malformed Host never reaches the app", async () => {
  const noHost = await raw(proxyPort, "GET /h HTTP/1.0\r\n\r\n");
  assert.match(noHost, /^HTTP\/1\.1 403/);
  app.hits.length = 0;
  const ctrl = await raw(proxyPort, `GET /h HTTP/1.1\r\nHost: bad\r\x01host\r\nConnection: close\r\n\r\n`);
  assert.doesNotMatch(ctrl, /^HTTP\/1\.1 200/);
  assert.equal(app.hits.length, 0);
});

test("SSRF: path tricks keep the authority at 127.0.0.1", async () => {
  const cases = [
    ["//evil.com/", "//evil.com/"],
    ["/%2f%2fevil.com/", "/%2f%2fevil.com/"],
    ["/..%2f..%2fetc%2fpasswd", "/..%2f..%2fetc%2fpasswd"],
    ["/\\evil.com/", "//evil.com/"],        // WHATWG URL canonicalizes the backslash
    ["/a/../../b", "/b"],                    // …and dot segments
  ];
  for (const [sent, seen] of cases) {
    app.hits.length = 0;
    const r = await req(proxyPort, { host: vhost(app.port), path: sent });
    assert.equal(r.status, 200);
    assert.equal(app.hits.at(-1)?.url, seen, `upstream path for ${sent}`);
  }
});

test("absolute-form request target stays a path on the fixed authority", async () => {
  app.hits.length = 0;
  await raw(proxyPort, `GET http://evil.com/abs HTTP/1.1\r\nHost: ${vhost(app.port)}\r\nConnection: close\r\n\r\n`);
  assert.equal(app.hits.at(-1)?.url, "/http://evil.com/abs");
});

test("encoded CRLF in the request target cannot inject headers", async () => {
  app.hits.length = 0;
  const r = await raw(proxyPort, `GET /a%0d%0aX-Injected:%201 HTTP/1.1\r\nHost: ${vhost(app.port)}\r\nConnection: close\r\n\r\n`);
  assert.doesNotMatch(r, /^HTTP\/1\.1 5/);
  assert.equal(app.hits.at(-1)?.headers["x-injected"], undefined);
});

test("WebSocket upgrades run the same decision (un-enrolled → 403, never relayed)", async () => {
  const denied = await raw(proxyPort, wsHandshake(vhost(desc.port)));
  assert.match(denied, /^HTTP\/1\.1 403/);
  const foreignDenied = await raw(proxyPort, wsHandshake(vhost(foreign.port)));
  assert.match(foreignDenied, /^HTTP\/1\.1 403/);
});

test("WebSocket upgrades are relayed for enrolled vhosts", async () => {
  const ex = await st.auth.expose(wsApp.port, { mode: "proxy", auth: false });
  assert.equal(ex.error, undefined);
  const relayed = await raw(proxyPort, wsHandshake(vhost(wsApp.port)));
  assert.match(relayed, /^HTTP\/1\.1 101/, "an enrolled upgrade reaches the upstream");
  st.proxy.unenroll(wsApp.port);
});

// SECURITY §2.1 #3 / §2.5 #30: enrollment IS the trust boundary of the D4
// transport (containers publish ports through a root-owned docker-proxy, so a
// listener-owner check cannot gate it). An un-enrolled port stays 403.
test("enroll() is the explicit embedder gate; un-enrolled ports stay 403", async () => {
  assert.equal((await req(proxyPort, { host: vhost(foreign.port), path: "/" })).status, 403);
  st.proxy.enroll(foreign.port);
  try {
    assert.equal((await req(proxyPort, { host: vhost(foreign.port), path: "/" })).status, 200);
  } finally {
    st.proxy.unenroll(foreign.port);
  }
  assert.equal((await req(proxyPort, { host: vhost(foreign.port), path: "/" })).status, 403);
});

test("a non-upgrading upstream gets a 502 and the socket is released (S-08)", async () => {
  // app has no 'upgrade' listener: it answers with plain HTTP / closes the request
  const r = await raw(proxyPort, wsHandshake(vhost(app.port)));
  assert.match(r, /^HTTP\/1\.1 502/);
  // the transport must still be able to shut down cleanly (no half-open socket left)
  const closed = await Promise.race([st.proxy.stop().then(() => true), new Promise((res) => setTimeout(() => res(false), 3000))]);
  assert.equal(closed, true, "proxy.stop() resolves after a non-upgrading upgrade attempt");
});
