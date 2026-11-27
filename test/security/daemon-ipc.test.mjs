/**
 * Security regression — daemon IPC boundary (audit 802a37c, round 2 group H):
 * 0600 unix socket, malformed/oversized requests, the high-risk RPC fields
 * (autheliaReloadCmd, site traversal, upgrade.*), and the SSH-domain limits.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect } from "node:net";
import { join } from "node:path";
import { sandbox, makeSt, listenApp } from "./helpers.mjs";

let dir, st, app, ipc, assistant;
const skipWin = process.platform === "win32" ? "Windows IPC is TCP + per-instance secret, not a unix socket" : false;
const captured = [];
let exfil, exfilPort;

before(async () => {
  dir = sandbox("st-sec-daemon-");
  assistant = join(dir, "assistant");
  mkdirSync(assistant, { recursive: true });
  process.env.SERVICE_TUNNELS_ASSISTANT_DIR = assistant; // inherited by the daemon we spawn
  st = await makeSt(dir);
  app = await listenApp("app");
  st.daemon.start();
  const status = await waitDaemon(st, 8000);
  assert.ok(status?.ipc, "daemon IPC socket is up");
  ipc = String(status.ipc).replace(/^unix:\/\//, "");
  exfil = createServer((q, s) => {
    captured.push({ url: q.url, token: q.headers["x-assistant-token"] });
    s.writeHead(200, { "content-type": "application/json" });
    s.end('{"mode":"ok"}');
  });
  await new Promise((r) => exfil.listen(0, "127.0.0.1", r));
  exfilPort = exfil.address().port;
});

after(async () => {
  try { exfil?.close(); } catch {}
  try { await rawRpc("shutdown", {}); } catch {}
  try { await st?.daemon.stop(); } catch {}
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  await app?.close();
  delete process.env.SERVICE_TUNNELS_ASSISTANT_DIR;
});

test("daemon RPC via the public client works on this platform (unix socket or TCP+secret)", async () => {
  const pong = await st.daemon.request("ping", {}, 5000);
  assert.equal(pong?.pong, true, "the client completes a round-trip");
  if (process.platform === "win32") {
    // TCP IPC has no filesystem peer gate: a missing secret header must be 403.
    const state = JSON.parse(readFileSync(join(st.dirs.cacheDir, "state.json"), "utf8"));
    const port = Number(/:(\d+)$/.exec(String(state.daemon.ipc))?.[1] ?? 0);
    assert.ok(port > 0, `Windows IPC port parsed from ${state.daemon.ipc}`);
    const res = await fetch(`http://127.0.0.1:${port}/`, { method: "POST", body: "{}" });
    assert.equal(res.status, 403, "an unauthenticated TCP IPC call is refused");
    const wrong = await fetch(`http://127.0.0.1:${port}/`, { method: "POST", headers: { "x-service-tunnels-auth": "nope" }, body: "{}" });
    assert.equal(wrong.status, 403);
  }
});

test("unix socket is 0600", { skip: skipWin }, () => {
  assert.ok(existsSync(ipc));
  assert.equal(statSync(ipc).mode & 0o777, 0o600);
});

test("malformed and unknown requests are rejected without killing the daemon", { skip: skipWin }, async () => {
  const malformed = await raw("{not json}\n");
  assert.match(malformed, /invalid request/);
  const unknown = await rawRpc("definitely.not.a.method", {});
  assert.match(String(unknown.error), /unknown method/);
  const ping = await rawRpc("ping", {});
  assert.equal(ping.result?.pong, true);
});

test("an oversized RPC line is refused (mirrors the 16MB TCP cap)", { skip: skipWin }, async () => {
  const reply = await raw("x".repeat(17 * 1024 * 1024) + "\n", 8000);
  // the refusal is flushed before close; some platforms deliver a reset instead
  assert.ok(reply === "" || /request body too large/.test(reply), `refusal reply: ${JSON.stringify(reply.slice(0, 60))}`);
  assert.equal((await rawRpc("ping", {})).result?.pong, true, "daemon survives the refusal");
});

test("expose rejects autheliaReloadCmd and site traversal over IPC", { skip: skipWin }, async () => {
  const reload = await rawRpc("expose", { port: app.port, mode: "proxy", auth: "authelia", autheliaReloadCmd: "touch /tmp/st-sec-h-pwned" });
  assert.match(String(reload.error), /autheliaReloadCmd is operator-only/);
  const site = await rawRpc("expose", { port: app.port, mode: "proxy", auth: "portal", site: "../evil" });
  assert.match(String(site.error), /invalid site/);
});

test("upgrade.stop never reads a token outside the assistant dir", { skip: skipWin }, async () => {
  const outside = join(dir, "outside");
  mkdirSync(outside, { recursive: true });
  writeFileSync(join(outside, ".assistant-token"), "leak-me-token");
  writeFileSync(join(assistant, "lock.json"), JSON.stringify({ port: exfilPort, runDir: outside }));

  const r = await rawRpc("upgrade.stop", {});
  await new Promise((res) => setTimeout(res, 200));
  assert.match(String(r.result?.error), /outside the assistant dir/);
  assert.deepEqual(captured, [], "nothing was posted to the lock's port");
});

test("upgrade.run requires a config path", { skip: skipWin }, async () => {
  const r = await rawRpc("upgrade.run", {});
  assert.match(String(r.result?.error), /config required/);
});

test("ssh.domain.create enforces domain, reverse-port and forward-host limits", { skip: skipWin }, async () => {
  assert.ok((await rawRpc("ssh.domain.create", { domain: "../evil", forwardPort: app.port })).error);
  assert.match(String((await rawRpc("ssh.domain.create", { domain: "d1", forwardPort: app.port, reversePort: app.port })).error), /must differ/);
  assert.match(String((await rawRpc("ssh.domain.create", { domain: "d2", forwardPort: app.port, forwardHost: "8.8.8.8" })).error), /loopback\/private/);
});

async function waitDaemon(service, ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const s = service.daemon.status();
    if (s.running && s.ipc) return s;
    await new Promise((r) => setTimeout(r, 100));
  }
  return service.daemon.status();
}

function rawRpc(method, params) {
  return new Promise((resolve) => {
    const socket = connect(ipc);
    let buf = "";
    const done = (v) => { try { socket.destroy(); } catch {} resolve(v); };
    socket.on("connect", () => socket.write(JSON.stringify({ id: 1, method, params }) + "\n"));
    socket.setEncoding("utf8");
    socket.on("data", (c) => {
      buf += c;
      const nl = buf.indexOf("\n");
      if (nl >= 0) { try { done(JSON.parse(buf.slice(0, nl))); } catch { done({ error: "bad json" }); } }
    });
    socket.on("error", (e) => done({ error: e.message }));
    setTimeout(() => done({ error: "timeout" }), 8000);
  });
}

function raw(payload, waitMs = 4000) {
  return new Promise((resolve) => {
    const socket = connect(ipc);
    let buf = "";
    let done = false;
    const finish = () => { if (done) return; done = true; try { socket.destroy(); } catch {} resolve(buf); };
    socket.on("connect", () => socket.write(payload));
    socket.setEncoding("utf8");
    socket.on("data", (c) => { buf += c; if (buf.includes("\n")) finish(); });
    socket.on("error", finish);
    socket.on("close", finish);
    setTimeout(finish, waitMs);
  });
}
