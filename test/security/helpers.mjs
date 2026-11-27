/**
 * Shared helpers for test/security/* — HTTP probes with a fully controlled
 * Host header, in-process/child app servers, and a "true unrelated process"
 * (double fork + stripped library marker) for discovery boundary tests.
 */
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { userInfo } from "node:os";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Fresh sandbox dir (config/cache live below it — never the real XDG paths). */
export function sandbox(prefix = "st-sec-") {
  return mkdtempSync(join(tmpdir(), prefix));
}

/** Library instance bound to a sandbox (guardian off: no stray helpers). */
export async function makeSt(dir, opts = {}) {
  const { createServiceTunnels } = await import("../../src/index.ts");
  return createServiceTunnels({
    configDir: join(dir, "cfg"),
    cacheDir: join(dir, "cache"),
    guardian: false,
    ...opts,
  });
}

/** HTTP request with an explicitly controlled Host header (no DNS involved). */
export function req(port, { host, path = "/", method = "GET", headers = {}, body = null, omitHost = false } = {}) {
  return new Promise((resolve) => {
    const h = { ...headers };
    if (!omitHost && host !== undefined) h.host = host;
    const r = http.request({ host: "127.0.0.1", port, path, method, headers: h, setHost: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    r.on("error", (e) => resolve({ status: 0, error: e.message, headers: {}, body: "" }));
    if (body) r.write(body);
    r.end();
  });
}

/** Raw request bytes → raw response text (malformed requests, WS handshakes). */
export function raw(port, payload, waitMs = 600) {
  return new Promise((resolve) => {
    const s = net.connect(port, "127.0.0.1");
    let buf = "";
    let done = false;
    const finish = () => { if (done) return; done = true; try { s.destroy(); } catch {} resolve(buf); };
    s.on("connect", () => s.write(payload));
    s.on("data", (c) => { buf += c.toString("latin1"); });
    s.on("error", finish);
    s.on("close", finish);
    setTimeout(finish, waitMs);
  });
}

/** In-process echo app: replies `name:METHOD:url` and records every request. */
export async function listenApp(name) {
  const hits = [];
  const server = http.createServer((rq, rs) => {
    hits.push({ name, method: rq.method, url: rq.url, host: rq.headers.host, headers: rq.headers });
    rs.writeHead(200, { "content-type": "text/plain" });
    rs.end(`${name}:${rq.method}:${rq.url}`);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: server.address().port,
    hits,
    close: () => new Promise((r) => { try { server.closeAllConnections?.(); } catch {} server.close(() => r()); }),
  };
}

/** Child-process echo app (a discovery descendant); resolves its kernel-assigned port. */
export function spawnChildApp({ env = {}, script = null } = {}) {
  const code = script ?? 'const h=require("http").createServer((q,s)=>s.end("child:"+q.url));h.listen(0,"127.0.0.1",()=>{require("fs").writeSync(1,h.address().port+"\\n")});setTimeout(()=>{},1e9)';
  const child = spawn(process.execPath, ["-e", code], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "ignore"] });
  return new Promise((resolve, reject) => {
    let out = "";
    child.stdout.on("data", (c) => {
      out += c.toString();
      const m = /^(\d+)\n/.exec(out);
      if (m) resolve({ port: Number(m[1]), child });
    });
    child.on("error", reject);
    setTimeout(() => reject(new Error("child app did not report a port")), 8000);
  });
}

/**
 * A genuinely unrelated local listener: the intermediate fork exits, so the
 * listener is re-parented away from the test process, and the library marker
 * is stripped — neither the process tree nor the marker scan can find it.
 */
export function spawnForeignApp() {
  const mid = `
const { spawn } = require("child_process");
const p = spawn(process.execPath, ["-e", ${JSON.stringify('const h=require("http").createServer((q,s)=>s.end("foreign:"+q.url));h.listen(0,"127.0.0.1",()=>{require("fs").writeSync(1,h.address().port+" "+process.pid+"\\n")});setTimeout(()=>{},1e9)')}], { detached: true, stdio: ["ignore", "inherit", "ignore"] });
p.unref();
setTimeout(() => process.exit(0), 400);
`;
  const env = { ...process.env };
  delete env.SERVICE_TUNNELS_MARKER;
  delete env.SERVICE_TUNNELS_ROLE;
  return new Promise((resolve, reject) => {
    const midChild = spawn(process.execPath, ["-e", mid], { env, stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    midChild.stdout.on("data", (c) => {
      out += c.toString();
      const m = /^(\d+)(?: (\d+))?\n/.exec(out);
      if (m) resolve({ port: Number(m[1]), listenerPid: m[2] ? Number(m[2]) : undefined, midChild });
    });
    midChild.on("error", reject);
    setTimeout(() => reject(new Error("foreign app did not report a port")), 8000);
  });
}

/** Restrict a private-key file: chmod 0600 on POSIX; Windows OpenSSH refuses
 *  keys with inherited ACLs, so grant the current user read-only instead. */
export function lockKeyFile(path) {
  if (process.platform !== "win32") {
    chmodSync(path, 0o600);
    return;
  }
  try {
    spawnSync("icacls", [path, "/inheritance:r", "/grant:r", `${userInfo().username}:R`], { stdio: "ignore" });
  } catch {
    // best effort: some sandboxes forbid icacls
  }
}

export function killQuietly(pidOrChild) {
  try {
    if (typeof pidOrChild === "number") process.kill(pidOrChild, "SIGKILL");
    else pidOrChild?.kill?.("SIGKILL");
  } catch { /* already gone */ }
}

/** Kernel-assigned free port (probe only; callers bind with 0 whenever possible). */
export function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}
