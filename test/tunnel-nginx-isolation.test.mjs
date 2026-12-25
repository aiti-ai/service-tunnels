import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, writeFileSync, chmodSync, existsSync, readFileSync, readdirSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { execFileSync } from "node:child_process";

function hasNginx() {
  return ["/usr/sbin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/sbin/nginx", "nginx"].some((c) => {
    try {
      if (c.includes("/")) return existsSync(c);
      execFileSync("which", [c], { stdio: "ignore" });
      return true;
    } catch {
      return false;
    }
  });
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function tcpOpen(port) {
  return new Promise((resolve) => {
    const s = connect(port, "127.0.0.1");
    s.once("connect", () => { s.destroy(); resolve(true); });
    s.once("error", () => { s.destroy(); resolve(false); });
    s.setTimeout(300, () => { s.destroy(); resolve(false); });
  });
}

function httpGet(port, host) {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path: "/", headers: { host } }, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode, body: b }));
    });
    req.on("error", reject);
    req.end();
  });
}

/** Fake ngrok: checks the tunnel target (dedicated nginx port) is already
 *  accepting connections, records { ts, targetPort, gatewayReady }, prints a
 *  URL, then stays alive. */
function fakeTunnel(binDir, markerFile, url) {
  mkdirSync(binDir, { recursive: true });
  const p = join(binDir, "ngrok");
  const code = `#!${process.execPath}
const net = require("node:net");
const fs = require("node:fs");
const port = Number(process.argv[3] || 0);
const s = net.connect({ host: "127.0.0.1", port });
let done = false;
const finish = (ok) => {
  if (done) return; done = true;
  try { s.destroy(); } catch {}
  fs.writeFileSync(${JSON.stringify(markerFile)}, JSON.stringify({ ts: Date.now(), targetPort: port, gatewayReady: ok }));
  console.log(${JSON.stringify(url)});
  setTimeout(() => {}, 60000);
};
s.once("connect", () => finish(true));
s.once("error", () => finish(false));
s.setTimeout(1000, () => finish(false));
`;
  writeFileSync(p, code, "utf8");
  chmodSync(p, 0o755);
  return p;
}

function countNginxMasters(cacheDir) {
  try {
    const out = execFileSync("pgrep", ["-af", "nginx: master"], { encoding: "utf8" });
    return out.split("\n").filter((l) => l.includes(join(cacheDir, "tmp", "nginx"))).length;
  } catch {
    return 0;
  }
}

function instanceDirs(cacheDir) {
  const tmp = join(cacheDir, "tmp");
  if (!existsSync(tmp)) return [];
  const out = [];
  for (const d of readdirSync(tmp)) {
    if (!/^nginx-\d+$/.test(d)) continue;
    for (const sub of readdirSync(join(tmp, d))) {
      if (existsSync(join(tmp, d, sub, "conf.d", "tunnel.conf"))) out.push(join(tmp, d, sub));
    }
  }
  return out;
}

test("waitForLocalPort: fail-fast, retries a late-starting app, succeeds", { timeout: 15_000 }, async () => {
  if (process.platform === "win32") return;
  const { waitForLocalPort } = await import("../src/gateway.ts");
  const port = await freePort();
  assert.equal(await waitForLocalPort(port, { timeoutMs: 0 }), false, "closed port fails immediately with timeout 0");
  const startAt = Date.now() + 300;
  let srv;
  const starting = (async () => {
    await new Promise((r) => setTimeout(r, 300));
    srv = createServer((_q, r) => r.end("late"));
    await new Promise((r) => srv.listen(port, "127.0.0.1", r));
  })();
  const ok = await waitForLocalPort(port, { timeoutMs: 2000, intervalMs: 100 });
  await starting;
  assert.equal(ok, true, "port becomes ready inside the wait window");
  assert.ok(Date.now() >= startAt);
  await new Promise((r) => srv.close(r));
});

test("expose waits for the local app, starts tunnel only after nginx is ready, and tolerates app restarts without restarting nginx/tunnel", { timeout: 60_000 }, async () => {
  if (process.platform === "win32") return; // sh/node shebang fake tool + nginx not shipped
  if (!hasNginx()) return;

  const base = mkdtempSync(join(tmpdir(), "st-isolation-"));
  const configDir = join(base, "config");
  const cacheDir = join(base, "cache");
  const binDir = join(base, "bin");
  const marker = join(base, "tunnel-start.json");
  const ngrok = fakeTunnel(binDir, marker, "https://ordered.ngrok.io");
  const appPort = await freePort();

  const { createServiceTunnels } = await import("../src/index.ts");
  const st = createServiceTunnels({
    configDir,
    cacheDir,
    guardian: false,
    toolPaths: { ngrok },
  });

  try {
    // 1) app not listening + readyTimeoutMs 0 → clear fail-fast error, nothing started
    const failed = await st.auth.expose(appPort, {
      auth: false,
      protocol: "http",
      tunnelType: "ngrok",
      tunnelName: "wait-fast",
      readyTimeoutMs: 0,
    });
    assert.equal(failed.url, null);
    assert.match(String(failed.error || ""), /is not accepting connections/, "clear readiness error");
    assert.equal(existsSync(marker), false, "tunnel was not started when the app port was closed");
    assert.equal(instanceDirs(cacheDir).length, 0, "no nginx instance left behind after a readiness failure");

    // 2) app starts late (300ms) inside the configured wait window → expose succeeds
    let appStartTs = 0;
    let app = createServer((_q, r) => {
      r.writeHead(200, { "content-type": "text/plain" });
      r.end("app-ok");
    });
    const lateListen = (async () => {
      await new Promise((r) => setTimeout(r, 300));
      await new Promise((r) => app.listen(appPort, "127.0.0.1", r));
      appStartTs = Date.now();
    })();
    const res = await st.auth.expose(appPort, {
      auth: false,
      protocol: "http",
      tunnelType: "ngrok",
      tunnelName: "wait-ok",
      readyTimeoutMs: 3000,
    });
    await lateListen;
    assert.equal(res.url, "https://ordered.ngrok.io", "expose succeeded after the app came up");
    const gatewayPort = res.gateway?.nginx;
    assert.ok(gatewayPort > 0, "dedicated gateway port returned");
    assert.ok(existsSync(marker), "tunnel started");
    const started = JSON.parse(readFileSync(marker, "utf8"));
    assert.equal(started.targetPort, gatewayPort, "tunnel target is the per-expose nginx port");
    assert.equal(started.gatewayReady, true, "nginx was already accepting connections when the tunnel started");
    assert.ok(started.ts >= appStartTs, "tunnel started after the local app port was ready");
    assert.equal(instanceDirs(cacheDir).length, 1, "one isolated nginx instance for this expose");
    const gwDir = instanceDirs(cacheDir)[0];
    const pidFile = join(gwDir, "nginx.pid");
    const masterPid = readFileSync(pidFile, "utf8").trim();
    assert.ok(Number(masterPid) > 0, "nginx master pid recorded in the instance dir");
    const tunnelPid = st.tunnels.get("wait-ok")?.pid;
    assert.ok(tunnelPid > 0, "tunnel process running");

    // 3) catch-all gateway port serves the app for any Host header
    const ok = await httpGet(gatewayPort, "whatever-host.example");
    assert.equal(ok.status, 200);
    assert.equal(ok.body, "app-ok");

    // 4) app restart: the app goes away and comes back on the same port — nginx and tunnel stay up
    await new Promise((r) => app.close(r));
    const down = await httpGet(gatewayPort, "whatever-host.example").catch(() => ({ status: 0 }));
    assert.ok(down.status >= 500 || down.status === 0, `app down yields an upstream error (got ${down.status})`);
    assert.equal(readFileSync(pidFile, "utf8").trim(), masterPid, "nginx master was not restarted while the app was down");
    assert.ok(await tcpOpen(gatewayPort), "dedicated nginx port stays open while the app restarts");
    assert.equal(st.tunnels.get("wait-ok")?.running, true, "tunnel stays connected while the app restarts");
    assert.equal(st.tunnels.get("wait-ok")?.pid, tunnelPid, "tunnel process was not restarted");

    app = createServer((_q, r) => {
      r.writeHead(200, { "content-type": "text/plain" });
      r.end("app-ok-again");
    });
    await new Promise((r) => app.listen(appPort, "127.0.0.1", r));
    const back = await httpGet(gatewayPort, "whatever-host.example");
    assert.equal(back.status, 200, "app serves again after restart without touching nginx/tunnel");
    assert.equal(back.body, "app-ok-again");
    assert.equal(readFileSync(pidFile, "utf8").trim(), masterPid, "same nginx master served after the app restart");

    // 5) same tunnel name re-expose replaces the old isolated nginx (old port closed, only one master)
    const res2 = await st.auth.expose(appPort, {
      auth: false,
      protocol: "http",
      tunnelType: "ngrok",
      tunnelName: "wait-ok",
      readyTimeoutMs: 1000,
    });
    assert.notEqual(res2.gateway?.nginx, gatewayPort, "re-expose gets a fresh isolated gateway");
    assert.equal(await tcpOpen(gatewayPort), false, "old gateway port closed after replacement");
    assert.equal(countNginxMasters(cacheDir), 1, "exactly one nginx master after replacement");

    // 6) shutdown tears everything down
    await st.shutdown();
    assert.equal(countNginxMasters(cacheDir), 0, "no nginx masters left after shutdown");
    assert.equal(instanceDirs(cacheDir).length, 0, "instance config dirs removed after shutdown");
    assert.ok(!(await tcpOpen(res2.gateway.nginx)), "gateway port closed after shutdown");
  } finally {
    await st.shutdown().catch(() => {});
    rmSync(base, { recursive: true, force: true });
  }
});
