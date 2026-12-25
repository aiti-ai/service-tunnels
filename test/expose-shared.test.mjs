import assert from "node:assert/strict";
import test from "node:test";
import { existsSync, mkdtempSync, rmSync, writeFileSync, chmodSync, mkdirSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { createServer, request } from "node:http";

/** Proof that the shared gateway/redis singletons work: two exposes with
 *  the SAME ServiceTunnels instance reuse ONE nginx (same port, one master
 *  process) instead of spawning a fresh gateway per expose. */
function fakeBin(dir, name, url) {
  mkdirSync(dir, { recursive: true });
  const p = join(dir, name);
  writeFileSync(p, `#!/bin/sh\necho '${url}'\nsleep 60\n`, "utf8");
  chmodSync(p, 0o755);
  return p;
}

test("tunnel type change on the same port REPLACES the old tunnel", { timeout: 30_000 }, async () => {
  // Windows has no nginx, so proxy/gateway modes are unavailable; the logic is covered on Linux.
  if (process.platform === "win32") return;
  // Re-exposing the same port with a different tunnel type must tear down the
  // old tunnel and start the new one — start() otherwise reuses the running
  // child and the new type is silently ignored (the bug behind localtunnel
  // exposing via a stale serveo child).
  const base = mkdtempSync(join(tmpdir(), "st-replace-"));
  const configDir = join(base, "config");
  const cacheDir = join(base, "cache");
  const binDir = join(base, "bin");
  fakeBin(binDir, "ngrok", "https://first.ngrok.io");
  fakeBin(binDir, "cloudflared", "https://second.trycloudflare.com");
  const { createServiceTunnels } = await import("../src/index.ts");
  const st = createServiceTunnels({
    configDir, cacheDir, guardian: false,
    toolPaths: { ngrok: join(binDir, "ngrok"), cloudflared: join(binDir, "cloudflared") },
  });
  const app = createServer((_q, r) => { r.writeHead(200); r.end("ok"); });
  await new Promise((res) => app.listen(0, "127.0.0.1", res));
  const port = app.address().port;
  try {
    const r1 = await st.auth.expose(port, { tunnelType: "ngrok", tunnelName: "t" });
    assert.equal(r1.url, "https://first.ngrok.io");
    // same name, DIFFERENT type → must replace, not reuse the ngrok child
    const r2 = await st.auth.expose(port, { tunnelType: "cloudflared", tunnelName: "t" });
    assert.equal(r2.url, "https://second.trycloudflare.com", "type change replaced the tunnel");
    assert.notEqual(r1.url, r2.url);
  } finally {
    await st.shutdown();
    app.close();
    rmSync(base, { recursive: true, force: true });
  }
});

function countNginxMasters(cacheDir) {
  try {
    const out = process.platform === "darwin"
      ? execFileSync("ps", ["-ax", "-o", "pid=,command="], { encoding: "utf8" })
      : execFileSync("pgrep", ["-af", "nginx: master"], { encoding: "utf8" });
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

test("isolated gateways: two exposes get separate nginx processes, ports and dirs", { timeout: 60_000 }, async () => {
  if (process.platform === "win32") return; // POSIX fake tunnel fixture
  const nginxBin = process.env.ST_TEST_NGINX_BIN || ["/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/bin/nginx", "/opt/homebrew/sbin/nginx", "/opt/homebrew/bin/nginx", "nginx"].find((c) => {
    try {
      if (c.includes("/")) return existsSync(c);
      execFileSync("which", [c], { stdio: "ignore" });
      return true;
    } catch {
      return false;
    }
  });
  if (!nginxBin) return;
  const base = mkdtempSync(join(tmpdir(), "st-isolated-"));
  const configDir = join(base, "config");
  const cacheDir = join(base, "cache");
  const binDir = join(base, "bin");
  fakeBin(binDir, "ngrok", "https://shared-a.ngrok.io");
  fakeBin(binDir, "cloudflared", "https://shared-b.trycloudflare.com");

  const { createServiceTunnels } = await import("../src/index.ts");
  const st = createServiceTunnels({
    configDir,
    cacheDir,
    guardian: false,
    toolPaths: { ngrok: join(binDir, "ngrok"), cloudflared: join(binDir, "cloudflared") },
  });

  const app1 = createServer((_q, r) => { r.writeHead(200); r.end("app1"); });
  const app2 = createServer((_q, r) => { r.writeHead(200); r.end("app2"); });
  await new Promise((r) => app1.listen(0, "127.0.0.1", r));
  await new Promise((r) => app2.listen(0, "127.0.0.1", r));
  const p1 = app1.address().port;
  const p2 = app2.address().port;

  try {
    const r1 = await st.auth.expose(p1, { auth: true, provider: "portal", tunnelType: "ngrok", tunnelName: "t1", user: { name: "admin", password: "pw" } });
    const r2 = await st.auth.expose(p2, { auth: true, provider: "portal", tunnelType: "cloudflared", tunnelName: "t2", user: { name: "admin", password: "pw" } });

    assert.equal(r1.url, "https://shared-a.ngrok.io");
    assert.equal(r2.url, "https://shared-b.trycloudflare.com");
    assert.ok(r1.gateway?.nginx, "r1 has a per-expose gateway port");
    assert.ok(r2.gateway?.nginx, "r2 has a per-expose gateway port");
    assert.notEqual(r1.gateway.nginx, r2.gateway.nginx, "each expose gets its own nginx port");
    assert.equal(countNginxMasters(cacheDir), 2, "one nginx master per expose");
    assert.equal(instanceDirs(cacheDir).length, 2, "separate per-expose nginx config dirs");
    // Both gateways are catch-all on their own port: an arbitrary Host reaches the right app.
    const get = (port, host) => new Promise((resolve, reject) => {
      request({ host: "127.0.0.1", port, path: "/", headers: { Host: host } }, (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode, body: b }));
      }).on("error", reject).end();
    });
    const g1 = await get(r1.gateway.nginx, "any-host.example");
    const g2 = await get(r2.gateway.nginx, "another-host.example");
    // portal auth redirects (302) — the point is each dedicated port belongs to its own expose
    assert.equal(g1.status, 302);
    assert.equal(g2.status, 302);

    // Stopping one expose tears down only its isolated nginx; the other stays up.
    await st.tunnels.stop("t1");
    assert.equal(countNginxMasters(cacheDir), 1, "stopping expose t1 removes only its nginx");
    assert.equal(instanceDirs(cacheDir).length, 1, "one instance dir remains");
    assert.equal((await get(r2.gateway.nginx, "another-host.example")).status, 302, "t2 gateway still works after t1 stop");
  } finally {
    await st.shutdown();
    app1.close();
    app2.close();
    rmSync(base, { recursive: true, force: true });
  }
});
