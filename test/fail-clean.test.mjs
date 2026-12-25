import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, readdirSync, existsSync, mkdirSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";

/** TODO-1 (fail-clean): atomic expose — a failure fully cleans up per-expose components;
 *  shared singletons (redis/provider) are not cleared; isolated per-expose gateways clean up. */

test("TODO-1: ssh provider tunnel failure → the backing domain created this time is rolled back", { timeout: 60_000 }, async () => {
  if (process.platform === "win32") return; // needs a real ngrok download (win32 zip source 404); covered on Linux
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-fc1-"));
  let st = null;
  let app = null;
  try {
    st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
    app = createServer((_q, r) => r.end("hi"));
    await new Promise((res) => app.listen(0, "127.0.0.1", res));
    const port = app.address().port;
    // ngrok tcp needs a paid account → the tunnel necessarily fails; the ssh domain is auto-provisioned now and must roll back
    const r = await st.auth.expose(port, { provider: "ssh", site: "siteFc", tunnelType: "ngrok" });
    assert.ok(r.url === null, "ngrok tcp fails (expected)");
    assert.equal(st.ssh.get("siteFc"), undefined, "tunnel failure → the ssh domain created this time is rolled back");
  } finally {
    if (app) await new Promise((res) => app.close(res));
    if (st) await st.shutdown();
    rmSync(base, { recursive: true, force: true });
  }
});

test("TODO-1: ssh provider expose stop → backing domain cleanup (domains not created here are not rolled back but are cleaned up on stop)", { timeout: 60_000 }, async () => {
  if (process.platform === "win32") return; // needs a real ngrok download; covered on Linux
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-fc2-"));
  let st = null;
  let app = null;
  try {
    st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
    app = createServer((_q, r) => r.end("hi"));
    await new Promise((res) => app.listen(0, "127.0.0.1", res));
    const port = app.address().port;
    // the domain pre-exists (simulating another expose that created it) → a tunnel failure must not roll it back
    await st.ssh.ensure({ domain: "siteFc2", forwardPort: port, sshPort: 0 });
    const r = await st.auth.expose(port, { provider: "ssh", site: "siteFc2", tunnelType: "ngrok" });
    assert.ok(r.url === null, "ngrok tcp fails (expected)");
    assert.ok(st.ssh.get("siteFc2"), "a pre-existing domain is not rolled back by this failure");
    // stopping that expose → no other ssh expose uses the same site → the domain is cleaned up
    const rec = st.exposes().find((e) => e.port === port);
    assert.ok(rec, "the expose record exists");
    await st.tunnels.stop(rec.name);
    assert.equal(st.ssh.get("siteFc2"), undefined, "the backing domain is cleaned up after stop");
  } finally {
    if (app) await new Promise((res) => app.close(res));
    if (st) await st.shutdown();
    rmSync(base, { recursive: true, force: true });
  }
});

test("per-expose isolated nginx — consecutive exposes each get their own instance, stopAll cleans them", { timeout: 90_000 }, async () => {
  if (process.platform === "win32") return; // needs a real nginx; covered on Linux
  const { startDaemon, stopDaemon, requestDaemon } = await import("../src/daemon.ts");
  const base = mkdtempSync(join(tmpdir(), "st-fc3-"));
  const cacheDir = join(base, "cache");
  try {
    // fake cloudflared printing a URL (so the tunnel actually starts; a failed
    // tunnel now rolls back its isolated gateway — fail-clean behavior)
    const fakeBin = join(base, "bin");
    mkdirSync(fakeBin, { recursive: true });
    const fakeCloudflared = join(fakeBin, "cloudflared");
    writeFileSync(fakeCloudflared, "#!/bin/sh\necho 'https://fake-'$$'.trycloudflare.com'\nsleep 60\n", "utf8");
    chmodSync(fakeCloudflared, 0o755);
    const started = startDaemon(cacheDir, { env: { SERVICE_TUNNELS_TOOLPATHS: JSON.stringify({ cloudflared: fakeCloudflared }) } });
    assert.ok(started.pid > 0);
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 150));
      if (await requestDaemon(cacheDir, "ping")) break;
    }
    assert.ok(await requestDaemon(cacheDir, "ping"), "daemon must respond");

    const apps = [];
    for (let i = 0; i < 2; i++) {
      const srv = createServer((_q, r) => r.end("x"));
      await new Promise((res) => srv.listen(0, "127.0.0.1", res));
      apps.push(srv);
      const port = srv.address().port;
      // http auth-none → its own isolated nginx gateway; whether the tunnel (cloudflared) succeeds does not affect the assertion
      await requestDaemon(cacheDir, "expose", { port, auth: false, protocol: "http", tunnelType: "cloudflared", force: true }, 60_000);
    }
    // one isolated instance dir per expose (nested under nginx-<parentPid>/<instanceKey>)
    const tmp = join(cacheDir, "tmp");
    const roots = existsSync(tmp) ? readdirSync(tmp).filter((n) => /^nginx-\d+$/.test(n)) : [];
    const instDirs = roots.flatMap((r) =>
      readdirSync(join(tmp, r)).filter((k) => existsSync(join(tmp, r, k, "conf.d", "tunnel.conf"))),
    );
    assert.equal(instDirs.length, 2, `one nginx instance per expose (got ${instDirs.length})`);

    // stopAll tears down every per-expose gateway (config dirs removed, no shared singleton survives)
    await requestDaemon(cacheDir, "expose.stopAll", undefined, 10_000);
    const rootsAfter = existsSync(tmp) ? readdirSync(tmp).filter((n) => /^nginx-\d+$/.test(n)) : [];
    const instAfter = rootsAfter.flatMap((r) =>
      readdirSync(join(tmp, r)).filter((k) => existsSync(join(tmp, r, k, "conf.d", "tunnel.conf"))),
    );
    assert.equal(instAfter.length, 0, "all per-expose nginx instances stopped and removed on stopAll");
    for (const srv of apps) await new Promise((res) => srv.close(res));
  } finally {
    await stopDaemon(cacheDir);
    rmSync(base, { recursive: true, force: true });
  }
});
