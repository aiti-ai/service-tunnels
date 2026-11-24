/**
 * External connectivity verification (optional) — a real router + a public vantage point.
 *
 * Gated by environment variables (skipped automatically when unset; not CI-dependent):
 *   ST_TESTSERVER   SSH target: user@host or user@host:port (a public host with passwordless login)
 *   ST_TEST_GATEWAY router gateway IP (optional; auto-detects the default gateway)
 *
 * Flow: serve HTTP locally → create a real portmap mapping → SSH to the public host and curl
 * http://<externalIp>:<extPort>/ → assert the response body → clean up the mapping.
 * This is the "real external reachability" verification — the last link hairpin testing cannot cover.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defaultGateway } from "../src/portmap/probe.ts";

function sshRun(target, cmd, timeoutMs = 20_000) {
  // target: user@host or user@host:port
  const m = /^([^@]+)@([^:]+)(?::(\d+))?$/.exec(target);
  if (!m) return Promise.reject(new Error(`ST_TESTSERVER must be user@host[:port], got "${target}"`));
  const [, user, host, port] = m;
  return new Promise((resolve, reject) => {
    execFile(
      "ssh",
      ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new", ...(port ? ["-p", port] : []), `${user}@${host}`, cmd],
      { timeout: timeoutMs },
      (err, stdout, stderr) => {
        if (err) reject(new Error(`ssh ${target}: ${(stderr || err.message).trim()}`));
        else resolve(stdout);
      },
    );
  });
}

test("external reachability: real router mapping verified from a public host (ST_TESTSERVER)", { timeout: 120_000 }, async (t) => {
  const target = process.env.ST_TESTSERVER;
  if (!target) {
    t.skip("ST_TESTSERVER not set (public SSH host to verify from, e.g. user@host)");
    return;
  }
  const gateway = process.env.ST_TEST_GATEWAY ?? defaultGateway();
  if (!gateway) {
    t.skip("no gateway detected — cannot build a real port mapping");
    return;
  }

  const base = mkdtempSync(join(tmpdir(), "st-portmap-ext-"));
  const { createServiceTunnels } = await import("../src/index.ts");
  const st = createServiceTunnels({ configDir: join(base, "config"), cacheDir: join(base, "cache"), guardian: false });
  // the app listens on 127.0.0.1 (simulating a real service) — portmap maps the proxy transport
  // (the transport listens on all interfaces), so the app itself need not be visible to the LAN.
  const app = createServer((_q, r) => {
    r.writeHead(200, { "content-type": "text/plain" });
    r.end("portmap-external-ok");
  });
  await new Promise((res) => app.listen(0, "127.0.0.1", res));
  const appPort = app.address().port;

  let exposed;
  try {
    // 1. full expose chain (transport + mapping) — the mapping target is the proxy transport port
    exposed = await st.auth.expose(appPort, {
      mode: "portmap",
      auth: false,
      allowAuthNone: true,
      force: true,
      portmap: { method: "auto", gateway, leaseSeconds: 120 },
    });
    if (!exposed.url) {
      const msg = exposed.error ?? "expose failed";
      if (/(no UPnP|no NAT-PMP|CGNAT|private)/.test(msg)) t.skip(`environment does not support portmap: ${msg}`);
      else throw new Error(`expose failed: ${msg}`);
      return;
    }
    const externalIp = exposed.portmap.externalIp;
    const externalPort = exposed.portmap.externalPort;
    // 2. reverse access from the public host (a real external vantage point)
    const out = await sshRun(target, `curl -s -m 10 http://${externalIp}:${externalPort}/`);
    assert.match(out, /portmap-external-ok/, `public host reply: ${JSON.stringify(out)}`);
    t.diagnostic(`external OK: http://${externalIp}:${externalPort} verified from ${target}`);
  } catch (e) {
    // failures outside our control on the router side → skip; mapping succeeded but external verification failed → fail (a real bug signal)
    if (e && typeof e.message === "string" && /(ssh .*: (Connection refused|timed out|Host key verification failed))/.test(e.message)) {
      t.skip(`test server unreachable: ${e.message}`);
    } else {
      throw e;
    }
  } finally {
    try {
      if (exposed?.url) {
        const key = st.portmap.list().find((x) => x.externalPort === exposed.portmap.externalPort)?.key;
        if (key) await st.portmap.stop(key);
      }
    } catch { /* best effort */ }
    await new Promise((res) => app.close(res));
    rmSync(base, { recursive: true, force: true });
  }
});
