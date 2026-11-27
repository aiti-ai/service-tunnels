/**
 * Security regression — resource limits and the mode×auth×site matrix
 * (audit 802a37c, round 2 groups J + L):
 *   - the LAN-facing proxy caps sockets and header time; the SSH gateway caps
 *     concurrent connections; the login page does not mint an RSA key per GET
 *   - basic / token gates work end-to-end through the D4 transport, and named
 *     sites never accept each other's credentials
 *   - mode=both keeps the tunnel a pure transport (no auth material in argv)
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { connect } from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sandbox, makeSt, listenApp, req, lockKeyFile } from "./helpers.mjs";
import { SshGateway } from "../../src/ssh/gateway.ts";
import { generateKeyPairSync, parseKey } from "../../src/ssh/vendor.ts";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sshAvailable = spawnSync("ssh", ["-V"], { stdio: "ignore" }).status !== undefined;
let dir, st, app, port, portalHost, portalBase, basicHost, tokenHost, basicAuth, envBackup;

before(async () => {
  dir = sandbox("st-sec-matrix-");
  st = await makeSt(dir);
  app = await listenApp("app");
  await st.auth.addUser("pu", "Pu-Pass-1", { provider: "portal" });
  const ex = await st.auth.expose(app.port, { mode: "proxy", auth: "portal" });
  assert.equal(ex.error, undefined);
  port = st.proxy.status().port;
  portalHost = `${app.port}-portal.st.localhost`;
  const first = await req(port, { host: portalHost, path: "/x" });
  portalBase = new URL(String(first.headers.location)).pathname.replace(/\/login$/, "");

  st.sites.add("b", { provider: "basic" });
  st.sites.add("t", { provider: "token" });
  await st.auth.addUser("bu", "Bu-Pass-1", { provider: "basic", site: "b" });
  await st.auth.expose(app.port, { mode: "proxy", auth: "basic", site: "b", siteExplicit: true });
  await st.auth.expose(app.port, { mode: "proxy", auth: "token", site: "t", siteExplicit: true });
  basicHost = `${app.port}-b.st.localhost`;
  tokenHost = `${app.port}-t.st.localhost`;
  basicAuth = "Basic " + Buffer.from("bu:Bu-Pass-1").toString("base64");
});

after(async () => {
  if (envBackup) process.env.PATH = envBackup.path, delete process.env[envBackup.key];
  try { await st?.tunnels.stopAll(); } catch {}
  try { await Promise.race([st?.shutdown(), sleep(2000)]); } catch {}
  await app?.close();
});

test("the proxy caps concurrent sockets and bounds the header window", async () => {
  const srv = st.proxy.create({ port: 0, maxConnections: 2 });
  await new Promise((r) => srv.once("listening", r));
  try {
    assert.equal(srv.maxConnections, 2);
    assert.equal(srv.headersTimeout, 30_000);
    const sockets = [];
    for (let i = 0; i < 5; i++) {
      const s = connect(srv.address().port, "127.0.0.1");
      s.on("error", () => {});
      sockets.push(s);
    }
    await sleep(500);
    const open = sockets.filter((s) => !s.destroyed && s.readyState === "open").length;
    assert.ok(open < 5, `excess sockets are dropped (${open}/5 stayed open)`);
    sockets.forEach((s) => s.destroy());
  } finally {
    srv.close();
  }
});

test("the SSH gateway refuses connections beyond maxConnections", { skip: sshAvailable ? false : "ssh client not installed" }, async () => {
  const target = await listenApp("t");
  const hostKey = generateKeyPairSync("ed25519", { comment: "h" }).private;
  const userKey = generateKeyPairSync("ed25519", { comment: "u" });
  const gw = new SshGateway({ forwardPort: target.port, hostKeys: [hostKey], authorizedKeys: [parseKey(userKey.public)], maxConnections: 1, authFailLockout: { failures: 1000, lockoutMs: 1 } });
  const gwPort = await gw.start(0, "127.0.0.1");
  const keyFile = join(dir, "gwkey"); writeFileSync(keyFile, userKey.private, { mode: 0o600 }); lockKeyFile(keyFile);
  const knownHosts = join(dir, "gw_known"); writeFileSync(knownHosts, "");
  const args = ["-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${knownHosts}`, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", keyFile, "-p", String(gwPort), "t@127.0.0.1"];
  const first = spawn("ssh", [...args, "-N", "-L", "127.0.0.1:0:127.0.0.1:1"], { stdio: ["ignore", "ignore", "pipe"] });
  try {
    await sleep(900);
    const second = spawn("ssh", [...args, "true"], { stdio: ["ignore", "ignore", "pipe"] });
    const status = await new Promise((res) => { second.on("close", (c) => res(c)); setTimeout(() => res("timeout"), 6000); });
    second.kill("SIGKILL");
    assert.notEqual(status, "timeout");
    assert.notEqual(status, 0, "the second session must be refused");
  } finally {
    first.kill("SIGKILL");
    await gw.close().catch(() => {});
    await target.close();
  }
});

test("the login page stays cheap (pooled RSA keypair)", async () => {
  const times = [];
  for (let i = 0; i < 20; i++) {
    const t0 = Date.now();
    const r = await req(port, { host: portalHost, path: `${portalBase}/login?next=%2F` });
    assert.equal(r.status, 200);
    times.push(Date.now() - t0);
  }
  times.sort((a, b) => a - b);
  const median = times[Math.floor(times.length / 2)];
  assert.ok(median < 60, `median ${median}ms (per-request keygen would be ~100ms)`);
});

test("basic gate: 401 challenge → correct credentials → 200", async (t) => {
  let r = await req(port, { host: basicHost, path: "/" });
  if (r.status === 403) {
    // No nginx on this host: the basic backend cannot start. The gate must
    // fail CLOSED (403 for every credential), never serve the app.
    t.diagnostic("nginx unavailable — basic backend fails closed");
    assert.equal((await req(port, { host: basicHost, path: "/", headers: { authorization: basicAuth } })).status, 403);
    assert.equal((await req(port, { host: basicHost, path: "/", headers: { authorization: "Basic " + Buffer.from("bu:nope").toString("base64") } })).status, 403);
    return;
  }
  assert.equal(r.status, 401);
  assert.match(String(r.headers["www-authenticate"]), /Basic/);
  r = await req(port, { host: basicHost, path: "/", headers: { authorization: basicAuth } });
  assert.equal(r.status, 200);
  r = await req(port, { host: basicHost, path: "/", headers: { authorization: "Basic " + Buffer.from("bu:nope").toString("base64") } });
  assert.equal(r.status, 401);
});

test("token gate: 401 challenge → valid token → revoked token", async (t) => {
  const [{ token }] = await st.auth.createToken({ provider: "token", site: "t" });
  let r = await req(port, { host: tokenHost, path: "/" });
  if (r.status === 403) {
    t.diagnostic("nginx unavailable — token backend fails closed");
    assert.equal((await req(port, { host: tokenHost, path: "/", headers: { authorization: `Bearer ${token.token}` } })).status, 403);
    return;
  }
  assert.equal(r.status, 401);
  assert.match(String(r.headers["www-authenticate"]), /Bearer/);
  r = await req(port, { host: tokenHost, path: "/", headers: { authorization: `Bearer ${token.token}` } });
  assert.equal(r.status, 200);
  await st.auth.revokeToken(token.id, "token", "t");
  r = await req(port, { host: tokenHost, path: "/", headers: { authorization: `Bearer ${token.token}` } });
  assert.equal(r.status, 401);
});

test("named sites are isolated: credentials never cross vhosts", async (t) => {
  const login = await req(port, {
    host: portalHost, path: `${portalBase}/login`, method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "username=pu&password=Pu-Pass-1&next=%2F",
  });
  const cookie = [login.headers["set-cookie"]].flat().find((c) => c?.startsWith("st_portal_session="))?.split(";")[0] ?? "";
  assert.ok(cookie);
  assert.equal((await req(port, { host: portalHost, path: "/", headers: { cookie } })).status, 200);
  if ((await req(port, { host: basicHost, path: "/" })).status === 403) {
    t.diagnostic("nginx unavailable — the basic site fails closed for every credential");
    assert.equal((await req(port, { host: basicHost, path: "/", headers: { cookie } })).status, 403);
    return;
  }
  assert.equal((await req(port, { host: basicHost, path: "/", headers: { cookie } })).status, 401, "portal cookie is useless on the basic site");
  assert.equal((await req(port, { host: portalHost, path: "/", headers: { authorization: basicAuth } })).status, 302, "basic credentials are useless on the portal site");
});

test("mode=both: the tunnel carries only the local port (auth stays local)", { skip: process.platform === "win32" ? "the fake tunnel is a POSIX shell script" : false }, async () => {
  const fakeBin = join(dir, "bin");
  mkdirSync(fakeBin, { recursive: true });
  const argvLog = join(dir, "tunnel-argv.log");
  writeFileSync(argvLog, "");
  writeFileSync(join(fakeBin, "relay"), `#!/bin/sh\nprintf '%s\\n' "$@" >> "${argvLog}"\nprintf 'https://tun.example/relay\\n'\nsleep 30\n`, { mode: 0o755 });
  envBackup = { path: process.env.PATH, key: "SERVICE_TUNNELS_TUNNEL_COMMAND_relay" };
  process.env.SERVICE_TUNNELS_TUNNEL_COMMAND_relay = "relay {{localport}}";
  process.env.PATH = `${fakeBin}:${process.env.PATH}`;
  const both = await st.auth.expose(app.port, { mode: "both", auth: "portal", tunnelType: "relay" });
  process.env.PATH = envBackup.path;
  assert.ok(both.localUrl, "proxy side came up");
  const argv = readFileSync(argvLog, "utf8");
  assert.ok(argv.trim().length > 0, "the tunnel process was spawned");
  assert.doesNotMatch(argv, /portal|session|password|secret/i, "no auth material reaches the tunnel");
  // …and the local side still enforces auth
  assert.equal((await req(port, { host: portalHost, path: "/" })).status, 302);
});
