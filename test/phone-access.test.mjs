import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, writeFileSync, chmodSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { connect as tlsConnect } from "node:tls";
import { createServer as createNetServer } from "node:net";
import { createInterface } from "node:readline";

function tempBase() {
  return mkdtempSync(join(tmpdir(), "st-phone-"));
}

function fakeCore(dir) {
  const file = join(dir, "fake-easytier-core");
  const body = `#!/bin/sh
cat >/dev/null
echo 'INFO easytier: new peer connection added dst_peer_id: 1 remote_addr: Some(Url { url: "tcp://127.0.0.1:11010" })'
trap 'exit 0' TERM INT
while true; do sleep 1; done
`;
  writeFileSync(file, body);
  chmodSync(file, 0o755);
  return file;
}

function portalCtx(base) {
  return {
    configDir: join(base, "config"),
    cacheDir: join(base, "cache"),
    resolveTool: async () => { throw new Error("no tools in phone-access test"); },
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    pickPort: () => new Promise((resolve, reject) => {
      const srv = createNetServer();
      srv.once("error", reject);
      srv.listen(0, "127.0.0.1", () => {
        const addr = srv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        srv.close(() => resolve(port));
      });
    }),
    log: () => {},
  };
}

async function postPairing(info, body) {
  const res = await fetch(info.url, {
    method: "POST",
    headers: { "content-type": "application/json", "x-st-pairing-token": info.token },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

async function waitFor(fn, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > deadline) throw new Error("timeout");
    await new Promise((r) => setTimeout(r, 100));
  }
}

function readStdoutMarker(child) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("no ST_PHONE_ACCESS marker")), 10_000);
    const rl = createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      if (!line.startsWith("ST_PHONE_ACCESS ")) return;
      clearTimeout(timer);
      resolve(JSON.parse(line.slice("ST_PHONE_ACCESS ".length)));
    });
    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`helper exited early: ${code}`));
    });
  });
}

test("phone-access network config, nodes and keys", async () => {
  const { parseNode, parseNodes, loadNetwork, saveNetwork, newKey, computerConfig, phoneConfig, phoneCode } = await import("../src/phone-access/network.ts");
  assert.equal(parseNode("tcp://Example.COM:11010/"), "tcp://example.com:11010");
  assert.equal(parseNode("http://example.com:1"), null);
  assert.equal(parseNode("tcp://-bad:1"), null);
  assert.deepEqual(parseNodes("tcp://a.example:1, udp://b.example:2"), ["tcp://a.example:1", "udp://b.example:2"]);
  assert.equal(parseNodes("nope"), null);
  assert.equal(parseNodes("tcp://a:1 tcp://b:2 tcp://c:3 tcp://d:4 tcp://e:5 tcp://f:6"), null);
  assert.deepEqual(newKey().networkName.startsWith("pi-web-"), true);

  const base = tempBase();
  try {
    const file = join(base, "network.json");
    const net = loadNetwork(file);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    net.nodes = ["tcp://node.example:11010"];
    net.gatePort = 24567;
    saveNetwork(file, net);
    const again = loadNetwork(file);
    assert.deepEqual(again.nodes, ["tcp://node.example:11010"]);
    assert.equal(again.gatePort, 24567);
    assert.equal(again.networkName, net.networkName);
    const cc = computerConfig(again, 41234);
    assert.match(cc, /no_tun = true/);
    assert.match(cc, /private_mode = true/);
    assert.match(cc, /tcp_whitelist = \["41234", "24567"\]/);
    assert.match(cc, /relay_network_whitelist = ""/);
    const pc = phoneConfig(again, 41234);
    assert.match(pc, /bind_addr = "127\.0\.0\.1:41234"/);
    assert.match(pc, /dst_addr = "10\.177\.170\.1:41234"/);
    assert.match(pc, /tcp_whitelist = \["0"\]/);
    const code = JSON.parse(phoneCode(again, { port: 41234, computer: "pc", login: "one" }));
    assert.equal(code.piweb, 2);
    assert.equal(code.gate, 24567);
    assert.ok(code.pin.length > 10);
    assert.equal(code.login, "one");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("LoginCode is one-time, expires and locks after wrong guesses", async () => {
  const { LoginCode } = await import("../src/phone-access/login.ts");
  let now = 1_000_000;
  const code = new LoginCode(() => now);
  const first = code.current;
  assert.equal(code.current, first);
  assert.equal(code.redeem("wrong"), null);
  assert.equal(code.redeem(first), first);
  assert.equal(code.redeem(first), null, "used code cannot be redeemed twice");
  code.restore(first);
  assert.equal(code.redeem(first), first, "restored code works while valid");
  now += 13 * 60_000;
  assert.equal(code.redeem(first), null, "restored code expires");
  const second = code.current;
  for (let i = 0; i < 5; i++) code.redeem("x");
  assert.equal(code.redeem(second), null, "five wrong attempts void the code");
});

test("portal pairing endpoint mints a real portal session only for one_factor users without 2FA", { timeout: 40_000 }, async () => {
  const { PortalAuthProvider } = await import("../src/providers/portal.ts");
  const base = tempBase();
  const portal = new PortalAuthProvider(portalCtx(base), { basePath: "/portal", policy: "one_factor" });
  try {
    await portal.prepare();
    await portal.addUser("alice", "pw");
    await portal.start();
    const info = portal.pairingInfo();
    assert.ok(info, "pairing info available while running");

    // wrong token is refused
    const bad = await fetch(info.url, { method: "POST", headers: { "x-st-pairing-token": "nope", "content-type": "application/json" }, body: "{}" });
    assert.equal(bad.status, 403);

    const eligible = await postPairing(info, { action: "eligible", host: "127.0.0.1" });
    assert.deepEqual(eligible.json, { ok: true, pairing: true, users: ["alice"] });

    const mint = await postPairing(info, { action: "mint", host: "127.0.0.1", user: "alice" });
    assert.equal(mint.status, 200);
    assert.equal(mint.json.ok, true);
    assert.equal(mint.json.cookies.length, 1);
    const cookie = mint.json.cookies[0].split(";")[0];

    const authz = await fetch(`http://127.0.0.1:${portal.port}/portal/api/authz/auth-request`, { headers: { Cookie: cookie } });
    assert.equal(authz.status, 200);
    assert.equal(await authz.text(), "ok");

    // unknown user refused
    assert.equal((await postPairing(info, { action: "mint", host: "127.0.0.1", user: "bob" })).status, 404);
    // two_factor policy refuses pairing
    await portal.registerHost("127.0.0.1", { policy: "two_factor" });
    assert.deepEqual((await postPairing(info, { action: "eligible", host: "127.0.0.1" })).json.pairing, false);
    assert.equal((await postPairing(info, { action: "mint", host: "127.0.0.1", user: "alice" })).status, 403);
    await portal.registerHost("127.0.0.1", { policy: "one_factor" });

    // user with 2FA refused
    const usersFile = join(base, "cache", "tmp", "portal", "users.json");
    const saved = JSON.parse(readFileSync(usersFile, "utf8"));
    saved.alice.totpSecret = "JBSWY3DPEHPK3PXP";
    writeFileSync(usersFile, JSON.stringify(saved));
    assert.deepEqual((await postPairing(info, { action: "eligible", host: "127.0.0.1" })).json.users, []);
    assert.equal((await postPairing(info, { action: "mint", host: "127.0.0.1", user: "alice" })).status, 403);
    saved.alice.totpSecret = undefined;
    writeFileSync(usersFile, JSON.stringify(saved));

    // password change revokes a previously minted session
    const mint2 = await postPairing(info, { action: "mint", host: "127.0.0.1", user: "alice" });
    const cookie2 = mint2.json.cookies[0].split(";")[0];
    await portal.setUserPassword("alice", "pw2");
    const revoked = await fetch(`http://127.0.0.1:${portal.port}/portal/api/authz/auth-request`, { headers: { Cookie: cookie2 } });
    assert.equal(revoked.status, 401);
  } finally {
    await portal.stop().catch(() => {});
    rmSync(base, { recursive: true, force: true });
  }
});

function tlsRequest({ port, alpn, request }) {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: "127.0.0.1", port, rejectUnauthorized: false, ALPNProtocols: [alpn] }, () => {
      socket.write(request);
    });
    let data = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => { data += chunk; });
    socket.on("end", () => resolve({ data, peer: socket.getPeerX509Certificate() }));
    socket.on("error", reject);
    socket.setTimeout(8_000, () => socket.destroy(new Error("tls timeout")));
  });
}

test("helper serves the setup page, gate pin matches, one-time code mints a portal session and ALPN pi-web forwards", { timeout: 40_000 }, async () => {
  const { PortalAuthProvider } = await import("../src/providers/portal.ts");
  const { gatePin } = await import("../src/phone-access/gate.ts");
  const { phoneCode } = await import("../src/phone-access/network.ts");
  const base = tempBase();
  const backend = createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("gateway-ok");
  });
  await new Promise((resolve) => backend.listen(0, "127.0.0.1", resolve));
  const backendPort = backend.address().port;
  const portal = new PortalAuthProvider(portalCtx(base), { basePath: "/portal", policy: "one_factor" });
  let child;
  try {
    await portal.prepare();
    await portal.addUser("alice", "pw");
    await portal.start();
    await portal.registerHost("127.0.0.1", { policy: "one_factor" });
    const pairing = portal.pairingInfo();

    const core = fakeCore(base);
    const networkFile = join(base, "config", "phone-access", "test.json");
    const logFile = join(base, "cache", "phone-access", "test.log");
    child = spawn(process.execPath, [new URL("../src/phone-access/helper.ts", import.meta.url).pathname], {
      env: {
        ...process.env,
        ST_PHONE_TARGET: String(backendPort),
        ST_PHONE_CORE: core,
        ST_PHONE_NETWORK_FILE: networkFile,
        ST_PHONE_LOG: logFile,
        ST_PHONE_PAIRING_URL: pairing.url,
        ST_PHONE_PAIRING_TOKEN: pairing.token,
        ST_PHONE_PAIRING_HOST: "127.0.0.1",
        ST_PHONE_LANG: "en",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (d) => { stderr += d; });
    const info = await readStdoutMarker(child);
    assert.match(info.setupUrl, /^http:\/\/127\.0\.0\.1:\d+\/[A-Za-z0-9_-]+\/$/);
    assert.equal(info.phoneUrl, `http://127.0.0.1:${backendPort}`);
    assert.equal(info.user, "alice");
    assert.equal(info.pairing, true);

    const pageRes = await fetch(info.setupUrl);
    assert.equal(pageRes.status, 200);
    const html = await pageRes.text();
    assert.match(html, /Connect a Phone/);
    assert.match(html, /EasyTier app on Android/);
    assert.doesNotMatch(html, /Option [0-9]|Pi Web app for Android|pi-web-android/);
    assert.doesNotMatch(html, /const code = /);

    const status = await (await fetch(`${info.setupUrl}status`)).json();
    assert.equal(status.user, "alice");
    assert.equal(status.pairing, true);
    assert.equal(typeof status.login, "string");

    const cfgRes = await fetch(`${info.setupUrl}pi-web-phone.toml`);
    const toml = await cfgRes.text();
    assert.match(toml, new RegExp(`bind_addr = "127\\.0\\.0\\.1:${backendPort}"`));

    // Gate pin matches the certificate served on the gate's TLS port.
    const addr = { host: "127.0.0.1", port: info.gatePort };
    const probe = await new Promise((resolve, reject) => {
      const s = tlsConnect({ ...addr, rejectUnauthorized: false, ALPNProtocols: ["http/1.1"] }, () => resolve(s));
      s.on("error", reject);
    });
    const peerKey = probe.getPeerX509Certificate().publicKey.export({ type: "spki", format: "der" });
    const pin = (await import("node:crypto")).createHash("sha256").update(peerKey).digest().subarray(0, 16).toString("base64url");
    assert.equal(pin, gatePin(JSON.parse(readFileSync(networkFile, "utf8")).gateKey));
    // Backend pairing data stays available even though the setup page hides Option 1.
    const net = JSON.parse(readFileSync(networkFile, "utf8"));
    const appCode = JSON.parse(phoneCode(net, { port: backendPort, computer: "pc", login: status.login }));
    assert.equal(appCode.pin, pin);
    probe.destroy();

    // Redeem the one-time code through the gate (non-pi-web ALPN) → portal session cookie.
    const loginBody = JSON.stringify({ code: status.login });
    const login1 = await tlsRequest({
      port: info.gatePort,
      alpn: "http/1.1",
      request: `POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(loginBody)}\r\nConnection: close\r\n\r\n${loginBody}`,
    });
    assert.match(login1.data, /^HTTP\/1\.1 200 /);
    const rawBody = login1.data.split("\r\n\r\n").slice(1).join("\r\n\r\n");
    const dechunked = /^[0-9a-f]+\r\n/i.test(rawBody)
      ? rawBody.split(/\r\n/).filter((l, i, arr) => i % 2 === 1 || false).join("")
      : rawBody;
    const loginJson = JSON.parse(dechunked);
    assert.ok(Array.isArray(loginJson.cookies) && loginJson.cookies[0].startsWith("st_portal_"));
    const cookie = loginJson.cookies[0].split(";")[0];
    const login2 = await tlsRequest({
      port: info.gatePort,
      alpn: "http/1.1",
      request: `POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(loginBody)}\r\nConnection: close\r\n\r\n${loginBody}`,
    });
    assert.match(login2.data, /^HTTP\/1\.1 401 /);

    // ALPN pi-web pipes raw HTTP to the local gateway target.
    const web = await tlsRequest({
      port: info.gatePort,
      alpn: "pi-web",
      request: `GET / HTTP/1.1\r\nHost: 127.0.0.1:${backendPort}\r\nCookie: ${cookie}\r\nConnection: close\r\n\r\n`,
    });
    assert.match(web.data, /^HTTP\/1\.1 200 /);
    assert.match(web.data, /gateway-ok/);

    // Session cookie actually authenticates against portal's authz probe.
    const authz = await fetch(`http://127.0.0.1:${portal.port}/portal/api/authz/auth-request`, { headers: { Cookie: cookie } });
    assert.equal(authz.status, 200);

    // Network state file stays owner-only.
    assert.equal(statSync(networkFile).mode & 0o777, 0o600);

    child.kill("SIGTERM");
    const code = await new Promise((resolve) => child.once("exit", (c) => resolve(c)));
    assert.equal(code, 0, `helper exits cleanly; stderr: ${stderr}`);
    child = null;
  } finally {
    if (child) child.kill("SIGKILL");
    await portal.stop().catch(() => {});
    backend.close();
    rmSync(base, { recursive: true, force: true });
  }
});

test("easytier requires a target port before spawning the helper", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-et-nt-"));
  try {
    const { TunnelManager } = await import("../src/tunnels.ts");
    const tm = new TunnelManager({ cacheDir: dir, configDir: join(dir, "cfg"), resolveTool: async () => "/nonexistent/easytier-core" });
    tm.add({ name: "phone", type: "easytier" });
    await assert.rejects(() => tm.start("phone"), /easytier requires a target port/);
    assert.equal(tm.get("phone").running, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("easytier tunnel provider starts the helper, exposes phoneAccess and scrubs the setup URL from lastOutput", { timeout: 40_000 }, async () => {
  const { TunnelManager } = await import("../src/tunnels.ts");
  const { validateTunnelConfig } = await import("../src/validation.ts");
  const base = tempBase();
  const core = fakeCore(base);
  const cacheDir = join(base, "cache");
  const configDir = join(base, "config");
  const backend = createServer((_, res) => res.end("ok"));
  await new Promise((resolve) => backend.listen(0, "127.0.0.1", resolve));
  const target = backend.address().port;
  const tm = new TunnelManager({
    cacheDir,
    configDir,
    resolveTool: async (name) => {
      assert.equal(name, "easytier");
      return core;
    },
    registerPid: () => {},
    log: () => {},
  });
  try {
    validateTunnelConfig({ name: "phone", type: "easytier", target, server: "tcp://node.example:11010", user: "alice" });
    assert.throws(() => validateTunnelConfig({ name: "phone", type: "easytier", target, server: "not-a-node" }), /invalid easytier nodes/);
    tm.add({ name: "phone", type: "easytier", target });
    await tm.start("phone");
    const info = await waitFor(() => tm.get("phone")?.phoneAccess);
    assert.match(info.setupUrl, /^http:\/\/127\.0\.0\.1:\d+\//);
    assert.equal(info.phoneUrl, `http://127.0.0.1:${target}`);
    assert.equal(info.pairing, false);
    const running = tm.get("phone");
    assert.equal(running.running, true);
    assert.equal(running.url, null);
    assert.doesNotMatch(running.lastOutput, /ST_PHONE_ACCESS/);
    assert.match(running.lastOutput, /\[phone-access ready\]/);
    await tm.stop("phone");
    assert.equal(tm.get("phone")?.phoneAccess, undefined);
  } finally {
    await tm.stopAll().catch(() => {});
    backend.close();
    rmSync(base, { recursive: true, force: true });
  }
});
