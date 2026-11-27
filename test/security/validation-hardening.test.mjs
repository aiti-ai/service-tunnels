/**
 * Security regression — validation, credential storage and firewall cleanup
 * (audit 802a37c regressions #8/#9/#10/#11/#14/#15):
 *   - site names and ssh parameters are validated at the API boundary
 *   - custom tunnel template values are shell literals (POSIX) and fail closed on cmd.exe
 *   - loopback needs no firewall rule; real failures are reported
 *   - the ipv6 firewall journal keeps a live daemon's rules
 *   - credential files are 0600 and state.json holds no secrets
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmSync } from "node:fs";
import { spawn } from "node:child_process";
import { sandbox, makeSt, listenApp, killQuietly } from "./helpers.mjs";

let dir, st, app;
const mode = (p) => (statSync(p).mode & 0o777).toString(8);

before(async () => {
  dir = sandbox("st-sec-validation-");
  st = await makeSt(dir);
  app = await listenApp("app");
});

after(async () => {
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  await app?.close();
  rmSync(dir, { recursive: true, force: true });
});

test("site names are rejected at the expose boundary (storage traversal)", async () => {
  await assert.rejects(
    () => st.auth.expose(app.port, { mode: "proxy", auth: "none", site: "../evil" }),
    /invalid site name/,
  );
  await assert.rejects(() => st.auth.totpStatus("x", "portal", "../evil"), /invalid site name/);
});

test("a valid site name still enrolls", async () => {
  const ex = await st.auth.expose(app.port, { mode: "proxy", auth: "token", site: "team-a" });
  assert.equal(ex.error, undefined);
  assert.ok(st.proxy.bindings().some((b) => b.site === "team-a"));
});

test("ssh option injection and protocol whitelist are enforced", async () => {
  const { validateUser, validateHost, validateTunnelConfig } = await import("../../src/validation.ts");
  const rejects = (fn, re) => assert.throws(fn, re);
  rejects(() => validateUser("-oProxyCommand=touch /tmp/pwn"), /must not start with "-"/);
  rejects(() => validateUser("-lroot"), /must not start with "-"/);
  rejects(() => validateUser("a\nb"));
  rejects(() => validateHost("-oProxyCommand=x"));
  rejects(() => validateHost("a b"));
  const base = { name: "t1", type: "ssh", target: 3000, user: "u", host: "h" };
  rejects(() => validateTunnelConfig({ ...base, protocol: "ftp" }), /invalid protocol/);
  rejects(() => validateTunnelConfig({ ...base, user: "-oProxyCommand=x" }), /option injection/);
  assert.doesNotThrow(() => validateTunnelConfig({ ...base, protocol: "http" }));
});

const skipWin = process.platform === "win32" ? "POSIX shell/quote and file-mode mechanics" : false;
test("custom tunnel values are shell literals (POSIX) and control chars fail closed", { skip: skipWin }, async () => {
  const { resolveCustomCommand, shellQuote } = await import("../../src/tunnels-custom.ts");
  process.env.SERVICE_TUNNELS_TUNNEL_COMMAND_sec = "run {{host}} {{token:x:-}}";
  try {
    const cmd = resolveCustomCommand("sec", { name: "e1", type: "sec", target: 3000, host: "h; rm -rf / #", token: "$(id)`x`" });
    assert.match(cmd, /'h; rm -rf \/ #'/);
    assert.match(cmd, /'\$\(id\)`x`'/);
    assert.throws(() => resolveCustomCommand("sec", { name: "e2", type: "sec", target: 3000, host: "a\nb", token: "x" }), /control characters/);
  } finally {
    delete process.env.SERVICE_TUNNELS_TUNNEL_COMMAND_sec;
  }

  // cmd.exe branch: " / % / ! expand even inside quotes → must fail closed.
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "win32", configurable: true });
  try {
    for (const v of ['a"b', "a%b", "a!b"]) assert.throws(() => shellQuote(v), /cannot be quoted safely/);
    assert.equal(shellQuote("plain-value"), '"plain-value"');
  } finally {
    if (descriptor) Object.defineProperty(process, "platform", descriptor);
  }
});

test("loopback never gets a firewall rule (POSIX fake-ufw failure reporting)", { skip: skipWin }, async () => {
  const fw = await import("../../src/portmap/firewall.ts");
  const lo = await fw.openFirewall("127.0.0.1", 4444);
  assert.equal(lo.ensured, true);
  assert.match(lo.detail, /loopback/);

  const bin = mkdtempSync(join(tmpdir(), "st-sec-fakebin-"));
  const log = join(bin, "calls.log");
  writeFileSync(log, "");
  writeFileSync(join(bin, "ufw"), "#!/bin/sh\necho \"$@\" >> \"$FAKE_LOG\"\nexit 1\n", { mode: 0o755 });
  writeFileSync(join(bin, "sudo"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  const oldPath = process.env.PATH;
  const oldLog = process.env.FAKE_LOG;
  process.env.PATH = `${bin}:${oldPath}`;
  process.env.FAKE_LOG = log;
  try {
    const bad = await fw.openFirewall("10.9.8.7", 5555, "ufw");
    assert.equal(bad.ensured, false);
    assert.match(bad.detail, /FAILED/);
    assert.match(readFileSync(log, "utf8"), /allow in to 10\.9\.8\.7 port 5555 proto tcp/);
  } finally {
    process.env.PATH = oldPath;
    if (oldLog === undefined) delete process.env.FAKE_LOG; else process.env.FAKE_LOG = oldLog;
    rmSync(bin, { recursive: true, force: true });
  }
});

test("the ipv6 firewall journal keeps a live owner's rules and sweeps dead ones", async () => {
  const { writeFwJournal, readFwJournal, sweepIpv6Firewall } = await import("../../src/expose.ts");
  const jdir = mkdtempSync(join(tmpdir(), "st-sec-fwj-"));
  const alive = spawn(process.execPath, ["-e", "setTimeout(()=>{},30000)"], { stdio: "ignore" });
  try {
    writeFwJournal(jdir, [
      { key: `${jdir}:ipv6:1:a`, address: "::1", transportPort: 1111, armedAt: new Date().toISOString(), owner: alive.pid },
      { key: `${jdir}:ipv6:2:b`, address: "::1", transportPort: 2222, armedAt: new Date().toISOString(), owner: 999999 },
    ]);
    const removed = [];
    await sweepIpv6Firewall(jdir, async (_addr, port) => { removed.push(port); });
    const left = readFwJournal(jdir).map((e) => e.transportPort);
    assert.ok(removed.includes(2222), "dead-owner rule is swept");
    assert.ok(!removed.includes(1111) && left.includes(1111), "a live daemon's rule is kept");
  } finally {
    killQuietly(alive);
    rmSync(jdir, { recursive: true, force: true });
  }
});

test("credential files are 0600, the cache dir 0700, state.json holds no secrets", { skip: skipWin }, async () => {
  await st.auth.addUser("dave", "Dave-Pass-1", { provider: "portal" });
  await st.auth.createToken({ provider: "token", description: "seq-1" });
  await st.auth.createToken({ provider: "token", description: "seq-2" });
  const cache = process.env.SERVICE_TUNNELS_CACHE ?? join(dir, "cache");
  const users = join(cache, "tmp/portal/users.json");
  const tokens = join(cache, "tmp/token/tokens.json");
  assert.equal(mode(users), "600", users);
  assert.equal(mode(tokens), "600", tokens);
  assert.equal(mode(cache), "700", cache);
  const tokenRows = JSON.parse(readFileSync(tokens, "utf8"));
  assert.equal(Object.keys(tokenRows).length, 2, "sequential writes keep every token");
  const state = readFileSync(join(cache, "state.json"), "utf8");
  assert.doesNotMatch(state, /"(password|secret|token|hash|salt)"\s*:\s*"[^"]{6,}"/);
});

// The credential writers are read-modify-write: the per-file queue must keep
// every concurrent entry (lost updates were silent because the file stayed valid).
test("concurrent credential writes keep every entry (S-04)", async () => {
  const tokensPath = join(process.env.SERVICE_TUNNELS_CACHE ?? join(dir, "cache"), "tmp/token/tokens.json");
  const count = () => Object.keys(JSON.parse(readFileSync(tokensPath, "utf8"))).length;
  await st.auth.createToken({ provider: "token", description: "seq-a" });
  await st.auth.createToken({ provider: "token", description: "seq-b" });
  const before = count();
  const created = (await Promise.all(Array.from({ length: 5 }, (_, i) => st.auth.createToken({ provider: "token", description: `par-${i}` })))).flat();
  assert.equal(created.length, 5);
  assert.equal(count(), before + 5, "no concurrent write may be lost");
});

test("the config dir is hardened like the cache dir (S-05)", { skip: skipWin }, () => {
  const cfg = process.env.SERVICE_TUNNELS_CONFIG ?? join(dir, "cfg");
  assert.equal(mode(cfg), "700");
});
