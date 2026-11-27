/**
 * Security regression — SSH gateway (audit 802a37c, round 2 group G):
 * publickey-only auth, no shell/exec/sftp, pinned -L target and -R port, and
 * the pre-banner auth timeout. The gateway runs IN THIS PROCESS, so every ssh
 * client is spawned asynchronously (spawnSync would block the server and turn
 * every attempt into a fake timeout).
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { createServer, connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync, parseKey } from "../../src/ssh/vendor.ts";
import { SshGateway } from "../../src/ssh/gateway.ts";
import { lockKeyFile } from "./helpers.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sshAvailable = spawnSync("ssh", ["-V"], { encoding: "utf8" }).status !== undefined;
const skip = sshAvailable ? false : "ssh client not installed";

let base, keyFile, wrongFile, sshBase, gw, gwPort, target, reversePort, clientEcho;
const servers = [];
const procs = [];

function listenServer(handler) {
  return new Promise((res) => {
    const s = createServer(handler);
    s.listen(0, "127.0.0.1", () => { servers.push(s); res({ port: s.address().port, srv: s }); });
  });
}
async function freePort() { const s = await listenServer(() => {}); await new Promise((r) => s.srv.close(r)); return s.port; }
async function waitPort(port, ms = 6000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const up = await new Promise((res) => { const c = connect(port, "127.0.0.1"); c.once("connect", () => { c.destroy(); res(true); }); c.once("error", () => res(false)); });
    if (up) return true;
    await sleep(80);
  }
  return false;
}
function ssh(opts, remote = [], timeoutMs = 12000) {
  return new Promise((resolve) => {
    const p = spawn("ssh", [...sshBase, ...opts, "t@127.0.0.1", ...remote], { stdio: ["ignore", "pipe", "pipe"] });
    procs.push(p);
    let out = "", err = "";
    p.stdout.on("data", (d) => { out += d; });
    p.stderr.on("data", (d) => { err += d; });
    const timer = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} }, timeoutMs);
    p.on("close", (status) => { clearTimeout(timer); resolve({ status, stdout: out, stderr: err }); });
  });
}

before(async () => {
  target = await listenServer((s) => s.on("data", (d) => s.write(d)));
  clientEcho = await listenServer((s) => s.on("data", (d) => s.write("R:" + d.toString())));
  reversePort = await freePort();
  const hostKey = generateKeyPairSync("ed25519", { comment: "host" }).private;
  const userKey = generateKeyPairSync("ed25519", { comment: "user" });
  const wrongKey = generateKeyPairSync("ed25519", { comment: "wrong" });
  gw = new SshGateway({
    forwardHost: "127.0.0.1", forwardPort: target.port, reversePort,
    hostKeys: [hostKey], authorizedKeys: [parseKey(userKey.public)],
    authTimeoutMs: 5000, authFailLockout: { failures: 1000, lockoutMs: 1 },
  });
  gwPort = await gw.start(0, "127.0.0.1");
  base = mkdtempSync(join(tmpdir(), "st-sec-ssh-"));
  keyFile = join(base, "id"); wrongFile = join(base, "wrong");
  writeFileSync(keyFile, userKey.private, { mode: 0o600 });
  writeFileSync(wrongFile, wrongKey.private, { mode: 0o600 });
  lockKeyFile(keyFile);
  lockKeyFile(wrongFile);
  const knownHosts = join(base, "known_hosts"); writeFileSync(knownHosts, "");
  sshBase = ["-o", "StrictHostKeyChecking=no", "-o", `UserKnownHostsFile=${knownHosts}`, "-o", "ConnectTimeout=6", "-p", String(gwPort)];
});

after(async () => {
  for (const p of procs) { try { p.kill("SIGKILL"); } catch {} }
  for (const s of servers) { try { s.close(); } catch {} }
  try { await gw?.close(); } catch {}
});

test("publickey-only: password / keyboard-interactive are refused", { skip }, async () => {
  const pw = await ssh(["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password", "-o", "BatchMode=yes", "-o", "NumberOfPasswordPrompts=0"], ["true"]);
  assert.notEqual(pw.status, 0);
  assert.match(pw.stderr, /Permission denied|no supported authentication/i);

  const kbd = await ssh(["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=keyboard-interactive", "-o", "BatchMode=yes"], ["true"]);
  assert.notEqual(kbd.status, 0);
});

test("an unauthorized key is refused", { skip }, async () => {
  const r = await ssh(["-i", wrongFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"], ["true"]);
  assert.notEqual(r.status, 0);
});

test("shell / exec / sftp are rejected even for an authorized key", { skip }, async () => {
  const exec = await ssh(["-i", keyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"], ["echo", "pwned"]);
  assert.ok(exec.status !== 0 || !exec.stdout.includes("pwned"), `exec channel: status=${exec.status} out=${JSON.stringify(exec.stdout)}`);
  const sftp = await ssh(["-i", keyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-s"], ["sftp"]);
  assert.notEqual(sftp.status, 0);
});

test("-L pins the target: a foreign requested target still reaches the fixed service", { skip }, async () => {
  const localPort = await freePort();
  const p = spawn("ssh", [...sshBase, "-i", keyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-N", "-L", `127.0.0.1:${localPort}:10.9.9.9:1`, "t@127.0.0.1"], { stdio: ["ignore", "ignore", "pipe"] });
  procs.push(p);
  assert.ok(await waitPort(localPort), "local forward came up");
  const echoed = await new Promise((res) => {
    const c = connect(localPort, "127.0.0.1");
    c.on("connect", () => c.write("ping"));
    c.on("data", (d) => { res(d.toString()); c.destroy(); });
    c.on("error", () => res("ERR"));
    setTimeout(() => res("TIMEOUT"), 2000);
  });
  assert.equal(echoed, "ping", "the request landed on the fixed target, not 10.9.9.9:1");
});

test("-R binds the configured port, not the client's requested port", { skip }, async () => {
  const requestedPort = await freePort();
  const p = spawn("ssh", [...sshBase, "-i", keyFile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-N", "-R", `127.0.0.1:${requestedPort}:127.0.0.1:${clientEcho.port}`, "t@127.0.0.1"], { stdio: ["ignore", "ignore", "pipe"] });
  procs.push(p);
  assert.ok(await waitPort(reversePort), "the configured reverse port listens");
  const echoed = await new Promise((res) => {
    const c = connect(reversePort, "127.0.0.1");
    c.on("connect", () => c.write("hi"));
    c.on("data", (d) => { res(d.toString()); c.destroy(); });
    c.on("error", () => res("ERR"));
    setTimeout(() => res("TIMEOUT"), 2000);
  });
  assert.equal(echoed, "R:hi");
  const requestedListening = await new Promise((res) => { const c = connect(requestedPort, "127.0.0.1"); c.once("connect", () => { c.destroy(); res(true); }); c.once("error", () => res(false)); });
  assert.equal(requestedListening, false, "the client-requested port must not be bound");
});

test("a peer that never sends a banner is dropped by the auth timeout", async () => {
  const hostKey = generateKeyPairSync("ed25519", { comment: "host2" }).private;
  const tiny = new SshGateway({ forwardPort: target.port, hostKeys: [hostKey], authorizedKeys: [], authTimeoutMs: 500 });
  const port = await tiny.start(0, "127.0.0.1");
  const t0 = Date.now();
  const closed = await new Promise((res) => {
    const c = connect(port, "127.0.0.1");
    c.resume(); // a paused socket defers `end`, which looks like "still open"
    c.on("close", () => res(true));
    c.on("end", () => res(true));
    c.on("error", () => res(true));
    setTimeout(() => { try { c.destroy(); } catch {} res(false); }, 3000);
  });
  const elapsed = Date.now() - t0;
  await tiny.close().catch(() => {});
  assert.equal(closed, true);
  assert.ok(elapsed < 2000, `dropped after ${elapsed}ms`);
});
