/**
 * Security regression — tunnel parameters at the SPAWN boundary (audit 802a37c,
 * round 2 group E): ssh option injection, frpc INI injection, custom template
 * shell injection, tunnel-name traversal, the `command` opt-in gate and the
 * credential file written for frpc.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { join } from "node:path";
import { sandbox, makeSt, listenApp } from "./helpers.mjs";

const fakeProbe = (name, log) =>
  `#!/bin/sh\nprintf '%s\\n' '${name}' >> "${log}"\nfor a in "$@"; do printf 'ARG<%s>\\n' "$a" >> "${log}"; done\nprintf 'https://tun.example/%s\\n' '${name}'\nexit 0\n`;

let dir, st, app, fakeBin, argvLog, oldPath;
const skipWinSh = process.platform === "win32" ? "the fake tool is a POSIX shell script (Windows quoting is covered elsewhere)" : false;

before(async () => {
  dir = sandbox("st-sec-tunnels-");
  fakeBin = join(dir, "bin");
  argvLog = join(dir, "argv.log");
  mkdirSync(fakeBin, { recursive: true });
  writeFileSync(argvLog, "");
  for (const name of ["ssh", "frpc", "probe-bin"]) writeFileSync(join(fakeBin, name), fakeProbe(name, argvLog), { mode: 0o755 });
  oldPath = process.env.PATH;
  process.env.PATH = `${fakeBin}:${oldPath}`;
  process.env.SERVICE_TUNNELS_TUNNEL_COMMAND_probe = "probe-bin {{host}}";
  st = await makeSt(dir);
  app = await listenApp("app");
});

after(async () => {
  process.env.PATH = oldPath;
  delete process.env.SERVICE_TUNNELS_TUNNEL_COMMAND_probe;
  try { await st?.tunnels.stopAll(); } catch {}
  try { await st?.daemon.stop(); } catch {}
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2500))]); } catch {}
  await app?.close();
});

test("custom command tunnels: metacharacters are one literal argument at spawn", { skip: skipWinSh }, async () => {
  st.tunnels.add({ name: "p1", type: "probe", target: app.port, host: "x; touch /tmp/st-sec-pwned #" });
  writeFileSync(argvLog, "");
  await st.tunnels.start("p1").catch(() => {});
  await waitForLog(argvLog, /ARG</, 5000);
  const args = [...readFileSync(argvLog, "utf8").matchAll(/ARG<([^>]*)>/g)].map((m) => m[1]);
  assert.deepEqual(args, ["x; touch /tmp/st-sec-pwned #"]);
  assert.ok(!existsSync("/tmp/st-sec-pwned"));
});

test("custom command tunnels: control characters are rejected before spawn", async () => {
  st.tunnels.add({ name: "p2", type: "probe", target: app.port, host: "a\nb" });
  await assert.rejects(() => st.tunnels.start("p2"), /control characters/);
});

test("ssh: host/user option injection is rejected at start()", async () => {
  for (const [name, cfg] of [["s-user", { user: "-oProxyCommand=touch /tmp/x" }], ["s-host", { host: "-oProxyCommand=touch /tmp/x" }]]) {
    st.tunnels.add({ name, type: "ssh", target: app.port, host: "example.com", user: "u", port: 22, remotePort: 9000, ...cfg });
    await assert.rejects(() => st.tunnels.start(name), /option injection|must not start with "-"/);
  }
});

test("ssh: extra args land after the destination (never parsed as local options)", { skip: skipWinSh }, async () => {
  st.tunnels.add({
    name: "s-args", type: "ssh", target: app.port, host: "example.com", user: "u", port: 2222, remotePort: 9000,
    args: ["-oProxyCommand=touch /tmp/st-sec-pwned2"],
  });
  writeFileSync(argvLog, "");
  await st.tunnels.start("s-args").catch(() => {});
  await waitForLog(argvLog, /u@example\.com/, 5000);
  const args = [...readFileSync(argvLog, "utf8").matchAll(/ARG<([^>]*)>/g)].map((m) => m[1]);
  const dest = args.indexOf("u@example.com");
  assert.ok(dest >= 0, `destination present in ${JSON.stringify(args)}`);
  assert.ok(args.indexOf("-oProxyCommand=touch /tmp/st-sec-pwned2") > dest, "extra args follow the destination");
  assert.ok(!existsSync("/tmp/st-sec-pwned2"));
});

test("frpc: the ini keeps metacharacters on one line, rejects newlines and is 0600", { skip: process.platform === "win32" ? "needs the fake frpc binary (POSIX script); the newline gate is covered by validation tests" : false }, async () => {
  st.tunnels.add({ name: "f1", type: "frpc", target: app.port, token: 'a"b#c[d]e;f', domain: "demo.example.com", server: "frp.example.com:7000" });
  await st.tunnels.start("f1").catch(() => {});
  await new Promise((r) => setTimeout(r, 500)); // the ini is written before spawn
  const iniPath = join(dir, "cache/tmp/frpc-f1.ini");
  const ini = readFileSync(iniPath, "utf8");
  assert.match(ini, /^token = a"b#c\[d\]e;f$/m, "the token stays one INI value");
  if (process.platform !== "win32") assert.equal(statSync(iniPath).mode & 0o777, 0o600, "the token-bearing ini is owner-only");

  st.tunnels.add({ name: "f2", type: "frpc", target: app.port, token: "a\n[web]", domain: "demo.example.com" });
  await assert.rejects(() => st.tunnels.start("f2"), /control characters/);
});

test("tunnel names cannot traverse paths", async () => {
  st.tunnels.add({ name: "../../evil", type: "ssh", target: app.port, host: "example.com", user: "u", port: 22, remotePort: 9000 });
  await assert.rejects(() => st.tunnels.start("../../evil"), /invalid tunnel name/);
});

test("daemon IPC: command opt-in, ssh injection, frpc newline (raw JSON-RPC)", { skip: process.platform === "win32" ? "unix-socket RPC; Windows uses TCP + secret" : false }, async () => {
  st.daemon.start();
  const status = await waitDaemon(st, 8000);
  assert.ok(status?.ipc, "daemon IPC socket is up");
  const rpc = (method, params) => rawRpc(status.ipc, method, params);

  let r = await rpc("tunnel.add", { name: "c2", type: "command", target: app.port, cmd: "echo hi" });
  assert.match(String(r.error), /dangerous/, "command tunnels need the explicit opt-in");
  r = await rpc("tunnel.add", { name: "c3", type: "command", target: app.port, cmd: "echo hi", dangerous: true });
  assert.equal(r.error, undefined, "dangerous:true is accepted");
  r = await rpc("tunnel.add", { name: "s3", type: "ssh", target: app.port, host: "example.com", user: "-oProxyCommand=x", port: 22, remotePort: 9000 });
  assert.match(String(r.error), /option injection/);
  r = await rpc("tunnel.add", { name: "f3", type: "frpc", target: app.port, token: "a\n[web]", domain: "x.example.com" });
  assert.match(String(r.error), /control characters/);
  await rpc("tunnel.remove", { name: "c3" });
});

/** Bounded wait for a log line (process startup differs per platform). */
async function waitForLog(path, pattern, ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try { if (pattern.test(readFileSync(path, "utf8"))) return true; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 50));
  }
  return false;
}

async function waitDaemon(service, ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const s = service.daemon.status();
    if (s.running && s.ipc) return s;
    await new Promise((r) => setTimeout(r, 100));
  }
  return service.daemon.status();
}

function rawRpc(ipc, method, params) {
  const path = String(ipc).replace(/^unix:\/\//, "");
  return new Promise((resolve) => {
    const socket = connect(path);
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
    setTimeout(() => done({ error: "timeout" }), 5000);
  });
}
