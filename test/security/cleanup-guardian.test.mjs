/**
 * Security regression — cleanup & guardian scope (audit 802a37c, round 2
 * group I): marker-scoped cleanup never kills another instance's helpers, and
 * a SIGKILLed daemon still has its tunnel children reaped by the guardian
 * (the guardian must not target its own pid).
 */
import assert from "node:assert/strict";
import test, { after } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureMarker, MARKER_ENV, ROLE_ENV } from "../../src/marker.ts";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const linuxOnly = process.platform === "linux" ? false : "requires /proc (Linux)";
const spawned = [];
after(() => { for (const p of spawned) { try { p.kill("SIGKILL"); } catch {} } });

const alive = (pid) => {
  try {
    const st = readFileSync(`/proc/${pid}/stat`, "utf8");
    return st.slice(st.lastIndexOf(")") + 2).trim()[0] !== "Z"; // zombie == dead
  } catch { return false; }
};

test("marker-scoped cleanup kills only role+own-marker processes", { skip: linuxOnly }, async () => {
  const { killRoleProcesses } = await import("../../src/cleanup.ts");
  const marker = ensureMarker();
  const sleeper = (env) => {
    const p = spawn(process.execPath, ["-e", "setTimeout(()=>{},30000)"], { env: { ...process.env, ...env }, stdio: "ignore" });
    spawned.push(p);
    return p;
  };
  const foreign = sleeper({ [ROLE_ENV]: "nginx", [MARKER_ENV]: "some-other-instance" });
  const roleless = sleeper({ [MARKER_ENV]: marker });
  const ours = sleeper({ [ROLE_ENV]: "tunnel", [MARKER_ENV]: marker });
  await sleep(300);
  await killRoleProcesses("SIGTERM", 300, marker);
  await sleep(300);
  assert.equal(alive(foreign.pid), true, "a foreign marker must never be touched");
  assert.equal(alive(roleless.pid), true, "marker without a framework role is not a helper");
  assert.equal(alive(ours.pid), false, "our own role-marked helper is reaped");
});

test("daemon SIGKILL: the guardian reaps tunnel children and a new daemon can start", { skip: linuxOnly }, async () => {
  const { createServiceTunnels } = await import("../../src/index.ts");
  const dir = mkdtempSync(join(tmpdir(), "st-sec-guardian-"));
  const fakeBin = join(dir, "bin");
  mkdirSync(fakeBin, { recursive: true });
  writeFileSync(join(fakeBin, "ssh"), "#!/bin/sh\nprintf 'https://tun.example/ok\\n'\nsleep 60\n", { mode: 0o755 });
  const oldPath = process.env.PATH;
  process.env.PATH = `${fakeBin}:${oldPath}`;
  const st = createServiceTunnels({ configDir: join(dir, "cfg"), cacheDir: join(dir, "cache") });
  const daemonPids = [];
  try {
    st.daemon.start();
    let status = null;
    for (let i = 0; i < 60 && !status?.ipc; i++) { await sleep(100); status = st.daemon.status(); }
    assert.ok(status?.ipc, "daemon IPC came up");
    daemonPids.push(status.pid);
    const rpc = (method, params) => rawRpc(String(status.ipc).replace(/^unix:\/\//, ""), method, params);
    await rpc("tunnel.add", { name: "t1", type: "ssh", target: 3000, host: "example.com", user: "u", port: 22, remotePort: 9000 });
    await rpc("tunnel.start", "t1");
    await sleep(1000);
    const tunnelPid = Number((await rpc("tunnel.list", {})).result.find((x) => x.name === "t1")?.pid ?? 0);
    assert.ok(tunnelPid > 0, "the daemon spawned the tunnel child");
    assert.equal(alive(tunnelPid), true);

    process.kill(status.pid, "SIGKILL");
    let gone = false;
    for (let i = 0; i < 60 && !gone; i++) { await sleep(100); gone = !alive(tunnelPid); }
    assert.equal(gone, true, "the guardian must reap the tunnel child after the daemon is SIGKILLed");

    // a stale socket/state file must not block the next start
    const st2 = createServiceTunnels({ configDir: join(dir, "cfg"), cacheDir: join(dir, "cache"), guardian: false });
    try {
      st2.daemon.start();
      let s2 = null;
      for (let i = 0; i < 60; i++) {
        await sleep(100);
        const cur = st2.daemon.status();
        // the state file can still carry the KILLED instance for a moment:
        // require a live pid, not just a non-empty ipc field
        if (cur.running && cur.ipc) { s2 = cur; break; }
      }
      assert.ok(s2?.ipc, "a new daemon starts over the killed instance's files");
      if (s2?.pid) daemonPids.push(s2.pid);
      await st2.daemon.stop();
    } finally {
      await Promise.race([st2.shutdown(), sleep(1500)]);
    }
  } finally {
    process.env.PATH = oldPath;
    await Promise.race([st.shutdown(), sleep(1500)]).catch(() => {});
    // never leave a test daemon (or its guardian) behind when an assertion fails
    for (const pid of daemonPids) { try { process.kill(pid, "SIGKILL"); } catch {} }
  }
});

function rawRpc(ipc, method, params) {
  return new Promise((resolve) => {
    const socket = connect(ipc);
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
    setTimeout(() => done({ error: "timeout" }), 8000);
  });
}
