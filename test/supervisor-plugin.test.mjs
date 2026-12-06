// supervisor plugin tests — hermetic via ctx.runCapture injection (no real
// supervisord required). Covers: detect tri-state, orchestration verbs,
// status parsing, orchestration-only boundaries (install/uninstall/updateEnv).
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, readFileSync } from "node:fs";
import { join } from "node:path";

const { createSupervisorPlugin } = await import("../src/upgrade/vendor/lib/plugins/supervisor.js");
const { createPlugins } = await import("../src/upgrade/vendor/lib/plugins/index.js");
const { pluginProvidedAt } = await import("../src/run-form.ts");

function fakeCapture(script) {
  const seen = [];
  const capture = async (cmd, args) => {
    seen.push([cmd, ...args]);
    const out = script(cmd, args) || { code: 0, stdout: "", stderr: "" };
    return { err: out.err, code: out.code ?? 0, stdout: out.stdout ?? "", stderr: out.stderr ?? "" };
  };
  capture.seen = seen;
  return capture;
}

function plugin(capture) {
  return createSupervisorPlugin({ log: () => {}, runCapture: capture });
}

test("supervisor plugin: registered in the plugin registry, CHAINS untouched", () => {
  const reg = createPlugins({ log: () => {} });
  assert.ok(reg.byId.supervisor, "supervisor plugin must be addressable by id (service.manager direct selection)");
  assert.equal(reg.byId.supervisor.platforms[0], "linux");
  // registration chains stay untouched: supervisor is orchestration-only
  const src = readFileSync(new URL("../src/upgrade/vendor/lib/plugins/index.js", import.meta.url), "utf8");
  assert.ok(src.includes('linux: ["systemd", "unitup", "manual"]'), "linux register chain unchanged");
  assert.ok(!src.includes('"supervisor"') || !src.match(/CHAINS[\s\S]*supervisor/), "supervisor must not enter the register chains");
});

test("supervisor detect: reachable daemon -> true; missing binary -> false; refused connection -> false", async () => {
  const ok = plugin(fakeCapture(() => ({ code: 0, stdout: "demo RUNNING\n" })));
  assert.equal(await ok.detect(), true);

  const noBin = plugin(fakeCapture(() => ({ err: { code: "ENOENT" }, code: 127 })));
  assert.equal(await noBin.detect(), false);

  const refused = plugin(fakeCapture(() => ({ code: 1, stdout: "", stderr: "error: <class 'ConnectionRefusedError'>, [Errno 111] Connection refused" })));
  assert.equal(await refused.detect(), false, "unreachable daemon must not count as available");
});

test("supervisor orchestration: start/stop/restart map to supervisorctl and throw honest errors", async () => {
  const capture = fakeCapture((cmd, args) => {
    if (args[0] === "restart" && args[1] === "demo") return { code: 1, stderr: "demo: ERROR (not running)" };
    return { code: 0, stdout: "ok" };
  });
  const p = plugin(capture);
  assert.equal(await p.start("demo"), true);
  assert.equal(await p.stop("demo"), true);
  assert.deepEqual(capture.seen[0], ["supervisorctl", "start", "demo"]);
  assert.deepEqual(capture.seen[1], ["supervisorctl", "stop", "demo"]);
  await assert.rejects(() => p.restart("demo"), /supervisorctl restart failed.*not running/);
});

test("supervisor status: RUNNING->running, STOPPED/FATAL->stopped, garbage->unknown", async () => {
  const p = plugin(fakeCapture((cmd, args) => {
    if (args[1] === "running-app") return { code: 0, stdout: "running-app RUNNING pid 42, uptime 0:00:05\n" };
    if (args[1] === "dead-app") return { code: 0, stdout: "dead-app STOPPED Dec 06 09:00 AM\n" };
    if (args[1] === "fatal-app") return { code: 0, stdout: "fatal-app FATAL Exited too quickly\n" };
    return { code: 1, stdout: "", stderr: "no such program" };
  }));
  assert.equal(await p.status("running-app"), "running");
  assert.equal(await p.status("dead-app"), "stopped");
  assert.equal(await p.status("fatal-app"), "stopped");
  assert.equal(await p.status("nope"), "unknown");
});

test("supervisor boundaries: install/uninstall skipped, updateEnv throws operator-managed error", async () => {
  const p = plugin(fakeCapture(() => ({ code: 0, stdout: "" })));
  const install = await p.install({ name: "demo" });
  assert.ok(install.skipped, "orchestration-only: no registration");
  const uninstall = await p.uninstall("demo");
  assert.ok(uninstall.skipped);
  await assert.rejects(() => p.updateEnv("demo", { A: "b" }), /operator-managed.*environment=/);
});

test("pluginProvidedAt: capability gate reads the st dist tree", () => {
  const base = mkdtempSync("/tmp/st-plugin-gate-");
  try {
    const cli = join(base, "dist", "cli.js");
    mkdirSync(join(base, "dist", "upgrade", "vendor", "lib", "plugins"), { recursive: true });
    writeFileSync(join(base, "dist", "upgrade", "vendor", "lib", "plugins", "supervisor.js"), "x");
    assert.equal(pluginProvidedAt(cli, "supervisor"), true, "plugin present in the runtime tree");
    assert.equal(pluginProvidedAt(cli, "win-svchost"), false, "absent plugin -> false");
    assert.equal(pluginProvidedAt("", "supervisor"), false);
    assert.equal(pluginProvidedAt(cli, ""), false);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
