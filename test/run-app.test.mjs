/**
 * `sts run` (run-app.ts) — hermetic tests for the launch flow.
 *
 * Everything external is injected (spawn/discover/connect/kill/run), so no
 * network, no real daemon and no long-lived children are needed. The two
 * real-process cases (probe + teardown) are POSIX-only and use this test's own
 * `node` binary.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import {
  resolveRunCommand,
  quoteWinArg,
  shellLine,
  probeTcp,
  canConnectPort,
  waitForAppPort,
  stopAppTree,
} from "../src/run-app.ts";

// ── command resolution / quoting ────────────────────────────────────────────

test("resolveRunCommand: POSIX passes argv straight through (no shell)", () => {
  const spec = resolveRunCommand(["npx", "-y", "@scope/pkg", "--port", "12345"], { platform: "linux" });
  assert.deepEqual(spec, { cmd: "npx", args: ["-y", "@scope/pkg", "--port", "12345"], shell: false });
});

test("resolveRunCommand: win32 .cmd/.bat shims need a shell, .exe does not", () => {
  assert.equal(resolveRunCommand(["npx", "-y", "pkg"], { platform: "win32" }).shell, true);
  assert.equal(resolveRunCommand(["C:\\tools\\pnpm.cmd", "dev"], { platform: "win32" }).shell, true);
  assert.equal(resolveRunCommand(["C:\\node\\node.exe", "app.js"], { platform: "win32" }).shell, false);
  // a PATH lookup tells us what the bare name really points at
  assert.equal(
    resolveRunCommand(["mytool"], { platform: "win32", lookup: () => "C:\\bin\\mytool.exe" }).shell,
    false,
  );
  assert.equal(
    resolveRunCommand(["mytool"], { platform: "win32", lookup: () => "C:\\bin\\mytool.cmd" }).shell,
    true,
  );
  // unknown and unresolvable → assume a shim (the safe spawn form)
  assert.equal(resolveRunCommand(["mystery"], { platform: "win32", lookup: () => null }).shell, true);
});

test("resolveRunCommand: empty command is rejected", () => {
  assert.throws(() => resolveRunCommand([], { platform: "linux" }), /empty command/);
});

test("shellLine quotes arguments that cmd.exe would split", () => {
  assert.equal(quoteWinArg("plain"), "plain");
  assert.equal(quoteWinArg("with space"), '"with space"');
  assert.equal(quoteWinArg(""), '""');
  const line = shellLine(resolveRunCommand(["C:\\Program Files\\nodejs\\npx.cmd", "-y", "@aiti-ai/pi-web", "--port", "12345"], { platform: "win32" }));
  assert.match(line, /^"C:\\Program Files\\nodejs\\npx\.cmd" -y @aiti-ai\/pi-web --port 12345$/);
});

// ── readiness ───────────────────────────────────────────────────────────────

/** A fake ChildProcess stand-in: only the fields waitForAppPort reads. */
function fakeChild(pid) {
  const child = {
    pid,
    exitCode: null,
    signalCode: null,
    exit(code = 0) {
      child.exitCode = code;
    },
  };
  return child;
}

/** Deterministic dep set: scripted discovery + always-connectable ports. */
function scriptedDeps(script) {
  let i = 0;
  return {
    discover: () => script[Math.min(i++, script.length - 1)] ?? [],
    canConnect: async () => true,
    now: () => 0, // constant clock: the deadline never fires unless waitMs <= 0
    sleep: async () => {},
  };
}

test("waitForAppPort: claims the port that appears in the child's tree", async () => {
  const child = fakeChild(4242);
  const res = await waitForAppPort(
    { child, waitMs: 1_000 },
    scriptedDeps([[5173]]),
  );
  assert.deepEqual(res, { ready: true, port: 5173, candidates: [5173] });
});

test("waitForAppPort: pre-existing (baseline) ports are never claimed", async () => {
  const child = fakeChild(4242);
  const res = await waitForAppPort(
    { child, waitMs: 5_000, baseline: [5173] },
    { ...scriptedDeps([[5173], [5173, 8080]]), now: (() => { let t = 0; return () => (t += 100); })() },
  );
  assert.equal(res.ready, true);
  assert.equal(res.port, 8080, "5173 was listening before the spawn");
});

test("waitForAppPort: several candidates → lowest port wins, all are reported", async () => {
  const child = fakeChild(4242);
  const res = await waitForAppPort({ child, waitMs: 1_000 }, scriptedDeps([[3001, 3000]]));
  assert.equal(res.ready, true);
  assert.equal(res.port, 3000);
  assert.deepEqual(res.candidates, [3000, 3001]);
});

test("waitForAppPort: explicit --port skips discovery and waits for the socket", async () => {
  let discovered = 0;
  const child = fakeChild(4242);
  const res = await waitForAppPort(
    { child, explicitPort: 12345, waitMs: 5_000 },
    {
      discover: () => { discovered++; return [9999]; },
      canConnect: (() => { let n = 0; return async () => ++n > 2; })(),
      now: (() => { let t = 0; return () => (t += 100); })(),
      sleep: async () => {},
    },
  );
  assert.deepEqual(res, { ready: true, port: 12345, candidates: [12345] });
  assert.equal(discovered, 0, "explicit port must not consult discovery");
});

test("waitForAppPort: the app exiting first is reported, not exposed", async () => {
  const child = fakeChild(4242);
  setTimeout(() => child.exit(3), 0);
  const res = await waitForAppPort(
    { child, waitMs: 5_000 },
    { discover: () => [], canConnect: async () => false, sleep: async () => { await new Promise((r) => setTimeout(r, 5)); } },
  );
  assert.equal(res.ready, false);
  assert.equal(res.reason, "exited");
  assert.equal(res.exitCode, 3);
});

test("waitForAppPort: nothing listening before the deadline → timeout", async () => {
  const child = fakeChild(4242);
  const res = await waitForAppPort(
    { child, waitMs: 300 },
    { discover: () => [], canConnect: async () => false, sleep: async () => {} },
  );
  assert.equal(res.ready, false);
  assert.equal(res.reason, "timeout");
});

// ── real socket probe ───────────────────────────────────────────────────────

test("probeTcp/canConnectPort: true only for a live listener", { timeout: 20_000 }, async () => {
  const server = createServer((_q, r) => r.end("ok"));
  await new Promise((res) => server.listen(0, "127.0.0.1", () => res()));
  const port = server.address().port;
  try {
    assert.equal(await probeTcp(port), true, "live listener");
    assert.equal(await canConnectPort(port), true, "canConnectPort (v4 path)");
  } finally {
    await new Promise((res) => server.close(() => res()));
  }
  assert.equal(await probeTcp(port, 300), false, "closed listener");
});

// ── teardown ────────────────────────────────────────────────────────────────

test("stopAppTree: win32 goes through taskkill /T /F (process.kill cannot reach descendants)", async () => {
  const calls = [];
  const child = fakeChild(1234);
  const res = await stopAppTree(child, {
    platform: "win32",
    run: async (cmd, args) => { calls.push([cmd, ...args]); return 0; },
  });
  assert.deepEqual(calls, [["taskkill", "/PID", "1234", "/T", "/F"]]);
  assert.equal(res.forced, true);
});

/** Resolve once the child is really reaped (exitCode or signalCode set). */
function waitExit(child, timeoutMs = 5_000) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), timeoutMs);
    child.once("exit", () => { clearTimeout(timer); resolve(true); });
  });
}

test("stopAppTree: POSIX talks to the process GROUP first, SIGKILL only as escalation", { timeout: 20_000 }, async () => {
  // a real child in its own group with no signal handler → SIGTERM is enough
  const proc = spawn(process.execPath, ["-e", "setTimeout(()=>{}, 30000)"], { detached: true, stdio: "ignore" });
  assert.ok(proc.pid && proc.pid > 0);
  await new Promise((r) => setTimeout(r, 200));
  const res = await stopAppTree(proc, { graceMs: 2_000 });
  assert.equal(res.graceful, true, "SIGTERM to the group is enough for a plain child");
  assert.equal(res.forced, false);
  assert.equal(await waitExit(proc), true, "the child really exited");
});

test("stopAppTree: a SIGTERM-ignoring child is escalated to SIGKILL", { timeout: 20_000 }, async () => {
  const proc = spawn(process.execPath, ["-e", "process.on('SIGTERM',()=>{});setTimeout(()=>{},30000)"], {
    detached: true,
    stdio: "ignore",
  });
  assert.ok(proc.pid && proc.pid > 0);
  await new Promise((r) => setTimeout(r, 200));
  const res = await stopAppTree(proc, { graceMs: 300 });
  assert.equal(res.graceful, false);
  assert.equal(res.forced, true);
  assert.equal(await waitExit(proc), true, "escalated to SIGKILL and reaped");
});
// ── host-alias passthrough (sts as an auth-only layer in front of an app) ────

test("matchHostAlias: exact wins, wildcard covers subdomains but not the bare suffix", async () => {
  const { matchHostAlias } = await import("../src/proxy.ts");
  const aliases = [
    { host: "app.example.com", port: 20341, site: "st" },
    { host: "*.app.example.com", port: 20341, site: "st" },
  ];
  assert.equal(matchHostAlias(aliases, "app.example.com")?.host, "app.example.com");
  assert.equal(matchHostAlias(aliases, "20341-st.app.example.com")?.host, "*.app.example.com");
  assert.equal(matchHostAlias(aliases, "foo.bar.app.example.com")?.host, "*.app.example.com");
  // the wildcard alone does not cover the bare suffix
  assert.equal(matchHostAlias([{ host: "*.app.example.com", port: 1, site: "st" }], "app.example.com"), null);
  assert.equal(matchHostAlias(aliases, "pi.alot.pw"), null);
  assert.equal(matchHostAlias(undefined, "app.example.com"), null);
});

test("shellLine refuses % (cmd.exe expands %VAR% even inside quotes)", () => {
  assert.throws(() => shellLine({ cmd: "npx.cmd", args: ["-y", "pkg", "--env", "X=%PATH%"], shell: true }), /cmd\.exe expands %VAR%/);
  // a normal Windows shim invocation is unaffected
  assert.equal(shellLine({ cmd: "npx.cmd", args: ["-y", "@scope/pkg", "--port", "12345"], shell: true }), 'npx.cmd -y @scope/pkg --port 12345');
});
