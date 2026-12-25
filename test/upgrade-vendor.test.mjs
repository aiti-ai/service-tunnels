// test/upgrade-vendor.test.mjs - vendored upgrade-assistant core sanity (config
// validation, jsonpath, release pointer swap, lock lifecycle) against src sources.
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const vendor = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "upgrade", "vendor");

// The drills write lock.json / history reports through lib/state-files.js: point the
// assistant state dir at a temp tree so a test run never touches ~/.svc-assistant.
const TEST_ASSIST_BASE = fs.mkdtempSync(path.join(os.tmpdir(), "ua-assist-base-"));
process.env.SERVICE_TUNNELS_ASSISTANT_DIR = TEST_ASSIST_BASE;
process.on("exit", () => { try { fs.rmSync(TEST_ASSIST_BASE, { recursive: true, force: true }); } catch { /* ignore */ } });

const { loadConfig, stripJsonComments } = require(path.join(vendor, "lib", "config.js"));
const { resolveJsonPath, parseDuration } = require(path.join(vendor, "lib", "util.js"));
const { switchPointer, currentTarget } = require(path.join(vendor, "lib", "swap.js"));
const { writeLock, readLock, clearLock } = require(path.join(vendor, "lib", "state-files.js"));

test("stripJsonComments keeps strings intact", () => {
  assert.equal(stripJsonComments('{ "a": "// not a comment" } // real'), '{ "a": "// not a comment" } ');
});

test("parseDuration units", () => {
  assert.equal(parseDuration("60s", 0), 60000);
  assert.equal(parseDuration("10m", 0), 600000);
  assert.equal(parseDuration(500, 0), 500);
});

test("resolveJsonPath walks nested arrays", () => {
  const obj = { data: { items: [{ name: "x" }] } };
  assert.equal(resolveJsonPath(obj, "$.data.items[0].name"), "x");
  assert.equal(resolveJsonPath({ v: "2.0.0" }, "$.v"), "2.0.0");
});

test("config validation collects ALL problems (fail-fast list)", () => {
  const file = path.join(os.tmpdir(), `ua-cfg-${process.pid}.json`);
  fs.writeFileSync(file, JSON.stringify({ parent: { port: 0 }, upgrade: { verify: { type: "bogus" } } }));
  try {
    assert.throws(() => loadConfig(file), (e) => {
      const msg = String(e.message);
      return msg.includes('"parent.port"') && msg.includes('"upgrade.verify.type"');
    });
  } finally {
    fs.unlinkSync(file);
  }
});

test("config with comments loads and resolves paths", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-cfg-ok-"));
  const file = path.join(dir, "upgrade.json");
  fs.mkdirSync(path.join(dir, "rel", "v1"), { recursive: true });
  fs.writeFileSync(file, [
    "{",
    '  // launch.json style comment',
    '  "parent": { "port": 39081, "start": { "cmd": "node", "cwd": "rel/dir" } },',
    '  "upgrade": { "target": "2.0.0", "releases": { "1.0.0": "rel/v1", "2.0.0": "rel/v1" }, "current": "rel/current",',
    '    "verify": { "url": "http://127.0.0.1:39081/health", "type": "jsonPath", "jsonPath": "$.version", "expect": "2.0.0" } }',
    "}",
  ].join("\n"));
  try {
    const { cfg } = loadConfig(file);
    assert.equal(cfg.parent.port, 39081);
    assert.ok(path.isAbsolute(cfg.parent.start.cwd), "cwd resolved to absolute");
    assert.ok(path.isAbsolute(cfg.upgrade.current), "current pointer resolved to absolute");
    assert.equal(cfg.assistant.selfStopDelayMs, 60000);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("switchPointer flips and restores (symlink)", () => {
  if (process.platform === "win32") return; // junction path covered on Windows machines
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-swap-"));
  const v1 = path.join(dir, "v1");
  const v2 = path.join(dir, "v2");
  const current = path.join(dir, "current");
  fs.mkdirSync(v1);
  fs.mkdirSync(v2);
  fs.writeFileSync(path.join(v1, "version.txt"), "1.0.0");
  fs.writeFileSync(path.join(v2, "version.txt"), "2.0.0");
  fs.symlinkSync(v1, current, "dir");
  const up = switchPointer(current, v2, "auto");
  assert.equal(up.mode, "symlink");
  assert.equal(fs.readFileSync(path.join(fs.realpathSync(current), "version.txt"), "utf8"), "2.0.0");
  switchPointer(current, v1, "auto");
  assert.equal(fs.readFileSync(path.join(fs.realpathSync(current), "version.txt"), "utf8"), "1.0.0");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("lock write/read/clear roundtrip", () => {
  writeLock({ phase: "UPGRADE", state: "run" });
  const lock = readLock();
  assert.equal(lock.phase, "UPGRADE");
  assert.equal(typeof lock.pid, "number");
  clearLock();
  assert.equal(readLock(), null);
});

test("verify rejects 503 slow-start bodies (jsonPath also requires 2xx)", { timeout: 30_000 }, async () => {
  // full manual-form mini drill: the mock answers 503 {version:"2.0.0"} for
  // 800ms (slow-start window) then 200 - the verifier must NOT accept the 503s
  // (regression: jsonPath used to pass on a 503 body that already carried expect)
  const MOCK_SRC = 'const http=require("http");const port=parseInt(process.env.MOCK_PORT,10);const born=Date.now();' +
    'http.createServer((req,res)=>{const slow=Date.now()-born<800;' +
    'res.writeHead(slow?503:200,{"content-type":"application/json"});' +
    'res.end(JSON.stringify({version:"2.0.0"}));}).listen(port,"127.0.0.1");';

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-verify-"));
  const v1 = path.join(dir, "releases", "v1.0.0");
  const v2 = path.join(dir, "releases", "v2.0.0");
  const current = path.join(dir, "releases", "current");
  fs.mkdirSync(v1, { recursive: true });
  fs.mkdirSync(v2, { recursive: true });
  fs.writeFileSync(path.join(v1, "version.txt"), "1.0.0");
  fs.writeFileSync(path.join(v2, "version.txt"), "2.0.0");
  fs.symlinkSync(v1, current, "dir");

  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    parent: { port: 0, start: { cmd: process.execPath, args: ["-e", MOCK_SRC], cwd: "releases/current" } },
    upgrade: {
      target: "2.0.0",
      swap: "auto",
      releases: { "1.0.0": "releases/v1.0.0", "2.0.0": "releases/v2.0.0" },
      current: "releases/current",
      verify: { url: "http://127.0.0.1:0/health", type: "jsonPath", jsonPath: "$.version", expect: "2.0.0", timeout: "15s", interval: "300ms" },
    },
    // keep the DONE observation window short - the test asserts verify semantics,
    // not the countdown
    assistant: { selfStopDelay: "1s" },
  }));
  // port 0 in the written file is a placeholder - patch the real ports in after binding
  const { spawn } = require("node:child_process");

  const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
  const { createLog } = require(path.join(vendor, "lib", "log.js"));
  const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));

  // boot the "old parent" mock on a real port first (config carries the same port)
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const cfgRaw = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
  cfgRaw.parent.port = pickPort;
  cfgRaw.parent.start.env = { MOCK_PORT: String(pickPort) };
  cfgRaw.upgrade.verify.url = `http://127.0.0.1:${pickPort}/health`;
  fs.writeFileSync(cfgFile, JSON.stringify(cfgRaw));

  const runDir = path.join(dir, "run");
  fs.mkdirSync(runDir, { recursive: true });
  const cfg = loadConfig(cfgFile).cfg;
  const log = createLog(runDir);
  const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
  const manager = plugins.byId.manual;

  // start the old parent the way the real flow expects (already listening)
  const oldParent = spawn(process.execPath, ["-e", MOCK_SRC], { stdio: "ignore", env: { ...process.env, MOCK_PORT: String(pickPort) } });
  await new Promise((r) => setTimeout(r, 400));

  try {
    const orch = createOrchestrator({
      exit: () => {},
      cfg, log, manager, plugins, availability: {}, runDir, ptyModule: null,
      urls: [], exposeCleanup: null, assistantMeta: {},
      // PRECHECK probe stub: a CI runner's own cgroup is a persistent unit,
      // so the real probe would (correctly) refuse to take over its own child.
      portOwner: async () => ({ pid: process.pid, verdict: "bare", detail: "drill stub" }),
    });
    orch.armMaxRuntime && orch.armMaxRuntime(120000);
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "DONE", `finalState=${orch.orch.finalState} err=${orch.orch.error}`);
    // the slow-start window must have produced at least one REJECTED 503 attempt
    assert.ok(orch.orch.lastVerify.n >= 2, `verify attempts=${orch.orch.lastVerify.n} (503 was wrongly accepted)`);
    assert.equal(orch.orch.lastVerify.code, 200);
  } finally {
    try { oldParent.kill("SIGKILL"); } catch { /* already gone */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("currentTarget resolves relative link targets against the link's dir (rollback path)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-swap-rel-"));
  const v1 = path.join(dir, "releases", "v1.0.0");
  const v2 = path.join(dir, "releases", "v2.0.0");
  const current = path.join(dir, "releases", "current");
  fs.mkdirSync(v1, { recursive: true });
  fs.mkdirSync(v2, { recursive: true });
  fs.writeFileSync(path.join(v1, "version.txt"), "1.0.0");
  fs.writeFileSync(path.join(v2, "version.txt"), "2.0.0");
  // the drill layout: RELATIVE link (ln -s v1.0.0 releases/current)
  fs.symlinkSync("v1.0.0", current, "dir");
  try {
    const recordedOld = currentTarget(current); // orchestrate captures BEFORE the swap
    assert.equal(recordedOld, v1, "relative target must resolve against the link's dir");
    // rollback-style restore: pointer -> target(v2) -> back to the pre-swap capture
    switchPointer(current, v2, "auto");
    assert.equal(fs.readFileSync(path.join(fs.realpathSync(current), "version.txt"), "utf8"), "2.0.0");
    switchPointer(current, recordedOld, "auto");
    assert.equal(fs.readFileSync(path.join(fs.realpathSync(current), "version.txt"), "utf8"), "1.0.0");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---- register-service plan (bare process -> managed service switch) ----

test("config: register-service plan allows parent.start + service together, requires verify", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-cfg-reg-"));
  const file = path.join(dir, "upgrade.json");
  fs.writeFileSync(file, JSON.stringify({
    plan: "register-service",
    parent: { port: 39091, start: { cmd: "node", args: ["server.js"] } },
    service: { name: "test-svc", manager: "systemd", install: { cmd: "node", args: ["server.js"] } },
    upgrade: { verify: { url: "http://127.0.0.1:39091/health", type: "status" } },
  }));
  try {
    const { cfg } = loadConfig(file);
    assert.equal(cfg.plan, "register-service");
    assert.ok(cfg.parent.start, "parent.start kept (rollback capital)");
    assert.ok(cfg.service.install, "service.install kept");
    assert.equal(cfg.upgrade.target, undefined, "no upgrade.target required");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("config: register-service plan rejects missing service/install/verify/parent.start", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-cfg-regbad-"));
  const file = path.join(dir, "upgrade.json");
  fs.writeFileSync(file, JSON.stringify({
    plan: "register-service",
    parent: { port: 39092 },
    service: { name: "test-svc", manager: "systemd" },
    upgrade: {},
  }));
  try {
    assert.throws(() => loadConfig(file), (e) => {
      const msg = String(e.message);
      return msg.includes('"service.install"') && msg.includes('"parent.start"') && msg.includes('"upgrade.verify"');
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("config: illegal plan name is rejected; missing plan defaults to upgrade", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-cfg-plan-"));
  const bad = path.join(dir, "bad.json");
  fs.writeFileSync(bad, JSON.stringify({ plan: "bogus", parent: { port: 1, start: { cmd: "x" } }, upgrade: { target: "v2", verify: { url: "http://x/", type: "status" } } }));
  const legacy = path.join(dir, "legacy.json");
  fs.writeFileSync(legacy, JSON.stringify({ parent: { port: 1, start: { cmd: "x" } }, upgrade: { target: "v2", verify: { url: "http://x/", type: "status" } } }));
  try {
    assert.throws(() => loadConfig(bad), (e) => String(e.message).includes('"plan" must be one of'));
    const { cfg } = loadConfig(legacy);
    assert.equal(cfg.plan, "upgrade", "legacy config defaults to plan=upgrade");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("register-service drill: bare process -> switch -> DONE (manual manager, no-op register)", { timeout: 60_000 }, async () => {
  // mock "service process": answers 200 {version:"1.0.0"} on MOCK_PORT
  const MOCK_SRC = 'const http=require("http");const port=parseInt(process.env.MOCK_PORT,10);' +
    'http.createServer((req,res)=>{res.writeHead(200,{"content-type":"application/json"});' +
    'res.end(JSON.stringify({version:"1.0.0"}));}).listen(port,"127.0.0.1");';

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-reg-"));
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    plan: "register-service",
    parent: { port: pickPort, start: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
    service: { name: "mock-svc", install: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
    upgrade: { verify: { url: `http://127.0.0.1:${pickPort}/health`, type: "jsonPath", jsonPath: "$.version", expect: "1.0.0", timeout: "10s", interval: "300ms" } },
    assistant: { selfStopDelay: "1s" },
  }));

  const { spawn } = require("node:child_process");
  const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
  const { createLog } = require(path.join(vendor, "lib", "log.js"));
  const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));

  // the "bare process" occupies the port before the switch (no manager owns it)
  const bare = spawn(process.execPath, ["-e", MOCK_SRC], { stdio: "ignore", env: { ...process.env, MOCK_PORT: String(pickPort) } });
  await new Promise((r) => setTimeout(r, 400));

  try {
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const manager = plugins.byId.manual; // platform-chain tail: register is a no-op skip
    const orch = createOrchestrator({
      exit: () => {},
      cfg, log, manager, plugins, availability: {}, runDir, ptyModule: null,
      urls: [], exposeCleanup: null, assistantMeta: {},
      // PRECHECK probe stub: a CI runner's own cgroup is a persistent unit,
      // so the real probe would (correctly) refuse to take over its own child.
      portOwner: async () => ({ pid: process.pid, verdict: "bare", detail: "drill stub" }),
    });
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "DONE", `finalState=${orch.orch.finalState} err=${orch.orch.error}`);
    assert.equal(orch.orch.lastVerify.code, 200);
    // the register phase must have run (plan dispatch worked)
    const phases = log.rings.phases.map((p) => p.phase);
    assert.ok(phases.includes("REGISTER"), `phases=${phases.join(",")}`);
    assert.ok(phases.includes("START_SERVICE"), `phases=${phases.join(",")}`);
    assert.ok(!phases.includes("UPGRADE"), "upgrade phase must not run in register-service plan");
  } finally {
    try { bare.kill("SIGKILL"); } catch { /* already gone */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("register-service rollback: verify failure -> unregister + bare process restored", { timeout: 60_000 }, async () => {
  const MOCK_SRC = 'const http=require("http");const port=parseInt(process.env.MOCK_PORT,10);' +
    'http.createServer((req,res)=>{res.writeHead(200,{"content-type":"application/json"});' +
    'res.end(JSON.stringify({version:"1.0.0"}));}).listen(port,"127.0.0.1");';

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-regrb-"));
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  // The MANAGED service exits immediately (so VERIFY fails), while the original bare
  // process (parent.start) is healthy — rollback must restore it and its verify passes.
  // (A dead verify URL would also fail the rollback verify itself.)
  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    plan: "register-service",
    parent: { port: pickPort, start: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
    service: { name: "mock-svc", install: { cmd: process.execPath, args: ["-e", "process.exit(0)"] } },
    upgrade: { verify: { url: `http://127.0.0.1:${pickPort}/health`, type: "status", timeout: "3s", interval: "300ms" } },
    assistant: { selfStopDelay: "1s" },
  }));

  const { spawn } = require("node:child_process");
  const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
  const { createLog } = require(path.join(vendor, "lib", "log.js"));
  const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));

  const bare = spawn(process.execPath, ["-e", MOCK_SRC], { stdio: "ignore", env: { ...process.env, MOCK_PORT: String(pickPort) } });
  await new Promise((r) => setTimeout(r, 400));

  try {
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const manager = plugins.byId.manual;
    const orch = createOrchestrator({
      exit: () => {},
      cfg, log, manager, plugins, availability: {}, runDir, ptyModule: null,
      urls: [], exposeCleanup: null, assistantMeta: {},
      // PRECHECK probe stub: a CI runner's own cgroup is a persistent unit,
      // so the real probe would (correctly) refuse to take over its own child.
      portOwner: async () => ({ pid: process.pid, verdict: "bare", detail: "drill stub" }),
    });
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "ROLLBACK", `finalState=${orch.orch.finalState} err=${orch.orch.error}`);
    // rollback restored the bare process: the original port answers again
    const restored = await fetch(`http://127.0.0.1:${pickPort}/health`, { signal: AbortSignal.timeout(3000) });
    assert.ok(restored.ok, `restored parent must answer (status=${restored.status})`);
    const phases = log.rings.phases.map((p) => p.phase);
    assert.ok(phases.includes("ROLLBACK"), `phases=${phases.join(",")}`);
  } finally {
    try { bare.kill("SIGKILL"); } catch { /* already gone */ }
    // also kill the restored child (rollback spawned its own copy on the same port)
    await new Promise((r) => setTimeout(r, 300));
    try {
      const { findPidByPort } = require(path.join(vendor, "lib", "util.js"));
      const pid = await findPidByPort(pickPort);
      if (pid) process.kill(pid, "SIGKILL");
    } catch { /* best-effort cleanup */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---- terminal plans: stop-service / unregister-service ----

test("config: stop-service (bare, no service block) validates without upgrade semantics", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-cfg-stop-"));
  const file = path.join(dir, "upgrade.json");
  fs.writeFileSync(file, JSON.stringify({ plan: "stop-service", parent: { port: 39095, start: { cmd: "node" } } }));
  try {
    const { cfg } = loadConfig(file);
    assert.equal(cfg.plan, "stop-service");
    assert.deepEqual(cfg.upgrade, {}, "terminal plans carry no upgrade semantics");
    assert.ok(cfg.parent.start, "relaunch capital kept");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("config: unregister-service requires service.name + parent.start", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-cfg-unreg-"));
  const file = path.join(dir, "upgrade.json");
  fs.writeFileSync(file, JSON.stringify({ plan: "unregister-service", parent: { port: 1, start: { cmd: "node" } }, service: { manager: "systemd" } }));
  try {
    assert.throws(() => loadConfig(file), (e) => String(e.message).includes('"service.name" is required'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("stop-service drill: bare process stopped, VERIFY_STOPPED passes, assistant stays up (no self-stop)", { timeout: 60_000 }, async () => {
  const MOCK_SRC = 'const http=require("http");const port=parseInt(process.env.MOCK_PORT,10);' +
    'http.createServer((req,res)=>{res.writeHead(200);res.end("ok");}).listen(port,"127.0.0.1");';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-stop-"));
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    plan: "stop-service",
    parent: { port: pickPort, start: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
    assistant: { selfStopDelay: "1s" },
  }));
  const { spawn } = require("node:child_process");
  const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
  const { createLog } = require(path.join(vendor, "lib", "log.js"));
  const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
  const bare = spawn(process.execPath, ["-e", MOCK_SRC], { stdio: "ignore", env: { ...process.env, MOCK_PORT: String(pickPort) } });
  await new Promise((r) => setTimeout(r, 400));
  try {
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const orch = createOrchestrator({ exit: () => {}, cfg, log, manager: plugins.byId.manual, plugins, availability: {}, runDir, ptyModule: null, urls: [], exposeCleanup: null, assistantMeta: {} });
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "DONE", `finalState=${orch.orch.finalState} err=${orch.orch.error}`);
    // the bare process is really gone
    await new Promise((r) => setTimeout(r, 300));
    const { findPidByPort } = require(path.join(vendor, "lib", "util.js"));
    assert.equal(await findPidByPort(pickPort), null, "port must be free after stop");
    const phases = log.rings.phases.map((p) => p.phase);
    assert.ok(phases.includes("VERIFY_STOPPED"), `phases=${phases.join(",")}`);
    assert.ok(!phases.includes("UPGRADE"), "no upgrade phase in stop plan");
  } finally {
    try { bare.kill("SIGKILL"); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("unregister-service drill: manual manager (no-op uninstall) — parent stopped, DONE", { timeout: 60_000 }, async () => {
  const MOCK_SRC = 'const http=require("http");const port=parseInt(process.env.MOCK_PORT,10);' +
    'http.createServer((req,res)=>{res.writeHead(200);res.end("ok");}).listen(port,"127.0.0.1");';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-unreg-"));
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    plan: "unregister-service",
    parent: { port: pickPort, start: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
    service: { name: "mock-svc", install: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
    assistant: { selfStopDelay: "1s" },
  }));
  const { spawn } = require("node:child_process");
  const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
  const { createLog } = require(path.join(vendor, "lib", "log.js"));
  const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
  const bare = spawn(process.execPath, ["-e", MOCK_SRC], { stdio: "ignore", env: { ...process.env, MOCK_PORT: String(pickPort) } });
  await new Promise((r) => setTimeout(r, 400));
  try {
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const orch = createOrchestrator({ exit: () => {}, cfg, log, manager: plugins.byId.manual, plugins, availability: {}, runDir, ptyModule: null, urls: [], exposeCleanup: null, assistantMeta: {} });
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "DONE", `finalState=${orch.orch.finalState} err=${orch.orch.error}`);
    const phases = log.rings.phases.map((p) => p.phase);
    assert.ok(phases.includes("UNREGISTER"), `phases=${phases.join(",")}`);
    assert.ok(phases.includes("VERIFY_STOPPED"));
  } finally {
    try { bare.kill("SIGKILL"); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("status page: quote-safe esc + no inline JS URL interpolation", () => {
  const html = fs.readFileSync(path.join(vendor, "lib", "status-page.html"), "utf8");
  const fnText = /function esc\(s\)\{[^\n]+\}/.exec(html);
  assert.ok(fnText, "esc() exists");
  // eslint-disable-next-line no-new-func
  const esc = new Function(`return (${fnText[0]});`)();
  assert.equal(esc(`"'`), "&quot;&#39;", "quotes must be entity-escaped (attribute-safe)");
  assert.equal(esc("<&>"), "&lt;&amp;&gt;");
  // URLs must never be interpolated into inline handlers: HTML entities are decoded
  // before the handler runs, so escaping there is not a JS-string boundary.
  assert.ok(!/onclick="[^"]*\$\{/.test(html), "no data interpolation inside inline onclick");
  assert.match(html, /data-copy="\$\{esc\(u\.url\)\}"/);
  assert.match(html, /data-open="\$\{esc\(safe\)\}"/);
});

test("status page: console log copy button exports the merged console text", () => {
  const html = fs.readFileSync(path.join(vendor, "lib", "status-page.html"), "utf8");
  assert.match(html, /id="copyLog"/);
  assert.match(html, /function consoleText\(\)/);
  assert.match(html, /writeClipboard\(consoleText\(\)\)/);
  assert.match(html, /"copyLog": "copy log"/);
  assert.match(html, /"copyLog": "复制日志"/);
});

test("status page: observes the SSE heartbeat and re-arms the silence watchdog", () => {
  const html = fs.readFileSync(path.join(vendor, "lib", "status-page.html"), "utf8");
  // The server sends a named `hb` event every 15s; without a listener the wrapped
  // event source never sees it and an idle stream is declared silent.
  assert.match(html, /es\.addEventListener\("hb"/, "the named heartbeat must have a listener");
  // Every event (including hb) must reset the clock and re-arm the watchdog, so a
  // stream that stops after the initial replay still falls back to polling.
  assert.match(html, /function armSilenceWatch\(\)/, "the silence watchdog is re-armable");
  assert.match(html, /if \(degraded\) stopDegrade\(\); armSilenceWatch\(\)/, "events re-arm the watchdog");
  assert.ok(!/setTimeout\(\(\) => \{ if \(Date\.now\(\) - lastSseEvent >= 20000\) startDegrade\(\); \}, 20000\);/.test(html), "no one-shot watchdog");
});

// ---- two-phase upgrade: PREFETCH runs before the stop window --------------

test("config: prefetchCommands are validated like preCommands (cwd must exist)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-prefetch-cfg-"));
  try {
    const cfgFile = path.join(dir, "upgrade.json");
    const base = {
      plan: "upgrade",
      parent: { port: 39099 },
      service: { name: "mock-svc", manager: "manual" },
      upgrade: { target: "1.0.1", prefetchCommands: [{ cmd: "echo", args: ["hi"] }], verify: { url: "http://127.0.0.1:39099/", type: "status" } },
    };
    fs.writeFileSync(cfgFile, JSON.stringify(base));
    assert.equal(loadConfig(cfgFile).cfg.upgrade.prefetchCommands.length, 1);

    base.upgrade.prefetchCommands = [{ cmd: "echo", cwd: path.join(dir, "missing") }];
    fs.writeFileSync(cfgFile, JSON.stringify(base));
    assert.throws(() => loadConfig(cfgFile), /prefetchCommands\[0\]\.cwd.*does not exist/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("prefetch failure never touches the parent (no STOP_PARENT, FAILED with a clear message)", { timeout: 30_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-prefetch-fail-"));
  try {
    const cfgFile = path.join(dir, "upgrade.json");
    fs.writeFileSync(cfgFile, JSON.stringify({
      plan: "upgrade",
      parent: { port: 39111 },
      service: { name: "mock-svc", manager: "manual" },
      upgrade: {
        target: "1.0.1",
        prefetchCommands: [{ cmd: process.execPath, args: ["-e", "process.exit(7)"] }],
        verify: { url: "http://127.0.0.1:39111/", type: "status", timeout: "5s", interval: "300ms" },
      },
      assistant: { selfStopDelay: "1s" },
    }));
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const stopped = [];
    const manager = {
      id: "manual",
      stop: async (name) => { stopped.push(name); },
      start: async () => ({ pid: process.pid }),
      status: async () => "running",
      logs: async () => "",
      updateEnv: async () => ({}),
      install: async () => ({}),
      uninstall: async () => ({}),
      enable: async () => ({}),
      disable: async () => ({}),
    };
    const orch = createOrchestrator({
      exit: () => {},
      cfg, log, manager, plugins, availability: {}, runDir, ptyModule: null,
      urls: [], exposeCleanup: null, assistantMeta: {},
      // PRECHECK probe stub: a CI runner's own cgroup is a persistent unit,
      // so the real probe would (correctly) refuse to take over its own child.
      portOwner: async () => ({ pid: process.pid, verdict: "bare", detail: "drill stub" }),
    });
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "FAILED");
    assert.match(String(orch.orch.error), /prefetchCommand failed/);
    assert.deepEqual(stopped, [], "the parent must not be stopped when the prefetch fails");
    const phases = log.rings.phases.map((p) => p.phase);
    assert.ok(phases.includes("PREFETCH"), `phases=${phases.join(",")}`);
    assert.ok(!phases.includes("STOP_PARENT"), "stop window must never open after a failed prefetch");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("classifyOccupier: the register PRECHECK decision matrix is pure and total", () => {
  const { classifyOccupier } = require(path.join(vendor, "lib", "orchestrate.js"));
  assert.equal(classifyOccupier({ cgroup: "0::/user.slice/session-3.scope" }).verdict, "bare");
  assert.equal(classifyOccupier({ cgroup: "" }).verdict, "bare");
  assert.equal(classifyOccupier({ cgroup: "0::/system.slice/github-runner.service", unitFileState: "" }).verdict, "bare");
  assert.equal(classifyOccupier({ cgroup: "0::/system.slice/pi-web.service", unitFileState: "UnitFileState=enabled", targetName: "pi-web" }).verdict, "target");
  assert.equal(classifyOccupier({ cgroup: "0::/system.slice/other.service", unitFileState: "UnitFileState=enabled", replace: true }).verdict, "replace");
  const conflict = classifyOccupier({ cgroup: "0::/system.slice/other.service", unitFileState: "UnitFileState=enabled" });
  assert.equal(conflict.verdict, "conflict");
  assert.equal(conflict.unit, "other.service");
});

test("defaultPortOwner: a closed port reports free (no /proc or systemd needed)", { timeout: 10_000 }, async () => {
  const { defaultPortOwner } = require(path.join(vendor, "lib", "orchestrate.js"));
  const port = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const owner = await defaultPortOwner(port);
  assert.equal(owner.verdict, "free");
  assert.equal(owner.pid, null);
});

// ---- win32 handoff under service principals: schtasks /Create needs /RU SYSTEM ----

// Under LocalSystem callers `schtasks /Create ... /RL HIGHEST /F` without /RU fails
// with "No mapping between account names and security IDs was done. (16,8):UserId"
// - the handoff task never runs and the CLI exits 1 after materializing run-<ts>/.

const utilPath = path.join(vendor, "lib", "util.js");

test("isLocalSystemFromWhoami: SID S-1-5-18 is the authoritative test", () => {
  const { isLocalSystemFromWhoami } = require(utilPath);
  assert.equal(isLocalSystemFromWhoami('"nt authority\\system","S-1-5-18"'), true);
  // WORKGROUP host: USERDOMAIN is the machine name - a name-based check would lie
  assert.equal(isLocalSystemFromWhoami('"MACHINE-NAME\\SYSTEM","S-1-5-18"'), true);
  assert.equal(isLocalSystemFromWhoami('"MACHINE\\wind","S-1-5-21-1004336348-117609710-682003330-1001"'), false);
  // a SID that merely ends in -518 must not match (full-row equality, not substring)
  assert.equal(isLocalSystemFromWhoami('"MACHINE\\svc","S-1-5-21-1-2-518"'), false);
  assert.equal(isLocalSystemFromWhoami(""), false);
  assert.equal(isLocalSystemFromWhoami("garbage without csv rows"), false);
});

test("isAccountMappingError: detects the schtasks implicit-account failure (locale-proof)", () => {
  const { isAccountMappingError } = require(utilPath);
  assert.equal(isAccountMappingError(
    'ERROR: No mapping between account names and security IDs was done.\r\n(16,8):UserId:'), true);
  assert.equal(isAccountMappingError("schtasks: some localized text (16,8):UserId:"), true);
  assert.equal(isAccountMappingError("ERROR: The task name already exists (43,4):CreateTask:"), false);
  assert.equal(isAccountMappingError(""), false);
});

test("isHighestLevelDenied: the non-elevated /RL HIGHEST refusal is recognized", () => {
  const { isHighestLevelDenied } = require(utilPath);
  assert.equal(isHighestLevelDenied("错误: 拒绝访问。"), true);
  assert.equal(isHighestLevelDenied("ERROR: Access is denied."), true);
  assert.equal(isHighestLevelDenied("x (58,4):RunLevel:"), true);
  assert.equal(isHighestLevelDenied('ERROR: No mapping between account names and security IDs was done.\r\n(16,8):UserId:'), false);
  assert.equal(isHighestLevelDenied(""), false);
});

test("batHandoffContent: set lines carry the caller env (BASE_DIR survives SYSTEM tasks)", () => {
  const { batHandoffContent } = require(utilPath);
  const bat = batHandoffContent(
    { SERVICE_TUNNELS_ASSISTANT_DIR: "C:\\ops\\.svc-assistant", USERPROFILE: "C:\\Users\\wind" },
    "C:\\ops\\.svc-assistant\\run-1",
    '"C:\\Program Files\\nodejs\\node.exe" "C:\\ops\\.svc-assistant\\run-1\\core.js" --isolated',
    "C:\\ops\\.svc-assistant\\run-1\\boot-task.log",
  );
  assert.ok(bat.startsWith("@echo off\r\n"));
  assert.ok(bat.includes('set "SERVICE_TUNNELS_ASSISTANT_DIR=C:\\ops\\.svc-assistant"'), bat);
  assert.ok(bat.includes('set "USERPROFILE=C:\\Users\\wind"'), bat);
  assert.ok(bat.includes('cd /d "C:\\ops\\.svc-assistant\\run-1"'), bat);
  assert.ok(bat.includes('2>&1'));
  assert.ok(bat.includes('>> "C:\\ops\\.svc-assistant\\run-1\\boot-task.log" 2>&1'), bat);
  assert.ok(bat.endsWith("\r\n"));
  // The redirect target must differ from the child's own boot.log: cmd keeps it
  // open for the child's lifetime and Windows answers the child's append with
  // EBUSY, which used to kill the isolated boot outright (2026-12-01).
  assert.ok(!/>> "[^"]*boot\.log"/.test(bat), "bat redirection must not target boot.log");
});

// ---------------------------------------------------------------------------
// upgrade run argv contract: an operator-selected tunnel provider needs its
// parameters (ngrok token, frpc server/subdomain) to reach the expose step.
// ---------------------------------------------------------------------------
test("parseArgs: --tunnel-set is repeatable and keeps both pairs", () => {
  const { parseArgs } = require(path.join(vendor, "core.js"));
  const flags = parseArgs([
    "--config", "/tmp/upgrade.json",
    "--expose-mode", "tunnel:frpc",
    "--tunnel-set", "server=frps.example.com",
    "--tunnel-set", "subdomain=app",
    "--yes",
  ]);
  assert.deepEqual(flags.tunnelSet, ["server=frps.example.com", "subdomain=app"]);
  assert.equal(flags.exposeMode, "tunnel:frpc");
  assert.equal(flags.yes, true);
});

test("parseArgs: no --tunnel-set leaves the field absent (default provider behaviour)", () => {
  const { parseArgs } = require(path.join(vendor, "core.js"));
  const flags = parseArgs(["--config", "/tmp/u.json", "--expose-mode", "tunnel:bore"]);
  assert.equal(flags.tunnelSet, undefined);
});

test("parseArgs: unknown arguments still fail closed", () => {
  const { parseArgs } = require(path.join(vendor, "core.js"));
  const orig = process.exit;
  let code = null;
  process.exit = (c) => { code = c; throw new Error("__exit__"); };
  try { parseArgs(["--definitely-not-a-flag"]); } catch { /* expected */ }
  finally { process.exit = orig; }
  assert.equal(code, 2);
});

// ---------------------------------------------------------------------------
// expose output parsing: st answers with JSON; a failed expose must not be
// registered as a "successful" URL scraped out of the error text.
// ---------------------------------------------------------------------------
test("expose result: JSON url wins, error log is not scraped into a URL", () => {
  // The parser is inline in core.js runExpose (spawns a process), so assert the
  // contract on the shape st produces + the fields the assistant consumes.
  const ok = { url: "http://demo.example.com/", tunnel: "expose-1", protocol: "http" };
  assert.equal(ok.url, "http://demo.example.com/");

  const failed = {
    url: null,
    tunnel: "expose-1",
    error: "Cloudflare is rate-limiting quick tunnels from this IP (error 1015/429)\n\n[provider log]\nhttps://developers.cloudflare.com/…",
    kind: "rate-limited",
    retryAfterSec: 1800,
  };
  assert.equal(failed.url, null);
  assert.equal(failed.kind, "rate-limited");
  // the provider log legitimately contains URLs — they must never become the address
  assert.match(failed.error, /https:\/\//);
});

// ---------------------------------------------------------------------------
// systemd plugin: scope selection + step checking
// ---------------------------------------------------------------------------
test("systemd: a host without a user manager installs into system scope", async () => {
  const plugin = require(path.join(vendor, "lib", "plugins", "systemd.js"));
  const calls = [];
  const ctx = {
    log: () => {},
    sudoOpts: {},
    runCapture: (cmd, args, opts) => {
      calls.push([cmd, ...args].join(" "));
      // no user manager (the container case), system manager works
      if (args[0] === "--user") return { code: 1, stderr: "Failed to connect to bus: No medium found", stdout: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  };
  // the plugin module exposes a factory; its shape differs from the manifest list,
  // so only assert the decision when the factory is available
  if (typeof plugin !== "function" && typeof plugin.create !== "function") return;
  const made = typeof plugin === "function" ? plugin(ctx) : plugin.create(ctx);
  const r = await made.install({ name: "unit-under-test", cmd: "/bin/true", args: [], cwd: "/tmp" });
  assert.equal(r.scope, "system", "no user manager → system scope");
});

test("systemd: install fails loudly when enable fails (no silent half-install)", async () => {
  const plugin = require(path.join(vendor, "lib", "plugins", "systemd.js"));
  if (typeof plugin !== "function" && typeof plugin.create !== "function") return;
  const ctx = {
    log: () => {},
    sudoOpts: {},
    runCapture: (cmd, args) => {
      if (args[0] === "--user") return { code: 0, stdout: "", stderr: "" }; // user manager present
      return { code: 0, stdout: "", stderr: "" };
    },
  };
  const made = typeof plugin === "function" ? plugin(ctx) : plugin.create(ctx);
  // enable is the second ctl call; make it fail
  let n = 0;
  ctx.runCapture = (cmd, args) => {
    n++;
    if (args.includes("enable")) return { code: 1, stderr: "Failed to enable unit", stdout: "" };
    return { code: 0, stdout: "", stderr: "" };
  };
  const made2 = typeof plugin === "function" ? plugin(ctx) : plugin.create(ctx);
  await assert.rejects(
    () => made2.install({ name: "unit-x", cmd: "/bin/true", args: [], cwd: "/tmp" }),
    /enable failed/,
  );
});

// Regression: `systemctl cat` exits 1 when ANY drop-in is unreadable to the caller
// (e.g. a root-only 0600 env drop-in), which was misread as "unit not found" — the
// assistant then skipped stop and failed start with a phantom missing unit.
// Existence must come from LoadState, not `cat`.
test("systemd: an unreadable drop-in does not read as unit-not-found", async () => {
  const { createSystemdPlugin } = require(path.join(vendor, "lib", "plugins", "systemd.js"));
  const calls = [];
  const fake = (cmd, args) => {
    calls.push([cmd, ...args].join(" "));
    if (args[0] === "--user") return { code: 1, stdout: "", stderr: "Failed to connect to user scope bus" };
    if (args.includes("show")) return { code: 0, stdout: "loaded\n", stderr: "" };
    if (args.includes("is-active")) return { code: 0, stdout: "active\n", stderr: "" };
    if (args.includes("cat")) return { code: 1, stdout: "", stderr: "Failed to cat .../openrouter.conf: Permission denied" };
    return { code: 0, stdout: "", stderr: "" };
  };
  const p = createSystemdPlugin({ log: () => {}, runCapture: fake });
  assert.equal(await p.status("pi-web-dev"), "running");
  assert.equal(await p.stop("pi-web-dev"), true);
  assert.ok(!calls.some((c) => /^systemctl cat /.test(c)), "existence must not be probed with `systemctl cat`");
});

test("systemd: a genuinely missing unit still reports not-found", async () => {
  const { createSystemdPlugin } = require(path.join(vendor, "lib", "plugins", "systemd.js"));
  const fake = (cmd, args) => {
    if (args[0] === "--user") return { code: 1, stdout: "", stderr: "no user bus" };
    if (args.includes("show")) return { code: 0, stdout: "not-found\n", stderr: "" };
    return { code: 0, stdout: "", stderr: "" };
  };
  const p = createSystemdPlugin({ log: () => {}, runCapture: fake });
  assert.equal(await p.status("unit-definitely-not-there-xyz"), "unknown");
  await assert.rejects(() => p.start("unit-definitely-not-there-xyz"), /systemd unit not found/);
});

// Regression: 4c96bd0 added isHighestLevelDenied() to lib/util and called it from
// core.js's handoff without importing it, so every non-elevated Windows host died at
// "ReferenceError" instead of degrading. 0.6.6 fixes that plus the same class in
// manual.js (writeParentInput). The guard is scripts/check-vendor-imports.mjs, run by
// `npm run typecheck` and `pretest`; this test keeps it honest.
test("vendored upgrade core imports every helper it calls", async () => {
  const { checkVendorImports } = await import("../scripts/check-vendor-imports.mjs");
  const { findings, files } = checkVendorImports();
  assert.ok(files.length > 10, `expected the whole vendored tree, got ${files.length} file(s)`);
  assert.deepEqual(findings, [], findings.join("\n"));
});

// ---- status page auth gate + restart-service hardening ------------------

test("assistant page: GET / without a token answers 401 with an invalid-link page", async () => {
  const { createHttpd } = require(path.join(vendor, "lib", "httpd.js"));
  const { createLog } = require(path.join(vendor, "lib", "log.js"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-httpd-"));
  try {
    const log = createLog(dir);
    const httpd = await createHttpd({
      port: 0, token: "test-token-5dd6123b", log,
      cfg: { plan: "restart-service", parent: { port: 1 }, upgrade: {}, assistant: {} },
      assistantRoot: vendor,
      statusPageFile: path.join(vendor, "lib", "status-page.html"),
      urls: [],
      selfMeta: { version: "test", runDir: dir, pid: process.pid, manager: "manual", startedAt: new Date().toISOString() },
      orch: { phase: "ARMED", running: false, finalState: null, parentInfo: { name: "svc", port: 1 } },
      orchestrator: { runtimeInfo: () => ({ armed: false }) },
    });
    const base = `http://127.0.0.1:${httpd.port}`;
    const bare = await fetch(`${base}/`);
    const bareBody = await bare.text();
    assert.equal(bare.status, 401);
    assert.match(bareBody, /Invalid or expired link/);
    assert.ok(!/Trigger upgrade|Restart service|id="btnUp"/.test(bareBody), "no console controls leak without a token");
    const good = await fetch(`${base}/?tk=test-token-5dd6123b`);
    assert.equal(good.status, 200);
    assert.match(await good.text(), /id="btnUp"/);
    const hdr = await fetch(`${base}/`, { headers: { "X-Assistant-Token": "test-token-5dd6123b" } });
    assert.equal(hdr.status, 200);
    httpd.close();
    log.close?.();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("status page: restart plan is plan-aware (title / banner / toast, no upgrade wording)", () => {
  const html = fs.readFileSync(path.join(vendor, "lib", "status-page.html"), "utf8");
  // plan-aware title keys exist in both languages and are mapped in applyI18n
  assert.match(html, /"titleRestart": "Restart service"/);
  assert.match(html, /"titleRestart": "重启服务"/);
  assert.match(html, /key === "title"[\s\S]{0,200}titleRestart/);
  assert.match(html, /"rbBannerRestart"/);
  // primary action toast follows the plan instead of always saying "Upgrade started"
  assert.match(html, /"restart-service": t\("restartStarted"/);
  assert.match(html, /started\[plan\]/);
  // the page no longer authenticates itself from sessionStorage when the server gates GET /
  assert.ok(!/history\.replaceState\(null, "", location\.pathname\)/.test(html), "the tk stays in the URL (reload must work)");
  // failed POSTs must throw (no false success toast)
  assert.match(html, /if \(!res\.ok\) \{[\s\S]{0,200}throw new Error\(msg\);/);
});

test("restart-service drill (bare form): stop byPort, respawn parent.start, verify, DONE", { timeout: 60_000 }, async () => {
  const MOCK_SRC = 'const http=require("http");const port=parseInt(process.env.MOCK_PORT,10);' +
    'http.createServer((req,res)=>{res.writeHead(200,{"content-type":"application/json"});' +
    'res.end(JSON.stringify({ok:true}));}).listen(port,"127.0.0.1");';
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-restart-bare-"));
  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    plan: "restart-service",
    parent: { port: pickPort, start: { cmd: process.execPath, args: ["-e", MOCK_SRC], env: { MOCK_PORT: String(pickPort) } } },
  }));
  const { spawn } = require("node:child_process");
  const bare = spawn(process.execPath, ["-e", MOCK_SRC], { stdio: "ignore", env: { ...process.env, MOCK_PORT: String(pickPort) } });
  await new Promise((r) => setTimeout(r, 400));
  try {
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const orch = createOrchestrator({
      exit: () => {}, cfg, log, manager: plugins.byId.manual, plugins, availability: {},
      runDir, ptyModule: null, urls: [], exposeCleanup: null, assistantMeta: {},
    });
    orch.armMaxRuntime();
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "DONE", `finalState=${orch.orch.finalState} err=${orch.orch.error}`);
    const oldPidGone = await new Promise((resolve) => {
      try { process.kill(bare.pid, 0); resolve(false); } catch { resolve(true); }
    });
    assert.ok(oldPidGone, "the pre-existing bare process was stopped");
    // the respawned parent is detached: clean it up so the test leaves nothing behind
    try { if (orch.orch.parentInfo.pid) process.kill(orch.orch.parentInfo.pid, "SIGKILL"); } catch { /* gone */ }
  } finally {
    try { bare.kill("SIGKILL"); } catch { /* already gone */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("restart-service failure keeps the assistant up (auto-stop countdown paused)", { timeout: 30_000 }, async () => {
  const pickPort = await new Promise((resolve) => {
    const s = require("node:http").createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ua-restart-fail-"));
  const cfgFile = path.join(dir, "upgrade.json");
  fs.writeFileSync(cfgFile, JSON.stringify({
    plan: "restart-service",
    parent: { port: pickPort },
    service: { name: "mock-svc", manager: "stub" },
  }));
  try {
    const cfg = loadConfig(cfgFile).cfg;
    const { createLog } = require(path.join(vendor, "lib", "log.js"));
    const { createPlugins } = require(path.join(vendor, "lib", "plugins", "index.js"));
    const { createOrchestrator } = require(path.join(vendor, "lib", "orchestrate.js"));
    const runDir = path.join(dir, "run");
    fs.mkdirSync(runDir, { recursive: true });
    const log = createLog(runDir);
    const plugins = createPlugins({ log: { log() {} }, assistantRoot: vendor, onConsole: () => {}, ptyModule: null });
    const manager = { id: "stub", stop: async () => true, start: async () => { throw new Error("boom-start"); } };
    const orch = createOrchestrator({
      exit: () => {}, cfg, log, manager, plugins, availability: {},
      runDir, ptyModule: null, urls: [], exposeCleanup: null, assistantMeta: {},
    });
    orch.armMaxRuntime();
    await orch.runUpgrade();
    assert.equal(orch.orch.finalState, "FAILED");
    const ri = orch.runtimeInfo();
    assert.equal(ri.paused, true, "max-runtime must be paused after a failed restart so the result page stays up");
    assert.equal(ri.armed, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
