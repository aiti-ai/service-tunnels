// lib/orchestrate.js - nine-step orchestration state machine (plan §3.5).
//
//   PREPARE -> PREFETCH -> SWAP_ASS -> SHOW_ACCESS -> STOP_PARENT -> UPGRADE
//   -> RESTART_PARENT -> VERIFY -> DONE -> STOP_ASS
//   (failure -> ROLLBACK -> verify again -> FAILED?)
//
// The assistant is on stage BEFORE the parent stops (SWAP_ASS/SHOW_ACCESS touch nothing
// of the parent); upgrade commands run inside the downtime window.
"use strict";

const { runCommand, stopByPort, writeParentInput } = require("./proc");
const { switchPointer, currentTarget } = require("./swap");
const { parseDuration, sleep, isAlive, findPidByPort, ts } = require("./util");
const { writeLock, clearLock, writeHistory } = require("./state-files");

const PHASES = ["PREPARE", "PREFETCH", "SWAP_ASS", "SHOW_ACCESS", "STOP_PARENT", "UPGRADE", "RESTART_PARENT", "VERIFY", "DONE", "STOP_ASS"];

class ApiError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}
class AbortError extends Error {
  constructor() { super("abort requested"); this.aborted = true; }
}


// ---- port-owner classification (register-service PRECHECK) ----------------
//
// Pure decision matrix: who holds the port we are about to take over?
//   bare      no persistent unit (session scope / transient unit / no unit)
//   target    the very unit we are about to (re)register
//   replace   a foreign persistent unit, but service.replace=true was passed
//   conflict  a foreign persistent unit and no explicit replace
// Kept pure so the rule set is unit-testable without /proc, systemd or a
// particular host layout (CI runners live inside their own service unit).
function classifyOccupier({ cgroup = "", unitFileState = "", targetName = "", replace = false } = {}) {
  const last = String(cgroup).trim().split("/").pop() || "";
  const target = String(targetName || "").replace(/\.service$/, "");
  if (!last.endsWith(".service") || last.startsWith("session-")) {
    return { verdict: "bare", detail: "bare/transient process — safe to take over" };
  }
  // transient units (pi sessions, systemd-run) have NO UnitFileState — they are
  // not hosting, they are just how this particular process happened to start.
  if (!String(unitFileState || "").match(/UnitFileState=(\S+)/)) {
    return { verdict: "bare", detail: `transient unit ${last} — treated as bare process` };
  }
  if (last.replace(/\.service$/, "") === target) {
    return { verdict: "target", detail: `the target unit itself (${last}) — replace path` };
  }
  if (replace === true) return { verdict: "replace", unit: last, detail: `replace=true — will displace foreign unit ${last}` };
  return { verdict: "conflict", unit: last, detail: `held by a DIFFERENT persistent unit "${last}"` };
}

// Real probe: /proc cgroup + `systemctl show UnitFileState`, with the double
// sample the drill relies on (a single ss sample occasionally misses the
// listener). Injectable via deps.portOwner for tests.
async function defaultPortOwner(port) {
  let pid = await findPidByPort(port);
  if (!pid) {
    await sleep(500);
    pid = await findPidByPort(port);
  }
  if (!pid) return { verdict: "free", pid: null, detail: "port already free (double-checked)" };
  const cg = await new Promise((resolve) => {
    require("fs").readFile(`/proc/${pid}/cgroup`, "utf8", (err, d) => resolve(err ? "" : String(d).trim()));
  });
  const last = cg.split("/").pop() || "";
  let unitFileState = "";
  if (last.endsWith(".service") && !last.startsWith("session-")) {
    unitFileState = await new Promise((resolve) => {
      require("child_process").execFile("systemctl", ["show", last, "--property=UnitFileState", "--no-pager"], { timeout: 5000 }, (err, stdout) => resolve(String(stdout || "")));
    });
  }
  return { pid, ...classifyOccupier({ cgroup: cg, unitFileState }) };
}

function createOrchestrator(deps) {
  // deps: { cfg, log, manager, plugins, availability, runDir, ptyModule, urls, exposeCleanup, assistantMeta }
  const { cfg, log } = deps;
  const plan = cfg.plan || "upgrade";
  // manual form = assistant owns start/stop by itself. register-service configs carry
  // parent.start too (rollback capital) but are NOT manual form: a real manager does
  // the registration and the service start. A bare restart-service (no service block)
  // respawns from parent.start the same way an upgrade manual parent does.
  const manualForm = (plan === "upgrade" || (plan === "restart-service" && !cfg.service)) && !!cfg.parent.start;
  const svcName = cfg.service && cfg.service.name;
  const dirMode = !!(cfg.upgrade.releases && cfg.upgrade.current);

  const orch = {
    running: false,
    phase: "ARMED",           // ARMED | <phase> | ROLLBACK | DONE | ROLLBACK-OK | FAILED | STOPPING
    abortRequested: false,
    selfStopAt: null,
    parentInfo: { name: (cfg.service && (cfg.service.displayName || cfg.service.name)) || "parent", version: null, pid: null, port: cfg.parent.port, mode: null, healthy: false, monitor: "off" },
    oldRelease: null,
    startedAt: ts(),
    finalState: null,
    error: null,
    lastVerify: null,
    apiErrorClass: ApiError,
    resumeIdx: -1, // --resume: replay phases with main-step index below this
  };

  const onConsole = (src, line) => deps.onConsole ? deps.onConsole(src, line) : log.consoleLine(src, line);

  function serviceSpec() {
    // spec passed to plugin methods (manual plugin consumes it; others ignore)
    if (manualForm) {
      const s = cfg.parent.start;
      return { name: s.name || "parent", cmd: s.cmd, args: s.args, cwd: s.cwd, env: s.env, port: cfg.parent.port, pty: s.pty };
    }
    const sv = cfg.service || {};
    const src = sv.start || sv.install
      || (plan !== "upgrade" && !sv.start && !sv.install && cfg.parent.start ? cfg.parent.start : {}) // stop/unregister terminal plans: bare form has no service exec spec — relaunch capital doubles as it
      || {}; // register-service: install carries the exec spec
    return {
      name: (cfg.service && cfg.service.displayName) || svcName, port: cfg.parent.port,
      cmd: src.cmd, args: src.args, cwd: src.cwd, env: { ...(src.env || {}), ...(sv.env || {}) },
      user: sv.user || null,
    };
  }

  async function waitPortFree(port, timeoutMs) {
    const deadline = Date.now() + (timeoutMs || 10000);
    while (Date.now() < deadline) {
      const pid = await findPidByPort(port);
      if (!pid) return true;
      await sleep(200);
    }
    return false;
  }

  async function fetchParentVersion(timeoutMs = 2500) {
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), timeoutMs);
      const res = await fetch(`http://127.0.0.1:${cfg.parent.port}/`, { signal: ctl.signal });
      clearTimeout(t);
      if (!res.ok) return null;
      const j = await res.json();
      return j && j.version ? String(j.version) : null;
    } catch (_) {
      return null;
    }
  }

  async function startParent() {
    const spec = serviceSpec();
    if (manualForm) {
      // manual form: parent is reborn as the assistant's own child (plan §3.2)
      const { spawnParent } = require("./proc");
      const s = cfg.parent.start;
      const p = spawnParent({ cmd: s.cmd, args: s.args, cwd: s.cwd, env: s.env, pty: s.pty }, onConsole, deps.ptyModule);
      orch.parentInfo.pid = p.pid;
      orch.parentInfo.mode = `manual·child (${p.mode}${deps.ptyModule && s.pty ? "" : ", no-pty"})`;
      log.log("info", `parent spawned: pid=${p.pid} mode=${p.mode}`);
      return { pid: p.pid };
    }
    if (cfg.service && cfg.service.manager === undefined && cfg.service.start) {
      // direct-command service form: start via detached spawn (commands are one-shot verbs)
      const { spawnParent } = require("./proc");
      const p = spawnParent(cfg.service.start, onConsole, deps.ptyModule);
      orch.parentInfo.pid = p.pid;
      orch.parentInfo.mode = "direct-cmd";
      return { pid: p.pid };
    }
    const r = await deps.manager.start(svcName, spec);
    orch.parentInfo.pid = (r && r.pid) || null;
    orch.parentInfo.mode = `service:${deps.manager.id}`;
    log.log("info", `parent restarted: pid=${orch.parentInfo.pid} via ${deps.manager.id}`);
    return r;
  }

  async function stopParentNow() {
    const manager = deps.manager;
    const spec = serviceSpec();
    const stop = cfg.parent.stop || { type: "byPort", graceMs: 5000 };
    if (plan === "register-service" || (plan === "stop-service" && !cfg.service)) {
      // the running bare process is NOT manager-managed (it predates the
      // registration / has no service block): the only way to stop it is
      // byPort (or an explicit cmd)
      if (stop.type === "cmd") {
        const r = await runCommand({ cmd: stop.cmd, args: stop.args, cwd: stop.cwd, pty: false, ptyModule: deps.ptyModule }, onConsole);
        if (r.code !== 0) throw new Error(`parent stop command failed: exit=${r.code}`);
      } else {
        const r = await stopByPort(cfg.parent.port, stop.graceMs, onConsole);
        if (!r.stopped && r.reason !== "no listener") throw new Error(`stopByPort failed: ${r.reason}`);
        if (!r.stopped) log.log("info", "parent not running before switch (nothing to stop)");
      }
    } else if (!manualForm && cfg.service && cfg.service.manager === undefined && cfg.service.stop) {
      const r = await runCommand({ cmd: cfg.service.stop.cmd, args: cfg.service.stop.args, cwd: cfg.service.stop.cwd, pty: false, ptyModule: deps.ptyModule }, onConsole);
      if (r.code !== 0) throw new Error(`service stop command failed: exit=${r.code}`);
    } else if (!manualForm) {
      await manager.stop(svcName, spec);
    } else if (stop.type === "cmd") {
      const r = await runCommand({ cmd: stop.cmd, args: stop.args, cwd: stop.cwd, pty: false, ptyModule: deps.ptyModule }, onConsole);
      if (r.code !== 0) throw new Error(`parent stop command failed: exit=${r.code}`);
    } else {
      const r = await stopByPort(cfg.parent.port, stop.graceMs, onConsole);
      // first run / already stopped: "no listener" is a fine pre-upgrade state, not an error
      if (!r.stopped && r.reason !== "no listener") throw new Error(`stopByPort failed: ${r.reason}`);
      if (!r.stopped) log.log("info", "parent not running before upgrade (nothing to stop)");
    }
    const free = await waitPortFree(cfg.parent.port, 10000);
    if (!free) log.log("warn", `port ${cfg.parent.port} still listening after stop (continuing)`);
    orch.parentInfo.pid = null;
    orch.parentInfo.healthy = false;
  }

  // verify loop; expectOverride only used for post-rollback health re-check
  async function verifyLoop(label, healthOnly) {
    const v = cfg.upgrade.verify;
    const deadline = Date.now() + v.timeoutMs;
    let n = 0;
    for (;;) {
      n++;
      const t0 = Date.now();
      let code = null, extracted = null, ok = false, body = null;
      try {
        const ctl = new AbortController();
        const t = setTimeout(() => ctl.abort(), 5000);
        const res = await fetch(v.url, { signal: ctl.signal });
        clearTimeout(t);
        code = res.status;
        body = await res.text();
        if (healthOnly) {
          ok = res.status >= 200 && res.status < 300;
        } else if (v.type === "status") {
          ok = res.status >= 200 && res.status < 300;
        } else if (v.type === "jsonPath") {
          const { resolveJsonPath } = require("./util");
          const j = JSON.parse(body);
          extracted = resolveJsonPath(j, v.jsonPath);
          // 2xx required: slow-start endpoints answer 503 with a body that may
          // already carry the expected field - that is NOT a healthy service
          ok = res.status >= 200 && res.status < 300 && String(extracted) === String(v.expect);
        } else if (v.type === "textContains") {
          extracted = body.includes(v.expect) ? v.expect : null;
          ok = res.status >= 200 && res.status < 300 && body.includes(v.expect);
        }
      } catch (e) {
        code = code || 0;
      }
      const ms = Date.now() - t0;
      const entry = log.verify({ n, label: label || "verify", code, ms, extracted, ok, expect: healthOnly ? "2xx" : v.expect });
      orch.lastVerify = entry;
      if (ok) return entry;
      if (Date.now() >= deadline) {
        const err = new Error(`verify failed after ${n} attempts in ${v.timeoutMs}ms (last: code=${code} extracted=${JSON.stringify(extracted)} expect=${healthOnly ? "2xx" : v.expect})`);
        err.verifyAttempts = n;
        throw err;
      }
      await sleep(v.intervalMs);
    }
  }

  async function runRollbackCommands() {
    const cmds = cfg.upgrade.rollbackCommands || [];
    if (!cmds.length) throw new Error("no rollbackCommands configured for in-place mode");
    for (const c of cmds) {
      onConsole("assistant", `$ ${c.cmd} ${(c.args || []).join(" ")}  (rollback)`);
      const r = await runCommand({ cmd: c.cmd, args: c.args, cwd: c.cwd, env: c.env, pty: c.pty, ptyModule: deps.ptyModule }, onConsole);
      if (r.code !== 0 || r.timedOut) throw new Error(`rollbackCommand failed (${c.cmd}): exit=${r.code}${r.timedOut ? " (timeout)" : ""}`);
    }
  }

  function setPhase(phase, overall) {
    if (overall) orch.phase = overall;
  }

  const MAIN_STEP_IDX = { STOP_PARENT: 0, UPGRADE: 1, RESTART_PARENT: 2, VERIFY: 3 };
  const REGISTER_STEP_IDX = { REGISTER: 0, STOP_PARENT: 1, START_SERVICE: 2, VERIFY: 3 };

  async function step(phase, fn) {
    // resume: phases recorded as already-run in the leftover lock are replayed as done
    const mainIdx = (plan === "register-service" ? REGISTER_STEP_IDX : MAIN_STEP_IDX)[phase];
    if (mainIdx !== undefined && orch.resumeIdx >= 0 && mainIdx < orch.resumeIdx) {
      log.phaseSet(phase, "done", "replayed by resume", Date.now());
      return;
    }
    if (orch.abortRequested) throw new AbortError();
    pauseRuntime(`step ${phase} started`); // backstop must never fire mid-operation
    const t0 = Date.now();
    log.phaseSet(phase, "run", null, t0);
    setPhase(phase, phase);
    writeLock({ phase, state: "run" });
    try {
      const detail = await fn();
      log.phaseSet(phase, "done", detail, t0);
      resumeRuntime(`step ${phase} done`);
      return detail;
    } catch (e) {
      log.phaseSet(phase, "fail", e.message, t0);
      resumeRuntime(`step ${phase} failed`);
      throw e;
    }
  }

  async function doRollback(reason) {
    log.log("err", `ROLLBACK triggered: ${reason}`);
    orch.phase = "ROLLBACK";
    const t0 = Date.now();
    log.phaseSet("ROLLBACK", "run", reason, t0);
    writeLock({ phase: "ROLLBACK", state: "run" });
    try {
      if (dirMode) {
        const target = orch.oldRelease;
        if (target) {
          const r = switchPointer(cfg.upgrade.current, target, cfg.upgrade.swap);
          log.log("ok", `rollback SWAP: ${cfg.upgrade.current} -> ${target} (mode=${r.mode})`);
        } else {
          log.log("warn", "no old release recorded; skipping pointer swap");
        }
      } else {
        await runRollbackCommands();
      }
      // stop whatever is running before restarting (a v2 parent would hold the port
      // and the rolled-back child would die on bind - found in rehearsal 2b)
      await stopParentNow();
      await startParent();
      await verifyLoop("rollback", true); // health-only: old version won't match the new-version expect
      log.phaseSet("ROLLBACK", "done", "rolled back and parent healthy", t0);
      return true;
    } catch (e) {
      log.phaseSet("ROLLBACK", "fail", e.message, t0);
      log.log("err", `rollback itself failed: ${e.message}`);
      return false;
    }
  }

  // ---- crash monitor (manual form; plan §3.2: parent becomes assistant's ward) ----
  let monitorTimer = null;
  let restartTimes = [];
  function startMonitor() {
    if (!manualForm || monitorTimer) return;
    orch.parentInfo.monitor = "on";
    monitorTimer = setInterval(async () => {
      // crash heal: pid gone or port silent -> respawn (T4)
      const alive = orch.parentInfo.pid ? isAlive(orch.parentInfo.pid) : false;
      const listening = await findPidByPort(cfg.parent.port);
      if (!alive || !listening) {
        const now = Date.now();
        restartTimes = restartTimes.filter((t) => now - t < 60000);
        if (restartTimes.length >= 3) {
          log.log("err", `parent keeps crashing (${restartTimes.length} restarts in 60s) - giving up auto-heal`);
          return;
        }
        restartTimes.push(now);
        log.log("warn", `parent died (pidAlive=${alive} listening=${!!listening}) - auto-restarting`);
        onConsole("assistant", "[monitor] parent died - respawning");
        try {
          await startParent();
        } catch (e) {
          log.log("err", `auto-restart failed: ${e.message}`);
        }
        return;
      }
      orch.parentInfo.healthy = true;
      const v = await fetchParentVersion();
      if (v) orch.parentInfo.version = v;
    }, 3000);
  }
  function stopMonitor() {
    if (monitorTimer) { clearInterval(monitorTimer); monitorTimer = null; }
    orch.parentInfo.monitor = "off";
  }

  /** The post-DONE observation window. "Pause auto-stop" must stop EVERY timer that
   *  would close the assistant, not just max-runtime — so this countdown freezes while
   *  the operator has it paused and resumes with the remaining time. */
  async function awaitSelfStopWindow(label) {
    const total = cfg.assistant.selfStopDelayMs;
    if (!total || total <= 0) { orch.selfStopAt = null; return "no self-stop window"; }
    let remain = total;
    let last = Date.now();
    orch.selfStopAt = last + remain;
    log.log("ok", `${label}: self-stop in ${Math.round(remain / 1000)}s (pausable)`);
    while (!orch.abortRequested) {
      // Only an OPERATOR pause freezes this: step() pauses max-runtime for its own
      // duration (byUser=false), and honouring that here would mean the assistant
      // never closes by itself once DONE starts.
      if (runtimePausedByUser) {
        // frozen: keep the deadline in step with the display, spend no window time
        last = Date.now();
        orch.selfStopAt = last + remain;
        await sleep(200);
        continue;
      }
      const now = Date.now();
      remain -= now - last;
      last = now;
      orch.selfStopAt = now + Math.max(0, remain);
      if (remain <= 0) break;
      await sleep(200);
    }
    return orch.abortRequested ? "aborted" : "observation window elapsed";
  }

  // ---- main flow ----
  async function runUpgrade() {
    if (plan === "register-service") return runRegisterService();
    if (plan === "stop-service") return runStopService();
    if (plan === "unregister-service") return runUnregisterService();
    if (plan === "restart-service") return runRestartService();
    return runUpgradePlan();
  }

  // ---- terminal plans (stop / unregister): the assistant SURVIVES the parent —
  // DONE is an observation page (no self-stop countdown); the user closes the
  // assistant via ✕ (POST /shutdown) and may Relaunch from the final page. ----

  /** live health probe: wait until the port answers 2xx (used by restart
   *  plans whose configs carry no upgrade.verify). */
  async function waitParentHealthy(port, timeoutMs = 60000) {
    const url = `http://127.0.0.1:${port}/`;
    const deadline = Date.now() + timeoutMs;
    let n = 0, code = 0;
    for (;;) {
      n++;
      const t0 = Date.now();
      try {
        const ctl = new AbortController();
        const t = setTimeout(() => ctl.abort(), 5000);
        const res = await fetch(url, { signal: ctl.signal });
        clearTimeout(t);
        code = res.status;
        if (res.status >= 200 && res.status < 300) {
          log.verify({ n, label: "verify", code, ms: Date.now() - t0, extracted: null, ok: true, expect: "2xx" });
          return code;
        }
      } catch { code = code || 0; }
      // keep the page's verify bar alive while a slow boot is being waited on
      if (n === 1 || n % 5 === 0) {
        log.verify({ n, label: "verify", code, ms: Date.now() - t0, extracted: null, ok: false, expect: "2xx" });
      }
      if (Date.now() >= deadline) throw new Error(`health probe failed after ${n} attempts in ${timeoutMs}ms (last code=${code})`);
      await sleep(1000);
    }
  }

  async function verifyStopped() {
    const deadline = Date.now() + 15000;
    for (;;) {
      const pid = await findPidByPort(cfg.parent.port);
      if (!pid) {
        if (deps.manager && deps.manager.id !== "manual" && cfg.service) {
          try {
            const s2 = await deps.manager.status(svcName, serviceSpec());
            if (s2 === "running") { await sleep(500); continue; } // unit restarting — keep waiting
          } catch { /* status probe failure is not a stop failure */ }
        }
        log.log("ok", `port ${cfg.parent.port} free — parent confirmed stopped`);
        return true;
      }
      if (Date.now() >= deadline) throw new Error(`parent still listening on ${cfg.parent.port} after 15s (pid ${pid})`);
      await sleep(500);
    }
  }

  /** restart-service: the assistant restarts the parent (manager.restart /
   *  byPort + respawn from parent.start) and verifies health. One retry on a
   *  failed start (restart-pipeline semantics). Terminal DONE page stays up. */
  // A restart waits long enough for a slow boot (large app, first compile, a
  // concurrent build finishing): giving up early leaves the service DOWN.
  // `parent.restartHealthTimeoutMs` overrides the default for drill/tests.
  const RESTART_HEALTH_TIMEOUT_MS = 240000;
  const restartHealthTimeoutMs = () => {
    const v = Number(cfg.parent && cfg.parent.restartHealthTimeoutMs);
    return Number.isFinite(v) && v > 0 ? v : RESTART_HEALTH_TIMEOUT_MS;
  };

  async function runRestartService() {
    if (orch.running) throw new ApiError(409, "orchestration already running");
    orch.running = true; orch.abortRequested = false; orch.finalState = null; orch.error = null;
    log.log("info", `restart-service triggered (port ${cfg.parent.port}, via ${cfg.service ? deps.manager.id : "byPort+respawn"})`);
    try {
      await step("RESTART_PARENT", async () => {
        onConsole("assistant", `── restarting ${cfg.service ? cfg.service.name : "bare process"} ──`);
        await stopParentNow();
        try {
          await startParent();
        } catch (first) {
          log.log("warn", `restart attempt 1 failed (${first.message}) — retrying once`);
          await sleep(1500);
          await stopParentNow(); // clear any half-started process holding the port
          await startParent();
        }
        restartTimes = [];
        startMonitor();
        return `pid=${orch.parentInfo.pid}`;
      });
      await step("VERIFY", async () => {
        // health-only probe synthesized here (restart-service configs carry no
        // upgrade.verify — the operator just wants "is it back up")
        const code = await waitParentHealthy(cfg.parent.port, restartHealthTimeoutMs());
        return `code=${code}`;
      });
      await step("DONE", async () => {
        orch.phase = "DONE";
        orch.finalState = "DONE";
        orch.selfStopAt = null; // observation page stays up
        log.log("ok", `RESTART DONE: parent healthy (pid=${orch.parentInfo.pid}). assistant stays up`);
        return "restarted";
      });
      orch.running = false;
    } catch (e) {
      stopMonitor();
      orch.error = e instanceof AbortError ? null : e.message;
      log.log("err", `restart-service failed at phase ${orch.phase}: ${orch.error}`);
      // rollback = one more start attempt; if that fails too the parent is down (FAILED)
      try {
        await stopParentNow();
        await startParent();
        await waitParentHealthy(cfg.parent.port); // parent should be UP after the rollback start
        orch.finalState = "ROLLBACK";
        log.log("warn", "rollback start succeeded — parent back up");
      } catch (e2) {
        orch.finalState = "FAILED";
        log.log("err", `rollback start failed: ${e2.message} — parent is down`);
      }
      orch.phase = orch.finalState === "ROLLBACK" ? "ROLLBACK" : "FAILED";
      orch.running = false;
      // never vanish on a failed restart: keep the result page (retry / manual
      // recovery) up until the operator closes it or resumes the countdown
      holdForOperator("restart failed - waiting for operator");
    }
  }

  async function runStopService() {
    if (orch.running) throw new ApiError(409, "orchestration already running");
    orch.running = true; orch.abortRequested = false; orch.finalState = null; orch.error = null;
    log.log("info", `stop-service triggered (port ${cfg.parent.port}, stop via ${cfg.service ? deps.manager.id : "byPort"})`);
    try {
      await step("STOP_PARENT", async () => {
        onConsole("assistant", `── stopping ${cfg.service ? cfg.service.name : "bare process"} ──`);
        await stopParentNow();
        return `port ${cfg.parent.port} free`;
      });
      await step("VERIFY_STOPPED", async () => {
        const ok = await verifyStopped();
        return ok ? "confirmed stopped" : "unconfirmed";
      });
      await step("DONE", async () => {
        orch.phase = "DONE";
        orch.finalState = "DONE";
        orch.selfStopAt = null; // terminal plans stay up for observation
        log.log("ok", "STOP DONE: parent is down. assistant stays up for observation (close with ✕)");
        return "stopped";
      });
      orch.running = false;
    } catch (e) {
      stopMonitor();
      orch.error = e instanceof AbortError ? null : e.message;
      log.log("err", `stop-service failed at phase ${orch.phase}: ${orch.error}`);
      // nothing to roll back — a failed stop leaves the parent as it was
      orch.finalState = "FAILED";
      orch.phase = "FAILED";
      orch.running = false;
      holdForOperator("stop failed - waiting for operator");
    }
  }

  async function runUnregisterService() {
    if (orch.running) throw new ApiError(409, "orchestration already running");
    orch.running = true; orch.abortRequested = false; orch.finalState = null; orch.error = null;
    log.log("info", `unregister-service triggered (service ${svcName}, manager=${deps.manager.id})`);
    try {
      await step("UNREGISTER", async () => {
        onConsole("assistant", `── unregistering ${svcName} via ${deps.manager.id} ──`);
        const spec = { ...serviceSpec(), name: svcName, description: (cfg.service && (cfg.service.displayName || cfg.service.name)) || svcName };
        const r = await deps.manager.uninstall(cfg.service.name, spec);
        return `unregistered via ${deps.manager.id}: ${JSON.stringify(r)}`;
      });
      await step("STOP_PARENT", async () => {
        // belt & braces: disable --now should have stopped it; catch stragglers byPort
        await stopParentNow();
        return `port ${cfg.parent.port} free`;
      });
      await step("VERIFY_STOPPED", async () => {
        const ok = await verifyStopped();
        return ok ? "confirmed stopped + unregistered" : "unconfirmed";
      });
      await step("DONE", async () => {
        orch.phase = "DONE";
        orch.finalState = "DONE";
        orch.selfStopAt = null;
        const s3 = cfg.parent.start;
        log.log("ok", `UNREGISTER DONE: ${svcName} removed. manual relaunch: ${s3 ? `${s3.cmd} ${(s3.args || []).join(" ")} (cwd=${s3.cwd || "."})` : "n/a"}`);
        return "unregistered";
      });
      orch.running = false;
    } catch (e) {
      stopMonitor();
      orch.error = e instanceof AbortError ? null : e.message;
      log.log("err", `unregister-service failed at phase ${orch.phase}: ${orch.error}`);
      // rollback: the unit may be half-removed; re-register would be wrong — just report FAILED
      orch.finalState = "FAILED";
      orch.phase = "FAILED";
      orch.running = false;
      holdForOperator("unregister failed - waiting for operator");
    }
  }

  // ---- register-service plan: bare process -> managed service switch ----
  async function runRegisterService() {
    if (orch.running) throw new ApiError(409, "orchestration already running");
    orch.running = true;
    orch.abortRequested = false;
    orch.finalState = null;
    orch.error = null;
    const svcDisplay = (cfg.service && (cfg.service.displayName || cfg.service.name)) || cfg.service.name;
    log.log("info", `register-service triggered (service ${cfg.service.name}, manager=${deps.manager.id}, mode=${manualForm ? "manual" : "plugin"})`);
    try {
      await step("PRECHECK", async () => {
        // conflict guard: never silently kill someone else's service. The
        // decision matrix lives in classifyOccupier (unit-tested); the probe is
        // injectable so drills are not at the mercy of the host's own cgroup.
        const probe = deps.portOwner || defaultPortOwner;
        const owner = await probe(cfg.parent.port);
        if (owner.verdict === "free") return owner.detail;
        if (owner.verdict === "conflict") {
          throw new Error(`port ${cfg.parent.port} is ${owner.detail} (pid ${owner.pid}) — pass service.replace:true to displace it`);
        }
        return `pid ${owner.pid}: ${owner.detail}`;
      });

      await step("REGISTER", async () => {
        onConsole("assistant", `── registering ${svcDisplay} via ${deps.manager.id} ──`);
        // unit identity = service.name (displayName is display-only — passing it
        // as spec.name made systemd write "Pi Web (registered).service" in the
        // user dir); the description carries the display name onto the unit.
        const spec = { ...serviceSpec(), name: svcName, description: svcDisplay };
        const r = await deps.manager.install(spec);
        return `registered via ${deps.manager.id}: ${JSON.stringify(r)}`;
      });

      await step("STOP_PARENT", async () => {
        // downtime window opens here: the bare process is stopped byPort
        onConsole("assistant", `── stopping bare process (port ${cfg.parent.port}) ──`);
        await stopParentNow();
        return `port ${cfg.parent.port} free`;
      });

      await step("START_SERVICE", async () => {
        onConsole("assistant", `── starting managed service ──`);
        await startParent();
        restartTimes = [];
        startMonitor();
        return `pid=${orch.parentInfo.pid}`;
      });

      await step("VERIFY", async () => {
        const entry = await verifyLoop("verify");
        return `#${entry.n} code=${entry.code} extracted=${JSON.stringify(entry.extracted)}`;
      });

      await step("DONE", async () => {
        orch.phase = "DONE";
        orch.finalState = "DONE";
        return await awaitSelfStopWindow(`REGISTER DONE: ${cfg.service.name} is live via ${deps.manager.id}`);
      });

      await stopSelf({ finalState: "DONE" });
    } catch (e) {
      stopMonitor();
      const reason = e instanceof AbortError ? "aborted by user" : e.message;
      orch.error = e instanceof AbortError ? null : e.message;
      log.log("err", `register-service failed at phase ${orch.phase}: ${reason}`);
      const ok = await doRegisterRollback(reason);
      orch.finalState = ok ? "ROLLBACK" : "FAILED";
      if (ok) {
        log.log("warn", "rolled back successfully (bare process restored) - assistant will self-stop");
        await stopSelf({ finalState: "ROLLBACK" });
      } else {
        orch.phase = "FAILED";
        log.log("err", "FINAL STATE FAILED: switch left in broken state, assistant stays up for manual intervention (max-runtime still bounds it)");
        orch.running = false;
        holdForOperator("register failed - waiting for operator");
      }
    }
  }

  async function doRegisterRollback(reason) {
    log.log("err", `ROLLBACK triggered: ${reason}`);
    orch.phase = "ROLLBACK";
    const t0 = Date.now();
    log.phaseSet("ROLLBACK", "run", reason, t0);
    writeLock({ phase: "ROLLBACK", state: "run" });
    try {
      // 1) unregister whatever got registered (best-effort)
      try {
        const spec = { ...serviceSpec(), name: svcName, description: (cfg.service && (cfg.service.displayName || cfg.service.name)) || cfg.service.name };
        const r = await deps.manager.uninstall(cfg.service.name, spec);
        log.log("ok", `unregistered via ${deps.manager.id}: ${JSON.stringify(r)}`);
      } catch (ue) {
        log.log("warn", `unregister failed (continuing): ${ue.message}`);
      }
      // 2) stop any half-started service holding the port (best-effort)
      try { await stopParentNow(); } catch (se) {
        log.log("warn", `port cleanup failed (continuing): ${se.message}`);
      }
      // 3) respawn the bare process exactly as it ran before (rollback capital)
      const s = cfg.parent.start;
      if (!s || !s.cmd) throw new Error("no parent.start rollback capital configured");
      const { spawnParent } = require("./proc");
      const p = spawnParent({ cmd: s.cmd, args: s.args, cwd: s.cwd, env: s.env, pty: s.pty }, onConsole, deps.ptyModule);
      orch.parentInfo.pid = p.pid;
      orch.parentInfo.mode = `manual·restored (${p.mode})`;
      log.log("ok", `bare process restored: pid=${p.pid}`);
      await verifyLoop("rollback", true); // health-only
      log.phaseSet("ROLLBACK", "done", "unregistered + bare process healthy", t0);
      return true;
    } catch (e) {
      log.phaseSet("ROLLBACK", "fail", e.message, t0);
      log.log("err", `rollback itself failed: ${e.message}`);
      return false;
    }
  }

  async function runUpgradePlan() {
    if (orch.running) throw new ApiError(409, "upgrade already running");
    orch.running = true;
    orch.abortRequested = false;
    orch.finalState = null;
    orch.error = null;
    log.log("info", `upgrade triggered (target ${cfg.upgrade.target}, mode=${dirMode ? "dir-swap" : "in-place"}${orch.resumeIdx >= 0 ? ", resuming" : ""})`);
    try {
      // Phase A runs while the parent still serves: download / install / build.
      // A failure here must never reach the rollback path (nothing was stopped),
      // so it is caught, reported and the assistant stays up for observation.
      const prefetchCommands = cfg.upgrade.prefetchCommands || [];
      if (prefetchCommands.length > 0) {
        try {
          await step("PREFETCH", async () => {
            onConsole("assistant", "── prefetch: download/build while the parent keeps serving ──");
            for (const c of prefetchCommands) {
              if (orch.abortRequested) throw new AbortError();
              onConsole("assistant", `$ ${c.cmd} ${(c.args || []).join(" ")}`);
              const r = await runCommand({ cmd: c.cmd, args: c.args, cwd: c.cwd, env: c.env, pty: c.pty, ptyModule: deps.ptyModule }, onConsole);
              if (r.timedOut) throw new Error(`prefetchCommand timed out: ${c.cmd}`);
              if (r.code !== 0) {
                throw new Error(`prefetchCommand failed: ${c.cmd} (exit=${r.code}${c.cwd ? `, cwd=${c.cwd}` : ""})`);
              }
            }
            return `${prefetchCommands.length} command(s)`;
          });
        } catch (prefetchError) {
          if (prefetchError instanceof AbortError) {
            orch.finalState = "ABORTED";
            orch.phase = "PREFETCH";
            log.log("warn", "prefetch aborted by user - parent untouched");
            orch.running = false;
            await stopSelf({ finalState: "ABORTED" });
            return;
          }
          orch.error = prefetchError.message;
          orch.finalState = "FAILED";
          orch.phase = "PREFETCH";
          orch.running = false;
          log.log("err", `prefetch failed BEFORE the stop window - the parent was never touched: ${prefetchError.message}`);
          // Observation page stays up (the user sees what failed); max-runtime
          // still bounds it and ✕ closes it.
          orch.selfStopAt = Date.now() + cfg.assistant.selfStopDelayMs;
          return;
        }
      }

      await step("STOP_PARENT", async () => {
        onConsole("assistant", `── stopping parent (form=${manualForm ? "manual" : `service:${deps.manager.id}`}) ──`);
        await stopParentNow();
        return `port ${cfg.parent.port} free`;
      });

      await step("UPGRADE", async () => {
        onConsole("assistant", `── downtime window: upgrade commands ──`);
        for (const c of cfg.upgrade.preCommands || []) {
          if (orch.abortRequested) throw new AbortError();
          onConsole("assistant", `$ ${c.cmd} ${(c.args || []).join(" ")}`);
          const r = await runCommand({ cmd: c.cmd, args: c.args, cwd: c.cwd, env: c.env, pty: c.pty, ptyModule: deps.ptyModule }, onConsole);
          if (r.timedOut) throw new Error(`preCommand timed out: ${c.cmd}`);
          if (r.code !== 0) {
            throw new Error(`preCommand failed: ${c.cmd} (exit=${r.code}${r.spawnError ? `, ${r.spawnError}` : ""}${c.cwd ? `, cwd=${c.cwd}` : ""})`);
          }
        }
        if (dirMode) {
          orch.oldRelease = currentTarget(cfg.upgrade.current);
          const r = switchPointer(cfg.upgrade.current, cfg.upgrade.releases[cfg.upgrade.target], cfg.upgrade.swap);
          log.log("ok", `SWAP: ${cfg.upgrade.current} -> ${r.to} (mode=${r.mode}, was ${r.from || "none"})`);
        }
        // S3: env changes (e.g. SERVICE_TUNNELS_EXPOSE) written straight into the service
        if (!manualForm && cfg.service.env && deps.manager.id !== "manual") {
          const spec = cfg.service.install || serviceSpec();
          const r = await deps.manager.updateEnv(svcName, cfg.service.env, spec);
          log.log("ok", `service env updated via ${deps.manager.id}: ${Object.keys(cfg.service.env).join(", ")} (${JSON.stringify(r)})`);
        }
        return `target=${cfg.upgrade.target}`;
      });

      await step("RESTART_PARENT", async () => {
        await startParent();
        restartTimes = [];
        startMonitor();
        return `pid=${orch.parentInfo.pid}`;
      });

      await step("VERIFY", async () => {
        const entry = await verifyLoop("verify");
        return `#${entry.n} code=${entry.code} extracted=${JSON.stringify(entry.extracted)}`;
      });

      await step("DONE", async () => {
        orch.phase = "DONE";
        orch.finalState = "DONE";
        // countdown: give the user a window to watch the closing page (plan §3.5),
        // pausable through the same "pause auto-stop" toggle as max-runtime
        return await awaitSelfStopWindow(`UPGRADE DONE: ${cfg.upgrade.target} is live`);
      });

      await stopSelf({ finalState: "DONE" });
    } catch (e) {
      stopMonitor();
      if (e instanceof AbortError) {
        const ok = await doRollback("aborted by user");
        orch.finalState = ok ? "ROLLBACK" : "FAILED";
        if (!ok) orch.phase = "FAILED";
        await stopSelf({ finalState: orch.finalState });
        return;
      }
      orch.error = e.message;
      log.log("err", `upgrade failed at phase ${orch.phase}: ${e.message}`);
      const ok = await doRollback(e.message);
      orch.finalState = ok ? "ROLLBACK" : "FAILED";
      if (ok) {
        log.log("warn", "rolled back successfully - assistant will self-stop");
        await stopSelf({ finalState: "ROLLBACK" });
      } else {
        orch.phase = "FAILED";
        log.log("err", "FINAL STATE FAILED: parent left in rolled-back state, assistant stays up for manual intervention (max-runtime still bounds it)");
        orch.running = false;
      }
    }
  }

  async function restartParentOnly() {
    if (orch.running) throw new ApiError(409, "orchestration in progress");
    await stopParentNow();
    await startParent();
    startMonitor();
    log.log("ok", "parent restarted (manual trigger)");
  }

  async function rollbackOnly() {
    if (orch.running) throw new ApiError(409, "orchestration in progress");
    if (!dirMode && !(cfg.upgrade.rollbackCommands || []).length) {
      throw new ApiError(400, "nothing to roll back: no releases map and no rollbackCommands");
    }
    const ok = await doRollback("manual rollback trigger");
    return ok;
  }

  // POST /shutdown: only the ABORT path may run while an upgrade is in flight.
  async function shutdown() {
    if (orch.running && !orch.finalState) {
      orch.abortRequested = true;
      log.log("warn", "shutdown requested mid-upgrade: abort -> rollback -> stop");
      return { mode: "abort-scheduled" };
    }
    await stopSelf({ finalState: orch.finalState || "ABORTED", manual: true });
    return { mode: "stopped" };
  }

  async function stopSelf({ finalState, manual } = {}) {
    orch.phase = "STOP_ASS";
    log.phaseSet("STOP_ASS", "run", null, Date.now());
    log.log("info", `assistant self-stop (final=${finalState || "?"}${manual ? ", manual" : ""})`);
    stopMonitor();
    orch.finalState = finalState || orch.finalState || "STOPPED";
    // tunnels cleanup is best-effort (plan §3.9: binding/enrollment cleared on exit)
    if (deps.exposeCleanup) { try { await deps.exposeCleanup(); } catch (_) { /* ignore */ } }
    clearLock();
    const report = {
      startedAt: orch.startedAt,
      finishedAt: ts(),
      finalState: orch.finalState,
      error: orch.error,
      mode: manualForm ? "manual" : `service:${deps.manager.id}`,
      dirMode,
      target: cfg.upgrade.target,
      urls: deps.urls,
      parent: orch.parentInfo,
      verify: log.rings.verifies.slice(-20),
      phases: log.rings.phases,
      runDir: deps.runDir,
      configPath: cfg._meta ? cfg._meta.resolvedFrom : undefined,
      keepParent: cfg.onAssistantExit,
    };
    try {
      const histFile = writeHistory(report);
      log.log("ok", `report persisted: ${histFile}`);
      report.historyFile = histFile;
    } catch (e) {
      log.log("warn", `history write failed: ${e.message}`);
    }
    if (cfg.onAssistantExit === "stopParent" && manualForm) {
      try { await stopParentNow(); log.log("info", "stopParent: parent stopped before assistant exit"); } catch (e) {
        log.log("warn", `stopParent failed: ${e.message}`);
      }
    } else if (manualForm) {
      log.log("info", `keepParent: parent (pid=${orch.parentInfo.pid}) keeps running as orphan`);
    }
    log.phaseSet("STOP_ASS", "done", finalState, Date.now());
    const { pruneRunDirs } = require("./selfcopy");
    try { pruneRunDirs(require("./state-files").BASE_DIR(), 3); } catch (_) { /* ignore */ }
    await sleep(300); // flush events stream
    log.close();
    // Injectable exit: the standalone assistant exits the process, but an in-process
    // embedder (or a test harness) must be able to keep its event loop alive.
    const exit = typeof deps.exit === "function" ? deps.exit : () => process.exit(0);
    setTimeout(exit, 150).unref();
  }

  // max-runtime backstop (plan §3.4): self-kill no matter what — pausable
  // (the status page shows the countdown and offers pause / immediate stop)
  let runtimeTimer = null;
  let runtimeDeadline = 0;
  let runtimeRemaining = 0;
  let runtimePaused = false;
  /** true when the OPERATOR paused from the status page — step boundaries must not
   *  resume in that case (only an explicit resume clears it). */
  let runtimePausedByUser = false;
  function fireMaxRuntime() {
    runtimeTimer = null;
    log.log("warn", "max-runtime reached - force stop");
    (async () => {
      if (orch.running && !orch.finalState) {
        orch.abortRequested = true;
        await sleep(15000); // give the abort-rollback a grace window
      }
      try { await stopSelf({ finalState: "MAX_RUNTIME", manual: true }); } catch (_) { /* ignore */ }
      process.exit(1);
    })();
  }
  function armMaxRuntime() {
    const ms = cfg.assistant.maxRuntimeMs;
    runtimeDeadline = Date.now() + ms;
    runtimeRemaining = ms;
    runtimePaused = false;
    runtimePausedByUser = false;
    runtimeTimer = setTimeout(fireMaxRuntime, ms);
  }
  /** Pause / resume the auto-stop timers (status page toggle).
   *  The toggle must follow the OPERATOR's intent, not the internal flag: step()
   *  pauses max-runtime for its own duration, so `runtimePaused` is already true when
   *  a phase runs — keying off it turned the user's "pause" into a resume. */
  /** Freeze the auto-stop countdown after a terminal failure so the operator
   *  keeps the result page (and its retry button) in front of them. Marked as an
   *  operator pause so the page toggle can resume it; step boundaries never
   *  override it. */
  function holdForOperator(why) {
    try { pauseRuntime(why, { byUser: true }); } catch (_) { /* ignore */ }
  }
  function toggleRuntimePause() {
    return runtimePausedByUser
      ? resumeRuntime("status page toggle", { byUser: true })
      : pauseRuntime("status page toggle", { byUser: true });
  }
  function pauseRuntime(why, opts = {}) {
    if (opts.byUser) runtimePausedByUser = true;
    if (runtimePaused) return { paused: true, remainingMs: runtimeRemaining };
    if (!runtimeTimer) return { paused: runtimePaused, remainingMs: runtimeRemaining };
    clearTimeout(runtimeTimer);
    runtimeTimer = null;
    runtimeRemaining = Math.max(0, runtimeDeadline - Date.now());
    runtimePaused = true;
    log.log("warn", `max-runtime paused (${Math.round(runtimeRemaining / 1000)}s remaining) — ${why}`);
    return { paused: true, remainingMs: runtimeRemaining };
  }
  function resumeRuntime(why, opts = {}) {
    // a phase boundary must never override an operator pause
    if (runtimePausedByUser && !opts.byUser) {
      return { paused: true, remainingMs: runtimeRemaining };
    }
    if (opts.byUser) runtimePausedByUser = false;
    if (!runtimePaused) return { paused: false, remainingMs: runtimeRemaining };
    runtimePaused = false;
    const remain = runtimeRemaining || Math.max(0, cfg.assistant.maxRuntimeMs);
    runtimeDeadline = Date.now() + remain;
    runtimeTimer = setTimeout(fireMaxRuntime, remain);
    log.log("warn", `max-runtime resumed (${Math.round(remain / 1000)}s remaining) — ${why}`);
    return { paused: false, remainingMs: runtimeRemaining };
  }
  /** Live parent health probe for the status endpoint. Mid-flight states are owned
   *  by verifyLoop / the crash monitor; when idle (armed or terminal) the recorded
   *  healthy/pid go stale — e.g. after a failed restart the operator may bring the
   *  service back by other means and the page must reflect that. */
  async function refreshParentHealth() {
    if (orch.running && !orch.finalState) return;
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), 1500);
      const res = await fetch(`http://127.0.0.1:${cfg.parent.port}/`, { signal: ctl.signal });
      clearTimeout(t);
      orch.parentInfo.healthy = res.status >= 200 && res.status < 300;
    } catch (_) {
      orch.parentInfo.healthy = false;
    }
    try {
      const pid = await findPidByPort(cfg.parent.port);
      if (pid) orch.parentInfo.pid = orch.parentInfo.pid || pid;
      else if (!orch.running) orch.parentInfo.pid = null;
    } catch (_) { /* pid bookkeeping is best-effort */ }
  }

  function runtimeInfo() {
    const remainingMs = runtimePaused ? runtimeRemaining : Math.max(0, runtimeDeadline - Date.now());
    return { paused: runtimePaused, pausedByUser: runtimePausedByUser, remainingMs, armed: !!(runtimeTimer || runtimePaused) };
  }

  function writeStdin(data) {
    // stdin lives in the manager's child registry (manual plugin); pty only there
    if (deps.manager && typeof deps.manager.input === "function") {
      return deps.manager.input(svcName || "parent", data);
    }
    return writeParentInput({ handle: null, ptyHandle: null }, data);
  }

  return {
    orch, PHASES, ApiError,
    runUpgrade, rollbackOnly, restartParentOnly, shutdown, stopSelf,
    startMonitor, stopMonitor, armMaxRuntime, writeStdin, toggleRuntimePause, runtimeInfo, refreshParentHealth,
    serviceSpec,
    resumeFrom: (mainIdx) => { orch.resumeIdx = mainIdx; },
  };
}

module.exports = { createOrchestrator, classifyOccupier, defaultPortOwner, PHASES, ApiError };
