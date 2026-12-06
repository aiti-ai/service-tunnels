// lib/plugins/supervisor.js - orchestrates programs that already exist in an
// operator-managed supervisord (plan §3.1 extension). Orchestration-only by
// design: program definitions live in operator conf files, so there is no
// install/uninstall (the register chains never select this plugin; upgrade
// configs address it directly via service.manager = "supervisor").
//
// Detection/driving go through `supervisorctl`, which needs the [unix_http_server]
// + [supervisorctl] sections present in the operator conf (programs registered
// without them are report-only: run-form reports managedBy=supervisord without
// control commands, and the upgrade flow refuses auto-orchestration with a hint).
"use strict";

const { runCapture } = require("../util");

function createSupervisorPlugin(ctx) {
  // ctx.runCapture injection keeps the plugin hermetically testable (the
  // assistant core does not pass it — production falls back to the real one)
  const capture = ctx.runCapture || runCapture;
  async function sctl(args) {
    return capture("supervisorctl", args, { timeoutMs: 15000 });
  }

  async function detect() {
    const r = await sctl(["status"]);
    if (r.err && r.err.code === "ENOENT") return false;
    if (r.code === 127) return false;
    // a reachable daemon answers with program lines; an unreachable one errors
    // on stderr with "connection refused"/"no such file" — only accept when we
    // can actually talk to a daemon (exit 0)
    return r.code === 0;
  }

  function requireOk(r, action, name) {
    if (r.code !== 0) {
      throw new Error(`supervisorctl ${action} failed for ${name}: ${(r.stderr || r.stdout || "").trim()}`);
    }
    return true;
  }

  return {
    id: "supervisor",
    platforms: ["linux"],
    detect,

    // orchestration-only: registration is operator-managed (conf files)
    async install() {
      return { skipped: "supervisor programs are defined in operator conf files — add a conf.d entry and `supervisorctl reread/update` instead" };
    },
    async uninstall() {
      return { skipped: "supervisor programs are defined in operator conf files — remove the conf entry and `supervisorctl reread/update` instead" };
    },

    async start(name) {
      return requireOk(await sctl(["start", name]), "start", name);
    },

    async stop(name) {
      return requireOk(await sctl(["stop", name]), "stop", name);
    },

    async restart(name) {
      return requireOk(await sctl(["restart", name]), "restart", name);
    },

    async status(name) {
      const r = await sctl(["status", name]);
      if (r.code !== 0) return "unknown";
      const out = (r.stdout || "").trim();
      if (/\bRUNNING\b/.test(out)) return "running";
      if (/\b(STOPPED|FATAL|EXITED|BACKOFF)\b/.test(out)) return "stopped";
      return "unknown";
    },

    async logs() {
      // supervisorctl exposes no log tailing; the program's stdout log file is
      // operator-configured — return empty rather than guess a path
      return "";
    },

    // supervisor env lives in operator conf `environment=` lines — never rewrite
    // operator conf files from the assistant (F-scope: plan §12 遗留)
    async updateEnv(name) {
      throw new Error("supervisor env persistence is operator-managed: edit the program conf `environment=` lines, then `supervisorctl reread/update` (restart required)");
    },
  };
}

module.exports = { createSupervisorPlugin };
