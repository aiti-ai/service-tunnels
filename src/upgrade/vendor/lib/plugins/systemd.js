// lib/plugins/systemd.js - native systemd plugin (user + system scope auto-detect).
// Permission model (plan §3.1): default user; system-level units get temporary sudo
// (cached session / NOPASSWD first; never interactive; sudoAskPass as fallback).
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const { runCapture, writeAtomic, sleep, IS_WIN } = require("../util");

const USER_DIR = () => path.join(os.homedir(), ".config", "systemd", "user"); // user-scope unit dir
const SYSTEM_DIR = "/etc/systemd/system";
// unit file search dirs, used only when the manager bus cannot answer LoadState
const SYSTEM_UNIT_DIRS = [SYSTEM_DIR, "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system"];
const USER_UNIT_DIRS = () => [USER_DIR(), "/etc/systemd/user", "/usr/lib/systemd/user", "/usr/local/lib/systemd/user"];

function unitName(name) { return name.endsWith(".service") ? name : `${name}.service`; }

function quoteArg(a) {
  if (/[\s"']/ .test(a)) return `"${String(a).replace(/"/g, '\\"')}"`;
  return String(a);
}

async function unitContent(spec) {
  spec = { ...spec, cmd: await resolveAbs(spec.cmd) };
  const envLines = Object.entries(spec.env || {})
    .map(([k, v]) => `Environment=${k}=${quoteArg(v)}`)
    .join("\n");
  const exec = [spec.cmd, ...(spec.args || [])].map(quoteArg).join(" ");
  return [
    "[Unit]",
    `Description=${spec.description || spec.name}`,
    "After=network.target",
    "",
    "[Service]",
    `Type=simple`,
    // explicit User: without it the unit runs as root whenever the registering
    // assistant itself ran privileged (root pi-web → root register → root unit)
    spec.user ? `User=${spec.user}` : null,
    `ExecStart=${exec}`,
    spec.cwd ? `WorkingDirectory=${spec.cwd}` : null,
    envLines || null,
    "Restart=on-failure",
    "RestartSec=2",
    "KillSignal=SIGTERM",
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].filter((l) => l !== null).join("\n");
}

async function writeFilePrivileged(file, content, sudoOpts, log) {
  // system scope: write via `sudo tee` (sudo -n first; -A with SUDO_ASKPASS when configured)
  const args = sudoOpts && sudoOpts.askPass ? ["-A"] : ["-n"];
  return await new Promise((resolve) => {
    const child = spawn("sudo", [...args, "tee", file], { stdio: ["pipe", "ignore", "pipe"] });
    let err = "";
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", (e) => resolve({ ok: false, err: e.message }));
    child.on("close", (code) => resolve({ ok: code === 0, err: err || `exit ${code}` }));
    child.stdin.write(content);
    child.stdin.end();
  });
}

function sudoEnv(sudoOpts) {
  const env = { ...process.env };
  if (sudoOpts && sudoOpts.askPass) env.SUDO_ASKPASS = sudoOpts.askPass;
  return env;
}

async function resolveAbs(program) {
  if (program && !path.isAbsolute(program)) {
    // systemd ExecStart requires an absolute binary: resolve bare names via PATH
    const probe = IS_WIN ? "where.exe" : "which";
    const w = await runCapture(probe, [program], { timeoutMs: 4000 });
    const first = (w.stdout || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0];
    if (first) return first;
  }
  return program;
}

function createSystemdPlugin(ctx) {
  // ctx: { log(), assistantRoot, sudoOpts, runCapture? }
  const rc = typeof ctx.runCapture === "function" ? ctx.runCapture : runCapture;
  async function detect() {
    const r = await rc("systemctl", ["--user", "is-system-running"], { timeoutMs: 5000 });
    // any structured answer (running/degraded/...) counts; ENOENT/127 -> unavailable
    if (r.err && r.err.code === "ENOENT") return false;
    if (r.code === 127) return false;
    return true;
  }

  /** Is a systemd USER manager actually reachable? Containers and CI often have a
   *  system manager but no user bus ("Failed to connect to bus: No medium found"),
   *  so writing a user-scope unit there installs a file nothing can ever start. */
  async function userManagerUsable() {
    const r = await rc("systemctl", ["--user", "show-environment"], { timeoutMs: 5000 });
    return r.code === 0;
  }

  /** Ask the manager for the unit's LoadState. `systemctl cat` must NOT be used
   *  for existence: it exits non-zero when ANY drop-in is unreadable to the
   *  caller (e.g. a root-only 0600 env drop-in), which read as "unit not found"
   *  and aborted every stop/start. Returns null when the manager is unreachable. */
  async function unitLoadState(scope, unit) {
    const args = scope === "user"
      ? ["--user", "show", "-p", "LoadState", "--value", unit]
      : ["show", "-p", "LoadState", "--value", unit];
    const r = await rc("systemctl", args, { timeoutMs: 5000 });
    if (r.code !== 0) return null;
    const s = String(r.stdout || "").trim();
    return s || null;
  }

  function unitFileOnDisk(scope, unit) {
    const dirs = scope === "user" ? USER_UNIT_DIRS() : SYSTEM_UNIT_DIRS;
    return dirs.some((d) => fs.existsSync(path.join(d, unit)));
  }

  async function findScope(name) {
    const u = unitName(name);
    for (const scope of ["user", "system"]) {
      const state = await unitLoadState(scope, u);
      if (state && state !== "not-found") return { scope, unit: u };
      // bus unreachable (containers, no logind) or not loaded yet: fall back to
      // the unit file on disk (same discovery the old `cat` path provided)
      if (unitFileOnDisk(scope, u)) return { scope, unit: u };
    }
    return null;
  }

  async function ctl(scope, args) {
    if (scope === "user") {
      return rc("systemctl", ["--user", ...args], { timeoutMs: 20000 });
    }
    // system scope: try plain first (NOPASSWD sessions may allow direct), then sudo
    let r = await rc("systemctl", args, { timeoutMs: 20000 });
    if (r.code === 0) return r;
    const sudoArgs = ctx.sudoOpts && ctx.sudoOpts.askPass ? ["-A"] : ["-n"];
    r = await rc("sudo", [...sudoArgs, "systemctl", ...args], {
      timeoutMs: 20000, spawn: { env: sudoEnv(ctx.sudoOpts) },
    });
    if (r.code !== 0 && ctx.log) {
      ctx.log("warn", `system-scope systemctl needs privileges; manual command: sudo systemctl ${args.join(" ")}`);
    }
    return r;
  }

  async function unitFilePath(name, scope) {
    const u = unitName(name);
    if (scope === "system") return path.join(SYSTEM_DIR, u);
    // user unit dirs
    const dir = USER_DIR();
    fs.mkdirSync(dir, { recursive: true });
    return path.join(dir, u);
  }

  return {
    id: "systemd",
    platforms: ["linux"],
    detect,

    async install(spec) {
      // Prefer the operator's explicit choice, then an existing unit's scope, then
      // whichever manager this machine actually runs: a user-scope unit on a host
      // without a user manager (containers, CI, no logind) is a file nobody can start.
      let scope = spec.scope === "system" || spec.scope === "user" ? spec.scope : null;
      if (!scope) {
        try {
          const found = await findScope(spec.name);
          if (found) scope = found.scope;
        } catch (_) { /* decide below */ }
      }
      if (!scope) scope = (await userManagerUsable()) ? "user" : "system";
      const file = await unitFilePath(spec.name, scope);
      const content = await unitContent(spec);
      if (scope === "system") {
        const w = await writeFilePrivileged(file, content, ctx.sudoOpts, ctx.log);
        if (!w.ok) throw new Error(`cannot write system unit ${file}: ${w.err} (need sudo)`);
      } else {
        writeAtomic(file, content);
      }
      // Each step has to be checked: reporting "installed" while enable failed left the
      // caller to fail later with "systemd unit not found" — a message that points at
      // the wrong place entirely.
      const reload = await ctl(scope, ["daemon-reload"]);
      if (reload.code !== 0) {
        const why = String((reload.stderr || reload.stdout || "").trim() || `exit=${reload.code}`);
        throw new Error(`daemon-reload failed (${scope} scope): ${why.slice(0, 200)}`);
      }
      const enabled = await ctl(scope, ["enable", unitName(spec.name)]);
      if (enabled.code !== 0) {
        const why = String((enabled.stderr || enabled.stdout || "").trim() || `exit=${enabled.code}`);
        throw new Error(`enable failed (${scope} scope): ${why.slice(0, 200)}`);
      }
      return { scope, unit: file };
    },

    async uninstall(name) {
      const found = await findScope(name);
      if (!found) return { skipped: "unit not found" };
      await ctl(found.scope, ["disable", "--now", found.unit]);
      const file = await unitFilePath(name, found.scope);
      if (found.scope === "system") {
        await rc("sudo", ["-n", "rm", "-f", file], { timeoutMs: 8000 });
      } else {
        try { fs.unlinkSync(file); } catch (_) { /* ignore */ }
      }
      await ctl(found.scope, ["daemon-reload"]);
      return { removed: file };
    },

    async start(name) {
      const found = await findScope(name);
      if (!found) throw new Error(`systemd unit not found: ${name}`);
      const r = await ctl(found.scope, ["start", found.unit]);
      if (r.code !== 0) throw new Error(`systemctl start failed: ${(r.stderr || r.stdout || "").trim()}`);
      return true;
    },

    async stop(name) {
      const found = await findScope(name);
      if (!found) return { skipped: "unit not found" };
      const r = await ctl(found.scope, ["stop", found.unit]);
      if (r.code !== 0) throw new Error(`systemctl stop failed: ${(r.stderr || r.stdout || "").trim()}`);
      return true;
    },

    async restart(name) {
      const found = await findScope(name);
      if (!found) throw new Error(`systemd unit not found: ${name}`);
      const r = await ctl(found.scope, ["restart", found.unit]);
      if (r.code !== 0) throw new Error(`systemctl restart failed: ${(r.stderr || r.stdout || "").trim()}`);
      return true;
    },

    // S3 (plan §1.2): env changes are written directly into the unit definition.
    async updateEnv(name, env) {
      const found = await findScope(name);
      if (!found) throw new Error(`systemd unit not found: ${name}`);
      const file = await unitFilePath(name, found.scope);
      let content;
      if (found.scope === "system") {
        const r = await rc("sudo", ["-n", "cat", file], { timeoutMs: 8000 });
        content = r.stdout;
        if (!content) throw new Error(`cannot read system unit ${file}: ${r.stderr || "empty"}`);
      } else {
        content = fs.readFileSync(file, "utf8");
      }
      for (const [k, v] of Object.entries(env)) {
        const re = new RegExp(`^Environment=${k}=.*$`, "m");
        const line = `Environment=${k}=${quoteArg(v)}`;
        if (re.test(content)) content = content.replace(re, line);
        else content = content.replace(/\[Service\]\n/, `[Service]\n${line}\n`);
      }
      if (found.scope === "system") {
        const w = await writeFilePrivileged(file, content, ctx.sudoOpts, ctx.log);
        if (!w.ok) throw new Error(`cannot rewrite system unit ${file}: ${w.err}`);
      } else {
        writeAtomic(file, content);
      }
      await ctl(found.scope, ["daemon-reload"]);
      return { unit: file, scope: found.scope };
    },

    async status(name) {
      const found = await findScope(name);
      if (!found) return "unknown";
      const r = await ctl(found.scope, ["is-active", found.unit]);
      const out = (r.stdout || "").trim();
      if (out === "active") return "running";
      if (out === "inactive" || out === "failed") return "stopped";
      return "unknown";
    },

    async logs(name, tail) {
      const found = await findScope(name);
      if (!found) return "";
      const n = String(tail || 50);
      const r = await ctl(found.scope, ["journalctl", "-u", found.unit, "-n", n, "--no-pager"]);
      return r.stdout || "";
    },
  };
}

module.exports = { createSystemdPlugin, unitContent, unitName };
