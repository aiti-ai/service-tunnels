"use strict";

// lib/prefetch.js - standalone prefetch stage (two-phase upgrade).
//
// Phase A of an upgrade: run `upgrade.prefetchCommands` (download / npm ci /
// build) while the parent keeps serving. It is deliberately independent of the
// assistant: no HTTP server, no expose, no parent handling - a long download
// must be startable from a panel button and must not require a browser window.
//
// One prefetch per machine at a time (`prefetch.lock`, pid-checked); the result
// is a small state file the assistant and the panel read back.
//
//   st upgrade prefetch --config <upgrade.json> [--detach] [--json]
//   st upgrade prefetch status [--json]

const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const { loadConfig } = require("./config");
const { runCommand } = require("./proc");
const { BASE_DIR, readLock } = require("./state-files");
const { ts } = require("./util");

function statePath(base) {
  return path.join(base || BASE_DIR(), "prefetch.json");
}

function lockPath(base) {
  return path.join(base || BASE_DIR(), "prefetch.lock");
}

function readState({ base } = {}) {
  try {
    return JSON.parse(fs.readFileSync(statePath(base), "utf8"));
  } catch {
    return null;
  }
}

function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e && e.code === "EPERM";
  }
}

// A lock whose pid is gone is stale (crashed prefetch): replacing it is safe.
function acquireLock({ base, pid = process.pid, now = new Date() } = {}) {
  const file = lockPath(base);
  try {
    const holder = JSON.parse(fs.readFileSync(file, "utf8"));
    const holderPid = Number(holder && holder.pid);
    if (Number.isInteger(holderPid) && holderPid !== pid && isAlive(holderPid)) {
      return { ok: false, holder, file };
    }
  } catch {
    // missing or unreadable -> free
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ pid, startedAt: now.toISOString() }), "utf8");
  return { ok: true, file, release: () => releaseLock(file, pid) };
}

function releaseLock(file, pid) {
  try {
    const holder = JSON.parse(fs.readFileSync(file, "utf8"));
    if (Number(holder && holder.pid) === pid) fs.rmSync(file, { force: true });
  } catch {
    // already gone
  }
}

function writeState(state, { base } = {}) {
  const file = statePath(base);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(state, null, 2)}\n`, "utf8");
  fs.renameSync(temp, file);
}

// Sequential, fail-fast, streamed to stdout (the caller tails it) and into the
// state file so a panel that opens later still sees where it stopped.
async function runPrefetch(argv = [], {
  base,
  stEntry,
  stdout = process.stdout,
  spawnDetached = defaultDetach,
} = {}) {
  const flags = parseArgs(argv);
  if (flags.status) {
    const state = readState({ base });
    if (flags.json) stdout.write(`${JSON.stringify({ ok: true, state })}\n`);
    else if (!state) stdout.write("No prefetch has run.\n");
    else {
      stdout.write(`prefetch: ${state.status}${state.target ? ` (target ${state.target})` : ""}\n`);
      if (state.startedAt) stdout.write(`  started: ${state.startedAt}\n`);
      if (state.finishedAt) stdout.write(`  finished: ${state.finishedAt}\n`);
      if (state.error) stdout.write(`  error: ${state.error}\n`);
    }
    return state && state.status === "failed" ? 1 : 0;
  }
  if (!flags.config) {
    stdout.write("upgrade prefetch --config <upgrade.json> [--detach] [--json]\n"
      + "upgrade prefetch status [--json]\n");
    return 2;
  }

  let cfg;
  try {
    // loadConfig returns { cfg, originalPath, originalDir }
    const loaded = loadConfig(flags.config);
    cfg = loaded && loaded.cfg ? loaded.cfg : loaded;
  } catch (e) {
    const message = e && e.message ? e.message : String(e);
    writeState({ status: "failed", error: message, finishedAt: ts() }, { base });
    stdout.write(`prefetch failed: ${message}\n`);
    return 1;
  }

  const commands = (cfg.upgrade && cfg.upgrade.prefetchCommands) || [];
  if (commands.length === 0) {
    stdout.write("this config declares no upgrade.prefetchCommands - nothing to do\n");
    return 0;
  }

  if (flags.detach) {
    const lock = acquireLock({ base });
    if (!lock.ok) {
      stdout.write(`another prefetch is running (pid ${lock.holder && lock.holder.pid})\n`);
      return 1;
    }
    lock.release();
    const child = spawnDetached([process.execPath, __filename, "run", "--config", flags.config], { base });
    stdout.write(`prefetch started in the background (pid ${child.pid})\n`);
    return 0;
  }

  const lock = acquireLock({ base });
  if (!lock.ok) {
    stdout.write(`another prefetch is running (pid ${lock.holder && lock.holder.pid});`
      + ` wait for it or follow \`st upgrade prefetch status\`\n`);
    return 1;
  }
  const startedAt = ts();
  const state = {
    status: "running",
    configPath: path.resolve(flags.config),
    target: (cfg.upgrade && cfg.upgrade.target) || null,
    commands: commands.length,
    startedAt,
    pid: process.pid,
    log: [],
  };
  writeState(state, { base });
  try {
    for (let index = 0; index < commands.length; index += 1) {
      const c = commands[index];
      const line = `$ ${c.cmd} ${(c.args || []).join(" ")}`;
      state.log.push(line);
      writeState(state, { base });
      stdout.write(`${line}\n`);
      const result = await runCommand(
        { cmd: c.cmd, args: c.args, cwd: c.cwd, env: c.env, pty: c.pty, ptyModule: null },
        (source, text) => {
          const entry = `[${source}] ${text}`;
          state.log.push(entry);
          if (state.log.length > 200) state.log.shift();
          writeState(state, { base });
          stdout.write(`${entry}\n`);
        },
      );
      if (result.timedOut) throw new Error(`prefetch command timed out: ${c.cmd}`);
      if (result.code !== 0) {
        throw new Error(`prefetch command failed: ${c.cmd} (exit=${result.code}${c.cwd ? `, cwd=${c.cwd}` : ""})`);
      }
    }
    writeState({ ...state, status: "done", finishedAt: ts() }, { base });
    stdout.write("prefetch done\n");
    return 0;
  } catch (e) {
    const message = e && e.message ? e.message : String(e);
    writeState({ ...state, status: "failed", error: message, finishedAt: ts() }, { base });
    stdout.write(`prefetch failed: ${message}\n`);
    return 1;
  } finally {
    lock.release();
  }
}

function defaultDetach(args, { base } = {}) {
  // Detached so the panel/ssh session that started it cannot take the download
  // down with it; output goes to a log next to the state file.
  const logFile = path.join(base || BASE_DIR(), "prefetch.log");
  fs.mkdirSync(path.dirname(logFile), { recursive: true });
  const out = fs.openSync(logFile, "a");
  const child = spawn(args[0], args.slice(1), { detached: true, stdio: ["ignore", out, out], windowsHide: true });
  child.unref();
  try {
    fs.closeSync(out);
  } catch {
    // ignore
  }
  return { pid: child.pid };
}

function parseArgs(argv) {
  const flags = {};
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "--config") flags.config = argv[++index];
    else if (token === "--detach") flags.detach = true;
    else if (token === "--json") flags.json = true;
    else if (token === "status") flags.status = true;
    else if (token === "run") continue;
    else if (token.startsWith("--")) throw new Error(`unknown option: ${token}`);
  }
  return flags;
}

// What the assistant (or a second panel) needs to know before committing: is a
// prefetch still running, and does it describe the target we are about to apply?
function prefetchStatus({ base } = {}) {
  const state = readState({ base });
  const lock = (() => {
    try {
      return JSON.parse(fs.readFileSync(lockPath(base), "utf8"));
    } catch {
      return null;
    }
  })();
  const running = Boolean(lock && Number.isInteger(Number(lock.pid)) && isAlive(Number(lock.pid)));
  const assistant = readLock();
  return { state, running, lock: running ? lock : null, assistantLock: assistant || null };
}

module.exports = { runPrefetch, prefetchStatus, readState, statePath, lockPath, parseArgs };

// `--detach` re-spawns this very file; without an entry point the child would
// load the module and exit without doing anything.
if (require.main === module) {
  runPrefetch(process.argv.slice(2)).then((code) => process.exit(code)).catch((e) => {
    process.stderr.write(`prefetch fatal: ${e && e.message ? e.message : e}\n`);
    process.exit(1);
  });
}
