// lib/util.js - small shared helpers (zero dependency).
"use strict";

const os = require("os");
const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");

const IS_WIN = process.platform === "win32";

// "5000" -> 5000ms; "60s" -> 60000; "10m" -> 600000; "2h" -> 7200000
function parseDuration(v, defMs) {
  if (v === undefined || v === null || v === "") return defMs;
  if (typeof v === "number") return v;
  const m = /^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h)?\s*$/i.exec(String(v));
  if (!m) throw new Error(`invalid duration: ${JSON.stringify(v)}`);
  const n = parseFloat(m[1]);
  const unit = (m[2] || "ms").toLowerCase();
  return Math.round(n * (unit === "s" ? 1000 : unit === "m" ? 60000 : unit === "h" ? 3600000 : 1));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function isAlive(pid) {
  if (!pid || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (_) { return false; }
}

// Atomic-ish write: write to temp file then rename over target (§0.5 of windows-compat:
// never "rename the old one away first"; if rename fails the original stays intact).
function writeAtomic(file, data) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.tmp`);
  fs.writeFileSync(tmp, data);
  try {
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch (_) { /* ignore */ }
    throw e;
  }
}

function readJsonSafe(file) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (_) { return null; }
}

function ts() { return new Date().toISOString(); }
function tsCompact(d) {
  const t = d || new Date();
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${t.getFullYear()}${p(t.getMonth() + 1)}${p(t.getDate())}-${p(t.getHours())}${p(t.getMinutes())}${p(t.getSeconds())}`;
}

// Tiny jsonpath: "$.version", "$.data.items[0].name"
function resolveJsonPath(obj, expr) {
  const clean = String(expr || "").replace(/^\$\.?/, "");
  if (!clean) return obj;
  let cur = obj;
  for (const seg of clean.split(".")) {
    const m = /^([^\[\]]+)((?:\[\d+\])*)$/.exec(seg);
    if (!m) throw new Error(`unsupported jsonpath segment: ${seg}`);
    const [, key, idxs] = m;
    cur = cur == null ? cur : cur[key];
    if (idxs) {
      for (const ix of idxs.match(/\[\d+\]/g)) {
        cur = cur == null ? cur : cur[parseInt(ix.slice(1, -1), 10)];
      }
    }
  }
  return cur;
}

function runCapture(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, {
      timeout: opts.timeoutMs || 8000,
      encoding: "buffer",
      windowsHide: true,
      ...opts.spawn,
    }, (err, stdout, stderr) => {
      const dec = (b) => { try { return b ? b.toString("utf8") : ""; } catch (_) { return ""; } };
      resolve({ code: err && err.code !== undefined ? err.code : (err ? 1 : 0), stdout: dec(stdout), stderr: dec(stderr), err });
    });
  });
}

// --- find the pid listening on a TCP port (three-platform dispatch; see windows-compat §1) ---
async function findPidByPort(port) {
  const p = parseInt(port, 10);
  if (!p) return null;
  if (IS_WIN) {
    // netstat -ano: status column stays ASCII "LISTENING" even on localized Windows.
    const r = await runCapture("netstat", ["-ano"], { timeoutMs: 6000 });
    for (const line of r.stdout.split(/\r?\n/)) {
      if (!/LISTENING/i.test(line)) continue;
      const cols = line.trim().split(/\s+/);
      if (cols.length < 4) continue;
      const local = cols[1];
      const m = /:(\d+)$/.exec(local);
      if (m && parseInt(m[1], 10) === p) return parseInt(cols[4], 10) || null;
    }
    return null;
  }
  // linux: ss -ltnp (may lack pid= without privileges) -> fallback lsof
  const ss = await runCapture("ss", ["-ltnp"], { timeoutMs: 6000 });
  for (const line of ss.stdout.split(/\r?\n/)) {
    if (!line.includes(`:${p} `) && !line.endsWith(`:${p}`)) continue;
    const m = /pid=(\d+)/.exec(line);
    if (m) return parseInt(m[1], 10);
  }
  const lsof = await runCapture("lsof", ["-t", "-iTCP:" + p, "-sTCP:LISTEN"], { timeoutMs: 6000 });
  const first = lsof.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0];
  return first ? parseInt(first, 10) : null;
}

// Kill a process; on win32 always tree-kill via taskkill (process.kill(SIGTERM) is a hard
// kill there and spares children). On posix SIGTERM first, escalate to SIGKILL after graceMs.
async function killPid(pid, { graceMs = 3000, tree = false } = {}) {
  if (!pid) return;
  if (IS_WIN) {
    await runCapture("taskkill", ["/PID", String(pid), "/T", "/F"], { timeoutMs: 8000 });
    return;
  }
  const kill = (sig) => { try { process.kill(tree ? -pid : pid, sig); } catch (_) { /* gone */ } };
  kill("SIGTERM");
  const deadline = Date.now() + graceMs;
  while (Date.now() < deadline) {
    if (!isAlive(pid)) return;
    await sleep(100);
  }
  kill("SIGKILL");
  await sleep(150);
}

/** Assistant state root: `SERVICE_TUNNELS_ASSISTANT_DIR` overrides ~/.svc-assistant
 *  (tests and embedders must not touch the operator's real directory). */
function assistantBaseDir() {
  const v = process.env.SERVICE_TUNNELS_ASSISTANT_DIR;
  return v && v.trim() ? v.trim() : require("path").join(require("os").homedir(), ".svc-assistant");
}

/** Parse `whoami /user /fo csv /nh` output: true only when the row's SID column is
 *  S-1-5-18 (LocalSystem). USERNAME/USERDOMAIN are not reliable tests - on WORKGROUP
 *  hosts the domain part is just the machine name - so the SID is authoritative. */
function isLocalSystemFromWhoami(text) {
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = /"((?:[^"]|"")*)"\s*,\s*"((?:[^"]|"")*)"/.exec(line);
    if (m && /^S-1-5-18$/i.test(m[2].replace(/""/g, '"').trim())) return true;
  }
  return false;
}

async function isLocalSystem() {
  if (!IS_WIN) return false;
  const r = await runCapture("whoami", ["/user", "/fo", "csv", "/nh"], { timeoutMs: 8000 });
  return isLocalSystemFromWhoami(r.stdout);
}

/** schtasks /Create failure caused by the caller's principal not being implicitly
 *  mappable (LocalSystem, service virtual accounts, gMSA): the locale-proof marker
 *  is the SCM-style "(16,8):UserId" column tag; the English phrase is a fallback. */
function isAccountMappingError(text) {
  const s = String(text || "");
  return /\(\d+,\d+\)\s*:\s*UserId/i.test(s) || /no mapping between account names/i.test(s);
}

/** schtasks /Create failures that a different create shape can survive:
 *  - implicit-account mapping (service principals): retry with /RU SYSTEM
 *  - access denied on /RL HIGHEST (non-elevated caller): retry without it */
function isHighestLevelDenied(text) {
  const s = String(text || "");
  // locale-proof: schtasks reports the failing column as (N,N):RunLevel or
  // (N,N):CreateTask; the English phrase is a fallback. A localized "access
  // denied" (e.g. 拒绝访问) carries no ASCII anchor, so the caller's own probe
  // ("can I ask for HIGHEST at all") is the only portable signal there.
  return /\(\d+,\d+\)\s*:\s*(?:RunLevel|CreateTask)/i.test(s) || /access is denied/i.test(s)
    || /拒绝访问/.test(s);
}

/** cmd bat wrapper for scheduled-task handoffs (the win-task plugin set-lines
 *  pattern): schtasks cannot hold env, and a task boots with a machine-default
 *  environment - the set lines carry the caller's env into the task so homedir/
 *  BASE_DIR-dependent code keeps resolving the same roots. Output appends to
 *  logFile to catch node-level failures before the child reroutes its own output;
 *  this must NOT be the child's own boot.log - cmd keeps the redirect target open
 *  for the child's whole lifetime and Windows answers the child's append with
 *  EBUSY (see the boot.log degrade in core.js). */
function batHandoffContent(env, cwd, cmd, logFile) {
  const sets = Object.entries(env || {}).map(([k, v]) => `set "${k}=${v}"`).join("\r\n");
  return [
    "@echo off",
    sets,
    cwd ? `cd /d "${cwd}"` : null,
    `${cmd} >> "${logFile}" 2>&1`,
  ].filter(Boolean).join("\r\n") + "\r\n";
}

module.exports = {
  IS_WIN,
  assistantBaseDir,
  isLocalSystem,
  isLocalSystemFromWhoami,
  isAccountMappingError,
  isHighestLevelDenied,
  batHandoffContent,
  parseDuration,
  sleep,
  isAlive,
  writeAtomic,
  readJsonSafe,
  ts,
  tsCompact,
  resolveJsonPath,
  runCapture,
  findPidByPort,
  killPid,
  homedir: () => os.homedir(),
};
