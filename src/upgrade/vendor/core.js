#!/usr/bin/env node
// core.js - upgrade assistant core (cross-platform prototype validated on
// CLI contract; batch A-F validated on 48/24/23). Exposes main(argv) for the st CLI
// facade and runs standalone via `node core.js --config <upgrade.json>`.
//
// PREPARE self-host isolation (plan §3.6): the boot process copies its own code into
// ~/.svc-assistant/run-<ts>/, spawns the copy (detached on POSIX; a one-shot schtasks
// task on win32 - sshd Job Objects reap session children), and exits; the copy continues
// the orchestration no matter what the upgrade does to the original directory.
"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");

const { loadConfig, writeResolvedConfig, ConfigError } = require("./lib/config");
const { createLog } = require("./lib/log");
const { createPlugins, probeAll, resolveManager } = require("./lib/plugins");
const { createOrchestrator } = require("./lib/orchestrate");
const { createHttpd } = require("./lib/httpd");
const { tryLoadPty } = require("./lib/proc");
const { copyAssistant, pruneRunDirs } = require("./lib/selfcopy");
const { BASE_DIR, readLock, writeLock, clearLock, lockIsStale } = require("./lib/state-files");
const { runCapture, sleep, ts, writeAtomic, isLocalSystem, isAccountMappingError, batHandoffContent, isHighestLevelDenied } = require("./lib/util");

const VERSION = "0.1.0-st";
const ASSISTANT_ROOT = __dirname;

function parseArgs(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--config" || a === "--manager" || a === "--port" || a === "--max-runtime" || a === "--st-entry" || a === "--expose-mode") {
      const key = a.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      flags[key] = argv[++i];
    } else if (a === "--tunnel-set") {
      // repeatable: k=v pairs handed to the expose step's `st expose --tunnel-set`.
      // An operator-selected provider (ngrok token, frpc server/post) needs them; the
      // assistant runs detached, so they must survive the isolation handoff too.
      (flags.tunnelSet = flags.tunnelSet || []).push(argv[++i]);
    } else if (a === "--no-expose") flags.noExpose = true;
    else if (a === "--yes") flags.yes = true;
    else if (a === "--resume") flags.resume = true;
    else if (a === "--abort") flags.abort = true;
    else if (a === "--cleanup-config") flags.cleanupConfig = true;
    else if (a === "--isolated") flags.isolated = true;
    else { console.error(`unknown argument: ${a}`); process.exit(2); }
  }
  return flags;
}

// best-effort service-tunnels expose (plan §3.9 M1 proxy); M2/M3 matrix validated in
// batch E (tunnel=ngrok credential-gated, portmap UPnP-dependent) - refined in Part 3 M3
/** Extract the first COMPLETE JSON object from a stream buffer.
 *  `st expose` stays alive while the tunnel is up (it is the tunnel's parent), so the
 *  answer cannot be read by waiting for the process to exit: the JSON is written once,
 *  early, and the process keeps running. Returns null while the object is incomplete.
 *  Brace matching respects strings and escapes, so a "}" inside an error message or a
 *  URL does not end the object early. */
function takeFirstJson(buf) {
  const start = buf.indexOf("{");
  if (start === -1) return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < buf.length; i++) {
    const c = buf[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; continue; }
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) {
        try { return { json: JSON.parse(buf.slice(start, i + 1)), end: i + 1 }; } catch { return null; }
      }
    }
  }
  return null;
}

async function runExpose(port, cfg, log, stEntry, mode, targetUrls, tunnelSets) {
  const exposeCfg = (cfg.assistant && cfg.assistant.expose) || {};
  const urls = targetUrls || [];
  if (exposeCfg === false) return { urls, cleanup: null };
  let child = null;
  let modeArg = mode || exposeCfg.mode || "proxy";
  // exposeMode may carry the tunnel provider as "tunnel:<provider>" (e.g.
  // "tunnel:bore" — the status-page expose chooser lets the user pick one;
  // ngrok is credential-gated so it is never a silent default)
  let tunnelProvider = "";
  if (modeArg.includes(":")) {
    const parts = modeArg.split(":");
    modeArg = parts[0];
    tunnelProvider = parts[1] || "";
  }

  let cmd = exposeCfg.cmd;
  let baseArgs = exposeCfg.args;
  if (!cmd) {
    if (stEntry && fs.existsSync(stEntry)) {
      // M3 (plan §10.4): self-call the very st CLI that launched us - no PATH or
      // local-checkout guessing; the expose goes through the st daemon like any
      // operator invocation.
      cmd = process.execPath;
      baseArgs = [stEntry, "expose"];
    } else if (process.env.PI_WEB_PKG_DIR) {
      // Service/task-launched hosts (SYSTEM, scrubbed PATH): the running install
      // may carry service-tunnels as a plain dependency, and the handoff bat's
      // env carry delivers PI_WEB_PKG_DIR to us - probe the install's own tree
      // before falling back to PATH/checkout guesses that never match here.
      const cand = path.join(process.env.PI_WEB_PKG_DIR, "node_modules", "service-tunnels", "dist", "cli.js");
      if (fs.existsSync(cand)) { cmd = process.execPath; baseArgs = [cand, "expose"]; }
    }
    if (!cmd) {
      // win32 has no `which`, and the npm global layout is %APPDATA%\npm\node_modules
      // (the POSIX `$HOME/workspace/...` guess never matches there). Both misses made
      // every Windows assistant skip its own expose and report "local URL only".
      // Explicit layouts first: a bare `where sts` hit is an extensionless npm shim
      // that Windows cannot spawn (ENOENT), while the real entry is dist/cli.js and
      // runs fine under node.
      const cands = [
        path.join(process.env.APPDATA || "", "npm", "node_modules", "service-tunnels", "dist", "cli.js"),
        path.join(process.env.ProgramFiles || "", "nodejs", "node_modules", "service-tunnels", "dist", "cli.js"),
        path.join(os.homedir(), "workspace", "service-tunnels", "dist", "cli.js"),
        path.join(process.env.HOME || "", "workspace", "service-tunnels", "dist", "cli.js"),
      ];
      for (const c of cands) {
        if (c && fs.existsSync(c)) { cmd = process.execPath; baseArgs = [c, "expose"]; break; }
      }
      if (!cmd) {
        const finder = process.platform === "win32" ? "where" : "which";
        for (const name of ["st", "sts", "service-tunnels"]) {
          const probe = await runCapture(finder, [name], { timeoutMs: 4000 });
          if (probe.code !== 0 || !probe.stdout.trim()) continue;
          for (const line of probe.stdout.trim().split(/\r?\n/)) {
            const hit = line.trim();
            if (/\.cmd$/i.test(hit)) { cmd = hit; baseArgs = ["expose"]; break; }
            if (/\.(js|mjs|cjs)$/i.test(hit)) { cmd = process.execPath; baseArgs = [hit, "expose"]; break; }
            if (process.platform !== "win32") { cmd = hit; baseArgs = []; break; }
          }
          if (cmd) break;
        }
      }
    }
    if (!cmd) {
      log.log("warn", "service-tunnels CLI not found (st not on PATH, local checkout missing) - skipping expose, local URL only");
      return { urls, cleanup: null };
    }
  }
  // `[]` is truthy: when the CLI was found through `which sts|service-tunnels` the
  // subcommand was never added to baseArgs, so `[...[], port, "--mode", …]` dropped
  // `expose` entirely and the CLI answered with usage text (silently, no URL).
  const args = baseArgs && baseArgs.length ? baseArgs : ["expose"];
  try {
    const { spawn } = require("child_process");
    const exposeArgs = [...args, String(port), "--mode", modeArg];
    if (modeArg === "tunnel" && tunnelProvider) exposeArgs.push("--tunnel", tunnelProvider);
    // Operator-supplied provider parameters (--tunnel-set k=v from `upgrade run`).
    // Secrets ride argv exactly like the CLI's own --tunnel-set; the assistant is a
    // local process in the same trust domain.
    for (const kv of tunnelSets || []) {
      if (typeof kv === "string" && /^[A-Za-z0-9_.-]+=/.test(kv)) exposeArgs.push("--tunnel-set", kv);
    }
    child = spawn(cmd, exposeArgs, {
      stdio: ["ignore", "pipe", "pipe"], windowsHide: true,
      ...(cmd.endsWith(".cmd") || cmd.endsWith(".bat") ? { shell: true } : {}),
    });
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    let buf = "";
    const emit = (u) => {
      if (u && !urls.some((x) => x.url === u)) { urls.push({ kind: "proxy", url: u }); log.log("ok", `expose URL: ${u}`); }
    };
    let jsonSeen = false;
    /** One JSON object per invocation {url, error, kind, retryAfterSec, …} — authoritative.
     *  `expose` keeps running while the tunnel is up, so this is evaluated on every chunk
     *  (the object is complete long before the process exits). */
    const consumeJson = (text) => {
      const taken = takeFirstJson(text);
      if (!taken) return false;
      if (jsonSeen) return true;
      jsonSeen = true;
      const parsed = taken.json;
      if (parsed.url) { emit(String(parsed.url)); return true; }
      // Failure: name the class first (that is what the operator can act on), then the log.
      const [headRaw, logRaw] = String(parsed.error || "").split("[provider log]");
      const head = (headRaw || "").trim();
      const kind = parsed.kind
        ? ` (${parsed.kind}${parsed.retryAfterSec ? `, retry in ~${Math.max(1, Math.round(Number(parsed.retryAfterSec) / 60))}min` : ""})`
        : "";
      log.log("warn", `expose failed${kind}: ${head.slice(0, 300) || "no reason given"}`);
      if (logRaw && logRaw.trim()) log.log("warn", `expose provider log: ${logRaw.trim().slice(-300)}`);
      return true;
    };
    child.stdout.on("data", (d) => {
      buf += d;
      consumeJson(buf);
      if (buf.length > 65536) buf = buf.slice(-8192);
    });
    // Fallback for an older st (plain "URL: …" line) or a custom expose command that
    // prints human text: scan once the process is gone.
    child.on("close", () => {
      if (consumeJson(buf) || jsonSeen) return;
      const text = buf.replace(/"[^"]*"/g, " ");
      if (/error|failed|rejected/i.test(text)) return;
      for (const m of buf.matchAll(/https?:\/\/[^\s"']+/g)) {
        emit(m[0].replace(/[),.]+$/, ""));
      }
    });
    child.stderr.on("data", (d) => log.log("warn", `expose: ${String(d).trim().slice(0, 200)}`));
    child.on("error", (e) => log.log("warn", `expose spawn failed: ${e.message} (continuing local-only)`));
  } catch (e) {
    log.log("warn", `expose failed: ${e.message} (continuing local-only)`);
  }
  return {
    urls,
    cleanup: child ? async () => { try { child.kill("SIGTERM"); } catch (_) { /* ignore */ } } : null,
  };
}

async function main(argv, opts = {}) {
  const flags = parseArgs(argv || []);
  if (opts.stEntry) flags.stEntry = opts.stEntry;

  // ---------- load config (fail-fast with the full problem list, plan §3.2) ----------
  if (!flags.config) { console.error("core: --config <upgrade.json> is required"); process.exit(2); }
  const configPath = path.resolve(flags.config);
  let loaded;
  try {
    loaded = loadConfig(configPath);
  } catch (e) {
    console.error(e instanceof ConfigError ? e.message : e.message);
    process.exit(2);
  }
  let cfg = loaded.cfg;
  if (flags.maxRuntime) {
    const { parseDuration } = require("./lib/util");
    cfg.assistant.maxRuntimeMs = parseDuration(flags.maxRuntime, "10m");
  }

  // ---------- leftover lock handling (plan §3.5) ----------
  if (!flags.isolated) {
    const stale = lockIsStale();
    if (stale && stale.ownerAlive) {
      console.error(`another assistant run is active (pid ${stale.lock.pid}, phase ${stale.lock.phase}) - refusing to start`);
      process.exit(3);
    }
    if (stale && !stale.ownerAlive) {
      console.error(`leftover upgrade lock found (phase=${stale.lock.phase}, runDir=${stale.lock.runDir})`);
      console.error(`  choose recovery: --resume (continue from phase) or --abort (roll back + restore parent)`);
      if (!flags.resume && !flags.abort) process.exit(3);
    }
  }

  // ---------- self-host isolation handoff (skipped when already the isolated copy) ----------
  if (!flags.isolated) {
    const runDir = path.join(BASE_DIR(), `run-${ts().replace(/[-:]/g, "").replace(/\..+$/, "")}`);
    const copy = copyAssistant(ASSISTANT_ROOT, runDir);
    const cfgCopy = writeResolvedConfig(cfg, path.join(runDir, "upgrade.json"), loaded.originalPath);
    const carry = ["--isolated", "--config", cfgCopy];
    for (const k of ["manager", "port", "maxRuntime", "exposeMode"]) if (flags[k]) carry.push(`--${k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())}`, flags[k]);
    for (const k of ["noExpose", "yes", "resume", "abort", "cleanupConfig"]) if (flags[k]) carry.push(`--${k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())}`);
    for (const kv of flags.tunnelSet || []) carry.push("--tunnel-set", kv);
    // M3: the child re-calls this very st CLI for expose - carry the entry when the
    // boot process IS the st CLI (dist/cli.js), not a standalone core.js run.
    const entry = argv && argv.stEntry;
    if (entry) carry.push("--st-entry", entry);

    const { spawn } = require("child_process");
    const bootLog = path.join(runDir, "boot.log");
    let childPid = null;
    if (process.platform === "win32") {
      // sshd wraps session children in a Job Object that kills the whole tree when the
      // command exits (batch C): neither detached spawn nor Start-Process survives.
      // A one-shot scheduled task runs under the Task Scheduler service - outside the
      // job - exactly the native pi-web idiom on such machines. /TR quoting = SCM
      // ImagePath rules (quoted exe + args), same pattern that fixed sc create.
      const esc = (s) => (/\s/.test(s) ? `"${s}"` : s);
      const childJs = path.join(runDir, "core.js");
      const tr = `${esc(process.execPath)} ${esc(childJs)} ${carry.map(esc).join(" ")}`;
      const taskName = `svc-assistant-run-${Date.now()}`;
      const run = (args) => runCapture("schtasks.exe", args, { timeoutMs: 15000 });
      // LocalSystem callers (SID S-1-5-18 - USERDOMAIN is the machine name on
      // WORKGROUP hosts, so the SID is the only reliable test) cannot be implicitly
      // mapped by schtasks: /Create dies with "(16,8):UserId" unless /RU SYSTEM is
      // given. A SYSTEM task also boots with a machine-default env
      // (USERPROFILE=systemprofile), so the caller's env - SERVICE_TUNNELS_ASSISTANT_DIR
      // et al., which BASE_DIR resolution depends on - is carried through a
      // set-lines bat (the win-task plugin pattern); schtasks itself cannot hold env.
      const bat = path.join(runDir, "handoff.bat");
      // hostowner supplies /RL HIGHEST only when the caller can request it: a
      // non-elevated caller gets "access is denied" on /RL HIGHEST alone.
      const createArgs = (asSystem, highest) => {
        const args = ["/Create", "/TN", taskName];
        if (asSystem) {
          writeAtomic(bat, batHandoffContent(process.env, runDir, tr, path.join(runDir, "boot-task.log")));
          args.push("/TR", `"${bat}"`);
        } else {
          args.push("/TR", tr);
        }
        args.push("/SC", "ONCE", "/ST", "23:59");
        if (highest) args.push("/RL", "HIGHEST");
        if (asSystem) args.push("/RU", "SYSTEM");
        return [...args, "/F"];
      };
      const out = (r) => `${r.stderr || ""}\n${r.stdout || ""}`;
      let asSystem = await isLocalSystem();
      let mk = await run(createArgs(asSystem, true));
      if (mk.code !== 0 && !asSystem && isAccountMappingError(out(mk))) {
        // some other service principals (virtual accounts, gMSA) are not implicitly
        // mappable either - one retry as SYSTEM, the field-proven workaround
        asSystem = true;
        mk = await run(createArgs(true, true));
      }
      if (mk.code !== 0 && !asSystem) {
        // non-elevated host owner: HIGHEST needs admin rights, the handoff itself
        // does not - degrade instead of exiting after materializing run-<ts>/.
        // Retry unconditionally rather than matching the error text: schtasks
        // localizes it, and on a Chinese Windows the GBK bytes decode as
        // mojibake under UTF-8, so no phrase (English or Chinese) is reliable.
        // If the failure was something else, the retry fails too and its error
        // is reported below - nothing is masked.
        mk = await run(createArgs(false, false));
      }
      if (mk.code !== 0) {
        console.error(`[assistant] handoff task create failed: ${(mk.stderr || mk.stdout || "").trim().slice(0, 200)}`);
        process.exit(1);
      }
      const rn = await run(["/Run", "/TN", taskName]);
      if (rn.code !== 0) {
        console.error(`[assistant] handoff task run failed: ${(rn.stderr || rn.stdout || "").trim().slice(0, 200)}`);
        await run(["/Delete", "/TN", taskName, "/F"]);
        process.exit(1);
      }
      // definition removal does not kill the running instance
      await run(["/Delete", "/TN", taskName, "/F"]);
      console.log(`[assistant] handoff via scheduled task ${taskName} (pid unknown by design)`);
    } else {
      const child = spawn(process.execPath, [path.join(runDir, "core.js"), ...carry], {
        detached: true, stdio: "ignore", cwd: runDir,
      });
      child.unref();
      childPid = child.pid;
    }
    console.log(`[assistant] isolated run dir: ${runDir} (${copy.files} files copied)`);
    if (childPid) console.log(`[assistant] handed off to pid ${childPid}; boot log: ${bootLog}`);
    else console.log(`[assistant] handed off via scheduled task; boot log: ${bootLog}`);
    if (flags.cleanupConfig) { try { fs.unlinkSync(configPath); } catch (_) { /* ignore */ } }
    process.exit(0);
  }

  // ================= isolated copy continues here =================
  const runDir = __dirname;
  // Route all boot output into boot.log ourselves (the handoff spawn used stdio
  // ignore). A bat-based handoff (`cmd /c ... >> boot.log`) still holds the same
  // file open for its duration, and Windows refuses a second handle with EBUSY -
  // that must degrade to stderr, never kill the isolated boot (2026-12-01: a
  // SYSTEM handoff died here and the assistant never came up).
  let bootFd = null;
  try {
    bootFd = fs.openSync(path.join(runDir, "boot.log"), "a");
  } catch (_) {
    bootFd = null; // locked by the parent's redirection - keep running
  }
  const writeBoot = (s) => {
    if (bootFd === null) {
      try { process.stderr.write(String(s)); } catch (_) { /* ignore */ }
      return;
    }
    try { fs.writeSync(bootFd, String(s)); } catch (_) { /* ignore */ }
  };
  process.stderr.write = writeBoot;
  console.log = writeBoot;
  console.error = writeBoot;
  const log = createLog(runDir);
  log.log("info", `upgrade-assistant ${VERSION} (isolated copy) runDir=${runDir}`);
  // capture the leftover lock BEFORE our own boot writeLock overwrites its phase snapshot
  const leftoverLock = (flags.resume || flags.abort) ? readLock() : null;
  if (flags.resume || flags.abort) {
    log.log("warn", `${flags.resume ? "resume" : "abort"} recovery requested (leftover phase: ${leftoverLock && leftoverLock.phase})`);
  }

  // token + random port (plan §3.4)
  const token = crypto.randomBytes(24).toString("hex");
  writeAtomic(path.join(runDir, ".assistant-token"), token);
  fs.chmodSync(path.join(runDir, ".assistant-token"), 0o600);

  const ptyModule = tryLoadPty(ASSISTANT_ROOT);
  if (!ptyModule && (cfg.parent.start && cfg.parent.start.pty)) {
    log.log("warn", "node-pty not available - degrading parent spawn to plain pipes (config asked for pty)");
  }

  // ---------- plugin selection ----------
  const plugins = createPlugins({ log, assistantRoot: ASSISTANT_ROOT, sudoOpts: { askPass: cfg.service && cfg.service.sudoAskPass }, onConsole: (s, l) => log.consoleLine(s, l), ptyModule });
  const availability = await probeAll(plugins, log);
  log.log("info", `plugin availability: ${JSON.stringify(availability)}`);
  let manager;
  try {
    // upgrade plan: manual form owns its own start/stop (byPort + spawn): no service manager needed
    // register-service plan: parent.start is only rollback capital - a REAL manager is
    // required (platform chain: linux systemd -> unitup -> manual, etc.)
    const explicit = flags.manager || (cfg.service && cfg.service.manager);
    const fallback = cfg.plan === "register-service" ? undefined : (cfg.parent.start ? "manual" : undefined);
    manager = await resolveManager(plugins, availability, explicit || fallback, process.platform, log);
  } catch (e) {
    log.log("err", e.message);
    process.exit(2);
  }
  log.log("info", `service manager: ${manager.id}`);

  // shared access-URL list (filled during SWAP_ASS/SHOW_ACCESS, read by /status)
  const urls = [];
  let exposeCleanup = null;

  // ---------- management HTTP server (random port) ----------
  const httpd = await createHttpd({
    port: flags.port ? parseInt(flags.port, 10) : 0,
    token, log,
    cfg,
    assistantRoot: ASSISTANT_ROOT,
    statusPageFile: path.join(ASSISTANT_ROOT, "lib", "status-page.html"),
    urls,
    selfMeta: {
      version: VERSION, runDir, pid: process.pid, manager: manager.id, startedAt: ts(),
      // source page (url + title of the pi-web page that launched this assistant);
      // passed through systemd-run --setenv by the launcher extension
      source: process.env.ASSISTANT_SOURCE_URL ? { url: process.env.ASSISTANT_SOURCE_URL, title: process.env.ASSISTANT_SOURCE_TITLE || null } : null,
    },
    orch: null, orchestrator: null, // wired below
  });
  writeAtomic(path.join(runDir, ".assistant-port"), String(httpd.port));
  log.log("ok", `management API on http://127.0.0.1:${httpd.port} (token in .assistant-token)`);

  // ---------- orchestrator ----------
  const orchestrator = createOrchestrator({
    cfg, log, manager, plugins, availability,
    runDir, ptyModule,
    urls, // filled by SHOW_ACCESS below (same array reference)
    exposeCleanup: () => { if (exposeCleanup) return exposeCleanup(); },
    onConsole: (src, line) => log.consoleLine(src, line),
  });
  const orch = orchestrator.orch;

  // wire status snapshots for the API (deps.orchestrator/deps.orch were null placeholders)
  httpd.wire({ orch, orchestrator });

  // ---------- SWAP_ASS + SHOW_ACCESS ----------
  log.phaseSet("PREPARE", "done", "config validated + isolated copy running", Date.now() - 800);
  const tSwap = Date.now();
  log.phaseSet("SWAP_ASS", "run", null, tSwap);
  if (!flags.noExpose) {
    const ex = await runExpose(httpd.port, cfg, log, flags.stEntry, flags.exposeMode, urls, flags.tunnelSet);
    urls.push({ kind: "local", url: `http://127.0.0.1:${httpd.port}/?tk=${token}` });
    // ex.urls === urls (same reference when targetUrls is passed): the expose
    // runner pushes directly into the caller's array — a copy-back loop here
    // would iterate the array while pushing into it and explode to 2^32-1.
    exposeCleanup = ex.cleanup;
  } else {
    urls.push({ kind: "local", url: `http://127.0.0.1:${httpd.port}/?tk=${token}` });
  }
  writeLock({ runDir, configPath: loaded.originalPath, phase: "SWAP_ASS", state: "done", port: httpd.port });
  log.phaseSet("SWAP_ASS", "done", `${urls.length} url(s)`, tSwap);
  log.phaseSet("SHOW_ACCESS", "done", urls.map((u) => u.url).join(" | "), Date.now());
  for (const u of urls) writeBoot(`[assistant] access: ${u.url}\n`);

  // ---------- lock recovery paths ----------
  if (flags.abort) {
    log.log("warn", "--abort: rolling back leftover run and restoring parent");
    const ok = await orchestrator.rollbackOnly();
    log.log(ok ? "ok" : "err", ok ? "abort rollback completed" : "abort rollback failed (see events)");
    clearLock();
    await orchestrator.stopSelf({ finalState: ok ? "ABORTED" : "FAILED", manual: true });
    return;
  }
  if (flags.resume) {
    const phase = leftoverLock && leftoverLock.phase;
    log.log("warn", `--resume: continuing from phase ${phase}`);
    const MAIN = ["STOP_PARENT", "UPGRADE", "RESTART_PARENT", "VERIFY"];
    if (phase && MAIN.includes(phase)) {
      // restart the flow from the recorded phase: earlier main steps are replayed as done
      orchestrator.resumeFrom(MAIN.indexOf(phase));
      orchestrator.runUpgrade().catch((e) => log.log("err", `runUpgrade crashed: ${e.message}`));
    } else {
      log.log("info", "nothing to resume (phase was terminal) - use the UI to trigger an upgrade");
    }
  }

  // ---------- signals + max-runtime ----------
  orchestrator.armMaxRuntime();
  let shuttingDown = false;
  const onSignal = async (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log.log("warn", `${sig} received - stopping assistant (keepParent=${cfg.onAssistantExit})`);
    await orchestrator.stopSelf({ finalState: "ABORTED", manual: true });
    process.exit(0);
  };
  process.on("SIGINT", () => onSignal("SIGINT"));
  process.on("SIGTERM", () => onSignal("SIGTERM"));

  // ---------- arm: wait for POST /upgrade (or auto-start) ----------
  const armedAction = cfg.plan === "restart-service" ? "Restart service"
    : cfg.plan === "stop-service" ? "Stop service"
    : cfg.plan === "unregister-service" ? "Unregister service"
    : cfg.plan === "register-service" ? "Register & switch"
    : "Trigger upgrade";
  log.log("info", `assistant armed - open the status page and press "${armedAction}" (plan ${cfg.plan || "upgrade"}${cfg.upgrade.target ? `, target ${cfg.upgrade.target}` : ""})`);
  if (cfg.assistant.autoStart) {
    await sleep(1500);
    log.log("info", "autoStart=true - starting upgrade");
    orchestrator.runUpgrade().catch((e) => log.log("err", `runUpgrade crashed: ${e.message}`));
  }
}

// Standalone prefetch stage (`st upgrade prefetch`): phase A of the two-phase
// upgrade, runnable without the assistant/HTTP page. Implemented in its own
// module so the boot path above stays untouched.
async function prefetchOnly(argv, opts = {}) {
  // eslint-disable-next-line global-require
  const { runPrefetch } = require("./lib/prefetch");
  return runPrefetch(argv, { stEntry: opts.stEntry });
}

module.exports = { main, prefetchOnly, VERSION, parseArgs };

if (require.main === module) {
  const selfArgv = process.argv.slice(2);
  const entry = process.argv[1] && path.basename(process.argv[1]) === "cli.js" ? process.argv[1] : undefined;
  main(selfArgv, { stEntry: entry }).catch((e) => {
    console.error(`[assistant] fatal: ${e.message}`);
    console.error(e && e.stack || "(no stack captured)");
    process.exit(1);
  });
}
