// run-app.ts — `sts run`: launch an arbitrary command and expose the port it binds.
//
// The whole flow is dependency-injected (spawn / discover / connect / sleep) so it
// is testable hermetically — see test/run-app.test.mjs. Design notes (Chinese):
// <internal workspace>/docs/service-tunnels-run-launch-plan.md
//
// Invariants:
//   - the command after `--` is passed as an ARGV ARRAY (no shell), except on
//     Windows where .cmd/.bat shims REQUIRE a shell (Node >= 18.20 EINVAL);
//   - the port is claimed only when it is BOTH inside the child's process tree
//     AND absent from the pre-spawn baseline (never a neighbour dev server);
//   - the readiness wait is one-shot and bounded (see plan §2.5: it is not a
//     state poller — no setInterval, and nothing survives the command);
//   - teardown always targets the whole process tree (POSIX process group,
//     Windows taskkill /T), never just the direct child.

import { spawn, type ChildProcess } from "node:child_process";
import { execFile } from "node:child_process";
import { connect } from "node:net";

// ============================================================================
// command resolution / quoting
// ============================================================================

export interface RunCommandSpec {
  cmd: string;
  args: string[];
  /** spawn through the platform shell (Windows .cmd/.bat shims only). */
  shell: boolean;
}

const WIN_SCRIPT_RE = /\.(cmd|bat)$/i;
const WIN_EXE_RE = /\.(exe|com)$/i;

/**
 * Decide how the command must be spawned.
 *
 * Windows: `npx`, `pnpm`, `yarn` are `.cmd` shims and cannot be spawned without
 * a shell (Node >= 18.20 throws EINVAL — see docs/windows-compat-lessons.md §0.1).
 * `lookup` (injected by the CLI: findOnPath/where.exe) tells us the real target's
 * extension; without it we fall back to "bare name => shim" on Windows.
 */
export function resolveRunCommand(
  argv: string[],
  opts: { platform?: NodeJS.Platform; lookup?: (name: string) => string | null } = {},
): RunCommandSpec {
  const cmd = argv[0];
  if (!cmd) throw new Error("run: empty command");
  const args = argv.slice(1);
  const platform = opts.platform ?? process.platform;
  if (platform !== "win32") return { cmd, args, shell: false };
  if (WIN_SCRIPT_RE.test(cmd)) return { cmd, args, shell: true };
  if (WIN_EXE_RE.test(cmd)) return { cmd, args, shell: false };
  // A path (has a separator) keeps its own extension: no shim guessing.
  if (cmd.includes("\\") || cmd.includes("/")) {
    return { cmd, args, shell: !WIN_EXE_RE.test(cmd) && !/\.[a-z0-9]+$/i.test(cmd) };
  }
  const resolved = opts.lookup?.(cmd) ?? null;
  if (resolved) {
    if (WIN_SCRIPT_RE.test(resolved)) return { cmd: resolved, args, shell: true };
    if (WIN_EXE_RE.test(resolved)) return { cmd: resolved, args, shell: false };
  }
  return { cmd, args, shell: true };
}

/** Quote one argument for the cmd.exe command line (only used when shell=true). */
export function quoteWinArg(a: string): string {
  if (a !== "" && !/[\s"&|<>^()%!,;=]/.test(a)) return a;
  // Double the backslashes preceding the closing quote (CreateProcess rules),
  // then escape embedded quotes.
  return `"${a.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1")}"`;
}

/**
 * Single command line for shell mode (Node joins argv with spaces unquoted, which breaks
 * paths with spaces).
 *
 * `%` is rejected on purpose: cmd.exe expands `%VAR%` even INSIDE double quotes, and there
 * is no escaping for it on a command line — a `--app-env X=%PATH%` would silently become
 * the machine's PATH. Failing closed keeps "the argv you typed is the argv that runs".
 */
export function shellLine(spec: RunCommandSpec): string {
  const tokens = [spec.cmd, ...spec.args];
  const percent = tokens.find((t) => t.includes("%"));
  if (percent !== undefined) {
    throw new Error(
      `cannot pass ${JSON.stringify(percent)} through the Windows shell: cmd.exe expands %VAR% even inside quotes. ` +
        `Use a .exe entry point, or put the value in --app-env with no % in it.`,
    );
  }
  return tokens.map(quoteWinArg).join(" ");
}

// ============================================================================
// spawn
// ============================================================================

export interface SpawnAppOptions {
  cwd?: string;
  env?: Record<string, string>;
  /** pipe stdout/stderr instead of inheriting them (--json: JSON on stdout only). */
  pipe?: boolean;
  /** where to forward piped output (default stderr; keeps stdout clean for --json). */
  pipeTarget?: NodeJS.WritableStream;
  platform?: NodeJS.Platform;
}

export interface SpawnedApp {
  pid: number;
  child: ChildProcess;
}

export function spawnApp(spec: RunCommandSpec, opts: SpawnAppOptions = {}): SpawnedApp {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ? { ...process.env, ...opts.env } : process.env;
  const stdio: "inherit" | ["ignore", "pipe", "pipe"] = opts.pipe ? ["ignore", "pipe", "pipe"] : "inherit";
  const child = spec.shell
    ? spawn(shellLine(spec), { shell: true, cwd: opts.cwd, env, stdio, windowsHide: true })
    : spawn(spec.cmd, spec.args, {
        cwd: opts.cwd,
        env,
        stdio,
        windowsHide: true,
        // POSIX: own process group so teardown can kill the whole tree with -pid.
        // Windows has no such concept (taskkill /T does the job).
        detached: platform !== "win32",
      });
  if (opts.pipe) {
    const target = opts.pipeTarget ?? process.stderr;
    child.stdout?.on("data", (c: Buffer) => target.write(c));
    child.stderr?.on("data", (c: Buffer) => target.write(c));
  }
  return { pid: child.pid ?? -1, child };
}

// ============================================================================
// port readiness (bounded, one-shot)
// ============================================================================

/** TCP connect probe — is something accepting on this port right now? */
export function probeTcp(port: number, timeoutMs = 400, host = "127.0.0.1"): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = connect({ port, host });
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(ok);
    };
    sock.once("connect", () => finish(true));
    sock.once("error", () => finish(false));
    sock.setTimeout(timeoutMs, () => finish(false));
  });
}

/** Loopback probe: try IPv4 then IPv6 (a server bound only to ::1 is common). */
export async function canConnectPort(port: number, timeoutMs = 400): Promise<boolean> {
  if (await probeTcp(port, timeoutMs, "127.0.0.1")) return true;
  return probeTcp(port, timeoutMs, "::1");
}

export interface WaitForPortDeps {
  /** Ports listening inside the child's process tree, INCLUDING the child itself
   *  (ports.ts `listListeningPorts("pid:<pid>")` — discovery.ts's rootPid scope
   *  excludes the root's own ports, so it cannot see a direct child server). */
  discover: (rootPid: number) => number[] | Promise<number[]>;
  canConnect?: (port: number) => Promise<boolean>;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  log?: (line: string) => void;
  /** grace before the first retry, doubling up to BACKOFF_MAX. */
  firstDelayMs?: number;
}

export interface WaitForPortOptions {
  child: ChildProcess;
  /** explicit --port: skip discovery, just wait until it accepts connections. */
  explicitPort?: number;
  /** ports that were already listening before we spawned (never claim these). */
  baseline?: number[];
  waitMs: number;
}

export type WaitForPortResult =
  | { ready: true; port: number; candidates: number[] }
  | {
      ready: false;
      reason: "exited" | "timeout";
      exitCode: number | null;
      signal: NodeJS.Signals | null;
      candidates: number[];
    };

const BACKOFF_MAX_MS = 500;

/**
 * Wait until the child's service accepts connections.
 *
 * One-shot and bounded by `waitMs` (plan §2.5): a single CLI readiness window,
 * not a long-lived state poller. Discovery is `force`-refreshed each attempt
 * (the library caches for 5s, which is too coarse for a startup window).
 */
export async function waitForAppPort(opts: WaitForPortOptions, deps: WaitForPortDeps): Promise<WaitForPortResult> {
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const canConnect = deps.canConnect ?? ((p: number) => canConnectPort(p));
  const log = deps.log ?? (() => {});
  const baseline = new Set(opts.baseline ?? []);
  const deadline = now() + Math.max(1, opts.waitMs);
  let delay = Math.max(50, deps.firstDelayMs ?? 120);
  let candidates: number[] = [];

  for (;;) {
    if (opts.child.exitCode !== null || opts.child.signalCode !== null) {
      return {
        ready: false,
        reason: "exited",
        exitCode: opts.child.exitCode,
        signal: opts.child.signalCode,
        candidates,
      };
    }
    if (opts.explicitPort != null) {
      if (await canConnect(opts.explicitPort)) {
        return { ready: true, port: opts.explicitPort, candidates: [opts.explicitPort] };
      }
    } else if (opts.child.pid && opts.child.pid > 0) {
      const inTree = (await Promise.resolve(deps.discover(opts.child.pid))).filter((p) => !baseline.has(p));
      candidates = [...new Set(inTree)].sort((a, b) => a - b);
      for (const port of candidates) {
        if (await canConnect(port)) {
          if (candidates.length > 1) log(`multiple candidate ports [${candidates.join(", ")}] — using ${port}`);
          return { ready: true, port, candidates };
        }
      }
    }
    if (now() >= deadline) {
      return {
        ready: false,
        reason: "timeout",
        exitCode: opts.child.exitCode,
        signal: opts.child.signalCode,
        candidates,
      };
    }
    await sleep(delay);
    delay = Math.min(BACKOFF_MAX_MS, Math.round(delay * 1.6));
  }
}

// ============================================================================
// teardown (whole process tree)
// ============================================================================

export interface StopAppDeps {
  platform?: NodeJS.Platform;
  kill?: (pid: number, signal: NodeJS.Signals | 0) => void;
  /** async external command runner (taskkill) → exit code. */
  run?: (cmd: string, args: string[]) => Promise<number>;
  graceMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

export interface StopAppResult {
  /** the tree was gone before escalation (graceful exit). */
  graceful: boolean;
  /** SIGKILL / taskkill /F was needed. */
  forced: boolean;
}

/** Default runner: async execFile (never blocks the event loop on taskkill). */
function defaultRun(cmd: string, args: string[]): Promise<number> {
  return new Promise((resolve) => {
    execFile(cmd, args, { windowsHide: true }, (err) => resolve(err ? 1 : 0));
  });
}

/**
 * Kill the child and everything it spawned.
 *
 * POSIX: the child was spawned detached => its own process group; negative pid
 * reaches grandchildren (npx → node → preview server). Windows: `process.kill`
 * does NOT touch descendants, so taskkill /T /F is the only correct teardown
 * (windows-compat-lessons.md §1).
 */
export async function stopAppTree(
  child: ChildProcess,
  opts: StopAppDeps = {},
): Promise<StopAppResult> {
  const platform = opts.platform ?? process.platform;
  const kill = opts.kill ?? ((pid: number, signal: NodeJS.Signals | 0) => process.kill(pid, signal));
  const run = opts.run ?? defaultRun;
  const graceMs = opts.graceMs ?? 3_000;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const pid = child.pid;
  const alive = () => child.exitCode === null && child.signalCode === null;

  if (!pid || pid <= 0) return { graceful: true, forced: false };

  if (platform === "win32") {
    // TerminateProcess semantics: no graceful path on Windows.
    const code = await run("taskkill", ["/PID", String(pid), "/T", "/F"]);
    return { graceful: false, forced: code === 0 || !alive() };
  }

  const signalTree = (signal: NodeJS.Signals) => {
    try {
      kill(-pid, signal); // process group
    } catch {
      try {
        kill(pid, signal); // group leader already gone → direct child
      } catch {
        /* already dead */
      }
    }
  };

  if (!alive()) return { graceful: true, forced: false };
  signalTree("SIGTERM");
  const deadline = Date.now() + graceMs;
  while (alive() && Date.now() < deadline) await sleep(50);
  if (!alive()) return { graceful: true, forced: false };
  signalTree("SIGKILL");
  return { graceful: false, forced: true };
}
