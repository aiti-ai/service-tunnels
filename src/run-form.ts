// run-form.ts - how a server process is hosted: run-form detection, manager
// classification, and the control commands that drive stop/start/restart per
// manager. Consumed by the aiti-updater extension and the lifecycle demos.
//
// Dependency-free: every external effect is injectable via RunFormDeps, so the
// whole classifier is testable hermetically (see test/run-form.test.mjs).
//
// Design invariants (plan: pi-work docs/service-tunnels-run-form-lib-plan.md):
//   - detection reads LIVE system state only (SCM Win32_Service/PathName,
//     cgroup, plists, supervisorctl status, pm2 jlist) — registration origin
//     (st register vs manual nssm/sc install) is irrelevant;
//   - managedBy values align with the st plugin ids that can drive them
//     (systemd/launchd/win-task/win-service/pm2/supervisor) plus report-only
//     real-world managers (supervisord-without-supervisorctl, cron, container,
//     runit, s6);
//   - control is null whenever no manager can drive the process in place
//     (cron/container/runit/s6/manual) — consumers must refuse auto-orchestration;
//   - all commands are execFile-safe argv arrays; system-derived names
//     (task/label/program/unit) are never interpolated into shell text.

import { existsSync, statSync } from "node:fs";
import { dirname, join as pathJoin } from "node:path";

// ============================================================================
// types
// ============================================================================

export interface ControlCommand {
  cmd: string;
  args: string[];
  timeout?: string;
}

export interface ServiceControl {
  target: string;
  stop?: ControlCommand;
  start?: ControlCommand;
  restart?: ControlCommand;
  privilege?: "system" | "user";
}

export type SelfRunFormKind =
  | "windows-service"
  | "systemd"
  | "launchd"
  | "win-task"
  | "supervisor"
  | "pm2"
  | "manual";

export interface SelfRunForm {
  kind: SelfRunFormKind;
  serviceName: string | null;
  managedBy: string | null;
  isContainer: boolean;
  scmFlavor: "nssm" | "native" | null;
  nssmPath: string | null;
  control: ServiceControl | null;
  /** non-fatal observations (ambiguous matches, unusable CLIs, orphan hints) */
  hints?: string[];
}

// ============================================================================
// guarded command runner (operator-config st CLI strictness + hardcoded
// system-tool allowlist; migrated from the aiti-updater extension)
// ============================================================================

const SYSTEM_CMD_NAMES = new Set([
  "systemctl", "bash", "ps", "lsof", "launchctl",
  "powershell.exe", "net.exe", "where.exe", "sc.exe", "schtasks.exe",
  "pm2", "pm2.cmd", "supervisorctl", "supervisorctl.exe", "nssm.exe",
]);

const systemCmdCache = new Map<string, string>();

export interface ResolveSystemCmdOpts {
  env?: Record<string, string | undefined>;
  isFile?: (path: string) => boolean;
  delimiter?: string;
}

/** Resolve a bare allowlisted system command through PATH; returns an absolute
 *  path (cached) or null. Bare names outside the allowlist always resolve to
 *  null so operator-config values (st CLI) keep their absolute-path guard. */
export function resolveSystemCmd(name: string, opts: ResolveSystemCmdOpts = {}): string | null {
  const env = opts.env ?? process.env;
  const cached = systemCmdCache.get(name);
  if (cached) return cached;
  if (!SYSTEM_CMD_NAMES.has(name)) return null;
  const isFile = opts.isFile ?? ((p: string) => { try { return statSync(p).isFile(); } catch { return false; } });
  const delimiter = opts.delimiter ?? (process.platform === "win32" ? ";" : ":");
  for (const dir of (env.PATH || "").split(delimiter)) {
    if (!dir) continue;
    const cand = joinPath(dir, name);
    if (isFile(cand)) { systemCmdCache.set(name, cand); return cand; }
  }
  return null;
}

/** Test hook: clear the resolveSystemCmd PATH cache between hermetic cases. */
export function clearSystemCmdCache(): void {
  systemCmdCache.clear();
}

/** Minimal path join (dependency-free, both separators tolerated). */
function joinPath(dir: string, name: string): string {
  return dir.endsWith("/") || dir.endsWith("\\") ? dir + name : dir + "/" + name;
}

export interface GuardedRunnerOpts {
  env?: Record<string, string | undefined>;
  isFile?: (path: string) => boolean;
  /** the actual spawn: (file, argv) -> result. Tests inject a fake. */
  exec?: (cmd: string, args: string[], opts?: { timeoutMs?: number }) => Promise<RunnerResult>;
  timeoutMs?: number;
}

export interface RunnerResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** The spawn guard: the st CLI is operator config (updater-settings /
 *  AITI_ST_CLI / auto-discovery) and is only ever spawned as a verified
 *  regular file at an absolute path — never the raw config value. Hardcoded
 *  system tools passed by bare name resolve through the allowlisted PATH
 *  lookup. Everything else is rejected with the same guard error. */
export function createGuardedRunner(opts: GuardedRunnerOpts = {}) {
  const env = opts.env ?? process.env;
  const isFile = opts.isFile ?? ((p: string) => { try { return statSync(p).isFile(); } catch { return false; } });
  const exec = opts.exec ?? defaultExec;
  const timeoutMs = opts.timeoutMs ?? 120_000;
  return async function run(cmd: string, args: string[]): Promise<RunnerResult> {
    const resolved = isAbsolute(cmd) ? cmd : resolveSystemCmd(cmd, { env, isFile });
    if (!resolved) return { code: 1, stdout: "", stderr: `st cli path is not absolute: ${cmd}` };
    try {
      if (!isFile(resolved)) return { code: 1, stdout: "", stderr: `st cli is not a regular file: ${resolved}` };
    } catch {
      return { code: 1, stdout: "", stderr: `st cli not found: ${cmd}` };
    }
    // JS entry (dist/cli.js): exec via node — the file carries a shebang but
    // local checkouts are usually NOT +x (published bin shims are)
    const isJs = /\.(js|mjs|cjs)$/i.test(resolved);
    const [exe, argv] = isJs ? [(env.node || process.execPath), [resolved, ...args]] : [resolved, args];
    return exec(exe, argv, { timeoutMs });
  };
}

function isAbsolute(p: string): boolean {
  return p.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(p);
}

async function defaultExec(cmd: string, args: string[], opts?: { timeoutMs?: number }): Promise<RunnerResult> {
  // lazy import keeps this module importable in restricted test sandboxes
  const { execFile } = await import("node:child_process");
  return new Promise((resolve) => {
    execFile(cmd, args, { encoding: "utf8", timeout: opts?.timeoutMs ?? 120_000, windowsHide: true }, (err, stdout, stderr) => {
      const code = err && typeof (err as { code?: unknown }).code === "number" ? (err as unknown as { code: number }).code : err ? 1 : 0;
      resolve({ code, stdout: String(stdout || ""), stderr: String(stderr || "") });
    });
  });
}

/** Convenience: a runner bound to the default exec with injectable env. */
export function createSystemRunner(opts: GuardedRunnerOpts = {}) {
  return createGuardedRunner(opts);
}

/** True when the st runtime at <stCli> ships the plugin for <id>: the plugin
 *  file sits beside its siblings in the runtime dist tree (stCli ->
 *  <dist>/upgrade/vendor/lib/plugins/<id>.js). Upgrade configs must only name
 *  managers whose plugin the runtime actually carries (capability gate) —
 *  an older st binary would otherwise reject the config at execution time. */
export function pluginProvidedAt(stCli: string, id: string, existsFn: (p: string) => boolean = existsSync): boolean {
  if (!stCli || !id) return false;
  const distDir = dirname(stCli); // .../service-tunnels/dist
  return existsFn(pathJoin(distDir, "upgrade", "vendor", "lib", "plugins", `${id}.js`));
}

// ============================================================================
// cgroup / process probes (migrated from the aiti-updater extension)
// ============================================================================

/** Extract the systemd unit name from /proc/<pid>/cgroup content: the innermost
 *  `.service` segment (a delegated unit runs inside a subgroup of its unit
 *  cgroup); session scopes and unit-less cgroups yield null. Exported for
 *  tests: /proc files carry a trailing newline and JS `$` anchors do not match
 *  before it, so the previous anchor-based regex silently never matched real
 *  input and systemd-run servers were misreported as bare processes. */
export function systemdUnitFromCgroup(content: string): string | null {
  const segments = content.trim().split("/");
  for (let i = segments.length - 1; i >= 0; i--) {
    const seg = segments[i];
    if (seg !== undefined && seg.endsWith(".service") && !seg.startsWith("session-")) return seg;
  }
  return null;
}

export interface AncestorEntry {
  pid: number;
  comm: string;
  cmdline: string;
  ppid: number;
}

export interface PortProbeDeps {
  run: (cmd: string, args: string[]) => Promise<RunnerResult>;
}

/** Listener pid on <port>, per platform. Returns null when nothing listens or
 *  the platform probe fails — callers report state "free" either way. */
export async function probeListenerPid(platform: string, port: number, run: PortProbeDeps["run"]): Promise<number | null> {
  // port is config/request-derived: pin it to a real TCP port number before it
  // may appear in any command text below (digits-only after this point).
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
  try {
    if (platform === "win32") {
      const r = await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        `(Get-NetTCPConnection -LocalPort ${p} -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1).OwningProcess`]);
      return parseIntSafe(String(r.stdout || ""));
    }
    if (platform === "darwin") {
      const r = await run("lsof", ["-nP", `-iTCP:${p}`, "-sTCP:LISTEN", "-t"]);
      return parseIntSafe(String(r.stdout || "").split("\n")[0] ?? "");
    }
    // linux: ss-based pid lookup (same script the assistant uses)
    const r = await run("bash", ["-c", `ss -tlnp 2>/dev/null | grep ":${p} " | grep -oP 'pid=\\K[0-9]+' | head -1`]);
    return parseIntSafe(String(r.stdout || ""));
  } catch {
    return null;
  }
}

/** win32: SCM service owning <pid>'s ancestor chain, Name/State/PathName.
 *  PathName is the ExecStart equivalent (for NSSM it shows the nssm.exe
 *  command line — the app lives in the registry, so name match alone decides
 *  same-condition). */
export function buildWinServiceProbeScript(startPid: number, props = "Name, State"): string {
  // Shared infrastructure hosts are EXCLUDED from the match: a schtasks-launched
  // server's chain reaches the Task Scheduler's shared svchost, and an
  // ssh-launched server's chain reaches the sshd service — matching either
  // would attribute the server to a service that does not host it
  // (sc stop Schedule = disaster; "serviceName: sshd" breaks take-over flows).
  const infra = ["services.exe", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "lsass.exe", "svchost.exe", "sshd.exe"];
  return [
    `$excl = @('${infra.join("','")}')`,
    "$chain = @{}",
    `$cur = ${startPid}`,
    "for ($i = 0; $i -lt 8 -and $cur; $i++) {",
    '  $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$cur" | Select-Object -First 1',
    "  if (-not $proc) { break }",
    '  $chain[[string]$proc.ProcessId] = [string]$proc.Name',
    "  $cur = $proc.ParentProcessId",
    "}",
    "$ids = @($chain.Keys | Where-Object { $excl -notcontains $chain[$_] } | ForEach-Object { [int]$_ })",
    `Get-CimInstance Win32_Service | Where-Object { $ids -contains [int]$_.ProcessId } | Select-Object -First 1 ${props} | ConvertTo-Json -Compress`,
  ].join("; ");
}

export interface WinServiceOwner {
  name: string;
  state?: string;
  pathName?: string;
}

export async function winServiceOwnerOf(run: PortProbeDeps["run"], pid: number): Promise<WinServiceOwner | null> {
  let out = "";
  try {
    const r = await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", buildWinServiceProbeScript(pid, "Name, State, PathName")]);
    out = String(r.stdout || "");
  } catch {
    return null;
  }
  try {
    const j = JSON.parse(out.trim()) as { Name?: string; State?: string; PathName?: string } | Array<{ Name?: string; State?: string; PathName?: string }>;
    const svc = Array.isArray(j) ? j[0] : j;
    if (svc && svc.Name) return { name: String(svc.Name), state: svc.State ? String(svc.State) : undefined, pathName: svc.PathName ? String(svc.PathName) : undefined };
  } catch { /* no owning service → bare */ }
  return null;
}

/** Per-process command line: Win32_Process.CommandLine (win32) / ps (else). */
export async function processCmdlineOf(platform: string, run: PortProbeDeps["run"], pid: number): Promise<string> {
  const p = Number(pid);
  if (!Number.isInteger(p) || p <= 0) return "";
  try {
    if (platform === "win32") {
      const r = await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
        `(Get-CimInstance Win32_Process -Filter "ProcessId=${p}" | Select-Object -First 1).CommandLine`]);
      return String(r.stdout || "").trim();
    }
    const r = await run("ps", ["-o", "command=", "-p", String(p)]);
    return String(r.stdout || "").trim();
  } catch {
    return "";
  }
}

function parseIntSafe(v: string): number | null {
  const n = Number(String(v || "").trim());
  return Number.isInteger(n) && n > 0 ? n : null;
}

/** Extract the executable path out of a Win32_Service PathName (quoted or not,
 *  optional arguments). Returns "" when nothing parseable is found. */
export function extractExecutablePath(pathName: string): string {
  const s = String(pathName || "").trim();
  if (!s) return "";
  if (s.startsWith('"')) {
    const end = s.indexOf('"', 1);
    return end === -1 ? s.slice(1) : s.slice(1, end);
  }
  const space = s.indexOf(" ");
  return space === -1 ? s : s.slice(0, space);
}

// ============================================================================
// manager whitelist (real-world managers that wrap our process)
// ============================================================================

interface ManagerInfo { managedBy: string; canonical: "supervisor" | "pm2" | "cron" | "runit" | "s6" }

/** comm ∪ cmdline dual-channel matching: supervisord without setproctitle
 *  shows comm=python; cron is cron/crond across distros; the pm2 God process
 *  renames itself to PM2 (within the 15-char comm limit) but keep a cmdline
 *  fallback (~/.pm2 paths). */
const MANAGER_PATTERNS: Array<{ re: RegExp; info: ManagerInfo }> = [
  { re: /supervisord/i, info: { managedBy: "supervisord", canonical: "supervisor" } },
  { re: /(^|[\\/])PM2(\.js|[\\/ ]|$)|\.pm2[\\/]/, info: { managedBy: "pm2", canonical: "pm2" } },
  { re: /(^|[\\/])runsvdir(\s|$)/, info: { managedBy: "runit", canonical: "runit" } },
  { re: /(^|[\\/])s6-svscan(\s|$)/, info: { managedBy: "s6", canonical: "s6" } },
  { re: /(^|[\\/])cron(d)?(\s|$)/, info: { managedBy: "cron", canonical: "cron" } },
];

function classifyManager(entry: { comm: string; cmdline: string } | undefined): ManagerInfo | null {
  if (!entry) return null;
  const comm = String(entry.comm || "");
  const cmdline = String(entry.cmdline || "");
  for (const { re, info } of MANAGER_PATTERNS) {
    if (re.test(comm) || re.test(cmdline)) return info;
  }
  return null;
}

// ============================================================================
// self run-form detection
// ============================================================================

export interface RunFormDeps {
  /** the process being classified (usually process.pid) */
  pid: number;
  platform?: string;
  env?: Record<string, string | undefined>;
  isElevated?: boolean;
  /** the sampled launch of self (win-task matching + darwin plist matching) */
  launch?: { cmd: string; args: string[]; cwd: string } | null;
  /** the demo/service port (win-task action matching key) */
  port?: number | null;
  /** win32: process creation time (ms epoch) — discriminates candidate tasks
   *  by LastRunTime proximity when several actions statically embed the port */
  processStartTimeMs?: number | null;
  /** linux: read /proc/<pid>/cgroup content; null when unreadable */
  readCgroup?: (pid: number) => string | null;
  /** marker files (.dockerenv, /run/.containerenv) + win32 action file contents */
  readFile?: (path: string) => string | null;
  /** ancestor chain self -> root (bounded, ordered nearest first, ends at PID1) */
  ancestors?: (pid: number) => AncestorEntry[];
  /** guarded runner (createSystemRunner or test fake) */
  run?: (cmd: string, args: string[]) => Promise<RunnerResult>;
  /** supervisorctl status parsed: program/pid pairs; null when unusable */
  supervisorStatus?: () => Array<{ program: string; pid: number }> | null;
  /** pm2 jlist parsed: name/pid pairs; null when unusable */
  pm2List?: () => Array<{ name: string; pid: number }> | null;
  /** darwin: plists from /Library/LaunchDaemons + ~/Library/LaunchAgents.
   *  `raw` (plist file content) enables the port-content fallback match for
   *  processes that renamed themselves (next-server) and lost their argv. */
  launchdPlists?: () => Array<{ label: string; programArguments: string[]; domain: "agent" | "daemon"; raw?: string }> | null;
  /** darwin: raw launchctl procinfo output for a pid (label extraction) */
  launchctlProcInfo?: (pid: number) => string | null;
  /** win32: scheduled task enumeration (user/root folder tasks only) */
  scheduledTasks?: () => Array<{ task: string; action: string; actionFile?: string; lastRunTimeMs?: number }> | null;
  /** file existence probe for control-command PATH resolution (default: real
   *  fs stat — inject a per-platform fake in cross-platform tests) */
  isFile?: (path: string) => boolean;
}

/** Persistent-unit check: UnitFileState must be non-empty AND not "transient"
 *  (systemd 252+ reports "transient" for systemd-run units — not hosting). */
function persistentUfs(txt: string): string | null {
  const m = txt.match(/UnitFileState=(\S+)/);
  if (!m) return null;
  const v = m[1];
  if (!v || v === "transient") return null;
  return v;
}

function ctlCommand(resolvedCmd: string, baseArgs: string[], target: string, timeout = "60s"): ControlCommand {
  return { cmd: resolvedCmd, args: [...baseArgs, target], timeout };
}

/** PATH delimiter of the TARGET platform (detection may classify win32/darwin
 *  processes while running on a linux host — tests do exactly that). */
function platformDelimiter(platform: string): string {
  return platform === "win32" ? ";" : ":";
}

function systemctlControl(resolved: string, unit: string, userManager: boolean): ServiceControl {
  const base = userManager ? ["--user"] : [];
  return {
    target: unit,
    stop: ctlCommand(resolved, [...base, "stop"], unit),
    start: ctlCommand(resolved, [...base, "start"], unit),
    restart: ctlCommand(resolved, [...base, "restart"], unit),
    privilege: userManager ? "user" : "system",
  };
}

/** Detect how the given process is hosted (see module header for invariants). */
export async function detectSelfRunForm(deps: RunFormDeps): Promise<SelfRunForm> {
  const platform = deps.platform ?? process.platform;
  const env = deps.env ?? process.env;
  const pid = deps.pid;
  const hints: string[] = [];
  const form: SelfRunForm = {
    kind: "manual",
    serviceName: null,
    managedBy: null,
    isContainer: false,
    scmFlavor: null,
    nssmPath: null,
    control: null,
    hints,
  };

  // ---- container markers (best-effort per platform) -----------------------
  const read = deps.readFile ?? (() => null);
  const cgroupText = platform === "linux" ? (deps.readCgroup?.(pid) ?? null) : null;
  if (platform === "linux") {
    if (read("/.dockerenv") !== null || read("/run/.containerenv") !== null) form.isContainer = true;
    else if (cgroupText && /(docker[-/]|kubepods|lxc|containerd)/.test(cgroupText)) form.isContainer = true;
  } else if (platform === "win32") {
    if (env.container !== undefined) form.isContainer = true; // best-effort (F10)
  }

  if (platform === "linux") {
    return detectLinux(deps, form, cgroupText, hints);
  }
  if (platform === "darwin") {
    return detectDarwin(deps, form, hints);
  }
  if (platform === "win32") {
    return detectWin32(deps, form, hints);
  }
  hints.push(`run-form detection is not implemented on ${platform}`);
  return form;
}

// ---- linux ----------------------------------------------------------------

async function detectLinux(deps: RunFormDeps, form: SelfRunForm, cgroupText: string | null, hints: string[]): Promise<SelfRunForm> {
  const run = deps.run;
  const chain = deps.ancestors?.(deps.pid) ?? [];
  // chain top = the child of PID1 (our service root); undefined when the walk
  // never reached PID1 (permission truncation, short-lived parents...)
  const root = chain[chain.length - 1];
  const top = root && root.ppid === 1 ? root : undefined;
  const wl = classifyManager(top);

  // container report: beats everything (control=null — the container runtime owns us)
  if (form.isContainer) {
    form.managedBy = "container";
    if (form.kind === "manual") hints.push("container-managed: lifecycle belongs to the container runtime");
    return form;
  }

  // ---- unit detection (system manager first, then --user fallback, F3) ----
  let unit: string | null = cgroupText ? systemdUnitFromCgroup(cgroupText) : null;
  let unitInfo: { ufs: string; mainPid: number; userManager: boolean } | null = null;
  if (unit && run) {
    let txt = "";
    try { txt = String((await run("systemctl", ["show", unit, "--property=UnitFileState,FragmentPath,MainPID,ActiveState", "--no-pager"])).stdout || ""); } catch { txt = ""; }
    let ufs = persistentUfs(txt);
    if (!ufs) {
      try {
        txt = String((await run("systemctl", ["--user", "show", unit, "--property=UnitFileState,FragmentPath,MainPID,ActiveState", "--no-pager"])).stdout || "");
        ufs = persistentUfs(txt);
      } catch { ufs = null; }
      if (ufs) unitInfo = { ufs, mainPid: mainPidOf(txt), userManager: true };
    } else {
      unitInfo = { ufs, mainPid: mainPidOf(txt), userManager: false };
    }
    if (!ufs) {
      // transient / unknown unit: not a hosting unit (also covers user-manager
      // units probed by the system manager — the --user fallback above decides)
      if (!unitInfo) unit = null;
    }
  }

  // ---- manager-wrapped (supervisord / pm2 / cron / runit / s6) ------------
  if (wl) {
    if (wl.canonical === "supervisor") {
      // supervisord wraps us: supervisorctl (if usable) turns report-only into
      // full orchestration; systemd never owns US, it owns supervisord — never
      // offer the supervisord unit for control (stop = kills every supervised app).
      const prog = (await deps.supervisorStatus?.()) ?? null;
      const selfPids = new Set([deps.pid, ...chain.map((a) => a.pid)]);
      const match = prog?.find((p) => selfPids.has(p.pid)) ?? null;
      if (match) {
        form.kind = "supervisor";
        form.managedBy = "supervisor";
        form.serviceName = match.program;
        const ctl = resolveSystemCmd("supervisorctl", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
        if (ctl) form.control = {
          target: match.program,
          stop: { cmd: ctl, args: ["stop", match.program], timeout: "60s" },
          start: { cmd: ctl, args: ["start", match.program], timeout: "60s" },
          restart: { cmd: ctl, args: ["restart", match.program], timeout: "90s" },
          privilege: "user",
        };
        else hints.push("supervisorctl not on PATH — supervisor-managed, but no control commands");
      } else {
        form.kind = "supervisor";
        form.managedBy = "supervisord";
        hints.push("supervisord-managed, but supervisorctl status did not match our pids — report-only");
      }
      return form;
    }
    if (wl.canonical === "pm2") {
      const apps = (await deps.pm2List?.()) ?? null;
      const selfPids = new Set([deps.pid, ...chain.map((a) => a.pid)]);
      const match = apps?.find((p) => selfPids.has(p.pid)) ?? null;
      form.kind = "pm2";
      form.managedBy = "pm2";
      form.serviceName = match ? match.name : null;
      const pm2 = resolveSystemCmd("pm2", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
      if (pm2 && match) form.control = {
        target: match.name,
        stop: { cmd: pm2, args: ["stop", match.name], timeout: "60s" },
        start: { cmd: pm2, args: ["start", match.name], timeout: "60s" },
        restart: { cmd: pm2, args: ["restart", match.name], timeout: "90s" },
        privilege: "user",
      };
      else if (!match) hints.push("pm2-managed, but pm2 jlist did not match our pids — report-only");
      return form;
    }
    // cron / runit / s6: report-only, never offer the wrapper unit or bare kill
    form.kind = "manual";
    form.managedBy = wl.managedBy;
    hints.push(`managed by ${wl.managedBy} — no in-place orchestration, refactor the schedule/definition instead`);
    return form;
  }

  // ---- plain systemd unit --------------------------------------------------
  if (unit && unitInfo) {
    form.kind = "systemd";
    form.serviceName = unit;
    form.managedBy = "systemd";
    const ctl = resolveSystemCmd("systemctl", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
    if (ctl) form.control = systemctlControl(ctl, unit, unitInfo.userManager);
    return form;
  }

  // no unit, no wrapper manager → bare
  form.kind = "manual";
  return form;
}

function mainPidOf(txt: string): number {
  const m = txt.match(/MainPID=(\d+)/);
  const n = m ? Number(m[1]) : 0;
  return Number.isInteger(n) && n > 0 ? n : 0;
}

// ---- darwin ----------------------------------------------------------------

async function detectDarwin(deps: RunFormDeps, form: SelfRunForm, hints: string[]): Promise<SelfRunForm> {
  const chain = deps.ancestors?.(deps.pid) ?? [];
  const root = chain[chain.length - 1];
  const top = root && root.ppid === 1 ? root : undefined;
  const wl = classifyManager(top);

  if (wl) {
    // cron is the realistic darwin wrapper (@reboot jobs); pm2 also exists.
    // runit/s6 are unrealistic on darwin but classified for completeness.
    form.kind = wl.canonical === "pm2" ? "pm2" : "manual";
    form.managedBy = wl.managedBy;
    if (wl.canonical === "pm2") {
      const apps = (await deps.pm2List?.()) ?? null;
      const selfPids = new Set([deps.pid, ...chain.map((a) => a.pid)]);
      const match = apps?.find((p) => selfPids.has(p.pid)) ?? null;
      form.serviceName = match ? match.name : null;
      const pm2 = resolveSystemCmd("pm2", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
      if (pm2 && match) form.control = {
        target: match.name,
        restart: { cmd: pm2, args: ["restart", match.name], timeout: "90s" },
        privilege: "user",
      };
    } else {
      hints.push(`managed by ${wl.managedBy} — no in-place orchestration on darwin`);
    }
    return form;
  }

  // ppid==1 (launchd) is only a NECESSARY condition: orphaned processes are
  // reparented to launchd too. Label verification is mandatory (F2).
  if (top) {
    const label =
      parseLaunchdLabel((await deps.launchctlProcInfo?.(top.pid)) ?? (await deps.launchctlProcInfo?.(deps.pid)) ?? null) ??
      matchPlistLabel((await deps.launchdPlists?.()) ?? null, deps.launch ?? null, deps.port);
    if (label) {
      form.kind = "launchd";
      form.managedBy = "launchd";
      form.serviceName = label.label;
      const lc = resolveSystemCmd("launchctl", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
      if (lc) form.control = {
        target: label.label,
        stop: { cmd: lc, args: ["stop", label.label], timeout: "60s" },
        start: { cmd: lc, args: ["start", label.label], timeout: "60s" },
        privilege: label.domain === "daemon" ? "system" : "user",
      };
      if (label.domain === "daemon") {
        hints.push("system-domain LaunchDaemon: control commands need root (de-facto restart: kill the process, KeepAlive respawns)");
      }
      return form;
    }
    hints.push("reparented to launchd but no label matches — not launchd-managed (orphan)");
  }
  form.kind = "manual";
  return form;
}

function parseLaunchdLabel(procInfo: string | null): { label: string; domain: "agent" | "daemon" } | null {
  if (!procInfo) return null;
  const m = procInfo.match(/label\s*=\s*"?([\w.@.-]+)"?/);
  if (!m) return null;
  return { label: m[1] ?? "", domain: "agent" }; // domain refined by plist lookup below when available
}

function matchPlistLabel(
  plists: Array<{ label: string; programArguments: string[]; domain: "agent" | "daemon"; raw?: string }> | null,
  launch: { cmd: string; args: string[]; cwd: string } | null,
  port?: number | null,
): { label: string; domain: "agent" | "daemon" } | null {
  if (!plists || !plists.length) return null;
  if (launch) {
    const signature = [launch.cmd, ...launch.args].filter((s) => s && !/^-/.test(s));
    for (const p of plists) {
      const pa = p.programArguments.filter((s) => s && !/^-/.test(s));
      // every plist argument must appear in our launch signature (suffix match)
      if (pa.length && pa.every((a) => signature.some((s) => s === a || s.endsWith(a) || a.endsWith(s)))) {
        return { label: p.label, domain: p.domain };
      }
    }
  }
  // argv-based matching fails for self-renaming processes (next-server on
  // darwin): fall back to the plist CONTENT carrying our port — fleet plists
  // always encode the port in ProgramArguments. Multiple candidates -> withheld.
  if (port) {
    const byPort = plists.filter((p) => p.raw && p.raw.includes(String(port)));
    const hit = byPort.length === 1 ? byPort[0] : undefined;
    if (hit) return { label: hit.label, domain: hit.domain };
  }
  return null;
}

// ---- win32 -----------------------------------------------------------------

async function detectWin32(deps: RunFormDeps, form: SelfRunForm, hints: string[]): Promise<SelfRunForm> {
  const run = deps.run;
  if (envFlagTrue(deps.env, "container")) form.isContainer = true;

  // ---- SCM service ownership (existing probe, sshd/svchost excluded) ------
  if (run) {
    const svc = await winServiceOwnerOf(run, deps.pid);
    if (svc && svc.name) {
      form.kind = "windows-service";
      form.serviceName = svc.name;
      form.managedBy = "win-service";
      const exe = extractExecutablePath(svc.pathName || "");
      const isNssm = /nssm/i.test(exe.split(/[\\/]/).pop() || "");
      form.scmFlavor = isNssm ? "nssm" : "native";
      const sc = resolveSystemCmd("sc.exe", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
      if (isNssm) {
        form.nssmPath = exe || null;
        const nm = form.nssmPath || resolveSystemCmd("nssm.exe", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
        if (nm) form.control = {
          target: svc.name,
          stop: { cmd: nm, args: ["stop", svc.name], timeout: "60s" },
          start: { cmd: nm, args: ["start", svc.name], timeout: "60s" },
          restart: { cmd: nm, args: ["restart", svc.name], timeout: "90s" },
          privilege: "system",
        };
        else if (sc) form.control = {
          target: svc.name,
          stop: { cmd: sc, args: ["stop", svc.name], timeout: "60s" },
          start: { cmd: sc, args: ["start", svc.name], timeout: "60s" },
          privilege: "system",
        };
      } else if (sc) {
        form.control = {
          target: svc.name,
          stop: { cmd: sc, args: ["stop", svc.name], timeout: "60s" },
          start: { cmd: sc, args: ["start", svc.name], timeout: "60s" },
          privilege: "system",
        };
      }
      return form;
    }
  }

  // ---- schtasks matching (user/root folder tasks only; probe-only for the
  // vbs indirect-layer detection; st register creates node-direct tasks) ----
  const tasks = (await deps.scheduledTasks?.()) ?? null;
  const launch = deps.launch ?? null;
  const port = deps.port ?? null;
  if (tasks && launch && port) {
    const entryKey = entryKeyOf(launch);
    const matches = tasks.filter((t) => taskMatches(t, port, entryKey, deps.readFile ?? (() => null), hints));
    // several fleet actions statically embed the same serve command (e.g. a
    // "build" variant of the launcher bat) — discriminate by LastRunTime
    // proximity to our process creation time; ties stay withheld.
    let picked = matches;
    if (matches.length > 1 && deps.processStartTimeMs) {
      const near = matches.filter((t) => t.lastRunTimeMs !== undefined && Math.abs(t.lastRunTimeMs - deps.processStartTimeMs!) <= 300_000);
      if (near.length >= 1 && near.length < matches.length) {
        picked = near;
        hints.push(`selected by LastRunTime proximity (${near.map((x) => x.task).join(", ")})`);
      }
    }
    if (picked.length === 1) {
      const task = picked[0]?.task ?? "";
      form.kind = "win-task";
      form.managedBy = "win-task";
      form.serviceName = task;
      const st = resolveSystemCmd("schtasks.exe", { env: deps.env, isFile: deps.isFile, delimiter: platformDelimiter(deps.platform ?? process.platform) });
      if (st) form.control = {
        target: task,
        stop: { cmd: st, args: ["/end", "/tn", task], timeout: "60s" },
        start: { cmd: st, args: ["/run", "/tn", task], timeout: "60s" },
        privilege: "user",
      };
      return form;
    }
    if (picked.length > 1) {
      form.kind = "win-task";
      form.managedBy = "win-task";
      hints.push(`ambiguous schtasks match (${picked.length} tasks carry our port+entry signature) — serviceName withheld`);
      return form;
    }
  }
  form.kind = "manual";
  return form;
}

function envFlagTrue(env: Record<string, string | undefined> | undefined, key: string): boolean {
  const v = env?.[key];
  return v !== undefined && v !== "" && v !== "0" && v.toLowerCase() !== "false";
}

function entryKeyOf(launch: { cmd: string; args: string[] }): string {
  const first = launch.args.find((a) => a && !a.startsWith("-")) || launch.cmd;
  const base = first.split(/[\\/]/).pop() || first;
  return base.replace(/\.(mjs|cjs|js|cmd|bat)$/i, "");
}

/** win-task match: the task action (or, for vbs/cmd indirect layers, the
 *  action target file's CONTENT) must carry our port AND our entry key.
 *  Never echo the file content — only the task name leaves this function. */
function taskMatches(
  t: { task: string; action: string; actionFile?: string },
  port: number,
  entryKey: string,
  readFile: (path: string) => string | null,
  hints: string[],
): boolean {
  const hay = [t.action];
  // chained launcher files: a vbs/bat launcher references the next script
  // (pi-web-win.vbs -> pi-web-win.bat carries the serve command) — follow one
  // extra hop, bounded and de-duplicated.
  const seen = new Set<string>();
  const queue = t.actionFile ? [t.actionFile] : [];
  let hop = 0;
  while (queue.length && hop < 2) {
    const f = queue.shift();
    if (!f || seen.has(f)) continue;
    seen.add(f);
    const content = readFile(f);
    if (content === null) continue;
    hay.push(content);
    hop++;
    const nextRef = /([A-Za-z]:\\[^\s",;]+?\.(?:bat|cmd|vbs))/i.exec(content);
    const ref = nextRef?.[1];
    if (ref && !seen.has(ref)) queue.push(ref);
  }
  const portOk = hay.some((h) => h.includes(String(port)));
  const entryOk = hay.some((h) => h.includes(entryKey)) || t.action.includes(entryKey);
  if (portOk && entryOk) return true;
  if (portOk && !entryOk) hints.push(`task ${t.task} carries our port but not our entry key — skipped`);
  return false;
}

// ============================================================================
// persistServiceEnv (migrated from the aiti-updater extension; deps seam kept)
// ============================================================================

export interface SelfRunFormLite {
  kind: "windows-service" | "systemd" | "launchd" | "win-task" | "supervisor" | "pm2" | "manual";
  serviceName?: string;
}

export interface PersistEnvDeps {
  run: (cmd: string, args: string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  serviceOwner?: (pid: number) => Promise<WinServiceOwner | null>;
  /** required: a silent default would fake success without writing anything */
  ensureDir: (dir: string) => void;
  writeText: (path: string, data: string) => void;
}

export interface PersistEnvResult {
  ok: boolean;
  error?: string;
  hint?: string;
  serviceName?: string;
  unit?: string;
  updated?: string[];
  effective?: "next-restart";
}

/** Write env pairs into the hosting service WITHOUT stopping it:
 *  - win32/NSSM: read-modify-write AppEnvironmentExtra (effective next restart)
 *  - linux/systemd: drop-in override.conf + daemon-reload
 *  - native SCM / darwin / win-task / supervisor / pm2 / bare: honest error
 *    with a per-manager hint. Registration origin is irrelevant: the owning
 *    service is discovered live (SCM probe), so manually `nssm install`ed
 *    services are supported the same as st-registered ones. */
export async function persistServiceEnv(
  platform: string,
  form: SelfRunFormLite | null,
  pid: number,
  env: Record<string, string>,
  deps: PersistEnvDeps,
): Promise<PersistEnvResult> {
  if (platform === "win32") {
    if (form?.kind !== "windows-service" || !form.serviceName) {
      return { ok: false, error: "not running under an SCM service", hint: "bare process: put the env into the start script instead" };
    }
    const owner = deps.serviceOwner ? await deps.serviceOwner(pid) : null;
    const exe = extractExecutablePath(owner?.pathName || "");
    const isNssm = /nssm/i.test(exe.split(/[\\/]/).pop() || "");
    if (!exe || !isNssm) {
      return { ok: false, error: "native SCM service (no per-service env)", hint: "use the assistant re-register flow to change its environment" };
    }
    const cur = await deps.run(exe, ["get", form.serviceName, "AppEnvironmentExtra"]);
    const lines = String(cur.stdout || "").split(/\r?\n/).map((l) => l.trim()).filter((l) => l.includes("="));
    const map = new Map(lines.map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
    const updated: string[] = [];
    for (const [k, v] of Object.entries(env)) {
      map.set(k, String(v));
      updated.push(k);
    }
    const pairs = [...map.entries()].map(([k, v]) => `${k}=${v}`);
    const set = await deps.run(exe, ["set", form.serviceName, "AppEnvironmentExtra", ...pairs]);
    if (set.code !== 0) {
      return { ok: false, error: `nssm set failed: ${(set.stderr || set.stdout || "exit " + set.code).trim().slice(0, 200)}` };
    }
    return { ok: true, serviceName: form.serviceName, updated, effective: "next-restart" };
  }

  if (platform === "linux") {
    if (form?.kind !== "systemd" || !form.serviceName) {
      return { ok: false, error: "not running under a systemd unit", hint: "bare process: put the env into the start script instead" };
    }
    const unit = form.serviceName;
    const dropInDir = `/etc/systemd/system/${unit}.d`;
    // systemd double-quoted value: escape backslashes first, then quotes
    const lines = Object.entries(env).map(([k, v]) => `Environment="${k}=${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`);
    try {
      deps.ensureDir(dropInDir);
      deps.writeText(joinPath(dropInDir, "aiti-override.conf"), `[Service]\n${lines.join("\n")}\n`);
    } catch (e) {
      return { ok: false, error: `drop-in write failed: ${String((e as Error).message).slice(0, 160)}` };
    }
    const rl = await deps.run("systemctl", ["daemon-reload"]);
    if (rl.code !== 0) {
      return { ok: false, error: `daemon-reload failed: ${(rl.stderr || rl.stdout || "exit " + rl.code).trim().slice(0, 200)}` };
    }
    return { ok: true, unit, updated: Object.keys(env), effective: "next-restart" };
  }

  return { ok: false, error: `persist-env is not supported on ${platform}`, hint: "put the env into the start script instead" };
}
