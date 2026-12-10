/**
 * Local listening-port discovery (daemon IPC `port.list`).
 *
 * Three-platform dispatch (same recipe as the discovery.ts main path, but this module is **dependency-free** — it is
 * the UI/daemon fallback data source and must not trigger library initialization side effects such as marker imports):
 *   - linux: /proc/net/tcp[6] LISTEN sockets + socket inode lookup through /proc/<pid>/fd
 *   - win32: netstat -ano (port→pid) + one full Get-CimInstance Win32_Process table
 *            (process name/cmdline/PPid chain/SessionId)
 *   - darwin: lsof -nP -iTCP -sTCP:LISTEN + ps -axo pid,uid,command
 *
 * Results are cached for 5s (port.list feeds a 10s polling panel; Windows'
 * full powershell table measures ~0.9s, so without a cache every poll pays that cost).
 *
 * scope:
 *   - "current-user" (default): by uid on Linux/macOS; Windows has no cheap per-pid owner
 *     query (GetOwner per process), so it filters by **session id** instead — same SessionId as the querying process means the current
 *     logged-in user's processes (session 0 system services drop out naturally). If the daemon runs as a session 0
 *     service, this filter skews to the service session; use pid:<n> scope in that case.
 *   - "pid:<n>": the given pid and all of its descendants (the process tree, e.g. the host app's whole tree)
 */

import { readdirSync, readlinkSync, readFileSync } from "node:fs";
import { execFile } from "node:child_process";

export interface PortInfo {
  port: number;
  pid: number;
  process: string;
  protocol: "tcp" | "tcp6";
}

interface SockEntry {
  port: number;
  inode: string;
  protocol: "tcp" | "tcp6";
}

/** pid → process info (Windows/macOS process-table entry). */
export interface ProcRow {
  ppid: number;
  name: string;
  cmdline: string;
  /** Windows session id (absent on macOS/Linux tables → undefined). */
  session?: number;
  /** Unix uid (absent on Windows tables → undefined). */
  uid?: number;
}

const TTL_MS = 5_000;
/** A full powershell table / netstat / lsof can take seconds, so give it a generous limit (async, never blocking the event loop). */
const EXEC_TIMEOUT_MS = 15_000;

/** Run an external command asynchronously and return stdout; on any failure return an empty string (probing never throws — fewer entries is better than an error). */
function execOut(cmd: string, args: string[]): Promise<string> {
  return new Promise((resolve) => {
    execFile(
      cmd,
      args,
      { encoding: "utf8", maxBuffer: 32 * 1024 * 1024, timeout: EXEC_TIMEOUT_MS, windowsHide: true },
      (err, stdout) => resolve(err ? "" : stdout || ""),
    );
  });
}

// ── parsers (pure functions, fixture-testable) ─────────────────────────

/** Parse TCP LISTENING lines from `netstat -ano` output → port/pid/address family. */
export function parseNetstatListening(out: string): SockEntry[] {
  const rows: SockEntry[] = [];
  for (const line of out.split("\n")) {
    // The state column stays ASCII "LISTENING" on every Windows locale (verified on a zh-CN machine)
    if (!/LISTENING/.test(line)) continue;
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
    if (!/^tcp$/i.test(parts[0]!)) continue;
    const port = localPortOf(parts[1]!);
    if (!port) continue;
    const pid = Number(parts[parts.length - 1]);
    if (!Number.isFinite(pid) || pid <= 0) continue;
    rows.push({ port: port.port, inode: String(pid), protocol: port.protocol });
  }
  return rows;
}

/** Parse a local address (`0.0.0.0:22` / `[::]:445` / `[::ffff:0:0]:80`) → port + address family. */
function localPortOf(addr: string): { port: number; protocol: "tcp" | "tcp6" } | null {
  const idx = addr.lastIndexOf(":");
  if (idx < 0) return null;
  const host = addr.slice(0, idx);
  const port = Number(addr.slice(idx + 1));
  if (!Number.isFinite(port) || port <= 0 || port > 65535) return null;
  // Brackets mean IPv6 (including IPv4-mapped forms)
  return { port, protocol: host.startsWith("[") ? "tcp6" : "tcp" };
}

/**
 * Parse the TSV table from Get-CimInstance Win32_Process.
 * Row format `pid \t ppid \t name \t sessionId \t cmdline` (cmdline is last so
 * tabs inside it cannot shift earlier fields); the `#SID=<n>` row is the script's own current session id.
 */
export function parseCimTable(out: string): { currentSid: number | null; table: Map<number, ProcRow> } {
  const table = new Map<number, ProcRow>();
  let currentSid: number | null = null;
  for (const raw of out.split("\n")) {
    const line = raw.replace(/\r$/, "");
    if (!line) continue;
    const sidLine = /^#SID=(\d+)$/.exec(line);
    if (sidLine) {
      currentSid = Number(sidLine[1]);
      continue;
    }
    const parts = line.split("\t");
    if (parts.length < 3) continue;
    const pid = Number(parts[0]!.trim());
    const ppid = Number(parts[1]!.trim());
    if (!Number.isFinite(pid) || pid <= 0) continue;
    table.set(pid, {
      ppid: Number.isFinite(ppid) ? ppid : 0,
      name: (parts[2] ?? "").trim(),
      session: parts.length >= 4 ? Number(parts[3]!.trim()) || 0 : undefined,
      cmdline: (parts.slice(4).join("\t") ?? "").trim(),
    });
  }
  return { currentSid, table };
}

/** Parse `ps -axo pid=,uid=,command=` → pid → row. */
export function parsePsTable(out: string): Map<number, ProcRow> {
  const table = new Map<number, ProcRow>();
  for (const raw of out.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(.*)$/.exec(raw);
    if (!m) continue;
    const cmdline = (m[3] ?? "").trim();
    table.set(Number(m[1]), {
      ppid: 0, // this table has no PPid; the process tree uses the pid,ppid table instead
      uid: Number(m[2]),
      name: cmdline.split(/\s+/)[0] ?? "",
      cmdline,
    });
  }
  return table;
}

/** Parse `ps -axo pid=,ppid=` → pid → ppid (macOS process tree). */
export function parsePpidTable(out: string): Map<number, number> {
  const map = new Map<number, number>();
  for (const raw of out.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s*$/.exec(raw);
    if (m) map.set(Number(m[1]), Number(m[2]));
  }
  return map;
}

/** Parse `lsof -nP -iTCP -sTCP:LISTEN` → port/pid (the inode slot is reused to store pid). */
export function parseLsofListening(out: string): SockEntry[] {
  const rows: SockEntry[] = [];
  for (const line of out.split("\n").slice(1)) {
    // The NAME column is the local address (LISTEN has no remote peer); anchoring on the last column avoids mistaking
    // the remote port of an ESTABLISHED `a:52000->b:6379` for a local port (lsof columns are whitespace-separated with unstable widths)
    const name = /\s(\S+:\d+)(?:->\S+)?\s+\(LISTEN\)\s*$/.exec(line);
    const pid = /^\s*\S+\s+(\d+)\s/.exec(line);
    if (!name || !pid) continue;
    const port = Number(pid[1]);
    if (!Number.isFinite(port) || port <= 0) continue;
    const local = localPortOf(name[1]!);
    if (!local) continue;
    rows.push({ port: local.port, inode: pid[1]!, protocol: local.protocol });
  }
  return rows;
}

/** Whether pid equals root or a descendant on its ancestor chain (walk PPid upwards, stopping at a dead ppid). */
export function isInPidTree(pid: number, root: number, ppidOf: (pid: number) => number | undefined): boolean {
  if (!root || pid === root) return true;
  let cur = pid;
  for (let depth = 0; depth < 64; depth++) {
    const ppid = ppidOf(cur);
    if (ppid === undefined) return false; // process is gone: prefer a miss over a wrong match
    if (ppid === root) return true;
    if (ppid <= 1 || ppid === cur) return false;
    cur = ppid;
  }
  return false;
}

/**
 * Framework/internal process detection: these ports must not appear in the "exposable target" dropdown —
 *  - service-tunnels' own nginx gateway, daemon/UI, SSH gateway
 *  - browsers/remote desktop and other system tools
 */
function isFrameworkProcess(cmd: string): boolean {
  const c = cmd.toLowerCase();
  return (
    /nginx/.test(c) ||
    // The framework's OWN processes only — never merely a path that contains the
    // package name. A service started from a directory called `service-tunnels`
    // (this repo's examples/, any checkout) must stay discoverable, otherwise
    // port detection silently finds nothing (`st run -- npm run dev` in such a
    // tree reported "no listening port found").
    /daemon-server\.(ts|js)/.test(c) ||
    // bin name at the command position only (see discovery.ts isOwnProcess)
    /^\s*(\S*[/\\])?(service-tunnels|aiti-service-tunnels|sts)(\.mjs|\.js)?(\s|$)/.test(c) ||
    /^\s*\S*(node|bun|deno)(\.exe)?\s+(\S*[/\\])?(service-tunnels|aiti-service-tunnels|sts)(\.mjs|\.js)?(\s|$)/.test(c) ||
    /(service-tunnels|aiti-service-tunnels)[/\\].*[/\\]cli\.(ts|js)(\s|$)/.test(c) ||
    /src[/\\]ssh[/\\]/.test(c) ||
    /chrome|chromium|gnome-remote|microsoft-edge/.test(c) ||
    /relay\.cjs|gobare|bore server/.test(c) ||
    // authelia port-probing scripts (waiting on s.accept) and similar temporary probes
    /python3 -c|s\.accept\(\).*time\.sleep/.test(c) ||
    // Windows: SVCHOST-hosted ports are system services and never valid exposure targets
    /(^|[/\\])svchost(\.exe)?\b/.test(c) ||
    // pid 4 "System" / registry and other kernel-mode hosts (SMB 445, RPC 135) — no cmdline, only a process name
    /^\s*(system|registry|memory compression)(\s|$)/.test(c)
  );
}

// ── Linux: /proc (original implementation) ─────────────────────────────

/** Parse /proc/net/tcp|tcp6 and return LISTEN entries. */
function parseProcNet(path: string, protocol: "tcp" | "tcp6"): SockEntry[] {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return [];
  }
  const out: SockEntry[] = [];
  const lines = raw.split("\n");
  for (let i = 1; i < lines.length; i++) {
    const parts = lines[i]!.trim().split(/\s+/);
    if (parts.length < 10) continue;
    const local = parts[1]!; // hex ip:hex port
    const st = parts[3]!; // 0A = LISTEN
    const inode = parts[9]!;
    if (st !== "0A") continue;
    const portHex = local.split(":")[1];
    if (!portHex) continue;
    const port = parseInt(portHex, 16);
    if (!port || port > 65535) continue;
    out.push({ port, inode, protocol });
  }
  return out;
}

/** Scan /proc/<pid>/fd socket:[inode] symlinks → inode->pid map. */
function socketOwners(): Map<string, { pid: number; process: string }> {
  const owners = new Map<string, { pid: number; process: string }>();
  let pids: string[];
  try {
    pids = readdirSync("/proc").filter((n) => /^\d+$/.test(n));
  } catch {
    return owners;
  }
  for (const pidStr of pids) {
    const fdDir = `/proc/${pidStr}/fd`;
    let fds: string[];
    try {
      fds = readdirSync(fdDir);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        const target = readlinkSync(`${fdDir}/${fd}`);
        const m = /^socket:\[(\d+)\]$/.exec(target);
        if (!m) continue;
        if (owners.has(m[1]!)) continue;
        let cmdline = "";
        try {
          cmdline = readFileSync(`/proc/${pidStr}/cmdline`, "utf8").replace(/\0/g, " ").trim();
        } catch {
          /* process exited between scans */
        }
        owners.set(m[1]!, { pid: Number(pidStr), process: cmdline.slice(0, 80) || `pid ${pidStr}` });
      } catch {
        // the fd may disappear while scanning
      }
    }
  }
  return owners;
}

function linuxPpidOf(pid: number): number | undefined {
  try {
    const st = readFileSync(`/proc/${pid}/status`, "utf8");
    const m = /^PPid:\s+(\d+)/m.exec(st);
    return m?.[1] ? Number(m[1]) : undefined;
  } catch {
    return undefined;
  }
}

function listLinuxPorts(scope: string): PortInfo[] {
  const entries = [
    ...parseProcNet("/proc/net/tcp", "tcp"),
    ...parseProcNet("/proc/net/tcp6", "tcp6"),
  ];
  const owners = socketOwners();
  const seen = new Set<string>();
  const out: PortInfo[] = [];
  for (const e of entries) {
    const owner = owners.get(e.inode);
    if (!owner) continue;
    if (!matchLinuxScope(owner.pid, scope)) continue;
    if (isFrameworkProcess(owner.process)) continue;
    const key = `${e.port}-${e.protocol}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ port: e.port, pid: owner.pid, process: owner.process, protocol: e.protocol });
  }
  out.sort((a, b) => a.port - b.port);
  return out;
}

function matchLinuxScope(pid: number, scope: string): boolean {
  if (scope === "current-user") {
    let uidLine: string;
    try {
      uidLine = readFileSync(`/proc/${pid}/status`, "utf8");
    } catch {
      return false;
    }
    const m = /^Uid:\s+(\d+)/m.exec(uidLine);
    const uidStr = m?.[1];
    if (!uidStr) return false;
    return Number(uidStr) === (process.getuid?.() ?? -1);
  }
  if (scope.startsWith("pid:")) {
    return isInPidTree(pid, Number(scope.slice(4)), linuxPpidOf);
  }
  return true;
}

// ── Windows / macOS ─────────────────────────────────────────────────────────

/**
 * Port rows + process table → deduplicated, sorted PortInfo (shared by win/mac; pure function, fixture-testable).
 * Filter order: process-table match → scope → framework processes → (port,protocol) dedup.
 */
export function buildPorts(
  rows: SockEntry[],
  table: Map<number, ProcRow>,
  opts: {
    scope: string;
    /** scope=current-user (Windows): same session as the querying process. */
    currentSid?: number | null;
    /** scope=current-user (macOS): same uid. */
    myUid?: number;
    /** scope=pid:<n>: source of the PPid chain. */
    ppidOf?: (pid: number) => number | undefined;
  },
): PortInfo[] {
  const rootPid = opts.scope.startsWith("pid:") ? Number(opts.scope.slice(4)) : 0;
  const seen = new Set<string>();
  const out: PortInfo[] = [];
  for (const e of rows) {
    const pid = Number(e.inode); // the inode slot stores pid
    const row = table.get(pid);
    if (!row) continue;
    if (opts.scope === "current-user") {
      if (opts.myUid !== undefined) {
        if (row.uid !== opts.myUid) continue;
      } else if (opts.currentSid === null || opts.currentSid === undefined || row.session !== opts.currentSid) {
        continue;
      }
    } else if (rootPid) {
      if (!isInPidTree(pid, rootPid, opts.ppidOf ?? (() => undefined))) continue;
    }
    if (isFrameworkProcess(`${row.name} ${row.cmdline}`)) continue;
    const key = `${e.port}-${e.protocol}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const label = (row.cmdline || row.name || "").slice(0, 80);
    out.push({ port: e.port, pid, process: label || `pid ${pid}`, protocol: e.protocol });
  }
  out.sort((a, b) => a.port - b.port);
  return out;
}

const CIM_CMD =
  'Write-Output "#SID=$([Diagnostics.Process]::GetCurrentProcess().SessionId)"; ' +
  'Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId)`t$($_.ParentProcessId)`t$($_.Name)`t$($_.SessionId)`t$($_.CommandLine)" }';

async function listWindowsPorts(scope: string): Promise<PortInfo[]> {
  const [netstatOut, cimOut] = await Promise.all([
    execOut("netstat", ["-ano"]),
    execOut("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", CIM_CMD]),
  ]);
  const { currentSid, table } = parseCimTable(cimOut);
  return buildPorts(parseNetstatListening(netstatOut), table, {
    scope,
    currentSid,
    ppidOf: (pid) => table.get(pid)?.ppid,
  });
}

async function listDarwinPorts(scope: string): Promise<PortInfo[]> {
  const needTree = scope.startsWith("pid:");
  const [lsofOut, psOut, ppidOut] = await Promise.all([
    execOut("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN"]),
    execOut("ps", ["-axo", "pid=,uid=,command="]),
    needTree ? execOut("ps", ["-axo", "pid=,ppid="]) : Promise.resolve(""),
  ]);
  const ppidOf = parsePpidTable(ppidOut);
  return buildPorts(parseLsofListening(lsofOut), parsePsTable(psOut), {
    scope,
    myUid: process.getuid?.() ?? -1,
    ppidOf: (pid) => ppidOf.get(pid),
  });
}

// ── entry point (TTL cache + in-flight merging) ──────────────────────────

declare global {
  var __serviceTunnelsPortListCache: Record<string, { expiresAt: number; ports: PortInfo[] }> | undefined;
}

/** Concurrent requests for the same scope are merged into one probe (a full powershell table takes ~1s; repeating it is pure waste). */
const inflight = new Map<string, Promise<PortInfo[]>>();

/** Listening TCP ports of the current user (or the given process tree); cached for 5s, `force` bypasses the cache. */
export function listListeningPorts(scope = "current-user", force = false): Promise<PortInfo[]> {
  const cache = (globalThis.__serviceTunnelsPortListCache ??= {});
  const now = Date.now();
  if (!force) {
    const hit = cache[scope];
    if (hit && hit.expiresAt > now) return Promise.resolve(hit.ports);
    const pending = inflight.get(scope);
    if (pending) return pending;
  }
  const p = (async () => {
    let ports: PortInfo[];
    if (process.platform === "linux") ports = listLinuxPorts(scope);
    else if (process.platform === "darwin") ports = await listDarwinPorts(scope);
    else ports = await listWindowsPorts(scope);
    cache[scope] = { expiresAt: Date.now() + TTL_MS, ports };
    return ports;
  })().finally(() => inflight.delete(scope));
  if (!force) inflight.set(scope, p);
  return p;
}
