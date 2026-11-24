import { existsSync, readFileSync, readdirSync, readlinkSync } from "fs";
import { execFileSync } from "child_process";
import { getMarker } from "./marker.ts";

/**
 * Process-credential probe (idea 2) — reverse lookup through `SERVICE_TUNNELS_MARKER` + the OS process table.
 *
 * Purpose: once a service-tunnels embedder takes over login and intercepts every request, the AI's internal curl/fetch
 * requests are blocked too. This probe offers a token-free bypass: for a loopback request it looks up whether the originating pid's
 * environ carries this instance's `SERVICE_TUNNELS_MARKER` (= a process spawned by the library)
 * → allow it; **child processes do not have to change curl at all**, at any depth (grandchildren inherit the env).
 *
 * How it works:
 *   - **Linux** (reliable): read `/proc/net/tcp` + `/proc/net/tcp6`, find local port ==
 *     ephemeral with st==01 (ESTABLISHED) → inode → scan each pid's
 *     `/proc/<pid>/fd` socket links → pid → check `/proc/<pid>/environ` for the marker
 *   - **macOS** (experimental, best effort): `lsof -nP -iTCP:<port> -sTCP:ESTABLISHED -Fp`
 *     → pid → `ps -e -p <pid>` to read environ and look for the marker. SIP limits cross-process
 *     environ reads on some versions → an unreadable environ degrades to false
 *   - **Windows**: unsupported (no `/proc`; environ lives in the PEB and needs native APIs) → the probe is always
 *     false (falls back to pure token verification)
 *
 * Security model:
 *   - **only loopback remoteAddress values are accepted** (`127.0.0.0/8` + `::1` + `::ffff:127.0.0.1`);
 *     public/LAN requests never bypass
 *   - the marker is a per-process random string, carried only by child processes that inherited this instance's env (if the host
 *     trims the env when spawning the AI bash, it does not match — expected behavior)
 *   - fail-closed: any read failure → false
 *
 * Cost: a lookup per request is expensive (Linux scans every pid's /proc/<pid>/fd; macOS shells out to lsof+ps), so a **TTL
 * cache is mandatory** (default 5s, key = ephemeral port). While cached, the pid is still checked to be alive (exit invalidates it);
 * TIME_WAIT port reuse is guarded by the short TTL plus the pid liveness check.
 *
 * **Not wired by default** (keeping process-table scanning out of the core path): embedders opt in with
 * `createServiceTunnels({ autoWireProcessProbe: true })` (convenience switch, default false)
 * or explicitly `createServiceTunnels({ verifyInternalProcess: createProcessProbe() })`.
 */

export interface ProcessProbeOptions {
  /** Marker value to match (default `getMarker()` — the current library instance's marker). */
  marker?: string;
  /** Cache TTL (ms). Default 5000. Key = ephemeral port. 0 = no caching (not recommended). */
  cacheTtlMs?: number;
}

interface CacheEntry {
  /** Matched pid (0 = lookup found nothing / placeholder when verdict=false). */
  pid: number;
  verdict: boolean;
  ts: number;
}

const PROC_NET_TCP = "/proc/net/tcp";
const PROC_NET_TCP6 = "/proc/net/tcp6";

/** Resolve the loopback ephemeral port of remoteAddress; non-loopback/unparsable → null.
 *  Accepts the whole 127.0.0.0/8 (Linux loopback range), ::1 and IPv4-mapped IPv6. */
function parseLoopbackPort(remoteAddress: string | undefined): number | null {
  if (!remoteAddress) return null;
  const m = /:(\d{1,5})$/.exec(remoteAddress);
  if (!m) return null;
  const port = Number(m[1]);
  if (!Number.isFinite(port) || port < 1 || port > 65535) return null;
  const host = remoteAddress.slice(0, -m[0].length).replace(/^\[|\]$/g, "");
  if (!isLoopbackHost(host)) return null;
  return port;
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  // The whole 127.0.0.0/8 range is loopback on Linux (any 127.x.x.x reaches this machine)
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  return h === "::1" || h === "0:0:0:0:0:0:0:1" || h === "::ffff:127.0.0.1";
}

// ── Linux implementation (/proc, reliable) ────────────────────────────

/** /proc/net/tcp rows → set of inodes for ESTABLISHED sockets whose local port matches. */
function establishedInodesForPort(port: number): Set<number> {
  const out = new Set<number>();
  for (const file of [PROC_NET_TCP, PROC_NET_TCP6]) {
    let content: string;
    try {
      content = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const line of content.split("\n").slice(1)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 10) continue;
      if (parts[3] !== "01") continue; // only ESTABLISHED
      const local = parts[1]!;
      const idx = local.indexOf(":");
      if (idx <= 0) continue;
      const localPort = parseInt(local.slice(idx + 1), 16);
      if (localPort !== port) continue;
      const inode = Number(parts[9]!);
      if (Number.isFinite(inode) && inode > 0) out.add(inode);
    }
  }
  return out;
}

/** Look up a pid holding any of the given socket inodes (scan each pid's `/proc/<pid>/fd` socket links). */
function linuxPidHoldingInode(inodes: Set<number>): number | null {
  if (inodes.size === 0) return null;
  let pids: string[];
  try {
    pids = readdirSync("/proc").filter((n) => /^\d+$/.test(n));
  } catch {
    return null;
  }
  for (const pidStr of pids) {
    let fds: string[];
    try {
      fds = readdirSync(`/proc/${pidStr}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      let link: string;
      try {
        link = readlinkSync(`/proc/${pidStr}/fd/${fd}`);
      } catch {
        continue;
      }
      const m = /^socket:\[(\d+)\]$/.exec(link);
      if (!m) continue;
      if (inodes.has(Number(m[1]))) return Number(pidStr);
    }
  }
  return null;
}

function linuxPidHasMarker(pid: number, marker: string): boolean {
  try {
    return readFileSync(`/proc/${pid}/environ`, "utf8").includes(marker);
  } catch {
    return false;
  }
}

/** Linux probe implementation (/proc reverse lookup). Non-Linux (no /proc/net/tcp) → always false. */
function createLinuxProbe(
  marker: string,
  cacheTtl: number,
): (remoteAddress: string | undefined) => boolean {
  if (!marker || !existsSync(PROC_NET_TCP)) return () => false;
  const cache = new Map<number, CacheEntry>();
  return (remoteAddress: string | undefined): boolean => {
    const port = parseLoopbackPort(remoteAddress);
    if (port === null) return false;
    const now = Date.now();
    const hit = cache.get(port);
    if (hit && cacheTtl > 0 && now - hit.ts < cacheTtl) {
      if (hit.pid > 0 && !existsSync(`/proc/${hit.pid}`)) cache.delete(port);
      else return hit.verdict;
    }
    const inodes = establishedInodesForPort(port);
    const pid = linuxPidHoldingInode(inodes);
    const verdict = pid !== null && linuxPidHasMarker(pid, marker);
    cache.set(port, { pid: pid ?? 0, verdict, ts: now });
    return verdict;
  };
}

// ── macOS implementation (lsof + ps -e, experimental) ────────────────────────

/** lsof lookup of the pid holding the ESTABLISHED connection on the local port. */
function macPidForPort(port: number): number | null {
  let out: string;
  try {
    out = execFileSync("lsof", ["-nP", `-iTCP:${port}`, "-sTCP:ESTABLISHED", "-Fp"], {
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3_000,
    }).toString();
  } catch {
    return null;
  }
  for (const line of out.split("\n")) {
    const m = /^p(\d+)$/.exec(line.trim());
    if (m) return Number(m[1]);
  }
  return null;
}

/** Whether the pid's environ on macOS contains the marker (ps -e shows env vars).
 *  SIP limitation: cross-process environ reads may be denied on macOS 14+ → unreadable means false. */
function macPidHasMarker(pid: number, marker: string): boolean {
  let out: string;
  try {
    out = execFileSync("ps", ["-e", "-p", String(pid)], {
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3_000,
      encoding: "utf8",
    });
  } catch {
    return false;
  }
  return out.includes(marker);
}

/** macOS probe implementation (lsof + ps -e, experimental). Missing lsof/ps → always false. */
function createMacProbe(
  marker: string,
  cacheTtl: number,
): (remoteAddress: string | undefined) => boolean {
  // lsof availability probe (not enabled when missing)
  let lsofOk = false;
  try {
    execFileSync("which", ["lsof"], { stdio: "ignore", timeout: 2_000 });
    lsofOk = true;
  } catch {
    lsofOk = false;
  }
  if (!marker || !lsofOk) return () => false;
  const cache = new Map<number, CacheEntry>();
  return (remoteAddress: string | undefined): boolean => {
    const port = parseLoopbackPort(remoteAddress);
    if (port === null) return false;
    const now = Date.now();
    const hit = cache.get(port);
    if (hit && cacheTtl > 0 && now - hit.ts < cacheTtl) {
      // pid==0 (not found before) → reuse directly; pid>0 → check aliveness with ps, re-query when it exited
      if (hit.pid === 0) return hit.verdict;
      try {
        execFileSync("ps", ["-p", String(hit.pid), "-o", "pid="], { stdio: "ignore", timeout: 1_000 });
        return hit.verdict;
      } catch {
        cache.delete(port);
      }
    }
    const pid = macPidForPort(port);
    const verdict = pid !== null && macPidHasMarker(pid, marker);
    cache.set(port, { pid: pid ?? 0, verdict, ts: now });
    return verdict;
  };
}

// ── platform dispatch ──────────────────────────────────

/**
 * Create a process-credential probe per platform:
 *   - Linux → `/proc` implementation (reliable)
 *   - macOS → `lsof`+`ps` implementation (experimental, SIP-limited)
 *   - Windows / others → always false (falls back to pure token verification)
 */
export function createProcessProbe(
  opts: ProcessProbeOptions = {},
): (remoteAddress: string | undefined) => boolean {
  const marker = opts.marker ?? getMarker();
  const cacheTtl = opts.cacheTtlMs ?? 5_000;
  if (process.platform === "linux") return createLinuxProbe(marker, cacheTtl);
  if (process.platform === "darwin") return createMacProbe(marker, cacheTtl);
  return () => false;
}

/** Linux-only probe (/proc implementation). Always false off Linux. */
export function createLinuxProcessProbe(
  opts: ProcessProbeOptions = {},
): (remoteAddress: string | undefined) => boolean {
  const marker = opts.marker ?? getMarker();
  const cacheTtl = opts.cacheTtlMs ?? 5_000;
  return createLinuxProbe(marker, cacheTtl);
}

/** macOS-only probe (lsof+ps implementation, experimental). Always false off macOS. */
export function createMacProcessProbe(
  opts: ProcessProbeOptions = {},
): (remoteAddress: string | undefined) => boolean {
  const marker = opts.marker ?? getMarker();
  const cacheTtl = opts.cacheTtlMs ?? 5_000;
  return createMacProbe(marker, cacheTtl);
}
