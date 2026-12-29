import { mkdirSync, readFileSync, renameSync, writeFileSync, chmodSync } from "fs";
import { dirname } from "path";
import type { UpstreamRequestOverride } from "./upstream.ts";
import type { PhoneAccessInfo } from "./tunnels.ts";
import type { TailscaleExternalInfo } from "./tailscale.ts";

/**
 * Runtime state persisted in cacheDir/state.json (atomic tmp+rename).
 * Never stores secrets — keys live in configDir only (0600).
 */
export interface DaemonState {
  pid: number;
  ipc: string; // "unix://<path>" | "tcp://127.0.0.1:<port>"
  /** Per-instance random secret for Windows TCP IPC (no filesystem peer gate
   *  on TCP). POSIX unix sockets (0600) don't need it. state.json is 0600. */
  ipcSecret?: string;
  /** Cleanup marker of the daemon instance. Persisted so a later stopDaemon
   *  can reap the daemon's role helpers by marker even when the IPC socket
   *  file is gone (temp dir partially cleaned) and the caller doesn't run in
   *  the daemon's environment. state.json is 0600 — no secret leak. */
  marker?: string;
}

export interface InternalPortState {
  role: string;
  pid: number;
  port: number;
  addresses: string[];
}

export interface TunnelRuntimeState {
  pid: number;
  url: string | null;
  external?: TailscaleExternalInfo;
}

/** A persisted proxy enrollment (D4): port → site/label → auth backend. */
export interface BindingRuntimeState {
  port: number;
  label: string;
  site: string;
  provider: string;
  policy?: { policy?: "one_factor" | "two_factor" | "deny"; subject?: string[]; methods?: string[] };
  providerParams?: Record<string, unknown>;
  /** Auth bypass allowlist (URL path prefixes). */
  bypassPaths?: string[];
  /** App upstream scheme (omitted = "http"). */
  protocol?: "http" | "https";
  /** Upstream request override (Host/headers/path rewrite + response fixes). */
  upstream?: UpstreamRequestOverride;
}

/** Persisted expose metadata (M0b) — the daemon's expose registry, so the UI
 *  can display exposes (incl. proxy mode, which has no tunnel process) after
 *  a daemon restart. Never stores secrets: params are masked at list time. */
export interface ExposeRuntimeState {
  name: string;
  port: number;
  mode?: string;
  provider?: string;
  protocol?: string;
  site?: string;
  label?: string;
  localUrl?: string;
  baseUrl?: string;
  domainUrl?: string;
  url?: string | null;
  loginUrl?: string;
  tunnelType?: string;
  tunnelName?: string;
  host?: string;
  /** mode=portmap mapping details (used to restore and renew leases after a restart). */
  portmap?: {
    backend: string;
    gateway: string;
    externalIp: string;
    externalPort: number;
    internalPort: number;
    leaseSeconds: number;
    method?: string;
    sshRouter?: { host: string; user?: string; port?: number; key?: string; preset: string; connectTimeout?: number };
  };
  /** mode=ipv6 direct-access details (the transport port changes after a restart; rebuilt from the address). */
  ipv6?: {
    address: string;
    addresses?: string[];
  };
  /** Upstream request override applied to this expose (display / restore). */
  upstream?: UpstreamRequestOverride;
  /** easytier phone-access setup metadata (no network secret). */
  phoneAccess?: PhoneAccessInfo;
  /** Per-expose isolated nginx log paths (display; live registry wins). */
  accessLog?: string;
  errorLog?: string;
  startedAt: number;
}

export interface RuntimeState {
  daemon?: DaemonState;
  internal: InternalPortState[];
  tunnels: Record<string, TunnelRuntimeState>;
  auth: { registered: string[] };
  /** Persisted proxy enrollments (mode proxy/both) — restored on daemon restart. */
  bindings: BindingRuntimeState[];
  /** Persisted expose metadata (M0b) — display only; tunnel processes are
   *  restored by `tunnels` hydrate, bindings by `proxy.restore`. */
  exposes?: ExposeRuntimeState[];
  /** User-defined service identity: port (decimal string) → label. Shown in the services tab in preference to
   *  the probed title (port-identity); it is a human fact and is never overwritten. */
  serviceLabels?: Record<string, string>;
}

export function emptyState(): RuntimeState {
  return { internal: [], tunnels: {}, auth: { registered: [] }, bindings: [], exposes: [], serviceLabels: {} };
}

export function readState(stateFile: string): RuntimeState {
  try {
    const raw = readFileSync(stateFile, "utf8");
    const parsed = JSON.parse(raw) as Partial<RuntimeState>;
    return {
      ...emptyState(),
      ...parsed,
      internal: Array.isArray(parsed.internal) ? parsed.internal : [],
      tunnels: parsed.tunnels ?? {},
      auth: { ...emptyState().auth, ...parsed.auth },
      bindings: Array.isArray(parsed.bindings) ? parsed.bindings : [],
      exposes: Array.isArray(parsed.exposes) ? parsed.exposes : [],
      serviceLabels: parsed.serviceLabels ?? {},
    };
  } catch {
    return emptyState();
  }
}

export function writeState(stateFile: string, state: RuntimeState): void {
  const dir = dirname(stateFile);
  mkdirSync(dir, { recursive: true });
  const tmp = `${stateFile}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
  // state.json can carry the Windows IPC secret: never leave it group/world readable
  // (the cache dir is 0700 as defence in depth, but the file itself must be 0600 too).
  try {
    chmodSync(tmp, 0o600);
  } catch {
    // best-effort (Windows / exotic filesystems)
  }
  renameSync(tmp, stateFile);
}

/** Update state.json under a lock-free read-modify-write (single writer assumed:
 *  the daemon, or the library owner process in library mode). */
export function updateState(
  stateFile: string,
  mutate: (s: RuntimeState) => void,
): RuntimeState {
  const state = readState(stateFile);
  mutate(state);
  writeState(stateFile, state);
  return state;
}
