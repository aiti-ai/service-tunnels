/**
 * self-expose (TODO-5): migrate pi-web's PI_WEB_EXPOSE mechanism into the library.
 *
 * The host (embedder) exposes its own port (e.g. pi-web exposing its own UI), gated by
 * `allowlocal` (direct-access gate) / `allowHost` (exception domains) / `auth` (auth protection).
 *
 * - `SERVICE_TUNNELS_EXPOSE`: plain `k=v,k2=v2` (no JSON), dotted keys nested
 *   (`tunnel.domain=…`/`provider.oidc.issuerUrl=…`/`user.name=…`);
 *   `allowHost` is repeatable (comma or space separated); unknown keys warn and are ignored; an invalid mode
 *   fails closed (no exposure).
 * - `exposeSelf(st, opts)`: exposes the host port under an independent auth realm (site "self" by default) with the fixed label
 *   "self" — isolated from service-port exposes (§4.9 site defaults).
 * - allowlocal gate: `allowLocal()`/`setAllowLocalTemporary(v,ttlMs)`/
 *   `confirmAllowLocal(v)`/`getAllowLocalPending()`/`allowHosts()`/
 *   `setAllowHosts(hosts)`; host middleware uses `isDirectAccessAllowed(host)`
 *   to decide bare direct access (loopback/LAN are both blocked; only allowHost + gateway entries pass).
 * - `maybeExposeSelf(st)`: parse env → apply the allowlocal/allowHost config →
 *   call exposeSelf when mode is not none. Called by the CLI/host at startup (the library never exposes automatically).
 */

import type { ServiceTunnels } from "./index.ts";

export interface SelfExposeOptions {
  /** tunnel/proxy/both. Default proxy. */
  mode?: "tunnel" | "proxy" | "both" | "portmap" | "ipv6";
  /** Auth provider (site "self" defaults to portal). */
  auth?: string;
  policy?: "one_factor" | "two_factor" | "deny";
  tunnel?: string;
  protocol?: "http" | "https" | "tcp";
  allowToolDownload?: boolean;
  ngrokAuthtoken?: string;
  tunnelParams?: Record<string, unknown>;
  providerParams?: Record<string, unknown>;
  /** Preset auth users. */
  user?: { name: string; password: string };
  /** Own port (no default in st.dirs → required, or supplied by env `port=`). */
  port?: number;
  /** Base path of the host's own service (for the forwarding map; default "" = root). */
  serviceBasePath?: string;
  /** Direct-access gate: false → bare direct access (including loopback) that is not allowHost gets 403. */
  allowlocal?: boolean;
}

export interface SelfExposeEnv {
  mode?: string;
  auth?: string;
  policy?: string;
  tunnel?: string;
  protocol?: string;
  allowToolDownload?: boolean;
  port?: number;
  ngrokAuthtoken?: string;
  allowlocal?: boolean;
  allowHost?: string[];
  user?: { name?: string; password?: string };
  tunnelParams?: Record<string, unknown>;
  providerParams?: Record<string, unknown>;
  [k: string]: unknown;
}

const EXPOSE_SCALAR_KEYS = new Set(["mode", "auth", "policy", "tunnel", "protocol", "allowToolDownload", "port", "ngrokAuthtoken", "allowlocal"]);
const VALID_MODES = new Set(["tunnel", "proxy", "both", "portmap", "ipv6", "none"]); // leftover 2: the env path adds portmap/ipv6

function coerce(value: string): unknown {
  if (value === "true") return true;
  if (value === "false") return false;
  if (/^-?\d+$/.test(value)) return Number(value);
  return value;
}

function setDotted(obj: Record<string, unknown>, dotted: string, value: unknown): void {
  const parts = dotted.split(".");
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const k = parts[i]!;
    if (typeof cur[k] !== "object" || cur[k] === null) cur[k] = {};
    cur = cur[k] as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]!] = value;
}

/** Parse SERVICE_TUNNELS_EXPOSE. Unknown keys warn and are skipped; an invalid mode → null (fail-closed). */
export function parseExposeEnv(raw: string | undefined | null): SelfExposeEnv | null {
  if (!raw?.trim()) return null;
  const out: SelfExposeEnv = {};
  let hasKey = false;
  for (const part of raw.split(",")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (!key || value === "") continue;
    hasKey = true;
    if (key.startsWith("tunnel.")) {
      const tp = (out.tunnelParams ??= {}) as Record<string, unknown>;
      tp[key.slice(7)] = coerce(value);
    } else if (key.startsWith("provider.")) {
      const pp = (out.providerParams ??= {}) as Record<string, unknown>;
      setDotted(pp, key.slice(9), coerce(value));
    } else if (key.startsWith("user.")) {
      const u = (out.user ??= {}) as Record<string, unknown>;
      u[key.slice(5)] = coerce(value);
    } else if (key === "allowHost") {
      const arr = (out.allowHost ??= []) as string[];
      for (const h of value.split(/[\s,]+/)) {
        if (h.trim()) arr.push(h.trim());
      }
    } else if (EXPOSE_SCALAR_KEYS.has(key)) {
      out[key] = coerce(value);
    } else {
      // eslint-disable-next-line no-console
      console.warn(`[service-tunnels] SERVICE_TUNNELS_EXPOSE: unknown key "${key}", ignored`);
    }
  }
  if (!hasKey) return null;
  // mode defaults to "none": only apply the allowlocal/allowHost config, do not expose self
  out.mode = String(out.mode ?? "none");
  if (!VALID_MODES.has(out.mode)) {
    // eslint-disable-next-line no-console
    console.warn(`[service-tunnels] SERVICE_TUNNELS_EXPOSE: invalid mode "${out.mode}" (tunnel|proxy|both|portmap|ipv6|none) — ignored, not exposing`);
    return null;
  }
  return out;
}

// ── allowlocal / allowHost state (per instance, not global) ────────────────────

export interface SelfGateState {
  allowLocal: boolean;
  allowLocalOverride?: boolean; // runtime override (TTL or confirmed)
  allowLocalPendingExpires?: number;
  allowLocalTimer?: ReturnType<typeof setTimeout>;
  allowHosts: string[];
}

export function normalizeHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/^\./, "").replace(/:\d{1,5}$/, "");
}

export function createSelfGate(initialAllowLocal: boolean, initialAllowHosts: string[] = []): {
  state: SelfGateState;
  allowLocal(): boolean;
  setAllowLocalTemporary(v: boolean, ttlMs: number): void;
  confirmAllowLocal(v: boolean): void;
  getAllowLocalPending(): { pending: boolean; expiresAt: number };
  allowHosts(): string[];
  setAllowHosts(hosts: string[]): void;
  /** Bare direct-access decision: allowlocal=true → allow; false → allowHost allowlist only. */
  isDirectAccessAllowed(host: string | undefined): boolean;
} {
  const state: SelfGateState = { allowLocal: initialAllowLocal, allowHosts: initialAllowHosts.map(normalizeHost) };

  const allowLocal = () => (typeof state.allowLocalOverride === "boolean" ? state.allowLocalOverride : state.allowLocal);

  const setAllowLocalTemporary = (v: boolean, ttlMs: number) => {
    if (state.allowLocalTimer) clearTimeout(state.allowLocalTimer);
    state.allowLocalOverride = v;
    state.allowLocalPendingExpires = Date.now() + ttlMs;
    state.allowLocalTimer = setTimeout(() => {
      state.allowLocalTimer = undefined;
      state.allowLocalPendingExpires = undefined;
      // back to env/default (do not force true: an env allowlocal=false is respected)
      state.allowLocalOverride = undefined;
    }, ttlMs);
    state.allowLocalTimer.unref?.();
  };

  const confirmAllowLocal = (v: boolean) => {
    if (state.allowLocalTimer) clearTimeout(state.allowLocalTimer);
    state.allowLocalTimer = undefined;
    state.allowLocalPendingExpires = undefined;
    state.allowLocalOverride = v;
  };

  const getAllowLocalPending = () => {
    const exp = state.allowLocalPendingExpires;
    return { pending: exp !== undefined && exp > Date.now(), expiresAt: exp ?? 0 };
  };

  const allowHosts = () => [...state.allowHosts];

  const setAllowHosts = (hosts: string[]) => {
    state.allowHosts = (hosts ?? []).map((h) => normalizeHost(h)).filter(Boolean);
  };

  const isDirectAccessAllowed = (host: string | undefined) => {
    if (allowLocal()) return true;
    if (!host) return false;
    const h = normalizeHost(host);
    return state.allowHosts.includes(h);
  };

  return { state, allowLocal, setAllowLocalTemporary, confirmAllowLocal, getAllowLocalPending, allowHosts, setAllowHosts, isDirectAccessAllowed };
}

// ── exposeSelf / maybeExposeSelf ────────────────────────────────────────────

/** Expose the host's own port under an independent auth realm (site "self" by default). `exposePort` is
 *  injected by createServiceTunnels (a st.auth.expose reference, avoiding a construction-time cycle). */
export async function exposeSelf(
  exposePort: (port: number, opts: Record<string, unknown>) => Promise<{ url: string | null; localUrl?: string; baseUrl?: string; domainUrl?: string; error?: string; tunnel: string; phoneAccess?: import("./tunnels.ts").PhoneAccessInfo }>,
  opts: SelfExposeOptions = {},
): Promise<{ url: string | null; localUrl?: string; baseUrl?: string; domainUrl?: string; error?: string; name?: string; phoneAccess?: import("./tunnels.ts").PhoneAccessInfo }> {
  const port = Number(opts.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`self-expose: port required (got ${opts.port})`);
  }
  const authNone = opts.auth === "none";
  const provider = opts.auth && opts.auth !== "auto" && !authNone ? opts.auth : "portal";
  const mode = opts.mode ?? "proxy";
  const site = "self";
  const label = "self";
  const res = await exposePort(port, {
    auth: authNone ? "none" : true,
    mode,
    site,
    label,
    ...(provider !== "portal" && !authNone ? { provider } : {}),
    tunnelType: opts.tunnel ?? "cloudflared",
    tunnelName: `expose-self-${port}`,
    serviceBasePath: opts.serviceBasePath,
    protocol: opts.protocol,
    policy: opts.policy,
    allowToolDownload: opts.allowToolDownload,
    ngrokAuthtoken: opts.ngrokAuthtoken,
    tunnelParams: opts.tunnelParams,
    providerParams: opts.providerParams,
    user: opts.user as { name: string; password: string } | undefined,
  });
  return { url: res.url, localUrl: res.localUrl, baseUrl: res.baseUrl, domainUrl: res.domainUrl, error: res.error, name: res.tunnel, phoneAccess: res.phoneAccess };
}

/** Startup hook: parse SERVICE_TUNNELS_EXPOSE → apply allowlocal/allowHost → when mode
 *  is not none, exposeSelf. Called by the CLI/host (the library never exposes automatically). */
export async function maybeExposeSelf(
  st: Pick<ServiceTunnels, "self"> & { authExpose: (port: number, opts: Record<string, unknown>) => Promise<{ url: string | null; localUrl?: string; baseUrl?: string; domainUrl?: string; error?: string; tunnel: string }> },
  env: string | undefined = process.env.SERVICE_TUNNELS_EXPOSE,
): Promise<{ exposed: boolean; error?: string }> {
  const cfg = parseExposeEnv(env);
  if (!cfg) return { exposed: false };
  // allowlocal/allowHost from the explicit env form the gate baseline (runtime overrides win;
  // a restart returns to env).
  if (typeof cfg.allowlocal === "boolean") st.self.confirmAllowLocal(cfg.allowlocal);
  if (cfg.allowHost?.length) st.self.setAllowHosts(cfg.allowHost);
  if (cfg.mode === "none") return { exposed: false };
  try {
    await exposeSelf(st.authExpose, {
      mode: cfg.mode as "tunnel" | "proxy" | "both" | "portmap" | "ipv6",
      auth: cfg.auth as string | undefined,
      policy: cfg.policy as "one_factor" | "two_factor" | "deny" | undefined,
      tunnel: cfg.tunnel,
      protocol: cfg.protocol as "http" | "https" | "tcp" | undefined,
      allowToolDownload: cfg.allowToolDownload,
      port: cfg.port,
      ngrokAuthtoken: cfg.ngrokAuthtoken,
      tunnelParams: cfg.tunnelParams,
      providerParams: cfg.providerParams,
      user: cfg.user && cfg.user.name && cfg.user.password ? { name: cfg.user.name, password: cfg.user.password } : undefined,
      allowlocal: cfg.allowlocal,
    });
    return { exposed: true };
  } catch (err) {
    return { exposed: false, error: err instanceof Error ? err.message : String(err) };
  }
}
