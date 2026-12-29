import {
  TunnelGatewayRegistry,
  detectProtocol,
  sanitizePublicHost,
  waitForLocalPort,
  type GatewayAuthMode,
  type GatewayInject,
  type TunnelGatewaySpec,
} from "./gateway.ts";
import { ProxyManager } from "./proxy-manager.ts";
import { readSites, validateSiteSegment, type SiteConfig } from "./sites.ts";
import { randomBytes } from "node:crypto";
import { connect } from "node:net";
import { readConfigFile, resolveBaseDomains, resolveAllowAuthNone } from "./config.ts";
import { RedisController } from "./redis.ts";
import { validateBypassPaths, isUserManager, type UserManager } from "./auth-provider.ts";
import type { AuthProvider, ProviderContext } from "./auth-provider.ts";
import { AuthRegistry } from "./auth-registry.ts";
import { tunnelSupportsTcp } from "./tunnels.ts";
import type { TunnelManager } from "./tunnels.ts";
import type { PhoneAccessInfo } from "./tunnels.ts";
import { InternalRegistry } from "./internal.ts";
import { resolveTargetHost } from "./net-utils.ts";
import { detectPublicIpv6, ipv6Diagnose } from "./ipv6.ts";
import { normalizeUpstreamOverride, type UpstreamRequestOverride } from "./upstream.ts";
/** Default auth provider. Portal is Node-based (no external binaries) and
 *  feature-complete (2FA incl. biometrics) — default on every platform.
 *  Authelia remains available via explicit `--auth auto`/`--provider`. */
function getDefaultAuthProvider(): string {
  return "portal";
}

/** "oidc.issuerUrl" → { oidc: { issuerUrl } } — schema-driven form params
 *  arrive flat; provider options are nested. */
/** "true"/"false" → boolean; numeric strings → number (schema form values arrive as
 *  strings, but provider opts need real types: portal biometrics === true / TTL number, etc.). */
export function coerceParamValue(v: unknown): unknown {
  if (typeof v !== "string") return v;
  if (v === "true") return true;
  if (v === "false") return false;
  const t = v.trim();
  if (/^-?\d+(\.\d+)?$/.test(t)) {
    const n = Number(t);
    if (Number.isFinite(n)) return n;
  }
  return v;
}

export function unflattenParams(params: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null);
  for (const [key, value] of Object.entries(params)) {
    const parts = key.split(".");
    let cur = out;
    let ok = true;
    for (let i = 0; i < parts.length - 1; i++) {
      const k = parts[i]!;
      // prototype-pollution guard: never traverse __proto__/constructor/prototype
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        ok = false;
        break;
      }
      if (typeof cur[k] !== "object" || cur[k] === null) cur[k] = Object.create(null);
      cur = cur[k] as Record<string, unknown>;
    }
    if (ok && parts[parts.length - 1] !== "__proto__" && parts[parts.length - 1] !== "constructor") {
      cur[parts[parts.length - 1]!] = coerceParamValue(value);
    }
  }
  return out;
}

/**
 * expose — the one-shot flow: tunnel + (optional) gateway auth.
 *
 *   expose <port> [--auth [<provider>]]
 *
 * Without --auth: start a tunnel pointing straight at the local port.
 * With --auth: start the shared infrastructure (nginx gateway + provider +
 * Redis if needed), start a tunnel pointing at the nginx gateway port, wait
 * for the public URL, then dynamically register the public host with the
 * provider (auth applies immediately).
 *
 * Auth is applied at the gateway — the tunnel is a pure transport (design.md
 * §5). Random hosts work (dynamic registration).
 */

import { ensurePortmap, PortmapUnavailableError, type MapHandle } from "./portmap/index.ts";
import { openFirewall, removeFirewall } from "./portmap/firewall.ts";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

/** Registry of live mode-"ipv6" transports (one dedicated ProxyManager per
 *  expose — independent transport port, no ipDirectPort collision with
 *  portmap or other ipv6 exposes). Managed like portmap's `active` map:
 *  stop() closes the transport + removes the firewall rule. */
const activeIpv6 = new Map<string, { proxy: ProxyManager; transportPort: number; address: string; fwCleanup?: () => Promise<void> }>();

// ── firewall rule journal (leftover item 3: firewall residue on exit) ──
// The fwCleanup closure lives only as long as the handle — after kill -9 / a crash / a restart nobody runs removeFirewall,
// leaking ufw/ip6tables allow rules = extra inbound ports. arm writes a journal (<configDir>/ipv6-fw-journal.json),
// stop deletes the entry on success; createServiceTunnels sweeps with sweepIpv6Firewall at startup — rules without a live handle are removed.
interface FwJournalEntry { key: string; address: string; transportPort: number; armedAt: string; owner?: number }
function fwJournalPath(configDir: string): string {
  return join(configDir, "ipv6-fw-journal.json");
}
/** A pid is alive when it can be signalled (EPERM = exists but other user). */
function ownerAlive(pid: number | undefined): boolean {
  if (!pid || !Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}
/** @internal consumed by tests (journal round-trip) */
export function readFwJournal(configDir: string): FwJournalEntry[] {
  try {
    const raw = JSON.parse(readFileSync(fwJournalPath(configDir), "utf8"));
    return Array.isArray(raw) ? raw : [];
  } catch {
    return [];
  }
}
/** @internal consumed by tests */
export function writeFwJournal(configDir: string, entries: FwJournalEntry[]): void {
  try {
    mkdirSync(dirname(fwJournalPath(configDir)), { recursive: true });
    writeFileSync(fwJournalPath(configDir), JSON.stringify(entries, null, 2));
  } catch { /* a failed journal write must not block the main flow (worst case: residue, retried by the next sweep) */ }
}
function fwJournalArm(configDir: string, entry: { key: string; address: string; transportPort: number }): void {
  const entries = readFwJournal(configDir).filter((e) => e.key !== entry.key);
  // owner: the startup sweep only removes rules whose owning process is gone (a CLI
  // command's sweep used to delete the daemon's live ipv6 firewall rules).
  entries.push({ ...entry, armedAt: new Date().toISOString(), owner: process.pid });
  writeFwJournal(configDir, entries);
}
function fwJournalDisarm(configDir: string, key: string): void {
  writeFwJournal(configDir, readFwJournal(configDir).filter((e) => e.key !== key));
}
function configDirOfKey(key: string): string {
  const marker = ":ipv6:";
  const i = key.indexOf(marker);
  return i > 0 ? key.slice(0, i) : "";
}
/** Reconciliation before start/expose: remove every journal rule that has no live handle (removeFn injectable for tests). */
export async function sweepIpv6Firewall(
  configDir: string,
  removeFn: (address: string, port: number) => Promise<void> = removeFirewall,
): Promise<number> {
  const entries = readFwJournal(configDir);
  if (!entries.length) return 0;
  const live = new Set(activeIpv6.keys());
  const keep: FwJournalEntry[] = [];
  let removed = 0;
  for (const e of entries) {
    if (live.has(e.key)) { keep.push(e); continue; }
    // Another LIVE process owns this rule (e.g. the daemon serving a mode=ipv6 expose while
    // a short-lived CLI command constructs the library and runs this startup sweep).
    // Only entries whose owner is gone — or legacy entries without an owner — are swept.
    if (typeof e.owner === "number" && e.owner !== process.pid && ownerAlive(e.owner)) { keep.push(e); continue; }
    try {
      await removeFn(e.address, e.transportPort);
      removed++;
    } catch {
      keep.push(e); // keep entries whose removal failed; the next sweep retries
    }
  }
  if (removed || keep.length !== entries.length) writeFwJournal(configDir, keep);
  return removed;
}

export function listIpv6Transports(): Array<{ key: string; address: string; transportPort: number }> {
  return [...activeIpv6].map(([key, h]) => ({ key, address: h.address, transportPort: h.transportPort }));
}

export async function stopIpv6Transport(key: string): Promise<boolean> {
  const h = activeIpv6.get(key);
  if (!h) return false;
  activeIpv6.delete(key);
  await h.proxy.stop().catch(() => {});
  await h.fwCleanup?.().catch(() => {});
  const cfgDir = configDirOfKey(key);
  if (cfgDir) fwJournalDisarm(cfgDir, key);
  return true;
}

export interface ExposeOptions {
  port: number;
  /** Exposure mode (sites-design.md §4): "tunnel" (default, existing),
   *  "proxy" (local virtual host only, NO tunnel process), "both" (local
   *  vhost + public tunnel sharing one site), "portmap" (router port mapping:
   *  external IP:port → the local proxy transport; auth still applies —
   *  docs/portmap-analysis.md), "ipv6" (direct public-IPv6 exposure, no
   *  tunnel / no router mapping — docs/ipv6-direct-expose-design.md). */
  mode?: "tunnel" | "proxy" | "both" | "portmap" | "ipv6";
  /** @internal set by the dispatcher: whether the caller explicitly passed
   *  --site (distinguishes `--site default` from no --site — the former keeps
   *  the reserved "auth" label, the latter carries the provider name). */
  siteExplicit?: boolean;
  /** Auth realm (site) for mode proxy/both. Default "default" (vhost label
   *  "auth"); an explicit provider without --site stays on the DEFAULT realm
   *  with a provider-name vhost label (D3: `5173-basic` = basic on default). */
  site?: string;
  /** Explicit vhost dash label — overrides the site/provider-derived label
   *  (embedder wants a stable "<port>-<label>.<domain>" entry even for
   *  auth=none opens; keeps basePath apps on the labeled pipe path). */
  label?: string;
  /** Proxy transport port for mode proxy/both (default 4180, busy → random). */
  proxyPort?: number;
  /** Skip starting the proxy transport (an embedder middleware serves vhosts
   *  in-process via resolve()); localUrl is then empty. Default: start. */
  startTransport?: boolean;
  /** Base path of the real service behind this vhost (forwarding map; defaults to the constructor's serviceBasePath). */
  serviceBasePath?: string;
  /** Auth bypass allowlist (URL path prefixes): these paths skip auth and forward straight to the app
   *  (/health, /metrics, …). Applies on both the proxy and nginx paths. */
  bypassPaths?: string[];
  /**
   * Static response injection (tunnel nginx path — browser → tunnel edge → nginx gateway → app,
   * bypassing the node proxy, so the proxy's transformResponse cannot reach it; the nginx config is
   * static, hence a fixed HTML fragment instead of a callback). string → head mode; { html, position }
   * selects the mode. Only affects text/html main navigation (Sec-Fetch-Mode: navigate / old clients
   * without the header; XHR/fetch/subresources are not injected) — lazily loaded template fragments/files are never corrupted.
   * Note: edge-auth tunnels (ngrok edge-oidc etc. that skip the local gateway) and raw tcp/ssh tunnels are not covered.
   */
  inject?: string | GatewayInject;
  /** Inject the "login info button" (floating FAB: username + logout; draggable and dockable on all four edges).
   *  Defaults to false (explicit opt-in); only effective for portal/authelia/basic auth channels (token/
   *  none have no session semantics — ignored and logged). */
  loginInfoButton?: boolean;
  /**
   * User's wildcard-DNS base domain (e.g. "example.com") — overrides
   * config service-tunnels.json `baseDomain`. expose also returns a PORTLESS
   * base URL `<port>[-<label>].<baseDomain>` (user reverse-proxies it).
   */
  baseDomain?: string;
  /** true = gateway auth (default provider), false = no auth, "auto" = pick
   *  the best available provider (authelia > portal > basic). */
  auth?: boolean | "auto" | string;
  /** Safety switch forbidding unauthenticated exposure: false = this expose's auth must be real (auth
   *  none/tcp/open bindings are rejected). Defaults resolve as createServiceTunnels opts > env
   *  SERVICE_TUNNELS_ALLOW_AUTH_NONE > config allow-auth-none (any layer set to false forbids it —
   *  the safety switch cannot be overridden by a per-call true). */
  allowAuthNone?: boolean;
  provider?: string;
  tunnelName?: string;
  tunnelType?: string;
  /** Forwarding protocol: "http"/"https" via the nginx gateway (auth/logs);
   *  "tcp" raw direct tunnel (no gateway). Default: auto-detect the app port. */
  protocol?: "http" | "https" | "tcp";
  /** Configurable wait window for the local app port to become ready before the
   *  expose starts anything (nginx/tunnel). Transient connection failures are
   *  retried within this window; 0 = fail fast. Default 5000ms. */
  readyTimeoutMs?: number;
  /** Local app upstream listen address (127.0.0.1 by default; pass "::1" when the app only binds ::1).
   *  Probed by port when omitted (127.0.0.1 first, then ::1). Applies to the local dialing of
   *  proxy/nginx/tunnel alike. */
  targetHost?: string;
  /** Per-expose upstream request override (Host/headers/path rewrite +
   *  response header fixes). Absent = historical passthrough behavior. */
  upstream?: UpstreamRequestOverride;
  policy?: "one_factor" | "two_factor" | "deny";
  nginxPort?: number;
  autheliaPort?: number;
  redisPort?: number;
  basePath?: string;
  user?: { name: string; password: string };
  sessionSecret?: string;
  /** External authelia reload command (operator-managed authelia). */
  autheliaReloadCmd?: string;
  /** ngrok authtoken — injected as NGROK_AUTHTOKEN env into the ngrok process
   *  so it authenticates (otherwise ngrok exits with ERR_NGROK_4018). */
  ngrokAuthtoken?: string;
  /** SSH gateway domain (auth layer for raw TCP exposes). When set, the tcp
   *  tunnel target becomes the gateway's SSH port instead of the app port:
   *  only holders of an authorized private key can reach the service. */
  sshGateway?: string;
  /** Allow on-demand tool downloads for THIS expose (param > env > config
   *  fallback > default true). When false, missing tools error instead of
   *  downloading. */
  allowToolDownload?: boolean;
  /** Extra tunnel config fields (schema-driven form): keys are TunnelConfig
   *  fields (domain/server/token/host/user/port/remotePort/cmd/...). Applied
   *  BEFORE name/type/target/env so those can't be overridden. */
  tunnelParams?: Record<string, unknown>;
  /** Dangerous-type opt-in for `tunnelType: "command"` (runs a raw shell
   *  command). Required at the daemon RPC boundary — the CLI carries it for
   *  `--tunnel command`; library callers that surfaced the semantics set it
   *  explicitly. */
  dangerous?: boolean;
  /** Extra auth-provider options (schema-driven form). Dot keys nest
   *  ("oidc.issuerUrl" → { oidc: { issuerUrl } }). */
  providerParams?: Record<string, unknown>;
  /** When true, skip the port ownership check (allow tunneling other users' ports). */
  force?: boolean;
  /** DDNS registration bound to this expose (dimension 2): when the port is
   *  exposed via portmap or tunnel, the outcome (external IP / tunnel URL)
   *  is registered to DNS records automatically. `profile` references a
   *  ddns.json profile (provider + domain target); actions select which
   *  records to write. */
  ddns?: {
    /** Profile name (ddns.json profiles) or providerProfile name. */
    profile?: string;
    providerProfile?: string;
    /** Inline provider config (when not using a profile). */
    provider?: string;
    token?: string;
    secret?: string;
    accessKeyId?: string;
    zoneId?: string;
    username?: string;
    password?: string;
    zone?: string;
    record?: string;
    txtName?: string;
    /** portmap: register external IP as A record. */
    ip?: boolean;
    /** portmap: register the public IPv6 (resolvePublicIp(6)) as AAAA. */
    aaaa?: boolean;
    /** portmap: register "ip:port" as TXT. */
    txt?: boolean;
    /** tunnel: register URL host as CNAME. */
    cname?: boolean;
    /** tunnel: register full URL as TXT. */
    txtUrl?: boolean;
  };
  /** mode "portmap" options (docs/portmap-analysis.md §4.2). */
  portmap?: {
    method?: "auto" | "upnp" | "pcp" | "ssh-router";
    gateway?: string;
    /** Manual UPnP SOAP control URL (skips SSDP discovery — test/dev). */
    controlUrl?: string;
    serviceType?: string;
    externalPort?: number;
    leaseSeconds?: number;
    /** SSDP probe budget (default 3s; tune down for tests/troubleshooting). */
    ssdpTimeoutMs?: number;
    /** ssh-router backend (method "ssh-router"): host/preset/key/... */
    sshRouter?: {
      host: string;
      user?: string;
      port?: number;
      key?: string;
      preset: "openwrt" | "routeros" | "generic-iptables";
      connectTimeout?: number;
    };
  };
  /** mode "ipv6" options (docs/ipv6-direct-expose-design.md) — direct public
   *  IPv6 exposure without a tunnel. */
  ipv6?: {
    /** Explicit entry IPv6 address (defaults to detecting a global address; pass `::1` for a local
     *  loopback test). */
    address?: string;
  };
}

export interface ExposeResult {
  url: string | null;
  tunnel: string;
  /** Forwarding protocol used (http/https/tcp) — detected or explicit. */
  protocol?: "http" | "https" | "tcp";
  provider?: string;
  /** Login portal page (provider basePath under the tunnel URL). */
  loginUrl?: string;
  gateway?: { nginx: number; authelia: number; redis: number };
  /** Failure reason when `url` is null (e.g. ngrok "not authenticated").
   *  Surfaced so callers/UI aren't left with a silent null URL. */
  error?: string;
  /** Machine-readable failure class, so a caller can react instead of parsing the text:
   *  "rate-limited" (retry later, see retryAfterSec) | "needs-token" | "bad-token" |
   *  "unreachable" | "blocked" | "other". */
  kind?: string;
  /** One actionable sentence (what to do about `kind`); the raw provider log follows
   *  the `[provider log]` marker inside `error`. */
  hint?: string;
  /** For "rate-limited": how long to wait before trying this provider again. */
  retryAfterSec?: number;
  /** Mode used ("tunnel" | "proxy" | "both" | "portmap" | "ipv6"). */
  mode?: "tunnel" | "proxy" | "both" | "portmap" | "ipv6";
  /** easytier provider: phone-access setup metadata (no public URL exists). */
  phoneAccess?: PhoneAccessInfo;
  /** mode "ipv6" details: actual entry address + transport port + all candidate addresses. */
  ipv6?: {
    /** Actual entry address (publicly reachable; bare literal without brackets). */
    address: string;
    /** Dedicated transport listen port (opened in the local firewall; the public entry point). */
    transportPort: number;
    /** Every detected candidate address (for the user to pick/confirm). */
    addresses: string[];
  };
  /** DDNS registration result for this expose (dimension 2): what was
   *  registered after the port/tunnel came up. */
  ddns?: {
    profile?: string;
    actions: Array<{ type: "A" | "CNAME" | "TXT"; name: string; value: string; ok: boolean; error?: string }>;
  };
  /** Router mapping details when mode === "portmap". */
  portmap?: {
    backend: "upnp" | "pcp" | "ssh-router";
    gateway: string;
    externalIp: string;
    externalPort: number;
    internalPort: number;
    leaseSeconds: number;
    /** Actually used method (for restore — an ssh-router mapping must be restored on its original backend after a restart). */
    method?: "auto" | "upnp" | "pcp" | "ssh-router";
    /** ssh-router parameters (needed to restore method=ssh-router: preset/host, etc.). */
    sshRouter?: { host: string; user?: string; port?: number; key?: string; preset: "openwrt" | "routeros" | "generic-iptables"; connectTimeout?: number };
  };
  /** Site (auth realm) the expose belongs to; "" for open bindings. */
  site?: string;
  /** Vhost dash label ("auth" for the default site, site name otherwise,
   *  "" for open). */
  label?: string;
  /** Local virtual-host URL (mode proxy/both), e.g.
   *  http://5173-portal.st.localhost:4180. */
  localUrl?: string;
  /** Portless URL under the user's base domain (mode proxy/both, when
   *  baseDomain is configured), e.g. http://5173-portal.example.com. */
  baseUrl?: string;
  /** Portless URL under the site's OWN domain (`<port>.<site-domain>`, when
   *  the site has a domain), e.g. http://5173.web.example.com. */
  domainUrl?: string;
}

export interface ExposeContext {
  configDir: string;
  cacheDir: string;
  resolveTool: (name: string, vars?: Record<string, string>) => Promise<string>;
  internal: InternalRegistry;
  tunnels: TunnelManager;
  /** Register a spawned helper PID (guardian cleanup). */
  registerPid?: (role: string, pid: number) => void;
  /** Auth provider registry (built-ins + plugins). */
  auth?: AuthRegistry;
  /** Called after every internal tunnel stop — lets the owner stop the
   *  per-expose gateway (nginx) attached to that tunnel. */
  onTunnelStop?: (name: string) => void | Promise<void>;
  /** Per-owner isolated gateway registry (one nginx per expose/tunnel). When
   *  omitted, expose() falls back to a registry bound to ctx.tunnels. */
  gateways?: TunnelGatewayRegistry;
  /** Shared proxy transport + enrollment registry (mode proxy/both). When
   *  omitted, expose() falls back to a local ProxyManager. */
  proxy?: ProxyManager;
  /** Shared redis singleton (one session store for all authelia exposes). */
  redis?: RedisController;
  log?: (line: string) => void;
  /** Resolve an SSH gateway domain to its bound port (daemon-owned manager).
   *  Required only when ExposeOptions.sshGateway is used. */
  sshGatewayPort?: (domain: string) => Promise<number | undefined> | number | undefined;
  /** M0b-ssh: auto-provision the site's backing ssh domain (port auto-
   *  allocated) — the caller only passes site + port. Returns the ssh port
   *  and whether THIS call created the domain (TODO-1: rollback on failure
   *  only removes domains this expose created). */
  sshEnsureDomain?: (site: string, forwardPort: number) => Promise<{ port: number; created: boolean } | undefined>;
  /** TODO-1: remove the site's backing ssh domain (rollback / stop cleanup). */
  sshRemoveDomain?: (site: string) => Promise<unknown>;
}

/** Default wait window for the local app port to accept connections before an
 *  expose starts nginx/tunnel. Configurable per expose via readyTimeoutMs. */
export const DEFAULT_READY_TIMEOUT_MS = 5_000;

const fallbackGateways = new WeakMap<object, TunnelGatewayRegistry>();

/** Per-owner isolated gateway registry. Expose callers (daemon/library) pass
 *  ctx.gateways; direct callers get one bound to their TunnelManager so
 *  repeated exposes on the same context do not spawn orphan nginx instances. */
function gatewaysFor(ctx: ExposeContext): TunnelGatewayRegistry {
  if (ctx.gateways) return ctx.gateways;
  let reg = fallbackGateways.get(ctx.tunnels);
  if (!reg) {
    reg = new TunnelGatewayRegistry({
      cacheDir: ctx.cacheDir,
      registerInternal: (role, port) => registerInternalPort(ctx, role, port),
      unregisterInternal: (role) => ctx.internal.unregister(role),
      registerPid: (role, pid) => ctx.registerPid?.(role, pid),
      log: ctx.log,
    });
    fallbackGateways.set(ctx.tunnels, reg);
  }
  return reg;
}

function registerInternalPort(ctx: ExposeContext, role: string, port: number): void {
  const nginx = role.startsWith("nginx");
  ctx.internal.register(role, {
    port,
    pid: 0,
    process: nginx ? "nginx" : role,
    cmdline: nginx ? "nginx" : role,
    addresses: ["127.0.0.1"],
  });
}

/** Best-effort public scheme before the tunnel URL exists (used only for
 *  provider.loginRedirect templates whose scheme is stripped to a relative
 *  Location anyway; external absolute plugin redirects keep it). */
function predictedPublicScheme(tunnelType: string): "http" | "https" {
  return tunnelType === "bore" || tunnelType === "ssh" ? "http" : "https";
}

async function pickPort(): Promise<number> {
  const { createServer } = await import("net");
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr && typeof addr === "object") {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close();
        reject(new Error("no port"));
      }
    });
  });
}

/** Mode dispatch (sites-design.md §4): "proxy" is a first-class expose mode
 *  — explicit enrollment, no tunnel process, same site/auth realm as tunnel
 *  mode. "both" = local vhost + public tunnel sharing one site. */
/**
 * Multi-channel default naming (M0a-T4): exposing the same port more than once (different sites/providers) never collides.
 * A suffix is appended only when site ≠ default / provider is a real provider;
 * the default `expose-<port>` (auth-none, tcp) keeps the old compatible shape (calls/tests unchanged).
 */
function defaultTunnelName(
  port: number,
  o: { site?: string; provider?: string; protocol?: string; label?: string; },
): string {
  const parts = [`expose-${port}`];
  if (o.site && o.site !== "default") parts.push(o.site);
  if (o.provider && o.provider !== "auto" && o.provider !== "none") parts.push(o.provider);
  // Same port + site + provider exposed under different labels must not reuse one
  // tunnel name (the second expose would stop the first one).
  if (o.label) parts.push(o.label);
  if (o.protocol === "tcp") parts.push("tcp");
  return parts.join("-");
}

export async function expose(port: number, opts: ExposeOptions, ctx: ExposeContext): Promise<ExposeResult> {
  const mode = opts.mode ?? "tunnel";
  // Upstream override is user input from every boundary (CLI/API/preset):
  // validate and normalize once here, before any nginx config or forwarding.
  const upstream = normalizeUpstreamOverride(opts.upstream);
  if (upstream !== opts.upstream) opts = { ...opts, upstream };
  // Public ExposeOptions allows the shorthand `auth: "<provider>"` (the CLI/UI normalize to
  // provider + true). Normalize at the ONE entry point: the tunnel branch below only understood
  // true/"auto" and silently exposed WITHOUT auth for the string form.
  if (typeof opts.auth === "string" && opts.auth !== "auto" && opts.auth !== "none") {
    opts = { ...opts, provider: opts.provider ?? opts.auth, auth: true };
  }
  // Site names become provider storage directories + vhost labels: fail closed at the
  // public boundary for every caller (CLI --site, daemon RPC, library embedder).
  if (opts.site && opts.site !== "default") validateSiteSegment(opts.site);
  if (opts.protocol === "tcp" && mode !== "tunnel") {
    return { url: null, tunnel: "", protocol: "tcp", error: "protocol tcp requires --mode tunnel" };
  }
  // auth-none ban (security control): when the operator disallows
  // unauthenticated exposure, reject ANY expose whose effective auth is
  // "none" — bare expose / --auth none / open proxy bindings / raw tcp (tcp
  // never carries auth). Checked BEFORE any infra/tunnel starts.
  const allowAuthNone = resolveAllowAuthNone(ctx.configDir, opts.allowAuthNone);
  const authNone = opts.auth === false || opts.auth === undefined || opts.auth === "none";
  if (authNone && !allowAuthNone) {
    return {
      url: null,
      tunnel: "",
      mode,
      error: 'auth "none" is banned on this host (allow-auth-none=false): every expose must use an auth provider — pass --auth auto/<provider> (or re-enable via SERVICE_TUNNELS_ALLOW_AUTH_NONE / config allow-auth-none)',
    };
  }
  // Unified site resolution (P1): explicit --site > default. Resolved ONCE so
  // the proxy and tunnel branches share the SAME site instance (one provider
  // process / one user db per realm). An explicit provider (--auth <p> or
  // --provider <p>) WITHOUT --site stays on the DEFAULT site — the vhost
  // label carries the provider name (D3: `5173-basic` = basic on default),
  // but the user db is the default realm's, matching `auth user *` defaults.
  const sites = readSites(ctx.configDir);
  const site = opts.site ?? "default";
  const siteCfg = sites[site];
  // Resolve the app upstream listen address (once, shared by proxy/nginx/tunnel): explicit > probe.
  const targetHost = opts.targetHost ?? (await resolveTargetHost(port));
  const opts2 = { ...opts, site, siteExplicit: opts.site !== undefined, targetHost };
  if (mode === "proxy") return await proxyExpose(port, opts2, ctx, siteCfg);
  if (mode === "portmap") return await portmapExpose(port, opts2, ctx, siteCfg);
  if (mode === "ipv6") return await ipv6Expose(port, opts2, ctx, siteCfg);
  const proxyResult = mode === "both" ? await proxyExpose(port, opts2, ctx, siteCfg) : null;
  const result = await exposeTunnel(port, opts2, ctx, siteCfg);
  return proxyResult
    ? {
        ...result,
        mode: "both",
        site: proxyResult.site,
        label: proxyResult.label,
        localUrl: proxyResult.localUrl,
        // also return the vhost URL in both mode (a tunnel-only URL would leave the exposes record without baseUrl)
        baseUrl: proxyResult.baseUrl,
        domainUrl: proxyResult.domainUrl,
      }
    : result;
}

/**
 * portmap mode — router port mapping (docs/portmap-analysis.md).
 *
 * The external gateway port ALWAYS targets the local proxy transport (never
 * the raw app port), so the site's auth provider still guards the pipe;
 * auth "none" open bindings are gated by the allow-auth-none switch above.
 *
 *   --mode portmap --auth basic   →  http://<public-ip>:<random-high-port> (through basic)
 */
async function portmapExpose(
  port: number,
  opts: ExposeOptions,
  ctx: ExposeContext,
  siteCfg: SiteConfig | undefined,
): Promise<ExposeResult> {
  const log = ctx.log ?? (() => {});
  if (!opts.force) {
    const { verifyPortOwner } = await import("./discovery.ts");
    const check = verifyPortOwner(port, ctx.internal);
    if (!check.allowed) {
      return { url: null, tunnel: "", error: check.reason ?? "Port ownership verification failed" };
    }
  }
  // Local transport + enrollment identical to proxy mode — the router maps
  // to THIS listener, never straight to the app. Resolve/create the shared proxy instance first and
  // inject ctx, so that failure rollback (F2) removes the binding from the same instance.
  const proxyForPortmap =
    ctx.proxy ??
    new ProxyManager({
      registerInternal: (role, p) => ctx.internal.register(role, { port: p, pid: 0, process: role, cmdline: role, addresses: ["127.0.0.1"] }),
      log,
      allowIpDirect: true, // the portmap external entry is IP:port (no vhost domain)
    });
  const proxyResult = await proxyExpose(port, opts, { ...ctx, proxy: proxyForPortmap }, siteCfg);
  const transportPort = Number(/:(\d+)$/.exec(proxyResult.localUrl ?? "")?.[1] ?? 0);
  if (!transportPort) {
    // with startTransport:false proxyExpose has already registered the binding (no transport to map) —
    // roll the enrollment back so no orphan binding is left (the same leak class as F2).
    try {
      if (proxyResult.label !== undefined) proxyForPortmap.removeBinding(port, proxyResult.label ?? "");
    } catch { /* best effort */ }
    return { ...proxyResult, mode: "portmap", error: "portmap requires a started proxy transport (startTransport !== false)" };
  }
  try {
    // Firewall cleanup closure: openFirewall is assigned only when this round opens rules — stop() deletes
    // the rules added this time (pre-existing ones are untouched). ensurePortmap is created first (handle.stop hooks the callback),
    // the fw result arrives later — bridged with a let variable.
    let fwCleanup: (() => Promise<void>) | undefined;
    const handle: MapHandle = await ensurePortmap(`${ctx.configDir}:portmap:${port}:${proxyResult.label ?? ""}`, transportPort, {
      method: opts.portmap?.method,
      gateway: opts.portmap?.gateway,
      controlUrl: opts.portmap?.controlUrl,
      serviceType: opts.portmap?.serviceType,
      externalPort: opts.portmap?.externalPort,
      leaseSeconds: opts.portmap?.leaseSeconds,
      ssdpTimeoutMs: opts.portmap?.ssdpTimeoutMs,
      sshRouter: opts.portmap?.sshRouter,
      onStopCleanup: () => (fwCleanup ? fwCleanup() : Promise.resolve()),
      description: `service-tunnels:${port}${proxyResult.label ? `-${proxyResult.label}` : ""}`,
    });
    const m = handle.mapping;
    const url = `http://${handle.externalIp}:${m.externalPort}`;
    log(`expose ${port} (portmap): ${url} → ${m.internalIp}:${transportPort} via ${m.backend} (lease ${m.leaseSeconds}s)`);
    // Local firewall loop (a real lesson): once the router DNAT exists, if the local firewall (ufw/iptables)
    // does not allow inbound `LAN IP:transportPort`, external sources cannot reach it — check and try to open it,
    // and roll the mapping back on failure (never leave a "looks successful but unreachable" mapping).
    const fw = await openFirewall(m.internalIp, transportPort);
    if (!fw.ensured) {
      await handle.stop().catch(() => {});
      throw new PortmapUnavailableError(
        `router mapping established but host firewall blocks external access (${fw.detail}) — ` +
        `open ${m.internalIp}:${transportPort} in the host firewall (e.g. sudo ufw allow in to ${m.internalIp} port ${transportPort} proto tcp) and retry`,
      );
    }
    // Rules opened this time → deleted on stop (already-allowed ones stay untouched — that is existing config)
    if (fw.detail && !fw.detail.startsWith("already")) {
      log(`expose ${port} (portmap): host firewall opened — ${fw.detail}`);
      fwCleanup = () => removeFirewall(m.internalIp, transportPort);
    }
    return {
      url,
      tunnel: "",
      provider: proxyResult.provider,
      mode: "portmap",
      site: proxyResult.site,
      label: proxyResult.label,
      localUrl: proxyResult.localUrl,
      baseUrl: proxyResult.baseUrl,
      domainUrl: proxyResult.domainUrl,
      protocol: proxyResult.protocol ?? "http",
      portmap: {
        backend: m.backend,
        gateway: m.gateway,
        externalIp: handle.externalIp,
        externalPort: m.externalPort,
        internalPort: m.internalPort,
        leaseSeconds: m.leaseSeconds,
        // F11: restore integrity — method/sshRouter are persisted so a daemon restart restores the original backend
        method: opts.portmap?.method ?? (m.backend === "ssh-router" ? "ssh-router" : m.backend),
        ...(m.backend === "ssh-router" && opts.portmap?.sshRouter ? { sshRouter: opts.portmap.sshRouter } : {}),
      },
    };
  } catch (e) {
    const hint = e instanceof PortmapUnavailableError
      ? e.message
      : `router mapping failed: ${(e as Error).message}`;
    log(`expose ${port} (portmap): FAILED — ${hint}`);
    // F2: roll back the proxy-side enrollment (the binding was created by proxyExpose; it must not stay
    // when the mapping fails — the port is occupied and the UI record is inconsistent). The transport is shared, so only the binding is removed.
    try {
      if (proxyResult.label !== undefined) {
        proxyForPortmap.removeBinding(port, proxyResult.label ?? "");
      }
    } catch { /* best effort */ }
    return { url: null, tunnel: "", mode: "portmap", site: proxyResult.site, label: proxyResult.label, localUrl: proxyResult.localUrl, error: hint };
  }
}

/**
 * ipv6 mode — direct public-IPv6 exposure, NO tunnel (docs/ipv6-direct-expose-design.md).
 *
 * IPv6 has no NAT: a global unicast address on this host IS the public entry.
 * The proxy transport listens on `::` (dual-stack) and `allowIpDirect` maps
 * `http://[<v6>]:<transportPort>` to the enrolled app port, so no router
 * port-mapping and no tunnel process are needed — auth still applies through
 * the site provider (same enrollment as proxy mode).
 *
 * Each ipv6 expose gets its OWN dedicated transport (independent ProxyManager,
 * random high port) so multiple ipv6 exposes coexist and never collide on
 * `ipDirectPort` with portmap or each other. Lifecycle is tracked in the
 * module-level `activeIpv6` registry (listIpv6Transports/stopIpv6Transport).
 *
 *   --mode ipv6 --auth auto            → http://[<global-v6>]:<transportPort>
 *   --mode ipv6 --auth basic --ipv6-address 2001:db8:1::2   # explicit entry
 */
async function ipv6Expose(
  port: number,
  opts: ExposeOptions,
  ctx: ExposeContext,
  siteCfg: SiteConfig | undefined,
): Promise<ExposeResult> {
  const log = ctx.log ?? (() => {});
  // Port ownership check (consistent with proxy/portmap — multi-user safety, prevents exposing arbitrary ports).
  if (!opts.force) {
    const { verifyPortOwner } = await import("./discovery.ts");
    const check = verifyPortOwner(port, ctx.internal);
    if (!check.allowed) {
      return { url: null, tunnel: "", mode: "ipv6", error: check.reason ?? "Port ownership verification failed" };
    }
  }

  // ── 1) Resolve the entry IPv6 address: explicit > auto-detect (global unicast candidates) ──
  const detectExternal = async () => {
    try {
      const { resolvePublicIp } = await import("@aiti-ai/ddns");
      return await resolvePublicIp(6);
    } catch {
      return null; // no egress probe also does not block the auto-enumeration path
    }
  };
  const addresses = await detectPublicIpv6(opts.ipv6?.address, { resolveExternal: detectExternal });
  if (!addresses.length) {
    const diag = ipv6Diagnose();
    const detail = diag.hasIpv6Stack
      ? `this host has IPv6 but no global unicast address (found: ${diag.addresses.map((a) => `${a.address}[${a.scope}]`).join(", ") || "none"}) — no native v6 from the ISP? Use an HE tunnel/VPS, or pass --ipv6-address explicitly`
      : "this host has no IPv6 stack enabled — enable IPv6 on the OS/router first";
    return { url: null, tunnel: "", mode: "ipv6", error: `no public IPv6 address for direct exposure. ${detail}` };
  }
  const address = addresses[0]!;
  log(`expose ${port} (ipv6): entry ${address} (candidates: ${addresses.join(", ")})`);

  // ── 2) dedicated transport (approach 2: one ProxyManager per expose, random high port) ──
  // Key point: use a unique internalRole (the default would collide with the shared proxy's role, overwrite the internal record,
  // make discovery treat the shared proxy port as a user service, and leave residue after stop). Also pass
  // unregisterInternal so stop() actively deregisters this dedicated role.
  const ipv6Proxy = new ProxyManager({
    registerInternal: (role, p) =>
      ctx.internal.register(role, { port: p, pid: 0, process: role, cmdline: role, addresses: [address] }),
    unregisterInternal: (role) => ctx.internal.unregister(role),
    log,
    internalRole: `ipv6:${port}`, // isolated from the shared proxy
    allowIpDirect: true, // IP direct: map by port when Host is an IPv6 literal ([v6]:port)
  });

  // ── 3) enrollment + provider (reuse the whole proxyExpose flow; mode = "ipv6") ──
  const proxyResult = await proxyExpose(port, { ...opts, mode: "ipv6", proxyPort: 0 }, { ...ctx, proxy: ipv6Proxy }, siteCfg);
  const transportPort = Number(/:\d+$/.exec(proxyResult.localUrl ?? "")?.[0]?.slice(1) ?? 0);
  if (!transportPort) {
    // startTransport:false etc.: no transport to map — roll the binding back, leaving no orphan.
    try {
      if (proxyResult.label !== undefined) ipv6Proxy.removeBinding(port, proxyResult.label ?? "");
    } catch { /* best effort */ }
    await ipv6Proxy.stop().catch(() => {});
    return { ...proxyResult, mode: "ipv6", error: "ipv6 mode requires a started proxy transport (startTransport cannot be false)" };
  }

  // ── 4) allow [v6]:transportPort in the local firewall (fail-closed: roll back + manual command on failure) ──
  let fwCleanup: (() => Promise<void>) | undefined;
  try {
    const fw = await openFirewall(address, transportPort);
    if (!fw.ensured) {
      ipv6Proxy.removeBinding(port, proxyResult.label ?? "");
      await ipv6Proxy.stop().catch(() => {});
      return {
        url: null,
        tunnel: "",
        mode: "ipv6",
        error: `host firewall blocks IPv6 inbound on ${address}:${transportPort} (${fw.detail}). Open it first, e.g. sudo ufw allow in to ${address} port ${transportPort} proto tcp / sudo ip6tables -I INPUT 1 -p tcp --dport ${transportPort} -j ACCEPT`,
      };
    }
    if (fw.detail && !fw.detail.startsWith("already")) {
      log(`expose ${port} (ipv6): firewall opened — ${fw.detail}`);
      fwCleanup = () => removeFirewall(address, transportPort);
      // journal: after the process exits (including kill -9) the startup sweep removes the residual allow rule (leftover item 3)
      const key0 = `${ctx.configDir}:ipv6:${port}:${proxyResult.label ?? ""}`;
      fwJournalArm(ctx.configDir, { key: key0, address, transportPort });
    }
  } catch (e) {
    ipv6Proxy.removeBinding(port, proxyResult.label ?? "");
    await ipv6Proxy.stop().catch(() => {});
    return { url: null, tunnel: "", mode: "ipv6", error: `firewall check failed: ${(e as Error).message}` };
  }

  // ── 5) registry-managed stop ──
  const key = `${ctx.configDir}:ipv6:${port}:${proxyResult.label ?? ""}`;
  // Dedup (leftover item 1): re-exposing the same key stops the old transport first — a bare Map.set overwrite would leak the old proxy
  // handle/firewall cleanup closure forever (it could never be stopped). Reuse stopIpv6Transport's full stop semantics.
  if (activeIpv6.has(key)) {
    await stopIpv6Transport(key);
    log(`expose ${port} (ipv6): duplicate key — stopped stale transport first (${key})`);
  }
  activeIpv6.set(key, { proxy: ipv6Proxy, transportPort, address, fwCleanup });

  // ── 6) URL + result ──
  const url = `http://[${address}]:${transportPort}`;
  log(`expose ${port} (ipv6): ${url}${proxyResult.provider ? ` (auth via ${proxyResult.provider}, site ${proxyResult.site ?? "default"})` : " (open)"}`);
  return {
    url,
    tunnel: "",
    provider: proxyResult.provider,
    mode: "ipv6",
    site: proxyResult.site,
    label: proxyResult.label,
    localUrl: proxyResult.localUrl,
    baseUrl: proxyResult.baseUrl,
    domainUrl: proxyResult.domainUrl,
    protocol: proxyResult.protocol ?? "http",
    ipv6: { address, transportPort, addresses },
  };
}

/**
 * proxy mode — local virtual host, NO tunnel (sites-design.md §5.4).
 *
 * Enrollment is the ONLY way to expose a port through the wildcard proxy
 * (D4): the binding is registered with the shared ProxyManager; the first
 * request lazily starts the site's provider and registers the vhost.
 *
 *   --auth none           → open binding      <port>.<suffix>
 *   --auth auto           → default site      <port>-auth.<suffix>
 *   --auth <provider>     → implicit provider site (site = provider name)
 *   --auth ... --site <s> → named site        <port>-<s>.<suffix>
 */
async function proxyExpose(
  port: number,
  opts: ExposeOptions,
  ctx: ExposeContext,
  siteCfg: SiteConfig | undefined,
): Promise<ExposeResult> {
  const log = ctx.log ?? (() => {});
  // Same as exposeTunnel: proxy/both modes also perform the port ownership check (multi-user safety),
  // otherwise any port could get a vhost registered, bypassing the check.
  if (!opts.force) {
    const { verifyPortOwner } = await import("./discovery.ts");
    const check = verifyPortOwner(port, ctx.internal);
    if (!check.allowed) {
      return { url: null, tunnel: "", error: check.reason ?? "Port ownership verification failed" };
    }
  }
  // Upstream scheme for the vhost proxy: explicit protocol wins, else probe the
  // app port like the tunnel path (an https app gets https so the proxy forwards
  // over TLS instead of plaintext — plaintext to an HTTPS port yields 400).
  const detected = opts.protocol ?? (await detectProtocol(port, 1500, opts.targetHost ?? "auto"));
  const protocol: "http" | "https" = detected === "https" ? "https" : "http";
  const cfgFile = readConfigFile(ctx.configDir);
  const proxy = ctx.proxy ?? new ProxyManager({
    registerInternal: (role, p) => ctx.internal.register(role, { port: p, pid: 0, process: role, cmdline: role, addresses: ["127.0.0.1"] }),
    log,
    // portmap/ipv6 external entries are IP:port (no vhost domain), so IP-direct is required.
    allowIpDirect: opts.mode === "portmap" || opts.mode === "ipv6",
  });
  // Base domain (portless public URL). The proxy already carries the
  // constructor-resolved domains (createServiceTunnels opts / env
  // SERVICE_TUNNELS_BASE_DOMAIN / config base-domain). An explicit CLI
  // --base-domain swaps the primary, keeping the other configured domains;
  // a fresh local proxy with none configured picks them up from env/config.
  if (opts.baseDomain) {
    const rest = proxy.baseDomains.filter((d) => d !== opts.baseDomain);
    await proxy.setBaseDomain([opts.baseDomain, ...rest]);
  } else if (proxy.baseDomains.length === 0) {
    const { list } = resolveBaseDomains(ctx.configDir);
    if (list.length) await proxy.setBaseDomain(list);
  }
  const authRequested =
    opts.auth === true || opts.auth === "auto" || (typeof opts.auth === "string" && opts.auth !== "none");
  // With an explicit label (embedder pins "<port>-<label>.<domain>"), keep
  // opts.site even when auth=none — labeled resolution needs binding.site to match, otherwise "not enrolled"
  const site = authRequested
    ? (opts.site ?? "default")
    : (opts.label ? (opts.site ?? "") : "");
  const providerType = opts.provider
    ?? siteCfg?.provider
    ?? (opts.auth === "auto"
      ? getDefaultAuthProvider()
      : typeof opts.auth === "string" && opts.auth !== "none" ? opts.auth : "portal");
  // D3: default-site vhosts carry the explicit provider name as the label
  // (`5173-basic` = basic auth on the DEFAULT site — same user db as
  // `auth user add --provider basic`); bare `--auth`/`--auth auto` keeps the
  // reserved "auth" label; named sites label with the site name; an explicit
  // `--site default` also keeps "auth".
  const explicitProvider = Boolean(opts.provider) ||
    (typeof opts.auth === "string" && opts.auth !== "none" && opts.auth !== "auto");
  const label = opts.label
    ?? (site === ""
      ? ""
      : opts.siteExplicit
        ? (site === "default" ? "auth" : site)
        : (explicitProvider ? providerType : "auth"));

  let authProvider: AuthProvider | null = null;
  if (authRequested) {
    const pctx = providerCtx(ctx);
    const registry = ctx.auth ?? new AuthRegistry(pctx);
    // Initial user: portal no longer consumes opts.user (break-glass refactor) — after start it creates users
    // explicitly via UserManager.addUser(); other providers (authelia etc.) still take constructor parameters.
    const extractedUser: { name: string; password: string } | undefined =
      opts.user ?? (typeof siteCfg?.user === "string" ? { name: siteCfg.user, password: randomSecret() }
        : siteCfg?.user ? { name: siteCfg.user.name, password: siteCfg.user.password ?? randomSecret() } : undefined);
    // Create the provider first (cached instances are reused), then derive basePath from its self-described capabilities
    const provider = registry.create(
      providerType,
      {
        ...unflattenParams(opts.providerParams ?? {}),
        ...(siteCfg?.providerParams ?? {}),
        deployBasePath: proxy.basePath || undefined,
        policy: opts.policy ?? siteCfg?.policy,
        ...(providerType !== "portal" && extractedUser)
        ? { user: extractedUser }
        : {},
        sessionSecret: opts.sessionSecret,
        externalReloadCmd: opts.autheliaReloadCmd,
      },
      site,
    );
    const gwMode = provider.gatewayMode ?? "forward-auth";
    const hasPath = (provider as { basePath?: string }).basePath;
    // An existing shared instance keeps its own basePath; otherwise user config > provider default
    // (|| rather than ??: the provider's built-in default is now an empty string; the self-described default lives in defaultBasePath())
    // An empty string must keep falling through to user config > provider default, then merge the deploy basePath.
    const basePath = hasPath
      || opts.basePath
      || siteCfg?.basePath
      || (gwMode === "basic" ? "" : (cfgFile.basePathByProvider?.[providerType] ?? cfgFile.basePath))
      || provider.defaultBasePath?.()
      || `/${providerType}`;
    // Merge the embedder's deployment base path (host /dev) under the
    // provider's own base path: /dev + /portal → /dev/portal — login pages,
    // authz probes and redirects all live under the combined path.
    // Only providers supporting nested paths (portal) merge the deploy prefix; providers with a single-segment
    // constraint (authelia etc.) do not, otherwise server.address=/dev/autheliaxxx fails validation.
    const supportsNested = provider.capabilities.nestedBasePath === true;
    const mergedBasePath = gwMode === "basic" || !supportsNested
      ? basePath
      : sanitizeBasePath(`${(proxy.basePath ?? "").replace(/\/+$/, "")}${basePath}`);
    if (!hasPath && gwMode !== "basic") await provider.setBasePath?.(mergedBasePath);
    const problems = (await provider.validate?.()) ?? [];
    if (problems.length) {
      throw new Error(`auth provider ${providerType} not ready:\n  - ${problems.join("\n  - ")}`);
    }
    if (provider.capabilities.needsSessionStore) {
      let redis = ctx.redis ?? null;
      if (!redis) redis = new RedisController({ cacheDir: ctx.cacheDir, port: opts.redisPort, log });
      const redisPort = await redis.start();
      ctx.internal.register("redis", { port: redisPort, pid: 0, process: "redis", cmdline: "redis", addresses: ["127.0.0.1"] });
    }
    await provider.start();
    if (providerType === "portal" && isUserManager(provider) && extractedUser) {
      await (provider as UserManager).addUser(extractedUser.name, extractedUser.password);
    }
    authProvider = provider;
    log(`expose ${port} (proxy): provider ${providerType} up (site ${site})`);
  }

  const transportPort = opts.startTransport !== false ? await proxy.start(opts.proxyPort) : 0;
  proxy.addBinding({
    port,
    label,
    site: site || "default",
    provider: authRequested ? providerType : "",
    policy: opts.policy ? { policy: opts.policy } : undefined,
    providerParams: { ...(siteCfg?.providerParams ?? {}), ...(opts.providerParams ?? {}) },
    ...(opts.bypassPaths ? { bypassPaths: validateBypassPaths(opts.bypassPaths) } : {}),
    ...(opts.serviceBasePath ? { serviceBasePath: opts.serviceBasePath } : {}),
    // App upstream listen address (IPv6-loopback-only app → ::1)
    ...(opts.targetHost ? { targetHost: opts.targetHost } : {}),
    // App upstream scheme (https → forward over TLS)
    ...(protocol === "https" ? { protocol } : {}),
    // Upstream request override (Host/headers/path rewrite + response fixes)
    ...(opts.upstream ? { upstream: opts.upstream } : {}),
    // portmap/ipv6 modes: IP:transportPort maps directly to this binding (portmap is the entry
    // point after router DNAT; ipv6 is the public [v6]:port direct entry).
    ...((opts.mode === "portmap" || opts.mode === "ipv6") && transportPort ? { ipDirectPort: transportPort } : {}),
  });
  // proxy mode also registers the host policy (same as tunnel mode): auth-request looks up the policy
  // by host, otherwise the policy file is empty → default one_factor, so deny/two_factor would not apply.
  if (authProvider) {
    await authProvider.registerHost(proxy.vhost(port, label), { policy: opts.policy });
  }
  // The deploy prefix (deployBasePath, /dev) is joined into the public URL: under path-routed deployments the browser needs the prefix to
  // reach the right instance; when forwarding, mapServicePath strips it and re-attaches the service's own serviceBasePath.
  const deploy = (proxy.basePath ?? "").replace(/\/+$/, "");
  const withDeploy = (u: string | undefined) => (u && deploy ? `${u}${deploy}` : u);
  const localUrl = transportPort ? `http://${proxy.vhost(port, label)}:${transportPort}` : "";
  const baseVhost = proxy.baseVhost(port, label);
  const baseUrl = withDeploy(baseVhost ? `http://${baseVhost}` : undefined);
  const domainUrl = withDeploy(siteCfg?.domain ? `http://${port}.${siteCfg.domain.replace(/^\./, "")}` : undefined);
  log(`expose ${port} (proxy): ${localUrl}${baseUrl ? ` / ${baseUrl}` : ""}${domainUrl ? ` / ${domainUrl}` : ""}${authRequested ? ` (auth via ${providerType}, site ${site || "default"})` : " (open)"}`);
  return {
    url: null,
    tunnel: "",
    provider: authRequested ? providerType : undefined,
    mode: "proxy",
    site,
    label,
    localUrl,
    baseUrl,
    domainUrl,
    protocol,
  };
}

/** The existing one-shot tunnel flow (tunnel + optional gateway auth). */
async function exposeTunnel(
  port: number,
  opts: ExposeOptions,
  ctx: ExposeContext,
  siteCfg: SiteConfig | undefined,
): Promise<ExposeResult> {
  const log = ctx.log ?? (() => {});
  const providerType = opts.provider ?? siteCfg?.provider ?? (opts.auth === "auto" ? getDefaultAuthProvider() : "portal");
  const site = opts.site ?? "default";
  // "none" is a first-class provider = expose WITHOUT auth (like basic but
  // no auth): skip the whole gateway/auth flow and make a plain tunnel.
  const useAuth = (opts.auth === true || opts.auth === "auto") && providerType !== "none";
  // Local port readiness comes FIRST: nothing (provider/nginx/tunnel) starts
  // until the local app accepts TCP connections. Transient failures are
  // retried inside the configured window so an app that is still starting (or
  // briefly restarting) is tolerated.
  const readyTimeoutMs = Number.isFinite(opts.readyTimeoutMs)
    ? Math.max(0, Number(opts.readyTimeoutMs))
    : DEFAULT_READY_TIMEOUT_MS;
  const portReady = await waitForLocalPort(port, {
    host: opts.targetHost ?? "auto",
    timeoutMs: readyTimeoutMs,
  });
  if (!portReady) {
    return {
      url: null,
      tunnel: "",
      protocol: opts.protocol,
      error:
        `local port ${port} is not accepting connections` +
        (readyTimeoutMs > 0 ? ` after waiting ${readyTimeoutMs}ms` : "") +
        " — start the app first or increase readyTimeoutMs",
      kind: "unreachable",
    };
  }
  // Forwarding protocol: explicit opts win; else detect the app port
  // (http/https/tcp). tcp → direct raw tunnel; http/https → isolated nginx gateway.
  // Probe via targetHost (probe ::1 when the app only binds ::1, otherwise it is misdetected as tcp).
  const protocol = opts.protocol ?? (await detectProtocol(port, 1500, opts.targetHost ?? "auto"));

  // Security check: verify port ownership (unless --force is specified).
  // Runs after the readiness wait because a port that is still starting has no
  // owning process yet; once it accepts connections we verify its owner.
  if (!opts.force) {
    const { verifyPortOwner } = await import("./discovery.ts");
    const check = verifyPortOwner(port, ctx.internal);
    if (!check.allowed) {
      log(`Security check failed: ${check.reason}`);
      return {
        url: null,
        tunnel: "",
        protocol,
        error: check.reason ?? "Port ownership verification failed",
      };
    }
    log(`Port ${port} ownership verified (current user)`);
  } else {
    log(`--force specified: skipping port ownership check for port ${port}`);
  }

  // ngrok authtoken → NGROK_AUTHTOKEN env on the tunnel process (so ngrok
  // authenticates instead of exiting ERR_NGROK_4018). Harmless for other types.
  const tunnelEnv = opts.ngrokAuthtoken ? { NGROK_AUTHTOKEN: opts.ngrokAuthtoken } : undefined;

  // M0b-ssh: "ssh" is a first-class provider = site-scoped public-key auth for
  // ANY protocol. Port-forward is protocol-agnostic — http/https/tcp ports are
  // served the same: auto-provision the site's backing ssh domain (port auto-
  // allocated, invisible to the caller) and route a raw tcp tunnel at its ssh
  // port. No gateway/domain/port management by the caller.
  // TODO-1 (atomic expose): an ssh provider's auto-created domain is rolled back only within this expose —
  // if the tunnel fails, delete the domain created this time (pre-existing ones stay).
  let createdSshDomain = false;

  if (opts.provider === "ssh" || opts.auth === "ssh") {
    if (!ctx.sshEnsureDomain || !ctx.sshGatewayPort) {
      return { url: null, tunnel: "", error: "ssh auth requires an ssh manager (sshEnsureDomain/sshGatewayPort resolver missing)" };
    }
    const r = await ctx.sshEnsureDomain(site, port);
    if (!r || !r.port) return { url: null, tunnel: "", error: `ssh auth: failed to provision site "${site}"` };
    createdSshDomain = !!r.created;
    opts = { ...opts, protocol: "tcp", sshGateway: site, auth: false };
  }

  if (opts.protocol === "tcp") {
    // raw TCP — NO nginx gateway (nginx is HTTP-only), NO auth: tunnel
    // straight to the app port. Only TCP-capable tunnel types allowed.
    const tunnelType = (opts.tunnelType as never) ?? "ngrok";
    if (!tunnelSupportsTcp(tunnelType)) {
      return { url: null, tunnel: "", error: `tunnel type "${tunnelType}" does not support tcp forwarding (use ngrok/ssh/frpc)` };
    }
    // Optional SSH auth layer: point the raw tunnel at the SSH gateway port
    // instead of the app port — only authorized private keys get through.
    let target = port;
    if (opts.sshGateway) {
      if (!ctx.sshGatewayPort) {
        return { url: null, tunnel: "", error: "ssh-gateway requires a daemon-owned ssh manager (sshGatewayPort resolver missing)" };
      }
      const gwPort = await ctx.sshGatewayPort(opts.sshGateway);
      if (!gwPort) {
        return { url: null, tunnel: "", error: `ssh gateway domain "${opts.sshGateway}" not found (create it first: service-tunnels ssh domain create ...)` };
      }
      const sshReady = await waitForLocalPort(gwPort, { host: "127.0.0.1", timeoutMs: readyTimeoutMs });
      if (!sshReady) {
        return { url: null, tunnel: "", protocol: "tcp", error: `ssh gateway port ${gwPort} is not ready — cannot start the tunnel` };
      }
      target = gwPort;
    }
    const name = opts.tunnelName ?? defaultTunnelName(port, { site: opts.site, provider: opts.provider, protocol: "tcp", label: opts.label });
    await ctx.tunnels.stop(name);
    await ctx.onTunnelStop?.(name);
    await gatewaysFor(ctx).stop(name);
    ctx.tunnels.add({
      ...(opts.tunnelParams ?? {}),
      name,
      type: (opts.tunnelType as never) ?? "ngrok",
      target,
      protocol: "tcp",
      env: tunnelEnv,
      // For a direct app port (not sshGateway) dial the probed upstream address; after an sshGateway redirect
      // the target is the ssh gateway's listen port (127.0.0.1 by default).
      ...(opts.sshGateway ? {} : opts.targetHost ? { targetHost: opts.targetHost } : {}),
      sshGateway: opts.sshGateway,
    });
    await ctx.tunnels.start(name);
    const url = await waitForUrl(ctx.tunnels, name, 30_000);
    // TODO-1 (fail-clean): tunnel startup failed → stop the tunnel + delete the ssh domain created this time,
    // leaving no half residue (the next expose recreates it). Shared singletons (nginx/redis) stay.
    if (!url && createdSshDomain) {
      await ctx.tunnels.stop(name).catch(() => {});
      await ctx.sshRemoveDomain?.(site).catch(() => {});
    }
    // raw tcp tunnel (incl. ssh-gateway auth) — protocol is always tcp even
    // when the target port was detected as http/https (M0b-ssh: port-forward)
    return { url, tunnel: name, protocol: "tcp", ...(url ? {} : tunnelFailure(ctx.tunnels, name)) };
  }

  if (!useAuth) {
    // "none" auth — still goes through a per-expose isolated nginx (no auth
    // directives) so access/error logs and injection/upstream options apply.
    const name = opts.tunnelName ?? defaultTunnelName(port, { site: opts.site, label: opts.label });
    const gateways = gatewaysFor(ctx);
    const tunnelType = (opts.tunnelType as string) ?? "ngrok";
    const scheme: "http" | "https" = protocol === "https" ? "https" : "http";
    await ctx.tunnels.stop(name);
    await ctx.onTunnelStop?.(name);
    await gateways.stop(name);
    let gatewayPort = 0;
    try {
      const gw = await gateways.start(
        name,
        {
          port,
          ...(opts.targetHost ? { targetHost: opts.targetHost } : {}),
          scheme,
          authMode: "none",
          ...(opts.inject ? { inject: opts.inject } : {}),
          ...(opts.upstream ? { upstream: opts.upstream } : {}),
          tunnelType,
        },
        { port: opts.nginxPort ?? 0 },
      );
      gatewayPort = gw.port;
      ctx.tunnels.add({
        ...(opts.tunnelParams ?? {}),
        name,
        type: (opts.tunnelType as never) ?? "ngrok",
        target: gatewayPort,
        env: tunnelEnv,
      });
      await ctx.tunnels.start(name);
      const phoneAccess = tunnelType === "easytier" ? await waitForPhoneAccess(ctx.tunnels, name, 30_000) : undefined;
      const url = tunnelType === "easytier" ? null : await waitForUrl(ctx.tunnels, name, 30_000);
      if (tunnelType === "easytier") {
        if (!phoneAccess) {
          await ctx.tunnels.stop(name).catch(() => {});
          await ctx.onTunnelStop?.(name);
          await gateways.stop(name);
          return {
            url: null,
            tunnel: name,
            protocol,
            gateway: { nginx: gatewayPort, authelia: 0, redis: 0 },
            ...tunnelFailure(ctx.tunnels, name),
          };
        }
        return {
          url: null,
          tunnel: name,
          protocol,
          phoneAccess,
          gateway: { nginx: gatewayPort, authelia: 0, redis: 0 },
        };
      }
      let finalUrl = url;
      if (url) {
        try {
          sanitizePublicHost(new URL(url).host);
        } catch (err) {
          await ctx.tunnels.stop(name).catch(() => {});
          closeLocalMirror(name);
          await ctx.onTunnelStop?.(name);
          await gateways.stop(name);
          return { url: null, tunnel: name, protocol, error: `tunnel URL host rejected: ${err instanceof Error ? err.message : String(err)}` };
        }
        // The provider may forward to a port IT chose (natapp keeps it on natapp.cn).
        // Mirror that port onto this gateway so the public URL actually reaches the app.
        const declaredPort = ctx.tunnels.get(name)?.declaredLocalPort ?? 0;
        if (declaredPort && declaredPort !== gatewayPort) {
          const mirror = await startLocalMirror(name, declaredPort, gatewayPort, log);
          if (!mirror.ok) {
            await ctx.tunnels.stop(name).catch(() => {});
            closeLocalMirror(name);
            await ctx.onTunnelStop?.(name);
            await gateways.stop(name);
            return { url: null, tunnel: name, protocol, error: mirror.error };
          }
        }
      } else {
        await ctx.tunnels.stop(name).catch(() => {});
        await ctx.onTunnelStop?.(name);
        await gateways.stop(name);
      }
      return {
        url: finalUrl,
        tunnel: name,
        protocol,
        gateway: { nginx: gatewayPort, authelia: 0, redis: 0 },
        ...(finalUrl ? {} : tunnelFailure(ctx.tunnels, name)),
      };
    } catch (err) {
      await ctx.tunnels.stop(name).catch(() => {});
      closeLocalMirror(name);
      await ctx.onTunnelStop?.(name);
      await gateways.stop(name);
      throw err;
    }
  }

  // ── auth flow: shared infrastructure ──────────────────────────────────────
  const pctx = providerCtx(ctx);
  const registry = ctx.auth ?? new AuthRegistry(pctx);
  // basePath resolution: explicit opts (library/CLI) > configDir/
  // service-tunnels.json (basePath / basePathByProvider) > provider's self-described default
  // (portal → /portal-sneaky-capybara, authelia → /authelia<alnum>, basic → "").
  const cfgFile = readConfigFile(ctx.configDir);
  // Initial user: same as proxyExpose — portal goes through addUser(), others use constructor parameters.
  const extractedUser: { name: string; password: string } | undefined =
    opts.user ?? (typeof siteCfg?.user === "string" ? { name: siteCfg.user, password: randomSecret() }
      : siteCfg?.user ? { name: siteCfg.user.name, password: siteCfg.user.password ?? randomSecret() } : undefined);
  // Create the provider first (cached instances are reused), then derive basePath from its self-described capabilities
  const provider: AuthProvider = registry.create(
    providerType,
    {
      ...unflattenParams(opts.providerParams ?? {}),
      ...(siteCfg?.providerParams ?? {}),
      port: opts.autheliaPort,
      sessionSecret: opts.sessionSecret,
      policy: opts.policy ?? siteCfg?.policy,
      ...(providerType !== "portal" && extractedUser)
        ? { user: extractedUser }
        : {},
      externalReloadCmd: opts.autheliaReloadCmd,
    },
    site,
  );
  const gwMode = provider.gatewayMode ?? "forward-auth";
  const hasPath = (provider as { basePath?: string }).basePath;
  const initialBasePath = hasPath
    || opts.basePath
    || siteCfg?.basePath
    || (gwMode === "basic" ? "" : (cfgFile.basePathByProvider?.[providerType] ?? cfgFile.basePath))
    || provider.defaultBasePath?.()
    || `/${providerType}`;
  // basePath is interpolated into nginx locations + 302 redirects + authelia's
  // server.address — allow a plain URL path only (no ; {} whitespace quotes
  // which would inject nginx directives or break the config).
  const basePath = gwMode === "basic" ? "" : sanitizeBasePath(initialBasePath);
  if (!hasPath && gwMode !== "basic") await provider.setBasePath?.(basePath);
  // The registry caches ONE provider per `type#site` (P1): every expose of
  // this site shares the SAME process + basePath + user db. Use the provider's
  // own basePath (the first expose set it) — do NOT regenerate or setBasePath,
  // that would rebind the shared provider + restart it and break every other
  // expose of this site (multiple authelia instances colliding → authz 400).
  const providerBasePath = (provider as { basePath?: string }).basePath ?? initialBasePath;

  const problems = (await provider.validate?.()) ?? [];
  if (problems.length) {
    throw new Error(`auth provider ${providerType} not ready:\n  - ${problems.join("\n  - ")}`);
  }

  // edge-auth providers (ngrok edge-oidc) skip the local gateway entirely
  if (provider.capabilities.edgeAuth && !provider.capabilities.localGateway) {
    const name = opts.tunnelName ?? defaultTunnelName(port, { site: opts.site, provider: providerType, label: opts.label });
    const tunnelAuth = provider.renderTunnelAuth?.() ?? {};
    await ctx.tunnels.stop(name);
    await ctx.onTunnelStop?.(name);
    await gatewaysFor(ctx).stop(name);
    ctx.tunnels.add({
      ...(opts.tunnelParams ?? {}),
      name,
      type: (opts.tunnelType as never) ?? "ngrok",
      target: port,
      args: (tunnelAuth.args as string[]) ?? [],
      env: tunnelEnv,
      ...(opts.targetHost ? { targetHost: opts.targetHost } : {}),
    });
    await ctx.tunnels.start(name);
    const url = await waitForUrl(ctx.tunnels, name, 30_000);
    // TODO-1 (fail-clean): tunnel failed → stop the tunnel + stop the provider started this time (shared gateway is not cleared)
    if (!url) {
      await ctx.tunnels.stop(name).catch(() => {});
      try { await provider.stop(); } catch { /* best effort */ }
    }
    return { url, tunnel: name, provider: providerType, protocol, ...(url ? {} : tunnelFailure(ctx.tunnels, name)) };
  }

  // ── per-expose isolated nginx gateway + auth provider ───────────────────
  // Gateway mode: provider self-description (basic → auth_basic; oauth2-proxy → /oauth2/ protocol)
  const authMode: GatewayAuthMode = provider.gatewayMode ?? "forward-auth";
  const htpasswdFile = (provider as { htpasswdFile?: string }).htpasswdFile;
  const tunnelType = (opts.tunnelType as string) ?? "ngrok";
  const name = opts.tunnelName ?? defaultTunnelName(port, { site: opts.site, provider: providerType, label: opts.label });

  // Redis first (provider may need it for sessions) — shared singleton.
  let redis = ctx.redis ?? null;
  if (provider.capabilities.needsSessionStore) {
    if (!redis) redis = new RedisController({ cacheDir: ctx.cacheDir, port: opts.redisPort, log });
    const redisPort = await redis.start();
    registerInternalPort(ctx, "redis", redisPort);
  }

  await provider.start();
  if (providerType === "portal" && isUserManager(provider) && extractedUser) {
    await (provider as UserManager).addUser(extractedUser.name, extractedUser.password);
  }
  const authPort = (provider as unknown as { port?: number }).port ?? 9091;
  if (opts.loginInfoButton && (authMode === "token" as string)) {
    log(`expose ${port}: loginInfoButton ignored for ${authMode} auth (no session semantics)`);
  }
  const o2Setup = provider.setupConfig?.();
  // Provider login redirect template is stripped to a path relative to the
  // public URL by the isolated gateway (absolute_redirect off), so the public
  // scheme/host do not have to be known before the tunnel starts.
  const loginRedirect =
    authMode === "token" || authMode === "basic"
      ? ""
      : (provider.loginRedirect?.(providerBasePath, predictedPublicScheme(tunnelType))
        ?? `${predictedPublicScheme(tunnelType)}://$http_host${providerBasePath}/login?next=$request_uri`);
  const scheme: "http" | "https" = protocol === "https" ? "https" : "http";
  const spec: TunnelGatewaySpec = {
    port,
    ...(opts.targetHost ? { targetHost: opts.targetHost } : {}),
    scheme,
    authMode,
    authPort,
    basePath: providerBasePath,
    ...(htpasswdFile ? { htpasswdFile } : {}),
    ...(loginRedirect ? { loginRedirect } : {}),
    site,
    ...(o2Setup
      ? { setup: { verification: o2Setup.verification, infoPath: o2Setup.infoPath, infoHtmlTemplate: o2Setup.infoHtmlTemplate } }
      : {}),
    ...(opts.bypassPaths ? { bypassPaths: validateBypassPaths(opts.bypassPaths) } : {}),
    ...(opts.inject ? { inject: opts.inject } : {}),
    ...(opts.loginInfoButton ? { loginInfoButton: true } : {}),
    ...(opts.upstream ? { upstream: opts.upstream } : {}),
    tunnelType,
  };

  const gateways = gatewaysFor(ctx);
  await ctx.tunnels.stop(name);
  await ctx.onTunnelStop?.(name);
  await gateways.stop(name);
  const gw = await gateways.start(name, spec, { port: opts.nginxPort ?? 0 });
  const gatewayPort = gw.port;
  try {
    let phoneEnv: Record<string, string> | undefined;
    if (tunnelType === "easytier") {
      const pairing = (provider as unknown as { pairingInfo?: () => { url: string; token: string } | null }).pairingInfo?.();
      if (pairing) {
        try { await provider.registerHost("127.0.0.1", { policy: opts.policy }); } catch { /* best effort */ }
        phoneEnv = {
          ST_PHONE_PAIRING_URL: pairing.url,
          ST_PHONE_PAIRING_TOKEN: pairing.token,
          ST_PHONE_PAIRING_HOST: "127.0.0.1",
        };
      }
    }
    ctx.tunnels.add({
      ...(opts.tunnelParams ?? {}),
      name,
      type: (opts.tunnelType as never) ?? "ngrok",
      target: gatewayPort,
      env: tunnelEnv,
    });
    await ctx.tunnels.start(name, phoneEnv ? { env: phoneEnv } : undefined);
    if (tunnelType === "easytier") {
      const phoneAccess = await waitForPhoneAccess(ctx.tunnels, name, 30_000);
      if (!phoneAccess) {
        await ctx.tunnels.stop(name).catch(() => {});
        await ctx.onTunnelStop?.(name);
        await gateways.stop(name);
        try { await provider.stop(); } catch { /* best effort */ }
        return {
          url: null,
          tunnel: name,
          provider: providerType,
          protocol,
          gateway: { nginx: gatewayPort, authelia: authPort, redis: redis?.port ?? 0 },
          ...tunnelFailure(ctx.tunnels, name),
        };
      }
      log(`expose ${port}: phone access ready (setup page ${phoneAccess.setupUrl})`);
      return {
        url: null,
        tunnel: name,
        provider: providerType,
        protocol,
        phoneAccess,
        gateway: { nginx: gatewayPort, authelia: authPort, redis: redis?.port ?? 0 },
        mode: opts.mode,
        site: opts.site,
        label: opts.label,
      };
    }
    const url = await waitForUrl(ctx.tunnels, name, 30_000);
    if (url) {
      try {
        const publicHost = sanitizePublicHost(new URL(url).host);
        const publicScheme = /^https:\/\//i.test(url) ? "https" : "http";
        // Cookie Secure flag: the https tunnel terminates TLS at the edge, so the local
        // portal cannot infer the public scheme. Flip it here (once per expose).
        if (publicScheme === "https") {
          const secureProvider = provider as unknown as { setSecureCookies?: (v: boolean) => Promise<void> | void };
          try { await secureProvider.setSecureCookies?.(true); } catch { /* keep the non-Secure cookie instead of failing the expose */ }
        }
        await provider.registerHost(publicHost, { policy: opts.policy });
        log(`expose ${port}: ${url} (auth via ${providerType}, host ${publicHost} registered, scheme ${scheme})`);
      } catch (err) {
        await ctx.tunnels.stop(name).catch(() => {});
        await ctx.onTunnelStop?.(name);
        await gateways.stop(name);
        const msg = err instanceof Error ? err.message : String(err);
        return {
          url: null,
          tunnel: name,
          provider: providerType,
          protocol,
          error: /^invalid host/.test(msg) ? `tunnel URL host rejected: ${msg}` : msg,
        };
      }
    } else {
      // TODO-1 (fail-clean): tunnel failed → stop the tunnel/runtime and the provider started this time
      await ctx.tunnels.stop(name).catch(() => {});
      await ctx.onTunnelStop?.(name);
      await gateways.stop(name);
      try { await provider.stop(); } catch { /* best effort */ }
    }
    return {
      url,
      tunnel: name,
      provider: providerType,
      protocol,
      loginUrl: url
        ? (provider.loginUrl?.(url, providerBasePath) ?? (providerBasePath ? `${url}${providerBasePath}/login` : undefined))
        : undefined,
      gateway: { nginx: gatewayPort, authelia: authPort, redis: redis?.port ?? 0 },
      ...(url ? {} : tunnelFailure(ctx.tunnels, name)),
    };
  } catch (err) {
    await ctx.tunnels.stop(name).catch(() => {});
    await ctx.onTunnelStop?.(name);
    await gateways.stop(name);
    try { await provider.stop(); } catch { /* best effort */ }
    throw err;
  }
}

/** Random memorable base path: {provider}-{adjective}-{animal} (e.g.
 *  /portal-sneaky-capybara). Random per expose → unpredictable and collision
 *  -free against app routes; basic auth needs no base path. */
/** Validate a caller-supplied base path before it is interpolated into nginx
 *  locations / 302 redirects / authelia's server.address. URL path characters
 *  only; anything that could break a config line (; {} whitespace quotes \n)
 *  is rejected. Returns the path unchanged (leading slash kept, trailing
 *  slashes trimmed). */
export function sanitizeBasePath(p: string): string {
  if (typeof p !== "string" || p.length === 0 || p.length > 128) {
    throw new Error(`invalid base path: ${JSON.stringify(p)}`);
  }
  if (!p.startsWith("/") || !/^[\/a-zA-Z0-9._-]+$/.test(p)) {
    throw new Error(`invalid base path: ${JSON.stringify(p)}`);
  }
  return p.replace(/\/+$/, "");
}

/** Random secret for bootstrap users without an explicit password. */
function randomSecret(len = 12): string {
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  // Bootstrap user passwords — CSPRNG only.
  const buf = randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += chars[buf[i]! % chars.length];
  return out;
}

/** Recognise the failures a user can actually act on, so the caller gets a sentence
 *  instead of 500 characters of provider log. */
export function classifyTunnelFailure(tail: string): {
  kind: "rate-limited" | "needs-token" | "bad-token" | "unreachable" | "blocked" | "other";
  hint?: string;
  retryAfterSec?: number;
} {
  const t = tail || "";
  // Cloudflare quick tunnels: 1015 / 429 when one egress IP asks too often.
  if (/error code: 1015|"code":\s*1015|1015|429 Too Many Requests|error code: 429/i.test(t) && /cloudflare|trycloudflare|1015|429/i.test(t)) {
    return {
      kind: "rate-limited",
      hint: "Cloudflare is rate-limiting quick tunnels from this IP (error 1015/429) — the feature works, the request quota is temporarily exhausted. Retrying later or from another egress IP establishes the tunnel.",
      retryAfterSec: 1800,
    };
  }
  if (/ERR_NGROK_4018|not authenticated|authtoken.*(?:missing|required)/i.test(t)) {
    return { kind: "needs-token", hint: "ngrok needs an authtoken: `st tunnel add --type ngrok --token <token>` (or set it in the panel's ⚙ form)." };
  }
  if (/ERR_NGROK_105|does not look like a proper ngrok authtoken/i.test(t)) {
    return { kind: "bad-token", hint: "The ngrok authtoken is malformed — copy it from dashboard.ngrok.com → Your Authtoken." };
  }
  if (/Unauthorized tunnel creation access/i.test(t)) {
    return {
      kind: "needs-token",
      hint: "The tunnel provider requires a command-line sign-in first — use the Sign in button in the tunnel panel, or run `service-tunnels login <type>` on this machine.",
    };
  }
  if (/could not connect to|connection refused|timed out.*server|no route to host/i.test(t)) {
    return { kind: "unreachable", hint: "The tunnel server is unreachable from here — point the provider at a reachable server (self-hosted frps/bore server) or try another provider." };
  }
  if (/Untrusted API request|blocked|forbidden|403/i.test(t)) {
    return { kind: "blocked", hint: "The provider refused this client/IP (rate limit or abuse filter) — try another provider." };
  }
  return { kind: "other" };
}

/** ── provider-declared local port ───────────────────────────────────────────
 *  Some providers keep the local port on their side, not ours: natapp stores it in
 *  the tunnel settings on natapp.cn and forwards there whatever we pass locally.
 *  Rather than fight it, mirror that port onto the gateway we already run, so the
 *  operator only has to pick a port they can bind (any uncommon port works).
 *  A mirror is a plain TCP relay: no nginx reload, no config churn. */
const localMirrors = new Map<string, { server: import("node:net").Server; port: number }>();

export function closeLocalMirror(name: string): void {
  const m = localMirrors.get(name);
  if (!m) return;
  localMirrors.delete(name);
  try { m.server.close(); } catch { /* already closed */ }
}

/** Listen on `listenPort` (loopback) and relay every connection to `targetPort`. */
async function startLocalMirror(
  name: string,
  listenPort: number,
  targetPort: number,
  log?: (line: string) => void,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const { createServer } = await import("node:net");
  closeLocalMirror(name);
  return await new Promise((resolve) => {
    const server = createServer((client) => {
      const upstream = connect(targetPort, "127.0.0.1");
      client.pipe(upstream).pipe(client);
      const drop = () => { client.destroy(); upstream.destroy(); };
      client.on("error", drop);
      upstream.on("error", drop);
    });
    server.once("error", (err: NodeJS.ErrnoException) => {
      const code = err.code ?? "";
      let hint = `cannot listen on 127.0.0.1:${listenPort} (${code || err.message})`;
      if (code === "EACCES") {
        hint =
          `the provider asks for local port ${listenPort}, which needs elevated privileges ` +
          `(ports below 1024). Change this tunnel's local port to an uncommon one (e.g. 41234) ` +
          `where the provider manages it, or run the tunnel elevated.`;
      } else if (code === "EADDRINUSE") {
        hint =
          `the provider asks for local port ${listenPort}, but something already listens there — ` +
          `change this tunnel's local port to a free one where the provider manages it.`;
      }
      resolve({ ok: false, error: hint });
    });
    server.listen(listenPort, "127.0.0.1", () => {
      localMirrors.set(name, { server, port: listenPort });
      log?.(`provider local port ${listenPort} mirrored to 127.0.0.1:${targetPort}`);
      resolve({ ok: true });
    });
  });
}

/** A human-readable failure reason for a tunnel that didn't produce a URL.
 *  Tunnels capture their process output (ngrok/cloudflared log the actionable
 *  error there) and an exit code; surface a trimmed tail so the caller/UI
 *  gets a concrete reason instead of a silent null URL. */
function tunnelFailure(
  tunnels: TunnelManager,
  name: string,
): { error: string; kind?: string; hint?: string; retryAfterSec?: number } {
  const info = tunnels.get(name);
  if (!info) return { error: `tunnel '${name}' not found` };
  const full = (info.lastOutput ?? "").trim();
  const tail = full.slice(-500);
  const cls = classifyTunnelFailure(full);
  const raw = info.error && tail ? `${info.error} — ${tail}` : info.error || tail
    || (info.running ? `tunnel '${name}' running but produced no URL` : `tunnel '${name}' produced no URL`);
  if (cls.kind === "other") return { error: raw };
  // Actionable failures lead with the sentence; the provider log stays available after it.
  const head = cls.hint ?? cls.kind;
  return { error: `${head}${tail ? `\n\n[provider log]\n${tail}` : ""}`, kind: cls.kind, hint: cls.hint, retryAfterSec: cls.retryAfterSec };
}

async function waitForUrl(tunnels: TunnelManager, name: string, timeoutMs: number): Promise<string | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const url = tunnels.get(name)?.url ?? null;
    if (url) return url;
    const running = tunnels.get(name)?.running ?? false;
    if (!running) return null;
    await new Promise((r) => setTimeout(r, 250));
  }
  return tunnels.get(name)?.url ?? null;
}

async function waitForPhoneAccess(tunnels: TunnelManager, name: string, timeoutMs: number): Promise<PhoneAccessInfo | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const info = tunnels.get(name);
    if (info?.phoneAccess) return info.phoneAccess;
    if (!info?.running) return null;
    await new Promise((r) => setTimeout(r, 250));
  }
  return tunnels.get(name)?.phoneAccess ?? null;
}

/** Build the ProviderContext for the given ExposeContext. */
function providerCtx(ctx: ExposeContext): ProviderContext {
  return {
    configDir: ctx.configDir,
    cacheDir: ctx.cacheDir,
    resolveTool: ctx.resolveTool,
    registerInternal: (role, port) =>
      ctx.internal.register(role, {
        port,
        pid: 0,
        process: role,
        cmdline: role,
        addresses: ["127.0.0.1"],
      }),
    unregisterInternal: (role) => ctx.internal.unregister(role),
    registerPid: (role, pid) => ctx.registerPid?.(role, pid),
    pickPort,
    log: ctx.log ?? (() => {}),
  };
}
