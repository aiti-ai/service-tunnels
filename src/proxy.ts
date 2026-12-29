import { timingSafeEqual } from "node:crypto";
import { createServer, request as httpRequest, type Server, type IncomingMessage, type ServerResponse } from "http";
import { request as httpsRequest } from "node:https";
import type { Socket } from "net";
import type { Duplex } from "stream";
import { stripBasePath } from "./discovery.ts";
import { bracketHost, hostnameOnly, isIpv4Host, isIpv6Host, parseHostPort, unbracketHost } from "./net-utils.ts";
import {
  applyUpstreamRequestHeaders,
  applyUpstreamResponseFixes,
  applyUpstreamRewrite,
  type UpstreamRequestOverride,
  type UpstreamTemplateVars,
} from "./upstream.ts";

/**
 * Default virtual-host suffixes: `.st.localhost` (primary) plus the
 * `.service-tunnel.localhost` alias. `pi.localhost` (a host-app brand default)
 * is deliberately NOT part of the generic tool's defaults.
 */
export const DEFAULT_SUFFIXES = [".st.localhost", ".service-tunnel.localhost", ".localhost"];

/**
 * Wildcard-host reverse proxy (zero dependencies).
 *
 * Virtual-host grammar (sites-design.md §3, dash form):
 *
 *   <port>.<suffix>              open (no auth)             5173.st.localhost
 *   <port>-auth.<suffix>         default-site auth          5173-auth.st.localhost
 *   <port>-<label>.<suffix>      named site / provider      5173-portal.st.localhost
 *
 * Each virtual host is forwarded to `http://127.0.0.1:<port>` with the path
 * left untouched, so absolute URLs (/assets/..., /api/..., form actions)
 * keep resolving within the same virtual host.
 *
 * Auth / enrollment (D4, sites-design.md §5.2):
 *   - the proxy serves ONLY enrolled virtual hosts: `resolveSite` is asked
 *     per request; a null answer → 403 (not enrolled). Open vhosts must have
 *     an open binding; labeled vhosts must be bound to their site.
 *   - labeled vhosts route to their site's auth backend: forward-auth
 *     (portal/authelia/oauth2-proxy — probe authz + `{basePath}/*` proxy) or
 *     basic (pipe to the nginx gateway, which runs auth_basic per-host).
 *   - when `resolveSite` is omitted (low-level), open vhosts forward directly
 *     with the optional global `auth`/`password` gates (legacy behavior); the
 *     documented `st.proxy.create` always passes a D4 resolver.
 *
 * Security:
 *   - the allow-list is the discovery cache (see discovery.ts): ports not
 *     found on the caller's process tree return 403 — a remote attacker can
 *     never pivot to unrelated local services (Redis/MySQL/...),
 *   - the suffix regex doubles as the host allow-list: `.st.localhost` is
 *     loopback; remote suffixes must be explicitly configured (allowedHosts /
 *     suffixes) — DNS rebinding cannot reach anything else,
 *   - unknown labels → 403; un-enrolled vhosts → 403.
 *
 * Streaming is natural (pipes, no buffering) so SSE/streams work;
 * WebSocket upgrades are forwarded via the `upgrade` event.
 */

export interface ServiceHostMatch {
  port: number;
  /** The configured suffix that matched (without dot), e.g. "st.localhost". */
  suffix: string;
  /**
   * Dash-form label (e.g. "portal", "host", "auth"); undefined = open form
   * `<port>.<suffix>`.
   */
  label?: string;
}

/** Build the virtual-host regex for the given suffixes: <port>[-<label>].<suffix>. */
export function serviceHostRegex(suffixes: string[]): RegExp {
  const alts = suffixes.map((s) =>
    s.trim().replace(/^\./, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
  );
  return new RegExp(`^(\\d{2,5})(?:-([a-z0-9][a-z0-9-]*))?\\.(${alts.join("|")})$`, "i");
}

/**
 * Parse a Host header into { port, suffix, label? } when it is a service
 * virtual host (`<port>[-<label>].<suffix>`). Port range 10–65535 (2–5
 * digits, valid port). The hostname is lowercased before matching.
 */
export function parseServiceHost(host: string | undefined, suffixes: string[]): ServiceHostMatch | null {
  if (!host) return null;
  // hostnameOnly handles [ipv6]:port and bare host[:port]; split(":") cannot break it
  const hostname = hostnameOnly(host);
  const re = serviceHostRegex(suffixes);
  const m = re.exec(hostname);
  if (!m) return null;
  const port = Number(m[1]!);
  if (!Number.isFinite(port) || port < 1 || port > 65535) return null;
  return { port, suffix: m[3]!, label: m[2] };
}

/**
 * Build a proxy target URL for a service virtual host WITHOUT the URL
 * parser's authority-override injection surface.
 *
 * `new URL(path, base)` parses `path` as base-relative — a leading `//` or
 * backslash path segment overrides the authority (`//evil.com`, `//127.0.0.1:9999`)
 * turning the proxy into an open SSRF. Appending the path AFTER an explicit
 * `http://<host>:<port>` authority keeps it opaque: the host/port can never
 * change, whatever the path contains.
 *
 * `host` is the LOCAL upstream the app listens on (127.0.0.1 by default;
 * `::1` for IPv6-loopback-only apps — bracketed in the URL automatically).
 */
export function proxyTarget(port: number, path: string, host = "127.0.0.1", protocol: "http" | "https" = "http"): string {
  const p = path.startsWith("/") ? path : `/${path}`;
  return `${protocol}://${bracketHost(host)}:${port}${p}`;
}

export interface ProxySetup {
  /** Domain ownership verification files: the IdP fetches http://<host>/<path> and checks the content. Served without auth. */
  verification: Array<{ path: string; content: string }>;
  /** Pre-login setup page path (off by default; oauth2-proxy uses /oauth2-setup). */
  infoPath?: string;
  /** Setup page HTML template (nginx $host/$arg_rd variables; the node proxy substitutes them itself). */
  infoHtmlTemplate?: string;
  /** Setup page HTML rendering (host + original request path → html). */
  infoHtml?: (host: string, next: string) => string;
}

export interface ProxyAuth {
  /** Provider authz port (portal/authelia server or oauth2-proxy sidecar). */
  port: number;
  /** Provider base path (e.g. "/portal" or "/authelia"). */
  basePath: string;
  /**
   * 302 target when unauthenticated. Supports $host / $request_uri template
   * variables (nginx-style, e.g. "http://$host/portal/login?next=$request_uri"
   * for local http, "https://$host/portal/login?next=$request_uri" behind a
   * TLS-terminating tunnel).
   */
  loginRedirect: string;
  /** Authz probe path override. Default: `${basePath}/api/authz/auth-request`
   *  (authelia protocol). oauth2-proxy serves its own fixed `/oauth2/auth`. */
  authzPath?: string;
  /** Provider-owned path prefixes piped DIRECTLY to the provider port (no
   *  authz probe). oauth2-proxy's login/start/callback live under `/oauth2`. */
  providerPaths?: string[];
  /** Auth bypass allowlist (URL path prefixes): a match skips auth and forwards straight to the app (/health,
   *  /metrics, …). The node proxy gate allows them here. */
  bypassPaths?: string[];
  /** Auth-free direct access: domain verification files + the pre-login setup page (oauth2-proxy and similar IdP integrations). */
  setup?: ProxySetup;
}

/** Per-site auth backend resolved for an enrolled virtual host. */
export interface ProxySiteBackend {
  /**
   * forward-auth gate (portal/authelia/oauth2-proxy): probe the provider's
   * authz endpoint and redirect to login on failure; `{basePath}/*` request
   * paths are proxied to the provider port (login page / callbacks served
   * through the virtual host).
   */
  forwardAuth?: ProxyAuth;
  /**
   * Legacy basic-auth marker (kept for embedders/tests that set the old
   * gateway port field): basic auth is verified IN-PROCESS by the decision
   * API (verifyHtpasswd) — no nginx gateway is required.
   */
  basicGatewayPort?: number;
  /** basic auth backend: verify credentials in-process against htpasswdFile. */
  basicAuth?: boolean;
  /** per-site htpasswd file for the basic gate (decision-API verification). */
  htpasswdFile?: string;
  /** per-site tokens file for the token gate (decision-API verification). */
  tokenFile?: string;
  /** Base path of the real service behind this vhost (per-binding override of the global serviceBasePath). */
  serviceBasePath?: string;
  /** Local app upstream listen address (per-binding override of the global targetHost; points at ::1 when
   *  the app only binds ::1). The pipe/forward decision uses it to pick the upstream address. */
  targetHost?: string;
  /** Per-binding upstream request override (Host/headers/path rewrite + response fixes). */
  upstream?: UpstreamRequestOverride;
  /** App upstream scheme (default "http"; "https" forwards over TLS with verification off for local certs). */
  protocol?: "http" | "https";
}

/**
 * Enrollment + backend resolution (D4). Called per request (callers should
 * cache the backend keyed by port/site). Return null → 403 (not enrolled).
 *
 *   - open form (`site`/`label` undefined): null unless the port has an open
 *     binding; `{}` means direct forwarding is allowed.
 *   - labeled form: ensure the site's provider (or basic gateway) is up and
 *     the virtual host registered; return the auth backend.
 */
export type SiteResolver = (
  port: number,
  site: string | undefined,
  label: string | undefined,
  vhost: string,
) => Promise<ProxySiteBackend | null>;

export interface ProxyOptions {
  /** Listen port (default 4180; 0 = random). */
  port?: number;
  /** Max concurrent client sockets (default 1024). The proxy is the LAN-facing
   *  surface, so unbounded idle/slow connections are a cheap DoS. */
  maxConnections?: number;
  /** Local app upstream address (127.0.0.1 default; "::1" for IPv6-loopback-
   *  only apps). Forwarded into every pipe/forward decision. */
  targetHost?: string;
  /** Host-alias passthrough entries (see HostAlias). */
  hostAliases?: HostAlias[];
  /** Bind address of the proxy listener itself (default `127.0.0.1`).
   *
   *  This listener is the auth gateway for enrolled vhosts AND an open pipe for open
   *  bindings, so it must not be reachable from the LAN by default. Remote access
   *  belongs to a front proxy (nginx/tunnel) that connects over loopback. */
  listenHost?: string;
  /** Accepted virtual-host suffixes (default DEFAULT_SUFFIXES). */
  suffixes?: string[];
  /** Extra full hostnames accepted as suffixes (deployment hostnames). */
  allowedHosts?: string[];
  /** Strip this base path before forwarding (e.g. "/dev" → service sees "/"). */
  basePath?: string;
  /**
   * IP:port direct access (the external entry point of mode portmap) — when Host is a bare IPv4, look up the open
   * binding by port (see ServiceHostResolveContext.allowIpDirect). Default false.
   */
  allowIpDirect?: boolean;
  /** transportPort → appPort (IP-direct mapping; when absent the Host port is treated as the app port). */
  resolveIpDirectPort?: (transportPort: number) => number | null;
  /** appPort → vhost form (associates an IP-direct result with a vhost). */
  resolveIpDirectVhost?: (port: number) => string | null;
  /** Site resolution dedicated to IP-direct access (may match labeled bindings; see ServiceHostResolveContext). */
  resolveIpDirectSite?: SiteResolver;
  /** Default base path of the real service (forwarding map, see mapServicePath). */
  serviceBasePath?: string;
  /** Optional Basic password (empty = disabled). Open vhosts only. */
  password?: string;
  /**
   * Response transform hook: return an HTML snippet to inject before `</head>`
   * of text/html responses (generic injection — aiti-devtools launcher etc.).
   * `{ port, url, method }` identifies the upstream request; null = no injection.
   * Applies to both pipe and forward paths.
   */
  /**
   * Response transform: return the injection HTML.
   * - `string` or `{ html }` → inject before `</head>` (buffers the HTML response);
   * - `{ html, position: "prepend" }` → write the injection at the START of the
   *   response body (no buffering, streams through; executes as early as possible).
   *   For prepend, the caller should provide doctype/safe head content (`<script>`
   *   etc.) — wrapping `<html>` elements are ignored by the parser beyond the first.
   */
  transformResponse?: (info: { port: number; url: string; method: string }) => string | { html: string; position?: "head" | "prepend" } | null;
  /**
   * Forward-auth gate (portal/authelia/oauth2-proxy): verify every OPEN vhost
   * request against the provider's authz endpoint before proxying. Takes
   * precedence over `password` (Basic). Both empty = open proxy (port
   * allow-list only). Labeled vhosts use their site's backend instead.
   */
  auth?: ProxyAuth;
  /**
   * Dash-form label → site name (e.g. "portal" → "portal", "host" →
   * "host"). The reserved label "auth" maps to the default site internally.
   * Return null → 403 (unknown label).
   */
  resolveLabel?: (label: string) => string | null;
  /**
   * Suffix → site: when a virtual host has NO label but its suffix IS a
   * registered site's domain (`<port>.<site-domain>`), resolve that site
   * (auth follows site.auth). Return null → plain open vhost.
   */
  resolveSuffixSite?: (suffix: string) => string | null;
  /**
   * Enrollment + auth backend resolution (D4). When omitted, open vhosts
   * forward directly (legacy low-level behavior, global auth/password gates
   * apply) — the documented `st.proxy.create` always passes a D4 resolver.
   */
  resolveSite?: SiteResolver;
  /** Allow-list source. Default: discovery cache (internal registry aware). */
  isPortAllowed?: (port: number) => boolean;
  /** Discovery root pid (CLI mode: e.g. the user's shell or pi process). */
  rootPid?: number;
  /** Force a fresh discovery scan per allow-list check (bypass TTL). */
  refresh?: boolean;
  /** Internal trusted-client token bypass (see ServiceHostResolveContext.verifyInternalToken).
   *  createServiceTunnels wires st.internal.verify automatically; custom transports pass it as needed. */
  verifyInternalToken?: (authorization: string | undefined) => boolean;
  /** Process-credential bypass (Linux, reserved; see ServiceHostResolveContext.verifyInternalProcess). */
  verifyInternalProcess?: (remoteAddress: string | undefined) => boolean;
  /** Log lines (default: no logging). */
  log?: (line: string) => void;
}

/** Basic-auth header check (constant-time credential comparison). */
export function validBasicAuth(authorization: string | undefined, password: string): boolean {
  if (!authorization) return false;
  const m = /^Basic\s+([A-Za-z0-9+/=]+)$/.exec(authorization.trim());
  if (!m) return false;
  let decoded: string;
  try {
    decoded = Buffer.from(m[1]!, "base64").toString("utf8");
  } catch {
    return false;
  }
  const expected = Buffer.from(`pi:${password}`, "utf8");
  const actual = Buffer.from(decoded, "utf8");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function authHeader(password: string): string {
  return `Basic ${Buffer.from(`pi:${password}`).toString("base64")}`;
}

/**
 * Forward-auth probe (nginx `auth_request` equivalent): ask the provider's
 * authz endpoint whether this request's session is authenticated. Returns
 * "ok" (200), "redirect" (401/302 — caller sends the login redirect), or
 * "deny" (provider error — fail closed). The scheme follows the connection
 * (http for the local proxy, https behind a TLS-terminating tunnel edge).
 */
/** True when `pathname` is under the provider's base path (login page etc.). */
export function isBasePathPath(pathname: string, basePath: string): boolean {
  if (!basePath) return false;
  return pathname === basePath || pathname.startsWith(basePath.replace(/\/+$/, "") + "/");
}

// ── In-process decision API ───────────────────────────────────────────────────
// One implementation of vhost routing / enrollment / auth decisions, shared by
// the HTTP transport (createProxyServer) and embedded callers (e.g. host's
// middleware) via st.proxy.resolve(). No IncomingMessage/ServerResponse deps.

export type ServiceHostDecision =
  | { kind: "deny"; status: 403; body: string }
  | { kind: "deny-auth"; status: 401; wwwAuthenticate: string }
  | { kind: "pipe"; port: number; host?: string; url: string; vhost?: string; upstream?: UpstreamRequestOverride; protocol?: "http" | "https" }
  | { kind: "redirect"; location: string }
  | { kind: "forward"; target: string; upstream?: UpstreamRequestOverride; protocol?: "http" | "https" }
  | { kind: "static"; status: 200; contentType: string; body: string };

/**
 * Host-alias passthrough: an operator-registered host (`app.example.com`, `*.app.example.com`) that is NOT
 * a `<port>[-<label>].<suffix>` vhost. Such a host authenticates against `site` and forwards to a
 * FIXED port with the Host header left untouched, so the app behind it keeps doing its own
 * routing (the reason this exists: sts should be only the auth layer for such a domain).
 */
export interface HostAlias {
  /** Exact host or `*.suffix` wildcard (the wildcard does not match the bare suffix itself). */
  host: string;
  /** App port to forward to. */
  port: number;
  /** Auth realm (site) whose provider gate applies. */
  site: string;
  /** Optional site label (defaults to none). */
  label?: string;
}

/** Match `hostname` against the alias list (exact first, then the longest `*.suffix`). */
export function matchHostAlias(aliases: HostAlias[] | undefined, hostname: string | undefined): HostAlias | null {
  if (!aliases?.length || !hostname) return null;
  const h = hostname.toLowerCase().replace(/\.$/, "");
  const exact = aliases.find((a) => a.host.toLowerCase() === h);
  if (exact) return exact;
  let best: HostAlias | null = null;
  for (const a of aliases) {
    const pattern = a.host.toLowerCase();
    if (!pattern.startsWith("*.")) continue;
    const suffix = pattern.slice(1); // ".app.example.com"
    if (!h.endsWith(suffix) || h === suffix.slice(1)) continue;
    if (!best || pattern.length > best.host.length) best = a;
  }
  return best;
}

export interface ServiceHostResolveInput {
  host: string | undefined;
  url: string;
  method?: string;
  authorization?: string;
  cookie?: string;
  remoteAddress?: string;
  forwardedProto?: "http" | "https";
  /** Original host as seen by the edge (X-Forwarded-Host, may carry the external port). */
  forwardedHost?: string;
  /** Local port the request actually arrived on (the transport port after DNAT). The IP-direct mapping key. */
  localPort?: number;
}

export interface ServiceHostResolveContext {
  suffixes: string[];
  /** Host-alias passthrough entries (see HostAlias). Consulted only when the Host is not a vhost. */
  hostAliases?: HostAlias[];
  isAllowed: (port: number) => boolean;
  resolveSite?: SiteResolver;
  resolveSuffixSite?: (suffix: string) => string | null;
  resolveLabel?: (label: string) => string | null;
  auth?: ProxyAuth;
  password?: string;
  basePath: string;
  /** Base path of the real service (forwarding map: the URL carries deployBasePath, the service serves under serviceBasePath). */
  serviceBasePath?: string;
  /**
   * IP:port direct access (the external entry point of mode portmap): when Host is a bare IPv4, look up the open
   * binding by port (enrollment/D4 and auth apply as usual; only Host matching differs).
   * Only open bindings match — labeled/site bindings need domain semantics and do not apply.
   * An IP has no DNS-rebinding surface, so the security model is unaffected. Default false.
   *
   * The Host port is the proxy transport port (internal port after DNAT), not the binding's
   * app port — resolveIpDirectPort maps transportPort back to appPort.
   */
  allowIpDirect?: boolean;
  /** transportPort (the Host port of IP-direct access) → appPort. null = not mapped. */
  resolveIpDirectPort?: (transportPort: number) => number | null;
  /** appPort → the matched vhost form (`<port>[-<label>].<suffix>`) so an IP-direct result can be
   *  associated with a vhost (the pipe decision's vhost field). null = no vhost. */
  resolveIpDirectVhost?: (port: number) => string | null;
  /** Site resolution dedicated to IP-direct access: same semantics as resolveSite, but labeled bindings
   *  may match (an IP has no label semantics; open-form vhost requests must still be strictly open). */
  resolveIpDirectSite?: SiteResolver;
  /** Local app upstream listen address (127.0.0.1 by default; pass ::1 when the app only binds ::1).
   *  Provider/gateway upstreams stay 127.0.0.1 (they bind there) and are unaffected. */
  targetHost?: string;
  /** Internal trusted-client token bypass: checks whether `Authorization: Bearer <token>`
   *  matches a token in a service-tunnels instance's in-memory rotating token ring (never persisted, TTL, periodic
   *  rotation). A match → skip basic/token/forward-auth and allow directly, covering
   *  every vhost (regardless of site/provider).
   *  Use case: once an embedder (e.g. the aiti-ai service-tunnels extension) takes over login and
   *  intercepts every request, the AI's internal curl/fetch requests are blocked too; the host injects
   *  the current internal token into child processes through the environment (st.internal.envForChild()),
   *  `Authorization: Bearer $ST_INTERNAL_TOKEN` and it is let through.
   *  Wired automatically inside the library by createServiceTunnels (st.internal.verify); embedders that
   *  build their own ProxyManager pass it as needed. */
  verifyInternalToken?: (authorization: string | undefined) => boolean;
  /** Process-credential bypass (Linux first, reserved interface): given a request's remoteAddress, look up
   *  whether the originating pid's environ carries SERVICE_TUNNELS_MARKER (= a child process spawned by the library)
   *  → allow it; the child needs no token.
   *  Reuses marker.ts + discovery.ts (/proc/net/tcp → pid, then /proc/<pid>/environ);
   *  callers should cache briefly instead of scanning /proc on every request. Returns false on non-Linux
   *  or when probing fails (falls back to pure token checks). The library core does not wire it by default
   *  (to keep /proc out of the core path); createLinuxProcessProbe offers a standalone implementation for embedders. */
  verifyInternalProcess?: (remoteAddress: string | undefined) => boolean;
}

/**
 * Forwarding path mapping: the public URL carries deployBasePath (/dev), while the real service serves under serviceBasePath.
 * Strip the deployBasePath prefix → re-attach serviceBasePath; provider paths (login pages etc.) bypass this
 * mapping — they are piped straight to the provider port, and providers listen with deployBasePath already merged.
 * Example: deploy=/dev, svc="" → /dev/hello → /hello; svc=/app → /app/hello; svc=/dev → unchanged.
 */
export function mapServicePath(url: string, deployBasePath: string, serviceBasePath: string): string {
  const qIdx = url.indexOf("?");
  const pathPart = qIdx >= 0 ? url.slice(0, qIdx) : url;
  const query = qIdx >= 0 ? url.slice(qIdx) : "";
  const deploy = (deployBasePath ?? "").replace(/\/+$/, "");
  const svc = (serviceBasePath ?? "").replace(/\/+$/, "");
  let p = pathPart || "/";
  if (deploy) {
    if (p === deploy) p = "/";
    else if (p.startsWith(`${deploy}/`)) p = p.slice(deploy.length);
  }
  // When p is "/" return svc + "/" (with a trailing slash) — a base app (vite base=/dev/) returns 404 for
  // /dev without the trailing slash ("did you mean to visit /dev/"); pi-web sets
  // skipTrailingSlashRedirect:true, so Next no longer 308s the trailing slash and there is no redirect loop.
  const out = svc ? (p === "/" ? `${svc}/` : `${svc}${p.startsWith("/") ? p : `/${p}`}`) : (p || "/");
  return out + query;
}

export async function resolveServiceHost(
  input: ServiceHostResolveInput,
  ctx: ServiceHostResolveContext,
): Promise<ServiceHostDecision> {
  const hostname = hostnameOnly(input.host);
  const targetHost = ctx.targetHost ?? "127.0.0.1";
  // Internal trusted-client bypass (token first + process credential as fallback): a match skips every auth
  // backend (basic/token/forward-auth) and forwards directly. Covers all vhosts regardless of
  // site/provider. Tokens are verified by st.internal (in-memory rotating ring) and the host injects them into
  // child processes via the environment; the process-credential bypass reuses marker + /proc lookups (Linux, reserved).
  const internalBypass =
    (ctx.verifyInternalToken?.(input.authorization) ?? false) ||
    (ctx.verifyInternalProcess?.(input.remoteAddress) ?? false);
  /** When bypassing, skip the auth backend and forward directly. */
  const gate: (b: ProxySiteBackend, i: ServiceHostResolveInput) => Promise<ServiceHostDecision | null> =
    internalBypass ? async () => null : (b, i) => gateBackend(b, i);
  // IP:port direct access (the external entry point of mode portmap): Host is an IPv4 or IPv6 literal →
  // look up the open binding by port. Same path as an open vhost (enrollment + auth as usual), only Host
  // resolution differs. IPv6 Host headers must carry brackets ([2001:db8::1]:8080).
  if (ctx.allowIpDirect && (isIpv4Host(hostname) || isIpv6Host(hostname))) {
    const hostPort = Number(parseHostPort(input.host ?? "").port || 0);
    // A Host header for the default port (`http://1.2.3.4/`) carries no port — the
    // port actually reached (input.localPort) is authoritative then (port 80/443 access).
    const reachPort = input.localPort ?? hostPort;
    if (!Number.isFinite(reachPort) || reachPort < 1 || reachPort > 65535)
      return { kind: "deny", status: 403, body: "invalid port on ip-direct host" };
    // DNAT only rewrites the packet's destination address/port; the HTTP Host header still carries the original
    // external port. The port actually reached is input.localPort (= the transport port) — prefer it to map back to the
    // app port, falling back to the Host port (in low-level createProxyServer scenarios localPort equals the Host port).
    const port = ctx.resolveIpDirectPort?.(reachPort) ?? (hostPort || reachPort);
    if (!ctx.isAllowed(port)) {
      return { kind: "deny", status: 403, body: `service port ${port} not allowed` };
    }
    let openBackend: ProxySiteBackend | null = null;
    const siteResolver = ctx.resolveIpDirectSite ?? ctx.resolveSite;
    if (siteResolver) {
      openBackend = await siteResolver(port, undefined, undefined, hostname);
      if (!openBackend) return { kind: "deny", status: 403, body: `port ${port} not enrolled` };
      const via = await gate(openBackend, input);
      if (via) return via;
    }
    if (!internalBypass && ctx.auth) {
      const via = await gateForwardAuthDecision(ctx.auth, input);
      if (via) return via;
    } else if (!internalBypass && ctx.password) {
      if (!validBasicAuth(input.authorization, ctx.password)) {
        return { kind: "deny-auth", status: 401, wwwAuthenticate: 'Basic realm="service-tunnels"' };
      }
    }
    const sb = openBackend?.serviceBasePath ?? ctx.serviceBasePath ?? "";
    const openHost = openBackend?.targetHost ?? targetHost;
    // Associate the result with a vhost: callers (logs/embedders) can see which vhost this IP:port maps to.
    const vhost = ctx.resolveIpDirectVhost?.(port) ?? undefined;
    return { kind: "pipe", port, host: openHost, url: mapServicePath(input.url ?? "/", ctx.basePath, sb), ...(vhost ? { vhost } : {}), ...(openBackend?.upstream ? { upstream: openBackend.upstream } : {}), ...(openBackend?.protocol ? { protocol: openBackend.protocol } : {}) };
  }

  // ── Host-alias passthrough FIRST ──
  // An operator-registered host (e.g. `app.example.com`, `*.app.example.com`) means "sts is only the auth
  // layer for this domain": authenticate, then forward to the fixed port with the Host header
  // untouched, so the application behind keeps its own routing — including the vhosts it serves
  // itself (`<port>-<label>.app.example.com` created inside the app). Checked BEFORE the vhost grammar:
  // otherwise an app-owned `<port>-<label>` host would be swallowed by sts and 403'd.
  const alias = matchHostAlias(ctx.hostAliases, hostname);
  if (alias) {
    const aliasBackend = ctx.resolveSite ? await ctx.resolveSite(alias.port, alias.site, alias.label, hostname) : null;
    if (!aliasBackend) {
      return { kind: "deny", status: 403, body: `host alias ${alias.host}: port ${alias.port} is not enrolled for site "${alias.site}"` };
    }
    // An alias exists to put an auth gate in front of an app. A binding without any auth
    // backend (exposed with --auth none) would turn the alias into an anonymous open
    // proxy for port 20341 — refuse instead of silently forwarding.
    const aliasHasAuth = Boolean(aliasBackend.forwardAuth || aliasBackend.basicGatewayPort || aliasBackend.basicAuth || aliasBackend.tokenFile);
    if (!internalBypass && !aliasHasAuth) {
      return {
        kind: "deny",
        status: 403,
        body: `host alias ${alias.host}: port ${alias.port} has no auth backend — expose it with --auth`,
      };
    }
    const aliasGate = await gate(aliasBackend, input);
    if (aliasGate) return aliasGate;
    const aliasPath = mapServicePath(input.url ?? "/", ctx.basePath, aliasBackend.serviceBasePath ?? ctx.serviceBasePath ?? "");
    return { kind: "forward", target: proxyTarget(alias.port, aliasPath, aliasBackend.targetHost ?? targetHost, aliasBackend.protocol ?? "http"), ...(aliasBackend.upstream ? { upstream: aliasBackend.upstream } : {}), ...(aliasBackend.protocol ? { protocol: aliasBackend.protocol } : {}) };
  }

  const match = parseServiceHost(input.host, ctx.suffixes);
  if (!match) return { kind: "deny", status: 403, body: "unknown virtual host" };
  if (!ctx.isAllowed(match.port)) {
    return { kind: "deny", status: 403, body: `service port ${match.port} not allowed` };
  }

  const suffixSite = !match.label ? (ctx.resolveSuffixSite?.(match.suffix) ?? null) : null;
  // The open vhost's per-binding serviceBasePath (e.g. vite base=/dev/) — filled by the else branch,
  // and the trailing forward mapping prefers it.
  let openBackend: ProxySiteBackend | null = null;

  if (match.label || suffixSite) {
    // labeled / site-domain vhost → site auth backend
    const site = match.label ? (ctx.resolveLabel?.(match.label) ?? null) : suffixSite;
    if (!site) {
      return { kind: "deny", status: 403, body: `unknown site label "${match.label ?? match.suffix}"` };
    }
    const backend = ctx.resolveSite ? await ctx.resolveSite(match.port, site, match.label, hostname) : null;
    if (!backend) return { kind: "deny", status: 403, body: `port ${match.port} not enrolled for site "${site}"` };
    const via = await gate(backend, input);
    if (via) return via;
    // A labeled / site-domain vhost is the app's full entry point (e.g. the embedder's app deployed at /dev): even when
    // open (no auth) it forwards as-is without stripping basePath — stripping only applies to bare <port>.<suffix>
    // open vhosts (a label-less service under a deploy prefix).
    // When forwarding to the real service: strip deployBasePath, re-attach the service's own base path (per-binding first).
    const sb = backend.serviceBasePath ?? ctx.serviceBasePath ?? "";
    return { kind: "pipe", port: match.port, host: backend.targetHost ?? targetHost, url: mapServicePath(input.url ?? "/", ctx.basePath, sb), ...(backend.upstream ? { upstream: backend.upstream } : {}), ...(backend.protocol ? { protocol: backend.protocol } : {}) };
  } else {
    // open vhost → enrollment + optional global gates
    if (ctx.resolveSite) {
      openBackend = await ctx.resolveSite(match.port, undefined, undefined, hostname);
      if (!openBackend) return { kind: "deny", status: 403, body: `port ${match.port} not enrolled` };
      const via = await gate(openBackend, input);
      if (via) return via;
    }
    if (!internalBypass && ctx.auth) {
      const via = await gateForwardAuthDecision(ctx.auth, input);
      if (via) return via;
    } else if (!internalBypass && ctx.password) {
      if (!validBasicAuth(input.authorization, ctx.password)) {
        return {
          kind: "deny-auth",
          status: 401,
          wwwAuthenticate: 'Basic realm="service-tunnels", charset="UTF-8"',
        };
      }
    }
  }

  // The open vhost's per-binding serviceBasePath (e.g. vite base=/dev/) takes precedence over the global one.
  const path = mapServicePath(input.url ?? "/", ctx.basePath, openBackend?.serviceBasePath ?? ctx.serviceBasePath ?? "");
  return { kind: "forward", target: proxyTarget(match.port, path, openBackend?.targetHost ?? targetHost, openBackend?.protocol ?? "http"), ...(openBackend?.upstream ? { upstream: openBackend.upstream } : {}), ...(openBackend?.protocol ? { protocol: openBackend.protocol } : {}) };
}

async function gateBackend(
  backend: ProxySiteBackend,
  input: ServiceHostResolveInput,
): Promise<ServiceHostDecision | null> {
  if (backend.basicAuth || backend.basicGatewayPort) {
    // basic auth is verified inside the decision API process: an embedder (Next-middleware-style host) rewrite
    // cannot preserve the vhost Host (forbidden header), so basic credentials are checked in-process. Valid
    // credentials → pipe straight to the service; missing/invalid → 401.
    const { verifyHtpasswd } = await import("./providers/basic.ts");
    if (!backend.htpasswdFile || !verifyHtpasswd(input.authorization, backend.htpasswdFile)) {
      return { kind: "deny-auth", status: 401, wwwAuthenticate: 'Basic realm="service-tunnels", charset="UTF-8"' };
    }
    return null;
  }
  if (backend.tokenFile) {
    // Token auth is likewise verified inside the decision API process (same reason as basic: an embedder rewrite
    // cannot preserve the vhost Host, so the nginx auth_request would be bypassed by the default server).
    // A passing Bearer token → pipe straight to the service; missing/invalid/expired → 401 (WWW-Authenticate:
    // Bearer; there is no login page to redirect to).
    const { verifyBearerToken } = await import("./providers/token.ts");
    if (!verifyBearerToken(input.authorization, backend.tokenFile)) {
      return { kind: "deny-auth", status: 401, wwwAuthenticate: 'Bearer realm="service-tunnels"' };
    }
    return null;
  }
  if (backend.forwardAuth) {
    const pathname = input.url.split("?")[0] ?? "/";
    const fw = backend.forwardAuth;
    // Auth bypass allowlist: a prefix match skips auth and forwards straight to the app (/health, /metrics, …)
    if ((fw.bypassPaths ?? []).some((p) => pathname === p || pathname.startsWith(p.replace(/\/+$/, "") + "/"))) {
      return null;
    }
    // Auth-free direct access (IdP domain verification fetches / the pre-login setup page)
    const setup = fw.setup;
    if (setup) {
      const vf = setup.verification.find((v) => v.path === pathname);
      if (vf) {
        return { kind: "static", status: 200, contentType: "text/plain; charset=utf-8", body: vf.content };
      }
      if (setup.infoPath && pathname === setup.infoPath) {
        const next = new URLSearchParams(input.url.split("?")[1] ?? "").get("rd") ?? "/";
        return {
          kind: "static",
          status: 200,
          contentType: "text/html; charset=utf-8",
          body: setup.infoHtml ? setup.infoHtml(input.host ?? "", next) : `<a href="/oauth2/start?rd=${encodeURIComponent(next)}">Continue to sign in</a>`,
        };
      }
    }
    const onProviderPath =
      isBasePathPath(pathname, fw.basePath) ||
      (fw.providerPaths ?? []).some((p) => isBasePathPath(pathname, p));
    if (onProviderPath) {
      return { kind: "pipe", port: fw.port, url: input.url ?? "/" };
    }
    return gateForwardAuthDecision(fw, input);
  }
  return null;
}

async function gateForwardAuthDecision(
  fw: ProxyAuth,
  input: ServiceHostResolveInput,
): Promise<ServiceHostDecision | null> {
  const verdict = await checkForwardAuthReq(fw, input);
  if (verdict === "ok") return null;
  if (verdict === "deny") {
    // fail closed: a policy 403 (deny policy) or a provider error → 403 directly, no login redirect
    return { kind: "deny", status: 403, body: "authentication forbidden" };
  }
  return { kind: "redirect", location: renderLoginRedirectReq(fw.loginRedirect, input) };
}

export async function checkForwardAuthReq(
  auth: ProxyAuth,
  input: ServiceHostResolveInput,
): Promise<"ok" | "redirect" | "deny"> {
  const authzPath =
    auth.authzPath ?? `${auth.basePath.replace(/\/+$/, "")}/api/authz/auth-request`;
  const host = input.host ?? "";
  const proto = input.forwardedProto ?? "http";
  return new Promise((resolve) => {
    const probe = httpRequest(
      {
        host: "127.0.0.1",
        port: auth.port,
        path: authzPath,
        method: "GET",
        headers: {
          host,
          ...(input.cookie ? { cookie: input.cookie } : {}),
          "x-original-url": `${proto}://${host}${input.url ?? "/"}`,
          "x-original-method": input.method ?? "GET",
          "x-forwarded-proto": proto,
          "x-forwarded-host": host,
          "x-forwarded-for": input.remoteAddress ?? "",
        },
        timeout: 3_000,
      },
      (r) => {
        r.resume();
        // nginx auth_request semantics: any 2xx = allow. authelia/portal return 200;
        // oauth2-proxy 7.6's /oauth2/auth (AuthOnly) returns 202 Accepted.
        if (r.statusCode !== undefined && r.statusCode >= 200 && r.statusCode < 300) resolve("ok");
        else if (r.statusCode === 401 || r.statusCode === 302) resolve("redirect");
        // 403 = policy-level rejection (deny policy / authelia forbidden) — fail closed;
        // it must not be treated as a redirect, otherwise a deny policy becomes an endless login loop.
        else if (r.statusCode === 403) resolve("deny");
        else resolve("deny");
      },
    );
    probe.on("error", () => resolve("deny"));
    probe.on("timeout", () => {
      probe.destroy();
      resolve("deny");
    });
    probe.end();
  });
}

function renderLoginRedirectReq(template: string, input: ServiceHostResolveInput): string {
  // Prefer the edge-visible authority/protocol: behind nginx (or sts run behind a tunnel) the
  // request arrives on loopback over http, so $host/$scheme from the raw request would send the
  // browser to http://<inner-host>/ (wrong scheme AND no port).
  const authority = input.forwardedHost || input.host || "";
  const proto = input.forwardedProto ?? "http";
  const rendered = template
    .replaceAll("$http_host", authority)
    .replaceAll("$host", authority)
    .replaceAll("$request_uri", input.url ?? "/");
  // Mixed-content protection: the login redirect scheme follows the browser's actual protocol. The template cannot know
  // the public protocol at registration time (local http / reverse-proxy TLS), so upgrade http templates to https
  // based on the request protocol (forwardedProto) — otherwise the login redirect is blocked as mixed content on https pages.
  if ((input.forwardedProto ?? "http") === "https" && rendered.startsWith("http://")) {
    return `https://${rendered.slice("http://".length)}`;
  }
  return rendered;
}

/** Parse a transformResponse result: string → head mode; {html, position} by position */
function resolveInject(r: string | { html: string; position?: "head" | "prepend" } | null): { html: string; position: "head" | "prepend" } | null {
  if (!r) return null;
  if (typeof r === "string") return { html: r, position: "head" };
  return { html: r.html, position: r.position === "prepend" ? "prepend" : "head" };
}

/** Pipe an HTTP request to <host>:port (provider portal / nginx gateway /
 *  app upstream). `host` defaults to 127.0.0.1; IPv6-loopback-only apps pass
 *  "::1" (bare — the http module resolves it correctly; brackets are only
 *  for URLs). Used for `{basePath}/*` → provider, basic → gateway, and
 *  app → service forwarding. */
/** Template variable values for an incoming request (same meaning as
 *  nginx's $host / $http_host / $remote_addr / $scheme). */
function upstreamTemplateVars(req: IncomingMessage): UpstreamTemplateVars {
  const httpHost = req.headers.host ?? "";
  return {
    host: hostnameOnly(httpHost),
    httpHost,
    remoteAddr: req.socket.remoteAddress ?? "",
    scheme: (req.socket as { encrypted?: boolean }).encrypted ? "https" : "http",
  };
}

function pipeTo(
  port: number,
  req: IncomingMessage,
  res: ServerResponse,
  transformResponse: ProxyOptions["transformResponse"] | undefined,
  host = "127.0.0.1",
  upstream?: UpstreamRequestOverride,
  protocol: "http" | "https" = "http",
): void {
  // resolve inject BEFORE sending the upstream request: when injecting we
  // must strip accept-encoding (or the upstream returns a gzip stream and the
  // injected bytes poison it → ERR_CONTENT_DECODING_FAILED). Host callbacks
  // must not break the proxy — swallow and treat as no-inject.
  let inject: { html: string; position: "head" | "prepend" } | null = null;
  if (transformResponse) {
    try {
      inject = resolveInject(transformResponse({ port, url: req.url ?? "", method: req.method ?? "GET" }));
    } catch {
      inject = null;
    }
  }
  const proxyReq = (protocol === "https" ? httpsRequest : httpRequest)({
    host: unbracketHost(host),
    port,
    method: req.method,
    path: applyUpstreamRewrite(req.url ?? "/", upstream?.rewrite),
    ...(protocol === "https" ? { rejectUnauthorized: false } : {}),
    headers: (() => {
      const headers = applyUpstreamRequestHeaders(
        {
          ...req.headers,
          connection: "keep-alive",
          "x-forwarded-for": `${req.socket.remoteAddress ?? ""}, ${req.headers["x-forwarded-for"] ?? ""}`.trim().replace(/,\s*$/, ""),
        },
        upstream ?? {},
        upstreamTemplateVars(req),
      );
      // Injection needs an uncompressed upstream stream (injected bytes would poison gzip).
      if (inject) headers["accept-encoding"] = "identity";
      return headers;
    })(),
  });
  proxyReq.on("error", () => {
    if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
    res.end("service-tunnels: upstream connection failed");
  });
  proxyReq.on("response", (proxyRes: IncomingMessage) => {
    // connection semantics belong to the DOWNSTREAM client (the upstream's
    // keep-alive must not leak through — relaying `Connection: keep-alive` to
    // a client that asked for close poisons keep-alive socket reuse → 400).
    const headers = { ...proxyRes.headers };
    delete headers.connection;
    delete headers["keep-alive"];
    if (upstream) applyUpstreamResponseFixes(headers, `http://${bracketHost(host)}:${port}`, upstream);
    if (inject && (headers["content-type"] ?? "").includes("text/html")) {
      if (inject.position === "prepend") {
        // Prepend injection: after writeHead, write the injection first → then pipe the upstream stream (no buffering, earlier execution, streaming preserved)
        res.writeHead(proxyRes.statusCode ?? 502, headers);
        res.write(inject.html);
        proxyRes.pipe(res);
        return;
      }
      // Head injection: buffer the HTML → insert before </head>
      const chunks: Buffer[] = [];
      proxyRes.on("data", (c: Buffer) => chunks.push(c));
      proxyRes.on("end", () => {
        let html = Buffer.concat(chunks).toString("utf8");
        html = html.includes("</head>") ? html.replace("</head>", inject.html + "</head>") : html + inject.html;
        const h2: Record<string, string | string[] | undefined> = { ...headers, "content-length": String(Buffer.byteLength(html)) };
        delete h2["transfer-encoding"];
        // Defense: upstream must not return content-encoding for an identity request, but if it violates that with gzip,
        // a plaintext buffer paired with a compression header gives ERR_CONTENT_DECODING_FAILED — strip it.
        delete h2["content-encoding"];
        res.writeHead(proxyRes.statusCode ?? 502, h2);
        res.end(html);
      });
      return;
    }
    res.writeHead(proxyRes.statusCode ?? 502, headers);
    proxyRes.pipe(res);
  });
  req.pipe(proxyReq);
}

/** Forward a validated WebSocket upgrade to the service. */
/** Raw upgrade pipe to <host>:port (app, provider portal, or nginx gateway). */
function pipeUpgrade(
  port: number,
  path: string,
  req: IncomingMessage,
  socket: Duplex,
  head: Buffer,
  host = "127.0.0.1",
  upstream?: UpstreamRequestOverride,
  protocol: "http" | "https" = "http",
): void {
  // The client socket must be answered exactly once. An upstream that answers
  // with plain HTTP, or closes without ever emitting `upgrade`, used to leave the
  // client hanging on zero bytes AND leak a half-open socket (ProxyManager.stop()
  // then never completed). Any non-upgrade outcome now yields a 502 + destroy.
  let settled = false;
  const fail = () => {
    if (settled) return;
    settled = true;
    try {
      // Flush the response before closing (destroy() right after write can truncate).
      socket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n", () => {
        try { socket.destroy(); } catch { /* already gone */ }
      });
    } catch { try { socket.destroy(); } catch { /* already gone */ } }
  };
  const proxyReq = (protocol === "https" ? httpsRequest : httpRequest)({
    host: unbracketHost(host),
    port,
    method: "GET",
    path: applyUpstreamRewrite(path, upstream?.rewrite),
    ...(protocol === "https" ? { rejectUnauthorized: false } : {}),
    headers: applyUpstreamRequestHeaders({ ...req.headers }, upstream ?? {}, upstreamTemplateVars(req)),
  });
  proxyReq.on("upgrade", (proxyRes: IncomingMessage, proxySocket: Socket, proxyHead: Buffer) => {
    if (settled) { proxySocket.destroy(); return; }
    settled = true;
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\n` +
        Object.entries(proxyRes.headers)
          .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}\r\n`)
          .join("") +
        `\r\n`,
    );
    if (proxyHead.length) socket.write(proxyHead);
    socket.pipe(proxySocket).pipe(socket);
  });
  // The upstream answered with a normal response instead of switching protocols.
  proxyReq.on("response", (r: IncomingMessage) => { r.resume(); fail(); });
  proxyReq.on("error", fail);
  // Closed/aborted upstream without `upgrade` (e.g. a server without an upgrade
  // listener destroys the socket) — nothing else will fire.
  proxyReq.on("close", fail);
  proxyReq.end(head.length ? head : undefined);
}

export function createProxyServer(opts: ProxyOptions): Server {
  const {
    port = 4180,
    basePath = "",
    serviceBasePath,
    password = "",
    auth,
    log = () => {},
    transformResponse,
    targetHost = "127.0.0.1",
  } = opts;
  const suffixes = [...(opts.suffixes ?? DEFAULT_SUFFIXES)];
  for (const h of opts.allowedHosts ?? []) {
    const s = `.${h.trim().replace(/^\./, "")}`;
    if (!suffixes.includes(s)) suffixes.push(s);
  }
  const isAllowed = opts.isPortAllowed ?? (() => true);
  const strip = (pathname: string) => stripBasePath(pathname, basePath);
  const resolveLabel = opts.resolveLabel ?? (() => null);
  const resolveSite = opts.resolveSite;

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void handle(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
  });

  /** 403 with a reason (all error responses are plain text + no-store). */
  function deny(res: ServerResponse, message: string): void {
    res.writeHead(403, { "content-type": "text/plain", "cache-control": "no-store" });
    res.end(`service-tunnels: ${message}`);
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const decision = await resolveServiceHost(
      {
        host: req.headers.host,
        url: req.url ?? "/",
        method: req.method,
        authorization: req.headers.authorization,
        cookie: req.headers.cookie,
        remoteAddress: req.socket.remoteAddress,
        forwardedProto: (req.socket as { encrypted?: boolean }).encrypted ? "https" : "http",
        localPort: (req.socket as { localPort?: number }).localPort,
      },
      {
        suffixes,
        hostAliases: opts.hostAliases,
        isAllowed,
        resolveSite,
        resolveSuffixSite: opts.resolveSuffixSite,
        resolveLabel,
        auth,
        password,
        basePath,
        serviceBasePath,
        allowIpDirect: opts.allowIpDirect,
        resolveIpDirectPort: opts.resolveIpDirectPort,
        resolveIpDirectVhost: opts.resolveIpDirectVhost,
        resolveIpDirectSite: opts.resolveIpDirectSite,
        targetHost,
        verifyInternalToken: opts.verifyInternalToken,
        verifyInternalProcess: opts.verifyInternalProcess,
      },
    );

    switch (decision.kind) {
      case "deny":
        log(`deny ${req.headers.host} (${decision.body})`);
        deny(res, decision.body);
        return;
      case "deny-auth":
        log(`auth 401 ${req.headers.host}`);
        res.writeHead(401, {
          "cache-control": "no-store",
          "www-authenticate": decision.wwwAuthenticate,
        });
        res.end("Authentication required");
        return;
      case "pipe":
        log(`pipe ${req.headers.host}${req.url ?? ""} → ${decision.host ?? "127.0.0.1"}:${decision.port}${decision.vhost ? ` (vhost ${decision.vhost})` : ""}`);
        pipeTo(decision.port, req, res, transformResponse, decision.host ?? targetHost, decision.upstream, decision.protocol ?? "http");
        return;
      case "redirect":
        log(`auth 302 ${req.headers.host} → ${decision.location}`);
        res.writeHead(302, { "cache-control": "no-store", location: decision.location });
        res.end();
        return;
      case "static":
        log(`static ${req.headers.host}${req.url ?? ""} (${decision.contentType})`);
        res.writeHead(decision.status, { "content-type": decision.contentType, "cache-control": "no-store" });
        res.end(decision.body);
        return;
      case "forward": {
        const t = new URL(decision.target);
        const isTls = t.protocol === "https:";
        const upstream = decision.upstream;
        log(`proxy ${req.headers.host} → ${t.hostname}:${t.port} ${req.method} ${t.pathname + t.search}`);
        const path = applyUpstreamRewrite(t.pathname + t.search, upstream?.rewrite);
    // same as pipeTo: strip accept-encoding when injecting, BEFORE the request
    let inject: { html: string; position: "head" | "prepend" } | null = null;
    if (transformResponse) {
      try {
        inject = resolveInject(transformResponse({ port: Number(t.port) || 80, url: path, method: req.method ?? "GET" }));
      } catch {
        inject = null;
      }
    }

    const proxyReq = (isTls ? httpsRequest : httpRequest)({
      host: unbracketHost(t.hostname),
      port: Number(t.port) || (isTls ? 443 : 80),
      method: req.method,
      path,
      ...(isTls ? { rejectUnauthorized: false } : {}),
      headers: (() => {
        const headers = applyUpstreamRequestHeaders(
          { ...req.headers, connection: "keep-alive" },
          upstream ?? {},
          upstreamTemplateVars(req),
        );
        if (inject) headers["accept-encoding"] = "identity";
        return headers;
      })(),
    });
    proxyReq.on("error", () => {
      if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
      res.end("service-tunnels: upstream connection failed");
    });
    proxyReq.on("response", (proxyRes: IncomingMessage) => {
      // connection semantics belong to the DOWNSTREAM client — the upstream's
      // `Connection: keep-alive` must not leak through (relaying it to a
      // client that asked for close poisons keep-alive socket reuse → 400).
      const headers = { ...proxyRes.headers };
      delete headers.connection;
      delete headers["keep-alive"];
      if (upstream) applyUpstreamResponseFixes(headers, t.origin, upstream);
      if (inject && (headers["content-type"] ?? "").includes("text/html")) {
        if (inject.position === "prepend") {
          res.writeHead(proxyRes.statusCode ?? 502, headers);
          res.write(inject.html);
          proxyRes.pipe(res);
          return;
        }
        const chunks: Buffer[] = [];
        proxyRes.on("data", (c: Buffer) => chunks.push(c));
        proxyRes.on("end", () => {
          let html = Buffer.concat(chunks).toString("utf8");
          html = html.includes("</head>") ? html.replace("</head>", inject.html + "</head>") : html + inject.html;
          const h2: Record<string, string | string[] | undefined> = { ...headers, "content-length": String(Buffer.byteLength(html)) };
          delete h2["transfer-encoding"];
          // Defense: upstream must not return content-encoding for an identity request, but if it violates that with gzip,
          // a plaintext buffer paired with a compression header gives ERR_CONTENT_DECODING_FAILED — strip it.
          delete h2["content-encoding"];
          res.writeHead(proxyRes.statusCode ?? 502, h2);
          res.end(html);
        });
        return;
      }
      res.writeHead(proxyRes.statusCode ?? 502, headers);
      proxyRes.pipe(res);
    });
    req.pipe(proxyReq);
    return;
      }
    }
  }

  // WebSocket / upgrade forwarding — same decision API as the HTTP path
  // (resolveServiceHost); the only transport difference is that a failed
  // forward-auth gate cannot 302 a WebSocket client, so it is answered with
  // 401 (client reconnects after re-authenticating).
  server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    void (async () => {
      const decision = await resolveServiceHost(
        {
          host: req.headers.host,
          url: req.url ?? "/",
          method: req.method,
          authorization: req.headers.authorization,
          cookie: req.headers.cookie,
          remoteAddress: req.socket.remoteAddress,
          forwardedProto: (req.socket as { encrypted?: boolean }).encrypted ? "https" : "http",
          localPort: (req.socket as { localPort?: number }).localPort,
        },
        {
          suffixes,
          hostAliases: opts.hostAliases,
          isAllowed,
          resolveSite,
          resolveSuffixSite: opts.resolveSuffixSite,
          resolveLabel,
          auth,
          password,
          basePath,
          serviceBasePath,
          allowIpDirect: opts.allowIpDirect,
          resolveIpDirectPort: opts.resolveIpDirectPort,
          resolveIpDirectVhost: opts.resolveIpDirectVhost,
          resolveIpDirectSite: opts.resolveIpDirectSite,
          targetHost,
          verifyInternalToken: opts.verifyInternalToken,
          verifyInternalProcess: opts.verifyInternalProcess,
        },
      );
      switch (decision.kind) {
        case "deny":
          socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
          socket.destroy();
          return;
        case "deny-auth":
          socket.write(`HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: ${decision.wwwAuthenticate}\r\n\r\n`);
          socket.destroy();
          return;
        case "pipe":
          pipeUpgrade(decision.port, decision.url, req, socket, head, decision.host ?? targetHost, decision.upstream, decision.protocol ?? "http");
          return;
        case "redirect":
          socket.write("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\n\r\n");
          socket.destroy();
          return;
        case "forward": {
          const t = new URL(decision.target);
          const tls = t.protocol === "https:";
          pipeUpgrade(Number(t.port) || (tls ? 443 : 80), t.pathname + t.search, req, socket, head, unbracketHost(t.hostname), decision.upstream, tls ? "https" : "http");
          return;
        }
      }
    })();
  });

  // Slowloris hardening: bound concurrent sockets and the header window (the
  // request-body window stays Node's default so large uploads keep working).
  server.maxConnections = opts.maxConnections ?? 1024;
  server.headersTimeout = 30_000;
  // `listenHost` decides the bind address. The SHARED transport (index/daemon) passes
  // 127.0.0.1: it carries OPEN (unauthenticated) bindings as well as the auth gateway, so
  // it must not be reachable from the LAN — nginx/tunnels connect over loopback. The
  // dedicated portmap / ipv6 transports leave it unset on purpose (Node binds dual-stack),
  // because exposing an IP:port or a [v6]:port to the LAN is exactly their job.
  opts.listenHost ? server.listen(port, opts.listenHost) : server.listen(port);
  return server;
}

/** Convenience: build the basic-auth header value for the password gate. */
export { authHeader };
