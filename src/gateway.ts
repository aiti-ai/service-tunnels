import { spawn, execFileSync, type ChildProcess } from "child_process";
import { createHash } from "crypto";
import { loginFabScript, loginFabFile, FAB_JS_PATH } from "./user-fab.ts";
import { existsSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "fs";
import { join, dirname } from "path";
import { roleEnv } from "./marker.ts";
import { validateSetupEntry } from "./auth-provider.ts";
import { bracketHost, hostnameOnly, isIpv4Host, unbracketHost } from "./net-utils.ts";
import { externalPrefixPath, upstreamPrefixMap, type UpstreamRequestOverride } from "./upstream.ts";

/**
 * nginx gateway — the local host that owns auth (design.md §5).
 *
 * Shared infrastructure (one instance per owner pid): listens on
 * 127.0.0.1:<random-port>, routes by Host. Each registered public host is a
 * SEPARATE conf.d/<host>.conf file (per-host auth backend), so one nginx can
 * serve hosts protected by different providers without config conflicts.
 *
 * Config lives under cacheDir/tmp/nginx-<process.pid>/ — scoped per owner so
 * multiple service-tunnels instances never share config/logs/pidfile; the
 * folder is wiped on construction so a fresh run starts clean.
 */

export interface GatewayHost {
  /** Public host (e.g. demo.ngrok-free.app). */
  host: string;
  /** Local app port behind auth. */
  port: number;
  /** Local app upstream address (127.0.0.1 default; "::1" for IPv6-loopback-
   *  only apps). nginx `proxy_pass` dials this address. */
  targetHost?: string;
  /** Backend port for forward-auth (authelia/oauth2-proxy). Per-host so one
   *  shared nginx can route different hosts to different providers. */
  authPort?: number;
  /** Provider base path (e.g. /authelia) for forward-auth mode. */
  basePath?: string;
  /** "forward-auth" (auth_request → provider), "basic" (auth_basic),
   *  "token" (auth_request → Bearer probe), or "none" (plain proxy, no
   *  auth but still logged). */
  authMode?: GatewayAuthMode;
  /** htpasswd file for basic mode (per-host). */
  htpasswdFile?: string;
  /** Auth realm (site) shown in the basic-auth browser prompt. */
  site?: string;
  /** Backend scheme: "http" or "https" (detected by probing the app port).
   *  nginx proxy_pass uses this (https upstreams need proxy_ssl_verify off). */
  scheme?: "http" | "https";
  /** nginx `return 302 <loginRedirect>` target for forward-auth 401. Provider-
   *  specific: portal uses `${basePath}/login?next=`, authelia uses
   *  `${basePath}/?rd=https://$host$request_uri`. Uses nginx vars. */
  loginRedirect?: string;
  /** oauth2-proxy integration: domain-verification files + a pre-login setup page (unauthenticated location). */
  setup?: {
    verification: Array<{ path: string; content: string }>;
    infoPath?: string;
    /** Setup page HTML template (nginx $host/$arg_rd variables, emitted with `return 200`). */
    infoHtmlTemplate?: string;
  };
  /** Auth bypass allowlist (URL path prefixes): these locations carry no
   *  auth_request and forward straight to the app (/health, /metrics, …). */
  bypassPaths?: string[];
  /**
   * Static response injection (tunnel nginx path; similar to the proxy's
   * transformResponse, but the nginx config is static and cannot call back per
   * request, so a fixed HTML fragment is passed here).
   * Both modes **only touch text/html main-navigation responses**
   * (Sec-Fetch-Mode: navigate/nested-navigate, or old clients without the
   * header; XHR/fetch/subresource requests are not injected) — so lazily
   * loaded template fragments/files are never corrupted.
   * - `position: "head"` (default): sub_filter inserts before `</head>`;
   * - `position: "prepend"`: add_before_body writes at the start of the response
   *   (requires the nginx addition module; registerHost fails if missing).
   */
  inject?: string | GatewayInject;
  /** Injects the "login info button" (a floating FAB showing the signed-in
   *  username + logout; draggable and dockable on all four edges). Defaults to
   *  false (explicit opt-in); only effective when auth != "none"/"token"
   *  (there is no session to show). Coexists with a user-provided inject
   *  (concatenated: user inject first). */
  loginInfoButton?: boolean;
  /** Per-host upstream request override (Host/headers/path rewrite + response
   *  header fixes). Absent = historical passthrough behavior. */
  upstream?: UpstreamRequestOverride;
}

/** Static response injection (implemented with nginx sub_filter / add_before_body). */
export interface GatewayInject {
  html: string;
  /** "head" = insert before `</head>` (default); "prepend" = write at the start of the response. */
  position?: "head" | "prepend";
  /** Re-compress to gzip after injection (default true). Upstream is forced to
   *  identity (otherwise the compressed stream would be corrupted), and nginx's
   *  gzip module re-compresses the injected plaintext response — restoring
   *  compression on the tunnel path (edge → browser). The trade-off is that
   *  streamed HTML chunks get merged by zlib (set false to get streaming
   *  plaintext back at the cost of the earliest flush). When the client sends
   *  no Accept-Encoding, nginx skips compression automatically; no extra cost. */
  recompress?: boolean;
}

/** Normalizes inject options: string → head mode; {html, position} by position. */
export function normalizeInject(raw: string | GatewayInject | null | undefined): GatewayInject | null {
  if (!raw) return null;
  if (typeof raw === "string") return { html: raw, position: "head" };
  return { html: raw.html, position: raw.position === "prepend" ? "prepend" : "head", recompress: raw.recompress };
}

/** nginx double-quoted string literal: non-printable/non-ASCII bytes become
 *  \xHH, `"` and `\\` are escaped — injected HTML containing any quotes/JS can
 *  still enter the sub_filter replacement safely (nginx single-quoted strings
 *  cannot escape a single quote, so double quotes + byte escaping are used). */
export function nginxQuote(s: string): string {
  const bytes = Buffer.from(s, "utf8");
  let out = '"';
  for (const b of bytes) {
    if (b === 0x22 || b === 0x5c) out += `\\${String.fromCharCode(b)}`;
    else if (b < 0x20 || b > 0x7e) out += `\\x${b.toString(16).padStart(2, "0")}`;
    else out += String.fromCharCode(b);
  }
  return out + '"';
}

/** Per-host globally unique nginx variable name (a host contains dots/hyphens
 *  and cannot be used directly; a sha256 prefix prevents collisions between
 *  hosts — nginx variables are global and duplicate names are an error). */
export function injectVarName(host: string, suffix: string): string {
  return `st_inj${suffix}_${createHash("sha256").update(host).digest("hex").slice(0, 16)}`;
}

export type GatewayAuthMode = "forward-auth" | "oauth2-proxy" | "basic" | "token" | "none";

export interface GatewayConfig {
  nginxPort: number;
  hosts: GatewayHost[];
  /** Directory for pid/conf/logs (cacheDir/tmp/nginx-<pid>). */
  nginxRoot: string;
}

/** Probe a LOCAL app port to classify its protocol: "http", "https", or
 *  "tcp" (raw — accepts a TCP connection but isn't HTTP/TLS). Used to decide
 *  the forwarding mode (nginx gateway for http/https; direct raw tunnel for
 *  tcp). `host` defaults to 127.0.0.1; for an app bound only to ::1, pass
 *  "::1" (or "auto" to probe both families). */
export async function detectProtocol(port: number, timeoutMs = 1500, host = "127.0.0.1"): Promise<"http" | "https" | "tcp"> {
  const hosts = host === "auto" ? ["127.0.0.1", "::1"] : [host];
  // Raw net/tls probes (no http agent → no keep-alive socket lingering).
  // Every socket is explicitly destroyed so the event loop drains.
  const probeTcp = (h: string) =>
    new Promise<boolean>((resolve) => {
      void import("net").then(({ connect }) => {
        const s = connect(port, h);
        s.once("connect", () => { s.destroy(); resolve(true); });
        s.once("error", () => { s.destroy(); resolve(false); });
        s.setTimeout(timeoutMs, () => { s.destroy(); resolve(false); });
      });
    });
  const probeHttp = (h: string) =>
    new Promise<boolean>((resolve) => {
      void import("net").then(({ connect }) => {
        const s = connect(port, h);
        let got = false;
        s.once("connect", () => {
          s.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        });
        s.on("data", () => { got = true; s.destroy(); resolve(true); });
        s.once("error", () => { s.destroy(); resolve(false); });
        s.setTimeout(timeoutMs, () => { s.destroy(); resolve(got); });
      });
    });
  const probeHttps = (h: string) =>
    new Promise<boolean>((resolve) => {
      void import("tls").then(({ connect }) => {
        const s = connect({ host: h, port, rejectUnauthorized: false });
        s.once("secureConnect", () => { s.destroy(); resolve(true); });
        s.once("error", () => { s.destroy(); resolve(false); });
        s.setTimeout(timeoutMs, () => { s.destroy(); resolve(false); });
      });
    });
  for (const h of hosts) {
    if (await probeHttp(h)) return "http";
    if (await probeHttps(h)) return "https";
  }
  for (const h of hosts) {
    if (await probeTcp(h)) return "tcp";
  }
  return "tcp";
}

/** @deprecated use detectProtocol — kept as an http/https alias. */
export async function detectScheme(port: number, timeoutMs = 1500): Promise<"http" | "https"> {
  return (await detectProtocol(port, timeoutMs)) === "https" ? "https" : "http";
}

/** Escape a literal for nginx's PCRE (rewrite/map/proxy_redirect patterns). */
function escapeRegexLiteral(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Origin the nginx gateway dials for this host (no trailing slash). */
function appUpstreamOrigin(h: GatewayHost): string {
  return `${h.scheme === "https" ? "https" : "http"}://${bracketHost(h.targetHost ?? "127.0.0.1")}:${h.port}`;
}

/** nginx `rewrite` directives for the upstream path override ("" = none).
 *  Pipeline order matches applyUpstreamRewrite(): strip -> add -> regex. */
function upstreamRewritePlan(h: GatewayHost): { maps: string; uriVar: string } | null {
  const r = h.upstream?.rewrite;
  if (!r || (!r.stripPrefix && !r.addPrefix && !r.pattern)) return null;
  const id = createHash("sha256").update(`up:${h.host}:${h.port}`).digest("hex").slice(0, 12);
  const steps: string[] = [`st_up_${id}_0`];
  const maps: string[] = [
    // Raw path only (the rewrite pipeline never touches the query): $request_uri
    // keeps the original percent-encoding, unlike the decoded $uri.
    `map $request_uri $${steps[0]} {\n  ~^([^?]*) $1;\n}\n`,
  ];
  let n = 0;
  const push = (lines: string[]) => {
    const from = steps[n]!;
    n += 1;
    const to = `st_up_${id}_${n}`;
    steps.push(to);
    maps.push(`map $${from} $${to} {\n${lines.join("\n")}\n}\n`);
  };
  if (r.stripPrefix || r.addPrefix) {
    const strip = r.stripPrefix;
    const add = r.addPrefix ?? "";
    const escaped = strip ? escapeRegexLiteral(strip) : "";
    const pattern = strip ? `^${escaped}(?:/(.*))?$` : "^(.*)$";
    const replacement = strip ? `${add}/$1` : `${add}$1`;
    push([`  default $${steps[n]};`, `  ~${pattern} ${replacement};`]);
  }
  if (r.pattern) {
    push([`  default $${steps[n]};`, `  ~${r.pattern} ${r.replacement ?? ""};`]);
  }
  return { maps: maps.join(""), uriVar: `$${steps[steps.length - 1]}` };
}

/** App-location request headers with the upstream override applied. Returns
 *  null when the default literal block should be kept (byte-identical default). */
function upstreamHeaderLines(h: GatewayHost, injectActive: boolean): string | null {
  const u = h.upstream;
  const map = upstreamPrefixMap(u?.rewrite);
  const entries = Object.entries(u?.headers ?? {});
  const hasXfp = entries.some(([k]) => k.toLowerCase() === "x-forwarded-prefix");
  const autoXfp = Boolean(map) && u?.response?.forwardedPrefix !== false && map!.externalPrefix !== "/" && !hasXfp;
  if (!u?.host && !entries.length && !autoXfp) return null;
  const pending = new Map<string, { name: string; value: string | null }>();
  for (const [name, value] of entries) pending.set(name.toLowerCase(), { name, value });
  // Injection owns Accept-Encoding: it must stay identity or injected bytes
  // poison a gzip stream (the inject block emits its own empty header).
  if (injectActive) pending.delete("accept-encoding");
  if (autoXfp) pending.set("x-forwarded-prefix", { name: "X-Forwarded-Prefix", value: externalPrefixPath(map!) });
  const lines: string[] = [];
  const emit = (name: string, fallback: string) => {
    const o = pending.get(name.toLowerCase());
    if (o) {
      pending.delete(name.toLowerCase());
      if (o.value === null) return;
      lines.push(`      proxy_set_header ${name} ${nginxQuote(o.value)};`);
      return;
    }
    lines.push(`      proxy_set_header ${name} ${fallback};`);
  };
  // Host is managed through upstream.host (user headers cannot carry it).
  lines.push(`      proxy_set_header Host ${u?.host ? nginxQuote(u.host) : "$host"};`);
  emit("X-Forwarded-For", "$proxy_add_x_forwarded_for");
  emit("X-Forwarded-Proto", "$scheme");
  emit("X-Forwarded-Host", "$host");
  emit("X-Real-IP", "$remote_addr");
  lines.push("      # WebSocket + SSE through the tunnel: HTTP/1.1 keep-alive + Upgrade");
  lines.push("      # (WS would break on the default HTTP/1.0) + no buffering for SSE.");
  lines.push("      proxy_http_version 1.1;");
  emit("Upgrade", "$http_upgrade");
  emit("Connection", '"upgrade"');
  emit("X-Accel-Buffering", "no");
  for (const [, o] of pending) {
    if (o.value !== null) lines.push(`      proxy_set_header ${o.name} ${nginxQuote(o.value)};`);
  }
  return lines.join("\n") + "\n";
}

/** nginx `proxy_redirect` / `proxy_cookie_path` derived from the prefix map. */
function upstreamResponseDirectives(h: GatewayHost): string {
  const u = h.upstream;
  const map = upstreamPrefixMap(u?.rewrite);
  if (!map) return "";
  const lines: string[] = [];
  if (u?.response?.redirect !== false) {
    const origin = appUpstreamOrigin(h);
    const up = map.upstreamPrefix.replace(/\/+$/, "");
    lines.push(`      proxy_redirect ${origin}${up}/ ${map.externalPrefix};`);
    lines.push(`      proxy_redirect ${origin}${up} ${map.externalPrefix};`);
    // Relative upstream Location (e.g. a base-path-aware app answering 302 /bar/x):
    // proxy_redirect only rewrites absolute URLs by default, so match the path form.
    lines.push(`      proxy_redirect ~^${escapeRegexLiteral(map.upstreamPrefix)}(.*)$ ${map.externalPrefix}$1;`);
  }
  if (u?.response?.cookiePath !== false) {
    lines.push(`      proxy_cookie_path ${map.upstreamPrefix} ${map.externalPrefix};`);
  }
  return lines.length ? lines.join("\n") + "\n" : "";
}

/** The IPv4-literal host that may claim the loopback server_name aliases.
 *  nginx has a single server-name namespace per listen port: when two server
 *  blocks both name 127.0.0.1, the later one is dropped with
 *  "conflicting server name ... ignored" and requests land on whichever block
 *  loaded first - possibly the wrong tunnel with the wrong auth mode. With
 *  several IP-literal hosts no alias is emitted: requests fall to the 444
 *  default server instead of being served by the wrong tunnel. */
export function loopbackAliasOwner(hosts: Array<Pick<GatewayHost, "host">>): string | undefined {
  const ipv4 = hosts.map((h) => h.host).filter((host) => isIpv4Host(host));
  return ipv4.length === 1 ? ipv4[0] : undefined;
}

/** Generate ONE host's server block — written to conf.d/<host>.conf so each
 *  tunnel host is its own file (register/unregister only touches that file).
 *  Auth is per-host: "none" (plain proxy), "basic" (auth_basic), or
 *  "forward-auth" (auth_request → provider). */
export function generateHostNginx(
  h: GatewayHost,
  defaults: { nginxPort: number; nginxRoot: string; authPort?: number; basePath?: string; authMode?: GatewayAuthMode; htpasswdFile?: string; loopbackAliases?: boolean },
): string {
  const authModeRaw = h.authMode ?? defaults.authMode ?? "forward-auth";
  const authPort = h.authPort ?? defaults.authPort ?? 0;
  // A forward-auth/oauth2/token host with no auth backend (authPort 0 /
  // absent) would emit `proxy_pass http://127.0.0.1:0/...` — an invalid
  // upstream that `nginx -t` rejects. Runtime flows always resolve a real
  // provider port first; a missing backend downgrades to plain proxy so the
  // config stays valid (gateway lifecycle without an auth server). "basic"
  // uses an htpasswd file, not authPort, so it is unaffected.
  const authMode =
    (authModeRaw === "forward-auth" || authModeRaw === "oauth2-proxy" || authModeRaw === "token") && !authPort
      ? "none"
      : authModeRaw;
  const basePath = h.basePath ?? defaults.basePath ?? "/authelia";
  const htpasswdFile = h.htpasswdFile ?? defaults.htpasswdFile ?? "";
  const nginxPort = defaults.nginxPort;
  const nginxRoot = defaults.nginxRoot;
  // The host was already validated by #sanitizeHost (DNS characters only) —
  // server_name uses the literal dots: nginx has quirks matching escaped
  // dots (\.) in server_name (with several hosts, 1.26.3 sends requests to the
  // default server instead of the exact match), while literal dots match fine.
  // IP-literal hosts (ssh/portmap tunnels) also answer on loopback: this
  // gateway listens on 127.0.0.1 and the remote sshd forward binds loopback
  // too (GatewayPorts off by default), so a request from the host itself or
  // through `ssh -L` carries `Host: 127.0.0.1:<port>` / `localhost:<port>` and
  // would otherwise fall through to the default server (444). Keeping the
  // literal in front preserves the primary matching name. nginx keeps ONE
  // server-name namespace per listen port, so the aliases may be claimed by at
  // most one host (see loopbackAliasOwner); the controller decides.
  const aliases = defaults.loopbackAliases ?? isIpv4Host(h.host);
  const escaped = aliases ? `${h.host} 127.0.0.1 localhost` : h.host;
  const portal = `${basePath}/`;
  const portalPath = portal.replace(/^\//, "");
  // oauth2-proxy serves its own fixed /oauth2/auth probe (authelia/portal use
  // {basePath}/api/authz/auth-request).
  const authzPath = authMode === "oauth2-proxy"
    ? "oauth2/auth"
    : authMode === "token"
      ? "token-authz/auth"
      : `${basePath}/api/authz/auth-request`.replace(/^\//, "");
  const isFwd = authMode === "forward-auth";
  const isOauth2 = authMode === "oauth2-proxy";
  const isToken = authMode === "token";
  const authLine =
    authMode === "basic"
      ? `      auth_basic "service-tunnels${h.site ? " " + h.site : ""}";\n      auth_basic_user_file ${htpasswdFile};`
      : isToken
        ? `      auth_request /${authzPath};\n      # Bearer token has no login page: 401 goes straight back to the client (no error_page redirect)\n      add_header WWW-Authenticate 'Bearer realm="service-tunnels"' always;`
        : isFwd || isOauth2
          ? `      auth_request /${authzPath};\n      error_page 401 @auth_redirect;`
          : ""; // "none" — plain proxy, no auth (but still logged)
  const authzBlock =
    !isFwd && !isOauth2 && !isToken
      ? ""
      : `    location = /${authzPath} {
      internal;
      proxy_pass http://127.0.0.1:${authPort}/${authzPath};
      # $http_host keeps the original port (local http tests); on real tunnels without a port it equals $host
      proxy_set_header Host ${isOauth2 ? "$http_host" : "$host"};
      # auth_request subrequests do not forward cookies by default → the session
      # would never reach portal (auth-request is always 401 → 302 login); once
      # forwarded, deny/two_factor policies can decide per session.
      proxy_set_header Cookie $http_cookie;
      # nginx auth_request subrequests also strip Authorization by default — the
      # token probe must forward it explicitly to see the Bearer header.
      ${isToken ? "      proxy_set_header Authorization $http_authorization;\n" : ""}      ${isOauth2 ? "" : `# the tunnel edge terminates TLS; authelia refuses http target URLs
      proxy_set_header X-Original-URL https://$host$request_uri;`}
      proxy_set_header X-Original-Method $request_method;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-Host $host;
    }

`;
  const portalBlock =
    isOauth2
      ? `    location /oauth2/ {
      proxy_pass http://127.0.0.1:${authPort};
      client_max_body_size 1m;
      # $http_host keeps the original port (local http tests); on real tunnels without a port it equals $host
      proxy_set_header Host $http_host;
      # oauth2-proxy needs the original URI to redirect back after login
      proxy_set_header X-Auth-Request-Redirect $request_uri;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-Host $host;
    }

`
      : !isFwd
        ? ""
        : `    location /${portalPath} {
      proxy_pass http://127.0.0.1:${authPort}/${portalPath};
      # login/2FA/enroll POSTs are tiny; cap them so an unauthenticated multi-GB body
      # cannot be buffered by the provider (the http-level 0 (unlimited) is for app uploads).
      client_max_body_size 1m;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-Host $host;
      # WebSocket for the auth provider's SPA (authelia/portal live features),
      # HTTP/1.1 keep-alive + Upgrade. Keep proxy_buffering on (SPA bundles).
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      # buffer the provider's responses fully (SPA bundles) before forwarding:
      # with proxy_buffering off, large responses streamed to an HTTP/2 edge
      # (serveo/cloudflare) can hit ERR_HTTP2_PROTOCOL_ERROR framing issues.
      proxy_buffering on;
    }

`;
  const authFailBlock =
    (!isFwd && !isOauth2) || isToken
      ? ""
      : `    location @auth_redirect {
      internal;
      # absolute https + PUBLIC host (no internal nginx port): nginx would
      # otherwise synthesize http://<host>:<listen-port>/... from the relative
      # path, which is unreachable behind the tunnel.
      return 302 ${h.loginRedirect ?? (isOauth2 ? `https://$http_host/oauth2/start?rd=$request_uri` : `https://$http_host${basePath}/login?next=$request_uri`)};
    }

`;
  // oauth2-proxy integration: domain verification files + a pre-login setup page
  // (unauthenticated direct access; `return 200` supports $host/$arg_rd
  // variables — the callback URL is rendered for the current tunnel domain).
  const setupBlock =
    !isOauth2 || !h.setup
      ? ""
      : h.setup.verification
          .map((v) => {
            // Allowlist validation before rendering (prevents nginx config injection) — invalid entries throw
            validateSetupEntry(v);
            return `    location = ${v.path} {
      default_type text/plain;
      return 200 '${v.content}';
    }

`;
          })
          .join("") +
        (h.setup.infoPath && h.setup.infoHtmlTemplate
          ? (() => {
              // infoPath is also restricted to URL path characters; nginx single-quoted
              // strings cannot escape a quote, so encode `'` / `\` as HTML entities
              // (rendered identically by browsers) instead of rejecting the page —
              // the English catalog legitimately contains an apostrophe.
              validateSetupEntry({ path: h.setup.infoPath, content: "x" });
              const tpl = h.setup.infoHtmlTemplate.replace(/\\/g, "&#92;").replace(/'/g, "&#39;");
              return `    location = ${h.setup.infoPath} {
      default_type text/html;
      return 200 '${tpl}';
    }

`;
            })()
          : "");
  // ── login info button (loginInfoButton): concatenated fab injection + whoami location ──
  // Only effective for fwd-auth (portal/authelia) and basic — token/none have no session semantics.
  // Ignored when token is explicitly on (the CLI should already have warned; fail quiet here instead of breaking the config).
  const fabOn = h.loginInfoButton === true && (isFwd || authMode === "basic");
  // cfg (basic/logoutUrl) is handled in writeHostFile's JS file — only an external reference is injected
  // The fab injection is concatenated with the user's inject (user inject first); without one it becomes the injection
  let injectRaw: string | GatewayInject | null = h.inject ?? null;
  if (fabOn && injectRaw == null) injectRaw = { html: loginFabScript(), position: "head" };
  else if (fabOn) {
    const inj = normalizeInject(injectRaw);
    if (inj) {
      const fabHtml = loginFabScript();
      injectRaw = inj.position === "head"
        ? { ...inj, html: inj.html + fabHtml }
        : { ...inj, html: fabHtml + inj.html }; // prepend: fab goes first (browsers allow <script> before content)
    }
  }
  // whoami endpoint: __st_auth__ — fwd-auth proxies to authz?who=1; basic serves an empty file + header
  let whoServer = "";
  if (fabOn) {
    // Serve the fab JS as a static file (browser-fetchable: no sensitive data, just component code + static constants)
    whoServer = `    location = ${FAB_JS_PATH} {
      alias ${nginxRoot}/fabjs/__st_fab__.js;
      default_type application/javascript;
      add_header Cache-Control "no-store" always;
    }

`;
    if (isFwd) {
      whoServer += `    # Login info button data source: authenticated requests echo the username (JSON, portal; authelia forwards headers)
    location = /__st_auth__ {
      auth_request /${authzPath};
      proxy_pass http://127.0.0.1:${authPort}/${authzPath}?who=1;
      proxy_pass_request_body off;
      proxy_set_header Content-Length "";
      proxy_set_header Host $host;
      proxy_set_header Cookie $http_cookie;
      add_header X-St-Auth-User $upstream_http_x_st_auth_user always;
      add_header Cache-Control "no-store" always;
    }

`;
    } else {
      // basic: empty body 200 + username header
      whoServer += `    # Login info button data source (basic): empty body 200 + username header
    location = /__st_auth__ {
      auth_basic "service-tunnels${h.site ? " " + h.site : ""}";
      auth_basic_user_file ${htpasswdFile};
      root ${nginxRoot}/empty;
      add_header Content-Type "application/json" always;
      add_header X-St-Auth-User $remote_user always;
      add_header Cache-Control "no-store" always;
    }

`;
    }
  }

  // ── static response injection (tunnel nginx path; similar to the proxy's transformResponse) ──
  // Only touches text/html main-navigation responses (Sec-Fetch-Mode: navigate /
  // nested-navigate, or old clients without the header; XHR/fetch/subresources are
  // not injected) — so lazily loaded template fragments/files are never corrupted.
  // head uses sub_filter (the replacement is a map variable: non-navigation
  // requests → identity `</head>`, no injection); prepend uses add_before_body
  // plus an internal location that switches to an empty response per request
  // (`return 200 ''`).
  // The injection directives live in `location /` and the bypass allowlist
  // locations (nginx `location /` is a prefix match — /target.html, /a/b/c and
  // every other direct navigation hits it and gets injected; provider login
  // pages/authz/setup are not injected).
  const inject = normalizeInject(injectRaw);
  let injectMap = ""; // http level (conf.d files are http includes, maps go here)
  let injectServer = ""; // server level (prepend's internal location)
  let injectLoc = ""; // location / level (sub_filter / add_before_body)
  if (inject?.position === "prepend") {
    const v = injectVarName(h.host, "p");
    const uri = `/__st_inj_${h.host}.html`;
    const emptyUri = `/__st_empty_${h.host}.html`;
    // Combined key: Sec-Fetch-Mode + X-Requested-With decided in one go (exact
    // keys first, a regex key catches legacy XHR; header-less requests → default
    // 0 = inject, which keeps curl/old browsers working)
    injectMap = `map $http_sec_fetch_mode$http_x_requested_with $${v} {
  default 0;
  cors 1;
  no-cors 1;
  same-origin 1;
  '~XMLHttpRequest' 1;
}

`;
    injectServer = `    # Response injection (prepend: text/html main navigation only; XHR/fetch/subresources are not injected)
    location = ${uri} {
      internal;
      default_type text/html;
      root ${nginxRoot}/inject;
      if ($${v} = "1") { rewrite ^ ${emptyUri} last; }
    }
    location = ${emptyUri} {
      internal;
      default_type text/html;
      return 200 '';
    }

`;
    injectLoc = `      # Upstream compression breaks the streaming semantics of injection; always request an uncompressed response
      add_before_body ${uri};
      proxy_set_header Accept-Encoding "";
`;
  } else if (inject) {
    const v = injectVarName(h.host, "h");
    // default (including navigate/header-less curl/old browsers) → inject;
    // cors/no-cors/same-origin and legacy XHR (regex key) → identity `</head>` (no injection).
    injectMap = `map $http_sec_fetch_mode$http_x_requested_with $${v} {
  default ${nginxQuote(inject.html + "</head>")};
  cors '</head>';
  no-cors '</head>';
  same-origin '</head>';
  '~XMLHttpRequest' '</head>';
}

`;
    injectLoc = `      # Response injection (head: insert before </head> for text/html main navigation only;
      # XHR/fetch/subresources are not injected — the map is the identity '</head>')
      sub_filter '</head>' '$${v}';
      sub_filter_once on;
      sub_filter_types text/html;
      # sub_filter cannot match gzip content — always request an uncompressed response
      proxy_set_header Accept-Encoding "";
`;
  }
  // Re-compress to gzip after injection: in nginx's filter chain data flows
  // addition → sub_filter → … → gzip → copy → chunked → write, so gzip
  // compresses the merged, injected output — no corruption and no double
  // compression (upstream is already identity; when the client sends no
  // Accept-Encoding nginx skips compression). gzip_types already includes
  // text/html by default; add the common text subresources whose compression
  // was stripped.
  if (inject && inject.recompress !== false) {
    injectLoc += `      gzip on;
      gzip_proxied any;
      gzip_vary on;
      gzip_types text/css application/javascript application/json image/svg+xml text/plain;
`;
  }
  // Auth bypass allowlist: locations without auth_request that forward straight
  // to the app (prefix match, nginx's longest prefix wins → overrides the
  // auth_request in `location /`). They also get injection (HTML pages on
  // allowlisted paths are direct navigation pages too).
  // The app upstream follows targetHost (when the app only binds ::1,
  // proxy_pass targets [::1]).
  const appUpstream = `${h.scheme === "https" ? "https" : "http"}://${bracketHost(h.targetHost ?? "127.0.0.1")}:${h.port}`;
  const bypassBlock = (h.bypassPaths ?? [])
    .map((p) => {
      return `    location ${p} {
      proxy_pass ${appUpstream};
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
${injectLoc}    }

`;
    })
    .join("");
  const upstreamPlan = upstreamRewritePlan(h);
  const upstreamHeaders = upstreamHeaderLines(h, Boolean(inject));
  const upstreamResponse = upstreamResponseDirectives(h);
  const proxyPassTarget = upstreamPlan ? `${appUpstream}${upstreamPlan.uriVar}$is_args$args` : appUpstream;
  return `${upstreamPlan?.maps ?? ""}${injectMap}  server {
    listen 127.0.0.1:${nginxPort};
    server_name ${escaped};
    access_log ${nginxRoot}/logs/${h.host}.access.log;
    error_log ${nginxRoot}/logs/${h.host}.error.log warn;

${injectServer}${whoServer}${bypassBlock}${authzBlock}${portalBlock}${setupBlock}${authFailBlock}    location / {
${authLine}
${injectLoc}      proxy_pass ${proxyPassTarget};${h.scheme === "https" ? `
      proxy_ssl_verify off;
      proxy_ssl_server_name off;` : ""}
${upstreamHeaders ?? `      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      # WebSocket + SSE through the tunnel: HTTP/1.1 keep-alive + Upgrade
      # (WS would break on the default HTTP/1.0) + no buffering for SSE.
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header X-Accel-Buffering no;
`}${upstreamResponse}    }
  }`;
}

/** Generate the MAIN gateway nginx.conf with ALL host server blocks inline
 *  (single config — reliable; per-host conf.d + reload had an nginx quirk in
 *  the gateway context where reload didn't serve newly-added hosts). */
export function generateGatewayNginx(cfg: GatewayConfig): string {
  const { nginxPort, hosts, nginxRoot } = cfg;
  // Always present: with hosts registered, nginx would otherwise pick the FIRST host's
  // server block as the default and route unknown Host headers to that app (confused deputy).
  const defaultServer = `  server {
    listen 127.0.0.1:${nginxPort} default_server;
    server_name _;
    return 444;
  }
`;

  return `worker_processes 1;
pid ${nginxRoot}/nginx.pid;
error_log ${nginxRoot}/error.log warn;
daemon off;
# nginx strips inherited env vars (keeps only TZ) unless listed here. The
# guardian finds framework helpers via SERVICE_TUNNELS_ROLE/MARKER in
# /proc/<pid>/environ — without these directives nginx loses them and the
# guardian can't reap nginx on parent death.
env SERVICE_TUNNELS_ROLE;
env SERVICE_TUNNELS_MARKER;

events {
  worker_connections 1024;
}

http {
  access_log ${nginxRoot}/access.log;
  client_max_body_size 0;
  proxy_buffering off;
  # nginx's four temp-file families (response buffering / request body /
  # fastcgi / uwsgi / scgi) all default to /var/lib/nginx/* at compile time
  # (writable only by a system root nginx) — we run as a normal user, and
  # leaving them there kills the stream with [crit] Permission denied / 500:
  #   proxy_temp:      upstream responses larger than the in-memory buffer
  #                    spill to disk (inevitable for big files + slow clients
  #                    such as a throttled tunnel edge: a 6.4MB model reliably
  #                    truncates at ~2.5-3MB)
  #   client_body_temp: request bodies above client_body_buffer (8k/16k by
  #                    default) spill to disk (large POSTs always 500: face
  #                    verification posts a ~12KB encrypted vector form)
  #   fastcgi/uwsgi/scgi_temp: unused by this gateway, but the compiled-in paths
  #                    have the same problem, so they are redirected too.
  proxy_temp_path ${nginxRoot}/proxy_temp;
  client_body_temp_path ${nginxRoot}/client_body_temp;
  fastcgi_temp_path ${nginxRoot}/fastcgi_temp;
  uwsgi_temp_path ${nginxRoot}/uwsgi_temp;
  scgi_temp_path ${nginxRoot}/scgi_temp;
  # public tunnel hostnames can be long (trycloudflare / ngrok-free-app);
  # the default 64-byte bucket overflows with several of them.
  server_names_hash_bucket_size 128;
  ${defaultServer}
  # each tunnel host is its own file (conf.d/<host>.conf), per-host logs
  include ${nginxRoot}/conf.d/*.conf;
}
`;
}

/** A process-alive check that rejects zombies. */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    if (process.platform === "linux") {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const end = stat.lastIndexOf(")");
      if (end >= 0 && stat[end + 2] === "Z") return false;
    }
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Pre-assign a free local port. */
async function pickFreePort(avoid?: number): Promise<number> {
  const { createServer } = await import("net");
  for (;;) {
    const p = await new Promise<number>((resolve, reject) => {
      const srv = createServer();
      srv.once("error", reject);
      srv.listen(0, "127.0.0.1", () => {
        const addr = srv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        srv.close(() => resolve(port));
      });
    });
    if (p !== avoid) return p;
  }
}

/** True when something accepts TCP on 127.0.0.1:port. */
async function tcpOpen(port: number): Promise<boolean> {
  const { connect } = await import("net");
  return new Promise((resolve) => {
    const s = connect(port, "127.0.0.1");
    s.once("connect", () => {
      s.destroy();
      resolve(true);
    });
    s.once("error", () => {
      s.destroy();
      resolve(false);
    });
    s.setTimeout(300, () => {
      s.destroy();
      resolve(false);
    });
  });
}

export interface GatewayControllerOptions {
  configDir: string;
  cacheDir: string;
  /** nginx binary path (resolved by tools/ensure; PATH + sbin default). */
  nginxBin?: string;
  /** 0 = random free port (default). */
  port?: number;
  /** htpasswd file for basic auth mode. */
  htpasswdFile?: string;
  basePath?: string;
  registerInternal: (role: string, port: number) => void;
  unregisterInternal: (role: string) => void;
  /** Called after nginx spawns (pid registration for cleanup). */
  registerPid?: (role: string, pid: number) => void;
  log?: (line: string) => void;
}

/** nginx config strings interpret \\t \\n \\r as escapes; Windows paths must use
 *  forward slashes or "C:\\...\\tmp\\nginx-1" silently becomes garbage. */
function slashPaths(text: string): string {
  return process.platform === "win32" ? text.replace(/\\/g, "/") : text;
}

export class GatewayController {
  #opts: GatewayControllerOptions;
  #hosts = new Map<string, GatewayHost>();
  #child: ChildProcess | null = null;
  #pidFile = "";
  #nginxRoot = "";
  #port = 0;
  /** Default auth mode/basePath/htpasswd (per-host values win). */
  #authMode: GatewayAuthMode = "forward-auth";
  #htpasswdFile = "";
  /** Injection capability probe cache (whether sub_filter / add_before_body are available). */
  #injectCaps: { sub: boolean; addition: boolean } | null = null;

  constructor(opts: GatewayControllerOptions) {
    this.#opts = opts;
    this.#port = opts.port ?? 0;
    this.#htpasswdFile = opts.htpasswdFile ?? "";
    // per-parent (process.pid) nginx folder — multiple service-tunnels owners
    // (host instances) never share config/logs/pidfile; the folder is wiped
    // on construction so a fresh run starts clean.
    this.#nginxRoot = join(opts.cacheDir, "tmp", `nginx-${process.pid}`);
    rmSync(this.#nginxRoot, { recursive: true, force: true });
    this.#pidFile = join(this.#nginxRoot, "nginx.pid");
  }

  get port(): number {
    return this.#port;
  }

  get nginxBin(): string {
    return this.#opts.nginxBin ?? "nginx";
  }

  /** Resolve nginx binary with a helpful error when missing. */
  async resolveNginx(): Promise<string> {
    const bin = this.nginxBin;
    if (bin !== "nginx") {
      if (!existsSync(bin)) throw new Error(`nginx binary not found: ${bin}`);
      return bin;
    }
    if (process.platform === "win32") {
      // PATH first (where.exe knows PATHEXT), then the tool cache populated by
      // \`st tools download nginx\` (whole-directory layout: nginx.exe + conf/ + html/).
      try {
        const out = execFileSync("where.exe", ["nginx"], { encoding: "utf8" });
        const hit = out.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)[0];
        if (hit && existsSync(hit)) return hit;
      } catch { /* not on PATH */ }
      const cached = this.#opts.cacheDir ? join(this.#opts.cacheDir, "bin", "nginx", "nginx.exe") : "";
      if (cached && existsSync(cached)) return cached;
      // On-demand: the gateway is the only place that needs nginx, so the download
      // happens exactly when an expose/proxy is requested — Windows only.
      try {
        const { TOOLS, ensureTool } = await import("./tools.ts");
        const def = TOOLS.nginx;
        if (def) {
          const bin = await ensureTool(def, { cacheDir: this.#opts.cacheDir });
          if (bin && existsSync(bin)) {
            this.#opts.log?.(`[gateway] nginx downloaded on demand: ${bin}`);
            return bin;
          }
        }
      } catch (e) {
        throw new Error(
          `nginx not found and on-demand download failed: ${(e as Error).message}\n` +
          "  Retry: st tools download nginx, or set toolPaths.nginx / gateway --nginx-bin",
        );
      }
      throw new Error(
        "nginx not found on Windows and no download definition is available. " +
        "Run: st tools download nginx (or provide toolPaths.nginx / gateway --nginx-bin)",
      );
    }
    const candidates = ["nginx", "/usr/sbin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/sbin/nginx"];
    for (const c of candidates) {
      try {
        if (c.includes("/")) {
          if (existsSync(c)) return c;
        } else {
          execFileSync("which", [c], { stdio: "ignore" });
          return c;
        }
      } catch {
        // try next
      }
    }
    throw new Error(
      "nginx not found (checked PATH and /usr/sbin). Install it with your package manager (apt install nginx / brew install nginx) or provide a path via toolPaths.nginx / gateway --nginx-bin.",
    );
  }

  hosts(): GatewayHost[] {
    return [...this.#hosts.values()];
  }

  /** Per-host nginx access/error log paths (for expose log viewing). */
  logPaths(host: string): { access: string; error: string } | null {
    if (!this.#hosts.has(host)) return null;
    return {
      access: join(this.#nginxRoot, "logs", `${host}.access.log`),
      error: join(this.#nginxRoot, "logs", `${host}.error.log`),
    };
  }

  /** True once the nginx worker is listening (shared-instance readiness). */
  async ready(): Promise<boolean> {
    return this.#port > 0 && (await tcpOpen(this.#port));
  }

  /** Write config + `nginx -t` validate (throws on invalid). Auth backend
   *  is per-host now, so no authPort argument. Single config with ALL hosts. */
  async writeConfig(): Promise<void> {
    mkdirSync(this.#nginxRoot, { recursive: true });
    mkdirSync(join(this.#nginxRoot, "logs"), { recursive: true });
    for (const d of ["proxy_temp", "client_body_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]) {
      mkdirSync(join(this.#nginxRoot, d), { recursive: true });
    }
    // Login info button (basic-mode whoami endpoint): an empty file as the 200 response body
    mkdirSync(join(this.#nginxRoot, "empty"), { recursive: true });
    writeFileSync(join(this.#nginxRoot, "empty", "__st_auth__"), "", "utf8");
    mkdirSync(join(this.#nginxRoot, "conf.d"), { recursive: true });
    // Loopback Host aliases belong to a single IP-literal host (see
    // loopbackAliasOwner): warn instead of letting nginx silently keep the
    // lexicographically first server block.
    const ipv4Hosts = this.hosts().filter((h) => isIpv4Host(h.host));
    if (ipv4Hosts.length > 1) {
      this.#opts.log?.(
        `[gateway] ${ipv4Hosts.length} IP-literal hosts (${ipv4Hosts.map((h) => h.host).join(", ")}): loopback Host aliases disabled - nginx keeps only one; use a domain hostname to tell them apart`,
      );
    }
    const cfg = generateGatewayNginx({
      nginxPort: this.#port,
      nginxRoot: this.#nginxRoot,
      hosts: this.hosts(),
    });
    const confPath = join(this.#nginxRoot, "nginx.conf");
    // forward slashes: nginx treats backslash sequences in config strings as escapes
    writeFileSync(confPath, slashPaths(cfg), "utf8");
    // per-host files in conf.d/ (each tunnel host its own server block + logs)
    for (const h of this.hosts()) {
      this.#writeHostFile(h);
    }
    const bin = await this.resolveNginx();
    execFileSync(bin, process.platform === "win32" ? ["-p", dirname(bin), "-t", "-c", confPath] : ["-t", "-c", confPath], { stdio: "ignore" });
  }

  /** Probes the nginx binary's injection-module capabilities (once, cached): runs
   *  `nginx -t` against a temporary config containing the target directives. A
   *  missing module then fails immediately at registerHost (instead of blowing up
   *  the whole gateway in writeConfig). sub_filter ships in standard builds;
   *  add_before_body needs --with-http_addition_module (slim builds may lack it). */
  async #probeInjectCaps(): Promise<{ sub: boolean; addition: boolean }> {
    if (this.#injectCaps) return this.#injectCaps;
    const bin = await this.resolveNginx();
    const root = join(this.#nginxRoot, "inject-probe");
    mkdirSync(root, { recursive: true });
    // nginx -t actually binds the listen port: use a free high port (ports < 1024
    // are EACCES for non-root, and a port in use would misreport EADDRINUSE).
    const listenPort = await pickFreePort();
    const probe = (body: string): boolean => {
      const conf = [
        "worker_processes 1;",
        `pid ${root}/nginx.pid;`,
        `error_log ${root}/error.log crit;`,
        "events {}",
        "http {",
        "  access_log off;", // the default /var/log/nginx/access.log is not writable for non-root → -t fails
        "  server {",
        `    listen 127.0.0.1:${listenPort};`,
        body,
        "    location / { return 200 ok; }",
        "  }",
        "}",
        "",
      ].join("\n");
      const p = join(root, "probe.conf");
      writeFileSync(p, conf, "utf8");
      try {
        execFileSync(bin, ["-t", "-c", p], { stdio: "ignore" });
        return true;
      } catch {
        return false;
      }
    };
    const sub = probe("    sub_filter '</head>' '<i></head>';");
    const addition = probe(
      "    add_before_body /__p;\n    location = /__p { internal; default_type text/html; return 200 '<i>'; }",
    );
    this.#injectCaps = { sub, addition };
    return this.#injectCaps;
  }

  /** Write/refresh one host's conf.d/<host>.conf (its own server block + its
   *  own access/error logs under logs/<host>.*). */
  #writeHostFile(h: GatewayHost): void {
    mkdirSync(join(this.#nginxRoot, "logs"), { recursive: true }); // host logs live here
    const body = generateHostNginx(h, {
      nginxPort: this.#port,
      nginxRoot: this.#nginxRoot,
      authPort: h.authPort,
      basePath: h.basePath,
      authMode: h.authMode ?? this.#authMode,
      htpasswdFile: h.htpasswdFile,
      loopbackAliases: h.host === loopbackAliasOwner(this.hosts()),
    });
    writeFileSync(join(this.#nginxRoot, "conf.d", `${h.host}.conf`), slashPaths(body), "utf8");
    // prepend mode: write the injected HTML to an nginx static file (read by the
    // add_before_body subrequest; the host is sanitized, so the filename is safe).
    const inj = normalizeInject(h.inject);
    if (inj?.position === "prepend") {
      mkdirSync(join(this.#nginxRoot, "inject"), { recursive: true });
      writeFileSync(join(this.#nginxRoot, "inject", `__st_inj_${h.host}.html`), inj.html, "utf8");
    }
    // Login info button: the fab JS is written to a static file (map parameter
    // length limits → external reference; see user-fab.ts).
    // cfg: basic marker + authelia-style logoutUrl (basePath/logout; portal's
    // whoami JSON carries its own logoutUrl, which overrides the static value).
    if (h.loginInfoButton === true) {
      mkdirSync(join(this.#nginxRoot, "fabjs"), { recursive: true });
      const cfg: { logoutUrl?: string; basic?: boolean } = {};
      if ((h.authMode ?? this.#authMode) === "basic") cfg.basic = true;
      else if (h.basePath) cfg.logoutUrl = `${h.basePath}/logout`;
      writeFileSync(join(this.#nginxRoot, "fabjs", "__st_fab__.js"), loginFabFile(cfg), "utf8");
    }
  }

  /** Validate a public host BEFORE it reaches any file path or nginx config.
   *  Hosts come from tunnel-edge URLs (external services) or the caller —
   *  never trust them: `new URL(...).host` happily yields `evil;{}` etc., and
   *  the host is interpolated into server_name / access_log / conf.d filenames.
   *  Accept bare domains only (optionally with :port, port is stripped).
   *  @returns the safe hostname (port stripped) or throws on invalid input. */
  #sanitizeHost(host: string): string {
    if (typeof host !== "string" || host.length === 0 || host.length > 253) {
      throw new Error(`invalid host: ${JSON.stringify(host)}`);
    }
    // strip :port (bore-style URLs synthesize host:port); hostnameOnly also
    // handles [ipv6]:port without mangling it (then rejected by the DNS
    // regex below — server_name is domain-only by design).
    const hostname = hostnameOnly(host);
    // bare DNS label: letters/digits/dots/hyphens only, no leading/trailing
    // dot or hyphen, no other punctuation (;{}'"\\/ whitespace all rejected)
    if (!/^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(hostname) || hostname.includes("..")) {
      throw new Error(`invalid host: ${JSON.stringify(host)}`);
    }
    return hostname.toLowerCase();
  }

  /** Register a host (with its auth backend) → write its conf.d file → restart. */
  async registerHost(
    host: string,
    port: number,
    auth?: { authPort?: number; basePath?: string; authMode?: GatewayAuthMode; htpasswdFile?: string; loginRedirect?: string; scheme?: "http" | "https"; setup?: GatewayHost["setup"]; bypassPaths?: string[]; site?: string; inject?: string | GatewayInject; loginInfoButton?: boolean; targetHost?: string; upstream?: UpstreamRequestOverride },
  ): Promise<void> {
    const safe = this.#sanitizeHost(host);
    const inject = normalizeInject(auth?.inject);
    if (inject) {
      // Capability probe (once, cached): a missing module fails right here in
      // registerHost instead of letting writeConfig/nginx -t blow up the whole
      // gateway. head needs sub_filter (present in standard builds); prepend needs
      // the addition module (--with-http_addition_module, missing in some slim
      // builds/nginx-core).
      const caps = await this.#probeInjectCaps();
      if (inject.position === "prepend") {
        if (!caps.addition) {
          throw new Error(
            `inject prepend on host ${safe}: nginx is missing the addition module (add_before_body needs --with-http_addition_module) — switch to head mode (position: "head") or install the full nginx`,
          );
        }
      } else if (!caps.sub) {
        throw new Error(`inject on host ${safe}: nginx is missing the sub_filter module (ngx_http_sub_filter_module) — cannot inject; install the full nginx`);
      }
    }
    this.#hosts.set(safe, {
      host: safe,
      port,
      targetHost: auth?.targetHost,
      authPort: auth?.authPort,
      basePath: auth?.basePath,
      authMode: auth?.authMode ?? this.#authMode,
      htpasswdFile: auth?.htpasswdFile ?? (this.#htpasswdFile || undefined),
      loginRedirect: auth?.loginRedirect,
      scheme: auth?.scheme,
      setup: auth?.setup,
      bypassPaths: auth?.bypassPaths,
      site: auth?.site,
      inject: inject ?? undefined,
      loginInfoButton: auth?.loginInfoButton,
      upstream: auth?.upstream,
    });
    mkdirSync(join(this.#nginxRoot, "conf.d"), { recursive: true });
    this.#writeHostFile(this.#hosts.get(safe)!);
    await this.#restart();
  }

  async unregisterHost(host: string): Promise<void> {
    const safe = this.#sanitizeHost(host);
    this.#hosts.delete(safe);
    rmSync(join(this.#nginxRoot, "conf.d", `${safe}.conf`), { force: true });
    // Clean up this host's injection files (static files written by prepend mode)
    rmSync(join(this.#nginxRoot, "inject", `__st_inj_${safe}.html`), { force: true });
    await this.#restart();
  }

  /** HARD restart nginx (kill + respawn) so the conf.d host files are read
   *  fresh — `nginx -s reload` does NOT reliably pick up newly-added conf.d
   *  files in this environment (host never served, fell to the 444 default).
   *  A fresh start reads conf.d correctly. */
  async #restart(): Promise<void> {
    await this.writeConfig(); // regenerate main + host files + nginx -t
    if (!this.#child || !alive(this.#child.pid ?? 0)) {
      return; // nginx not running yet — start() will pick the config up
    }
    const bin = await this.resolveNginx();
    const confPath = join(this.#nginxRoot, "nginx.conf");
    // stop old master (SIGTERM, wait, SIGKILL)
    const old = this.#child;
    this.#child = null;
    if (old.pid) {
      if (process.platform === "win32") {
        // master + workers in one go (see the note above)
        try {
          execFileSync("taskkill", ["/F", "/T", "/PID", String(old.pid)], { stdio: "ignore" });
        } catch { /* already gone */ }
        // wait for the port to be released before respawning
        const dl = Date.now() + 3000;
        while (Date.now() < dl && alive(old.pid)) await new Promise((r) => setTimeout(r, 50));
      } else {
        try { old.kill("SIGTERM"); } catch { /* already gone */ }
        const dl = Date.now() + 1500;
        while (Date.now() < dl && alive(old.pid)) await new Promise((r) => setTimeout(r, 50));
        try { if (alive(old.pid)) old.kill("SIGKILL"); } catch { /* ignore */ }
      }
    }
    // spawn fresh (same as start())
    const child = spawn(bin, process.platform === "win32" ? ["-p", dirname(bin), "-c", confPath] : ["-c", confPath], {
      env: { ...process.env, ...roleEnv("nginx") },
      stdio: ["ignore", "ignore", "ignore"],
    });
    this.#child = child;
    this.#opts.log?.(`nginx restart (${this.#hosts.size} hosts)`);
    // Wait until the new master actually accepts connections: returning after a fixed
    // delay raced the first requests (ECONNRESET right after registerHost).
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && !(await tcpOpen(this.#port))) {
      if (child.exitCode !== null) {
        this.#child = null;
        throw new Error(`nginx restart failed (exited ${child.exitCode})`);
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    if (!(await tcpOpen(this.#port))) {
      this.#child = null;
      throw new Error("nginx restart did not become ready");
    }
  }

  /** Green start: pick port, write config, spawn nginx, register internal. */
  async start(authMode?: GatewayAuthMode): Promise<number> {
    if (authMode) this.#authMode = authMode;
    if (this.#child && alive(this.#child.pid ?? 0) && (await tcpOpen(this.#port))) {
      return this.#port;
    }
    if (!this.#port) this.#port = await pickFreePort();
    rmSync(this.#pidFile, { force: true });
    await this.writeConfig();
    const bin = await this.resolveNginx();
    const confPath = join(this.#nginxRoot, "nginx.conf");
    // stdio MUST be "ignore" (not pipes): with `daemon off` + pipe stdio the
    // nginx worker doesn't serve requests (Empty reply). nginx stderr goes to
    // its own error.log in the config.
    const child = spawn(bin, process.platform === "win32" ? ["-p", dirname(bin), "-c", confPath] : ["-c", confPath], {
      env: { ...process.env, ...roleEnv("nginx") },
      stdio: ["ignore", "ignore", "ignore"],
    });
    this.#child = child;
    this.#opts.registerPid?.("nginx", child.pid ?? 0);
    this.#opts.registerInternal("nginx", this.#port);
    this.#opts.log?.(`nginx gateway on 127.0.0.1:${this.#port}`);
    await new Promise((r) => setTimeout(r, 200));
    if (child.exitCode !== null) {
      this.#child = null;
      throw new Error(`nginx gateway exited during startup (${child.exitCode}) — port ${this.#port} likely in use`);
    }
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline && !(await tcpOpen(this.#port))) {
      if (child.exitCode !== null) {
        this.#child = null;
        throw new Error(`nginx gateway exited during startup (${child.exitCode})`);
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    if (!(await tcpOpen(this.#port))) throw new Error("nginx gateway failed to start");
    return this.#port;
  }

  /** Stop nginx (config stays for next start). */
  async stop(): Promise<void> {
    if (this.#child) {
      try {
        if (process.platform === "win32" && this.#child.pid) {
          // master + workers (Windows workers keep the socket alive otherwise)
          execFileSync("taskkill", ["/F", "/T", "/PID", String(this.#child.pid)], { stdio: "ignore" });
        } else {
          this.#child.kill("SIGTERM");
        }
      } catch {
        // gone
      }
      this.#child = null;
    } else if (existsSync(this.#pidFile)) {
      try {
        const pid = Number(readFileSync(this.#pidFile, "utf8").trim());
        process.kill(pid, "SIGTERM");
      } catch {
        // gone
      }
    }
    this.#opts.unregisterInternal("nginx");
    rmSync(this.#pidFile, { force: true });
  }
}
