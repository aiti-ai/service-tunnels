import { spawn, execFileSync, type ChildProcess } from "child_process";
import { userInfo } from "os";
import { createHash } from "crypto";
import { loginFabScript, loginFabFile, FAB_JS_PATH } from "./user-fab.ts";
import { existsSync, mkdirSync, writeFileSync, readFileSync, rmSync, rmdirSync } from "fs";
import { join, dirname } from "path";
import { roleEnv } from "./marker.ts";
import { validateSetupEntry } from "./auth-provider.ts";
import { bracketHost, hostnameOnly } from "./net-utils.ts";
import { waitForChildExit } from "./process-wait.ts";
import { externalPrefixPath, upstreamPrefixMap, type UpstreamRequestOverride } from "./upstream.ts";

/**
 * Per-tunnel nginx gateway — one isolated nginx instance per exposed tunnel.
 *
 * Each instance owns a dedicated loopback port, a dedicated config directory
 * (cacheDir/tmp/nginx-<ownerPid>/<instanceKey>/) and a catch-all server block
 * (server_name _): the port is handed to exactly one tunnel, so the public
 * hostname does not need to be known when the config is generated. The
 * config is written once before the tunnel starts — no runtime reload or
 * restart, no host registration. The auth backend is still selected per
 * expose (none/basic/forward-auth/oauth2-proxy/token).
 */

export interface TunnelGatewaySpec {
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
  /** Tunnel type backing this gateway (timeout tuning: localtunnel uses
   *  Connection: close so its client rotates agent sockets cleanly). */
  tunnelType?: string;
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

/** True when a plaintext HTTP answer is really an HTTPS listener complaining
 *  about the scheme (nginx / Apache / Go style 400 page). Such a response is a
 *  valid HTTP status line, so a naive plaintext probe misclassifies the port
 *  as "http" instead of retrying over TLS. */
export function looksLikePlainHttpOnTls(raw: string): boolean {
  if (!/^HTTP\/\d(?:\.\d)?\s+400\b/.test(raw)) return false;
  return /plain HTTP request was sent to HTTPS port|speaking plain HTTP to an SSL-enabled server port|Client sent an HTTP request to an HTTPS server/i.test(raw);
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
  const probeTls = (h: string) =>
    new Promise<boolean>((resolve) => {
      void import("tls").then(({ connect }) => {
        const s = connect({ host: h, port, rejectUnauthorized: false });
        let settled = false;
        const done = (v: boolean) => { if (settled) return; settled = true; s.destroy(); resolve(v); };
        s.once("secureConnect", () => done(true));
        s.once("error", () => done(false));
        s.setTimeout(timeoutMs, () => done(false));
      }).catch(() => resolve(false));
    });
  // Plaintext probe: only a well-formed HTTP status line counts as http. An
  // HTTPS listener answering a plaintext request with its 400 page (nginx/
  // Apache/Go) — or a raw TCP banner — is NOT http; those fall through to the
  // TLS probe so the port is reported as https (or tcp) instead.
  const probeHttp = (h: string) =>
    new Promise<"http" | "http400" | "open" | "closed">((resolve) => {
      void import("net").then(({ connect }) => {
        const s = connect(port, h);
        let buf = "";
        let settled = false;
        const done = (v: "http" | "http400" | "open" | "closed") => { if (settled) return; settled = true; s.destroy(); resolve(v); };
        const statusRe = /^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/;
        const classify = (final: boolean): "http" | "http400" | "open" | "closed" | null => {
          if (!buf) return final ? "closed" : null;
          const m = statusRe.exec(buf);
          if (m) {
            if (looksLikePlainHttpOnTls(buf)) return "open";
            if (Number(m[1]) !== 400) return "http";
            // 400 might still be the TLS-port complaint with the body in the next chunk.
            return final ? "http400" : null;
          }
          // No status line yet: if the bytes cannot become one, it is raw TCP.
          if (!/^(?:H|HT|HTT|HTTP|HTTP\/\d(?:\.\d)?|HTTP\/\d(?:\.\d)? \d{0,3})$/.test(buf)) return "open";
          return final ? "open" : null;
        };
        s.once("connect", () => {
          s.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        });
        s.on("data", (chunk: Buffer) => {
          buf += chunk.toString("latin1");
          if (buf.length > 8192) buf = buf.slice(0, 8192);
          const c = classify(false);
          if (c) done(c);
        });
        s.once("error", () => { const c = classify(true); done(c ?? "closed"); });
        s.once("close", () => { const c = classify(true); done(c ?? "closed"); });
        s.setTimeout(timeoutMs, () => { const c = classify(true); done(c ?? "open"); });
      }).catch(() => resolve("closed"));
    });
  for (const h of hosts) {
    const plain = await probeHttp(h);
    // A definitive plaintext HTTP answer (not the ambiguous 400 case) is http.
    if (plain === "http") return "http";
    // Everything else: a completed TLS handshake means https (covers the
    // HTTPS-listener 400 page, silent resets, and empty 400 responses).
    if (await probeTls(h)) return "https";
    if (plain === "http400") return "http";
    if (plain === "open") return "tcp";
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
function appUpstreamOrigin(h: TunnelGatewaySpec): string {
  return `${h.scheme === "https" ? "https" : "http"}://${bracketHost(h.targetHost ?? "127.0.0.1")}:${h.port}`;
}

/** nginx `rewrite` directives for the upstream path override ("" = none).
 *  Pipeline order matches applyUpstreamRewrite(): strip -> add -> regex. */
function upstreamRewritePlan(h: TunnelGatewaySpec, instanceKey: string): { maps: string; uriVar: string } | null {
  const r = h.upstream?.rewrite;
  if (!r || (!r.stripPrefix && !r.addPrefix && !r.pattern)) return null;
  const id = createHash("sha256").update(`up:${instanceKey}:${h.port}`).digest("hex").slice(0, 12);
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
function upstreamHeaderLines(h: TunnelGatewaySpec, injectActive: boolean): string | null {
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
function upstreamResponseDirectives(h: TunnelGatewaySpec): string {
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

/** Validate a public host before it is persisted/used by an auth provider
 *  (portal policy keys, authelia config rules) or a log/display label.
 *  Accept bare domains only (optionally with :port, port is stripped). */
export function sanitizePublicHost(host: string): string {
  if (typeof host !== "string" || host.length === 0 || host.length > 253) {
    throw new Error(`invalid host: ${JSON.stringify(host)}`);
  }
  const hostname = hostnameOnly(host);
  if (!/^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(hostname) || hostname.includes("..")) {
    throw new Error(`invalid host: ${JSON.stringify(host)}`);
  }
  return hostname.toLowerCase();
}

/** Relative login redirect for the isolated gateway: with `absolute_redirect off`
 *  nginx emits the Location as-is, so the browser resolves it against the
 *  public tunnel URL (preserving external scheme/host/port). Provider-supplied
 *  templates that embed `${scheme}://$http_host` are stripped to their path;
 *  custom external redirects (other hosts) are kept unchanged. */
function relativeRedirect(raw: string | undefined, fallbackPath: string): string {
  const src = raw ?? fallbackPath;
  const stripped = src.replace(/^https?:\/\/\$http_host(?=\/|$)/i, "").replace(/^\/\/\$http_host(?=\/|$)/i, "");
  if (stripped.startsWith("/")) return stripped;
  return /^https?:\/\//i.test(src) ? raw ?? fallbackPath : fallbackPath;
}

/** Generate the single catch-all server block for an isolated per-tunnel
 *  nginx instance. Public hostnames are runtime values ($host/$http_host),
 *  never config literals. */
export function generateTunnelNginx(
  h: TunnelGatewaySpec,
  defaults: {
    nginxPort: number;
    nginxRoot: string;
    instanceKey: string;
    authPort?: number;
    basePath?: string;
    authMode?: GatewayAuthMode;
    htpasswdFile?: string;
  },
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
  const htpasswdFile = cfgPath(h.htpasswdFile ?? defaults.htpasswdFile ?? "");
  const nginxPort = defaults.nginxPort;
  const nginxRoot = cfgPath(defaults.nginxRoot);
  const instanceKey = defaults.instanceKey;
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
      # absolute_redirect off is set on the server: a relative Location is emitted
      # as-is and resolved by the browser against the public tunnel URL, so the
      # config does not need to know the public host/scheme before the tunnel starts.
      return 302 ${relativeRedirect(h.loginRedirect, isOauth2 ? `/oauth2/start?rd=$request_uri` : `${basePath}/login?next=$request_uri`)};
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
    const v = injectVarName(instanceKey, "p");
    const uri = `/__st_inj_${instanceKey}.html`;
    const emptyUri = `/__st_empty_${instanceKey}.html`;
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
    const v = injectVarName(instanceKey, "h");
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
  const upstreamPlan = upstreamRewritePlan(h, instanceKey);
  const upstreamHeaders = upstreamHeaderLines(h, Boolean(inject));
  const upstreamResponse = upstreamResponseDirectives(h);
  const proxyPassTarget = upstreamPlan ? `${appUpstream}${upstreamPlan.uriVar}$is_args$args` : appUpstream;
  // Tunnel clients keep local connections open across idle periods. nginx's
  // default client_header_timeout (60s) would close a pre-connected socket that
  // has not sent a request yet, and keepalive_timeout (75s) would close an idle
  // keep-alive socket. localtunnel 2.0.2 treats any non-ECONNREFUSED local
  // socket error as fatal (silently drops the tunnel slot), so keep the local
  // leg alive; localtunnel uses Connection: close so its server-side agent
  // rotates the tunnel socket cleanly after each response.
  const keepalive = h.tunnelType === "localtunnel" ? "keepalive_timeout 0;" : "keepalive_timeout 24h;";
  return `${upstreamPlan?.maps ?? ""}${injectMap}  server {
    listen 127.0.0.1:${nginxPort};
    server_name _;
    absolute_redirect off;
    # Long (non-zero: nginx treats 0 as an immediate timeout, closing the socket before any request)
    client_header_timeout 7d;
    ${keepalive}
    access_log ${nginxRoot}/logs/access.log;
    error_log ${nginxRoot}/logs/error.log warn;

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

/** When the framework runs as root (e.g. inside a container), system nginx
 *  drops workers to its compiled-in user (www-data) — which then cannot read
 *  the 0700 per-instance config/log/inject dirs. Keep workers as the same user
 *  as the owner process; non-root masters ignore the user directive anyway,
 *  so only emit it for uid 0 (and never on Windows where it is unsupported). */
function nginxUserDirective(): string {
  if (process.platform === "win32") return "";
  let uid = -1;
  try { uid = typeof process.getuid === "function" ? process.getuid() : -1; } catch { uid = -1; }
  if (uid !== 0) return "";
  let user = process.env.USER || process.env.LOGNAME || "";
  try { user = user || userInfo().username; } catch { /* keep env */ }
  if (!user || !/^[a-zA-Z0-9._-]+$/.test(user)) user = "root";
  return `user ${user};\n`;
}

/** Generate the main nginx.conf for an isolated per-tunnel gateway. The
 *  included conf.d/tunnel.conf holds the single catch-all server block (plus
 *  http-level map directives emitted by the auth/inject/upstream generators). */
export function generateTunnelNginxMain(nginxRootRaw: string): string {
  const nginxRoot = cfgPath(nginxRootRaw);
  return `worker_processes 1;
pid ${nginxRoot}/nginx.pid;
error_log ${nginxRoot}/error.log warn;
daemon off;
${nginxUserDirective()}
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
  access_log ${nginxRoot}/logs/access.log;
  client_max_body_size 0;
  proxy_buffering off;
  # Redirects are emitted relative so they resolve against the public tunnel
  # URL (the config never needs to know the public host/scheme up front).
  absolute_redirect off;
  # nginx's temp-file families default to /var/lib/nginx/* at compile time
  # (writable only by root) — redirect them into this instance's own directory.
  proxy_temp_path ${nginxRoot}/proxy_temp;
  client_body_temp_path ${nginxRoot}/client_body_temp;
  fastcgi_temp_path ${nginxRoot}/fastcgi_temp;
  uwsgi_temp_path ${nginxRoot}/uwsgi_temp;
  scgi_temp_path ${nginxRoot}/scgi_temp;
  server_names_hash_bucket_size 128;
  include ${nginxRoot}/conf.d/*.conf;
}
`;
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

/** Wait until a local app port accepts TCP connections. Transient failures
 *  (connection refused/reset/timeout) are retried within the configurable
 *  window so an app that is still starting (or restarting) does not make the
 *  expose fail immediately. timeoutMs = 0 does a single attempt. */
export async function waitForLocalPort(
  port: number,
  opts: { host?: string; timeoutMs?: number; intervalMs?: number } = {},
): Promise<boolean> {
  const host = opts.host ?? "127.0.0.1";
  const hosts = host === "auto" ? ["127.0.0.1", "::1"] : [host];
  const timeoutMs = Math.max(0, opts.timeoutMs ?? 5_000);
  const intervalMs = Math.max(50, opts.intervalMs ?? 200);
  const deadline = Date.now() + timeoutMs;
  const attempt = async (): Promise<boolean> => {
    for (const h of hosts) {
      const ok = await new Promise<boolean>((resolve) => {
        void import("net").then(({ connect }) => {
          const s = connect({ host: h, port });
          let done = false;
          const finish = (v: boolean) => {
            if (done) return;
            done = true;
            s.destroy();
            resolve(v);
          };
          s.once("connect", () => finish(true));
          s.once("error", () => finish(false));
          s.setTimeout(Math.min(500, Math.max(100, timeoutMs || 500)), () => finish(false));
        });
      });
      if (ok) return true;
    }
    return false;
  };
  for (;;) {
    if (await attempt()) return true;
    const left = deadline - Date.now();
    if (left <= 0) return false;
    await new Promise((r) => setTimeout(r, Math.min(intervalMs, left)));
  }
}

/** Convert an OS path for interpolation into an nginx config string: Windows
 *  backslashes are path separators and would be parsed as escapes. Only path
 *  values go through this — never whole config text (nginxQuote emits \\" and
 *  \\xHH escapes that must be preserved). */
function cfgPath(p: string): string {
  return process.platform === "win32" ? p.replace(/\\/g, "/") : p;
}

/** Stable filesystem/nginx-safe instance key for a tunnel/expose name. */
export function gatewayInstanceKey(name: string): string {
  const slug =
    name
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "tunnel";
  const hash = createHash("sha256").update(name).digest("hex").slice(0, 10);
  return `${slug}-${hash}`;
}

export interface TunnelGatewayOptions {
  cacheDir: string;
  /** Safe per-instance key (see gatewayInstanceKey). */
  instanceKey: string;
  /** nginx binary path (resolved by tools/ensure; PATH + sbin default). */
  nginxBin?: string;
  /** 0 = random free loopback port (default). */
  port?: number;
  registerInternal: (role: string, port: number) => void;
  unregisterInternal: (role: string) => void;
  /** Called after nginx spawns (pid registration for cleanup). */
  registerPid?: (role: string, pid: number) => void;
  log?: (line: string) => void;
}

/** One isolated nginx instance serving exactly one tunnel/app upstream.
 *  Config is generated once before start; there is no reload/registerHost. */
export class TunnelGateway {
  #opts: TunnelGatewayOptions;
  #key: string;
  #role: string;
  #child: ChildProcess | null = null;
  #pidFile = "";
  #nginxRoot = "";
  #port = 0;
  /** Injection capability probe cache (whether sub_filter / add_before_body are available). */
  #injectCaps: { sub: boolean; addition: boolean } | null = null;

  constructor(opts: TunnelGatewayOptions) {
    this.#opts = opts;
    this.#key = opts.instanceKey;
    this.#role = `nginx:${this.#key}`;
    this.#port = opts.port ?? 0;
    // per-instance directory under the per-parent nginx root (the parent root
    // also carries nginx-<pid> so guardian/cleanup path ownership still matches).
    this.#nginxRoot = join(opts.cacheDir, "tmp", `nginx-${process.pid}`, this.#key);
    rmSync(this.#nginxRoot, { recursive: true, force: true });
    this.#pidFile = join(this.#nginxRoot, "nginx.pid");
  }

  get port(): number {
    return this.#port;
  }

  get key(): string {
    return this.#key;
  }

  get role(): string {
    return this.#role;
  }

  get rootDir(): string {
    return this.#nginxRoot;
  }

  get accessLog(): string {
    return join(this.#nginxRoot, "logs", "access.log");
  }

  get errorLog(): string {
    return join(this.#nginxRoot, "logs", "error.log");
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
      // `st tools download nginx` (whole-directory layout: nginx.exe + conf/ + html/).
      try {
        const out = execFileSync("where.exe", ["nginx"], { encoding: "utf8" });
        const hit = out.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)[0];
        if (hit && existsSync(hit)) return hit;
      } catch { /* not on PATH */ }
      const cached = this.#opts.cacheDir ? join(this.#opts.cacheDir, "bin", "nginx", "nginx.exe") : "";
      if (cached && existsSync(cached)) return cached;
      // On-demand download — Windows only.
      try {
        const { TOOLS, ensureTool } = await import("./tools.ts");
        const def = TOOLS.nginx;
        if (def) {
          const got = await ensureTool(def, { cacheDir: this.#opts.cacheDir });
          if (got && existsSync(got)) {
            this.#opts.log?.(`[gateway] nginx downloaded on demand: ${got}`);
            return got;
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
    const candidates = [
      "nginx",
      "/usr/sbin/nginx",
      "/usr/local/sbin/nginx",
      "/usr/local/bin/nginx",
      "/opt/homebrew/sbin/nginx",
      "/opt/homebrew/bin/nginx",
    ];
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

  /** True once the nginx worker is listening. */
  async ready(): Promise<boolean> {
    return this.#port > 0 && (await tcpOpen(this.#port));
  }

  /** Probes the nginx binary's injection-module capabilities (once per instance). */
  async #probeInjectCaps(): Promise<{ sub: boolean; addition: boolean }> {
    if (this.#injectCaps) return this.#injectCaps;
    const bin = await this.resolveNginx();
    const root = join(this.#nginxRoot, "inject-probe");
    mkdirSync(root, { recursive: true });
    const rootCfg = cfgPath(root);
    const listenPort = await pickFreePort();
    const probe = (body: string): boolean => {
      const conf = [
        "worker_processes 1;",
        `pid ${rootCfg}/nginx.pid;`,
        `error_log ${rootCfg}/error.log crit;`,
        "events {}",
        "http {",
        "  access_log off;",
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
        execFileSync(
          bin,
          process.platform === "win32" ? ["-p", dirname(bin), "-t", "-c", p] : ["-t", "-c", p],
          { stdio: "ignore" },
        );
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

  /** Generate the final config, validate (`nginx -t`), spawn nginx and wait
   *  until its dedicated loopback port is accepting connections. */
  async start(spec: TunnelGatewaySpec): Promise<number> {
    if (this.#child && this.#child.exitCode === null && (await this.ready())) {
      return this.#port;
    }
    const inject = normalizeInject(spec.inject);
    if (inject) {
      const caps = await this.#probeInjectCaps();
      if (inject.position === "prepend") {
        if (!caps.addition) {
          throw new Error(
            `inject prepend on gateway ${this.#key}: nginx is missing the addition module (add_before_body needs --with-http_addition_module) — switch to head mode (position: "head") or install the full nginx`,
          );
        }
      } else if (!caps.sub) {
        throw new Error(`inject on gateway ${this.#key}: nginx is missing the sub_filter module (ngx_http_sub_filter_module) — cannot inject; install the full nginx`);
      }
    }
    if (!this.#port) this.#port = this.#opts.port || (await pickFreePort());
    rmSync(this.#pidFile, { force: true });
    mkdirSync(join(this.#nginxRoot, "logs"), { recursive: true });
    mkdirSync(join(this.#nginxRoot, "empty"), { recursive: true });
    mkdirSync(join(this.#nginxRoot, "conf.d"), { recursive: true });
    for (const d of ["proxy_temp", "client_body_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]) {
      mkdirSync(join(this.#nginxRoot, d), { recursive: true });
    }
    writeFileSync(join(this.#nginxRoot, "empty", "__st_auth__"), "", "utf8");

    const specWithInject: TunnelGatewaySpec = { ...spec, inject: inject ?? undefined };
    const hostBody = generateTunnelNginx(specWithInject, {
      nginxPort: this.#port,
      nginxRoot: this.#nginxRoot,
      instanceKey: this.#key,
      authPort: spec.authPort,
      basePath: spec.basePath,
      authMode: spec.authMode,
      htpasswdFile: spec.htpasswdFile,
    });
    writeFileSync(join(this.#nginxRoot, "conf.d", "tunnel.conf"), hostBody, "utf8");
    const confPath = join(this.#nginxRoot, "nginx.conf");
    writeFileSync(confPath, generateTunnelNginxMain(this.#nginxRoot), "utf8");

    // prepend mode: write the injected HTML to an nginx static file
    if (inject?.position === "prepend") {
      mkdirSync(join(this.#nginxRoot, "inject"), { recursive: true });
      writeFileSync(join(this.#nginxRoot, "inject", `__st_inj_${this.#key}.html`), inject.html, "utf8");
    }
    // Login info button: fab JS static file (map parameter length limits)
    if (specWithInject.loginInfoButton === true) {
      mkdirSync(join(this.#nginxRoot, "fabjs"), { recursive: true });
      const cfg: { logoutUrl?: string; basic?: boolean } = {};
      if (specWithInject.authMode === "basic") cfg.basic = true;
      else if (specWithInject.basePath) cfg.logoutUrl = `${specWithInject.basePath}/logout`;
      writeFileSync(join(this.#nginxRoot, "fabjs", "__st_fab__.js"), loginFabFile(cfg), "utf8");
    }

    let bin: string;
    try {
      bin = await this.resolveNginx();
      execFileSync(
        bin,
        process.platform === "win32" ? ["-p", dirname(bin), "-t", "-c", confPath] : ["-t", "-c", confPath],
        { stdio: ["ignore", "ignore", "pipe"] },
      );
    } catch (err) {
      const stderr = (err as { stderr?: Buffer })?.stderr;
      const detail = stderr ? String(stderr).trim().slice(0, 400) : (err instanceof Error ? err.message : String(err));
      rmSync(this.#nginxRoot, { recursive: true, force: true });
      throw new Error(`nginx config validation failed for gateway ${this.#key}: ${detail}`);
    }

    // stdio MUST be "ignore" (not pipes): with `daemon off` + pipe stdio the
    // nginx worker doesn't serve requests (Empty reply). nginx stderr goes to
    // its own error.log in the config.
    let spawnErr: Error | null = null;
    const child = spawn(bin, process.platform === "win32" ? ["-p", dirname(bin), "-c", confPath] : ["-c", confPath], {
      env: { ...process.env, ...roleEnv("nginx") },
      stdio: ["ignore", "ignore", "ignore"],
    });
    child.once("error", (e) => { spawnErr = e; });
    this.#child = child;
    this.#opts.registerPid?.("nginx", child.pid ?? 0);
    this.#opts.registerInternal(this.#role, this.#port);
    this.#opts.log?.(`nginx isolated gateway (${this.#key}) on 127.0.0.1:${this.#port}`);
    const deadline = Date.now() + 5_000;
    let up = false;
    while (Date.now() < deadline) {
      if (spawnErr) break;
      if (child.exitCode !== null) break;
      if (await tcpOpen(this.#port)) { up = true; break; }
      await new Promise((r) => setTimeout(r, 50));
    }
    if (!up) {
      this.#child = null;
      try { child.kill("SIGKILL"); } catch { /* gone */ }
      this.#opts.unregisterInternal(this.#role);
      rmSync(this.#nginxRoot, { recursive: true, force: true });
      const spawnFailure = spawnErr as Error | null;
      if (spawnFailure) throw new Error(`nginx failed to spawn for gateway ${this.#key}: ${spawnFailure.message}`);
      throw new Error(
        child.exitCode !== null
          ? `nginx gateway ${this.#key} exited during startup (${child.exitCode}) — port ${this.#port} likely in use`
          : `nginx gateway ${this.#key} failed to start listening on 127.0.0.1:${this.#port}`,
      );
    }
    return this.#port;
  }

  /** Stop nginx, unregister it and remove this instance's config/log dir. */
  async stop(): Promise<void> {
    const child = this.#child;
    this.#child = null;
    if (child?.pid) {
      if (process.platform === "win32") {
        try { execFileSync("taskkill", ["/F", "/T", "/PID", String(child.pid)], { stdio: "ignore" }); } catch { /* gone */ }
      } else {
        try { child.kill("SIGTERM"); } catch { /* gone */ }
        if (!(await waitForChildExit(child, 1_500))) {
          try { child.kill("SIGKILL"); } catch { /* gone */ }
          await waitForChildExit(child, 500);
        }
      }
    } else if (existsSync(this.#pidFile)) {
      try {
        const pid = Number(readFileSync(this.#pidFile, "utf8").trim());
        if (pid > 1) process.kill(pid, "SIGTERM");
      } catch { /* gone */ }
    }
    this.#opts.unregisterInternal(this.#role);
    rmSync(this.#pidFile, { force: true });
    rmSync(this.#nginxRoot, { recursive: true, force: true });
    // drop the per-parent nginx-<pid> directory when this was the last instance
    try { rmdirSync(dirname(this.#nginxRoot)); } catch { /* non-empty or already gone */ }
  }
}

export interface TunnelGatewayRegistryOptions {
  cacheDir: string;
  registerInternal: (role: string, port: number) => void;
  unregisterInternal: (role: string) => void;
  registerPid?: (role: string, pid: number) => void;
  log?: (line: string) => void;
}

/** Per-owner registry of isolated per-tunnel gateways: one entry per
 *  expose/tunnel name. */
export class TunnelGatewayRegistry {
  #opts: TunnelGatewayRegistryOptions;
  #items = new Map<string, TunnelGateway>();

  constructor(opts: TunnelGatewayRegistryOptions) {
    this.#opts = opts;
  }

  /** Start (or replace) the isolated gateway for `name`. */
  async start(
    name: string,
    spec: TunnelGatewaySpec,
    extra?: { nginxBin?: string; port?: number },
  ): Promise<TunnelGateway> {
    await this.stop(name);
    const gw = new TunnelGateway({
      cacheDir: this.#opts.cacheDir,
      instanceKey: gatewayInstanceKey(name),
      nginxBin: extra?.nginxBin,
      port: extra?.port,
      registerInternal: this.#opts.registerInternal,
      unregisterInternal: this.#opts.unregisterInternal,
      registerPid: this.#opts.registerPid,
      log: this.#opts.log,
    });
    this.#items.set(name, gw);
    try {
      await gw.start(spec);
    } catch (err) {
      this.#items.delete(name);
      await gw.stop().catch(() => {});
      throw err;
    }
    return gw;
  }

  get(name: string): TunnelGateway | undefined {
    return this.#items.get(name);
  }

  entries(): Array<{ name: string; gateway: TunnelGateway }> {
    return [...this.#items.entries()].map(([name, gateway]) => ({ name, gateway }));
  }

  port(name: string): number | null {
    const gw = this.#items.get(name);
    return gw && gw.port > 0 ? gw.port : null;
  }

  logPaths(name: string): { access: string; error: string } | null {
    const gw = this.#items.get(name);
    return gw ? { access: gw.accessLog, error: gw.errorLog } : null;
  }

  async stop(name: string): Promise<void> {
    const gw = this.#items.get(name);
    if (!gw) return;
    this.#items.delete(name);
    await gw.stop().catch(() => {});
  }

  async stopAll(): Promise<void> {
    for (const name of [...this.#items.keys()]) await this.stop(name);
  }
}
