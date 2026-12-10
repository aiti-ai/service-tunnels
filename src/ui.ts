/**
 * UI server — zero-dependency SPA control console for service-tunnels.
 *
 * Modular structure (TODO-6 split):
 *   src/ui/client/*.js — frontend modules (core/ports/exposes/users/tokens/sites/tools/config/main),
 *                         plain browser <script> files (no bundler), served by the server at /ui/*.js.
 *   src/ui-helpers.ts   — backend helper functions (daemonOrLocal/findExpose/maskParams/…).
 *   src/ui-api.ts       — JSON API routes (createApiHandler).
 *   src/ui.ts           — startUi + createHandler (static client + API dispatch + SPA shell).
 *
 * Security: binds 127.0.0.1, per-session CSRF on every POST (meta token +
 * X-CSRF-Token), Origin check, and a Host whitelist (127.0.0.1 / localhost /
 * [::1]) as DNS-rebinding defense.
 */

import { createServer, type RequestListener } from "http";
import { randomBytes, timingSafeEqual } from "crypto";
import { platform } from "os";
import { exec } from "child_process";
import { join, basename, dirname } from "path";
import { readFileSync } from "fs";
import type { ServiceTunnels } from "./index.ts";
import { translate, CATALOG, resolveLang, type Lang } from "./i18n.ts";
import { isLoopbackHost, json, type UiAuthGate, type UiContext } from "./ui-helpers.ts";
import { checkForwardAuthReq, isBasePathPath, type ProxyAuth } from "./proxy.ts";
import { request as httpRequest } from "node:http";
import { createApiHandler } from "./ui-api.ts";

export interface UiServerOptions {
  /** Port to listen on (default 4181). */
  port?: number;
  /** Open browser automatically (default true). */
  openBrowser?: boolean;
  /**
   * Extra allowed Hosts (e.g. "61.149.239.106:41148" / "ui.example.com").
   *
   * ONLY a Host-header allowlist (DNS-rebinding defence + the POST same-origin check) — it does
   * NOT change where the server listens. A reverse proxy or tunnel forwarding to the loopback
   * listener passes its own external Host, which is exactly what this allowlists.
   * To accept connections from other machines, pass `listen` as well.
   */
  allowedHosts?: string[];
  /**
   * Bind address (default "127.0.0.1"). Set "0.0.0.0" / "::" / a specific IP to accept remote
   * connections — deliberately a separate switch from `allowedHosts`, so "which Host is
   * accepted" and "who can connect" are decided independently.
   */
  listen?: string;
  /**
   * Forward-auth gate in front of the UI.
   *
   * **Default (omitted): ON** — portal on the "default" site, so nothing is served
   * without a session. This is the safe default for a library caller too: the panel
   * can create users, change passwords and read tokens.
   * `false` = explicitly disabled (`--auth none`) — loopback + Host allowlist + CSRF
   * only, for a single-user machine that really does not want a login step.
   */
  auth?: { provider?: string; site?: string } | false;
}

/** Open the default browser. */
function openBrowser(url: string): void {
  const cmd = platform() === "win32"
    ? `start "" "${url}"`
    : platform() === "darwin"
      ? `open "${url}"`
      : `xdg-open "${url}"`;
  exec(cmd, (err) => {
    if (err) console.error("Failed to open browser:", err);
  });
}

/** Client static-file directory: <package root>/src/ui/client (both src and dist deployments point at the same copy). */
function clientDir(): string {
  return join(dirname(import.meta.dirname), "src", "ui", "client");
}

const CLIENT_FILES = ["core.js", "ports.js", "exposes.js", "users.js", "tokens.js", "sites.js", "tools.js", "config.js", "ddns.js", "doctor.js", "main.js"];

// ─────────────────────────────────────────────────────────────────────────────
// SPA shell — HTML + CSS only; all frontend JS is externalized to /ui/*.js (modular)
// ─────────────────────────────────────────────────────────────────────────────

const CSS = `
:root{--bg:#f5f5f5;--panel:#fff;--border:#ddd;--text:#333;--dim:#777;--accent:#667eea;--danger:#f87171;--ok:#16a34a}
@media (prefers-color-scheme: dark){:root{--bg:#17181c;--panel:#202127;--border:#33353d;--text:#e6e6e6;--dim:#9a9aa3;--accent:#8b9cf7}}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);font-size:13px}
.wrap{max-width:1180px;margin:0 auto;padding:16px}
header{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:14px 18px;border:1px solid var(--border);border-radius:10px;background:var(--panel);margin-bottom:14px}
header h1{font-size:16px;font-weight:700;color:var(--accent)}
.dstat{font-size:11px;color:var(--dim)}
.dstat .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:4px}
.dot.on{background:var(--ok)} .dot.off{background:var(--danger)}
.spacer{flex:1}
button{font:inherit;cursor:pointer}
.btn{padding:5px 12px;border:1px solid var(--border);border-radius:6px;background:var(--panel);color:var(--text)}
.btn:disabled{opacity:.5;cursor:default}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.btn-danger{color:var(--danger)}
.btn-sm{padding:2px 8px;font-size:11px}
.icon-btn{background:none;border:none;color:var(--dim);padding:4px}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--border);margin-bottom:12px;flex-wrap:wrap}
.tab{padding:7px 16px;background:none;border:none;border-bottom:2px solid transparent;color:var(--dim);font-size:13px}
.tab.active{color:var(--text);border-bottom-color:var(--accent);font-weight:600}
.card{border:1px solid var(--border);border-radius:8px;background:var(--panel);margin-bottom:10px;overflow:hidden}
.row{display:flex;align-items:center;gap:10px;padding:9px 12px;cursor:pointer}
.row:hover{background:rgba(128,128,128,.06)}
.port{font-family:ui-monospace,monospace;font-size:14px;font-weight:700;color:var(--accent);min-width:56px}
.svc-icon{width:18px;height:18px;border-radius:4px;flex:none;object-fit:contain;background:rgba(128,128,128,.08)}
.svc-title{font-size:12px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.svc-rename{opacity:.4;padding:2px 7px;font-size:11px;flex:none}
.svc-rename:hover{opacity:1}
.mono{font-family:ui-monospace,monospace}
.dim{color:var(--dim)} .ok{color:var(--ok)} .bad{color:var(--danger)} .warn{color:#b45309}
.badge.warn{background:rgba(180,83,9,.15);color:#b45309}
.badge{display:inline-block;padding:1px 7px;border-radius:4px;background:rgba(128,128,128,.14);color:var(--dim);font-size:10px;white-space:nowrap}
.badge.authnone{background:rgba(248,113,113,.15);border:1px solid rgba(248,113,113,.45);color:var(--danger);font-weight:700}
.badge.ssh{background:rgba(124,58,237,.15);color:#7c3aed}
.badge.token{background:rgba(8,145,178,.15);color:#0891b2}
.expand{border-top:1px solid var(--border);padding:12px;background:var(--panel)}
.section-label{font-size:11px;font-weight:700;color:var(--dim);margin:8px 0 6px;text-transform:uppercase}
.url-row{display:flex;align-items:center;gap:8px;padding:4px 6px;border-radius:6px;background:var(--bg)}
.url-row a{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--accent);text-decoration:none;font-family:ui-monospace,monospace;font-size:12px}
.url-row .lbl{font-size:10px;color:var(--dim);min-width:70px}
table{width:100%;border-collapse:collapse}
th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--border);font-size:12px}
th{color:var(--dim);font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px}
.matrix-cell{border:1px solid var(--border);border-radius:6px;padding:10px;text-align:center;cursor:pointer;background:var(--panel)}
.matrix-cell:hover{border-color:var(--accent)}
.matrix-cell b{font-size:18px;display:block}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px}
label{display:block;font-size:11px;color:var(--dim);margin-bottom:3px}
input,select{width:100%;padding:5px 8px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text);font-size:12px;font-family:inherit}
textarea{width:100%;padding:5px 8px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text);font-size:12px;font-family:ui-monospace,monospace}
.hint{font-size:10px;color:var(--dim);margin-top:2px}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);padding:8px 16px;border-radius:8px;background:var(--panel);border:1px solid var(--border);box-shadow:0 4px 16px rgba(0,0,0,.2);font-size:12px;z-index:1200;max-width:80vw;word-break:break-all}
.toast.err{border-color:var(--danger);color:var(--danger)}
.modal-ov{position:fixed;inset:0;background:rgba(0,0,0,.4);display:flex;align-items:center;justify-content:center;z-index:1100}
.modal{width:min(520px,92vw);max-height:84vh;overflow:auto;background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px}
.modal h3{font-size:14px;margin-bottom:10px}
.modal .kv{display:flex;gap:8px;padding:5px 0;border-bottom:1px solid var(--border);font-size:12px}
.modal .kv .k{flex-shrink:0;width:70px;color:var(--dim)}
.modal .kv .v{flex:1;min-width:0;word-break:break-all}
pre.log{max-height:140px;overflow:auto;padding:6px 8px;background:var(--bg);border:1px solid var(--border);border-radius:6px;font-size:10px;white-space:pre-wrap;word-break:break-all;font-family:ui-monospace,monospace}
.muted{color:var(--dim);font-size:12px}
.spin{animation:spin 1s linear infinite;display:inline-block}
@keyframes spin{to{transform:rotate(360deg)}}
.empty{padding:28px;text-align:center;color:var(--dim)}
.actions{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
/* L-g responsive: horizontal scroll container for wide tables + tighter padding/single-column forms on narrow screens (the exposes table collapses to cards in a JS branch) */
.tbl-wrap{overflow-x:auto}
@media (max-width:640px){.wrap{padding:12px}.form-grid{grid-template-columns:1fr}.modal{width:96vw}}
`;

const SHELL = (lang: Lang, csrf: string) => {
  const L = (k: string, p?: Record<string, string>) => translate(lang, k, p);
  return `<!DOCTYPE html>
<html lang="${lang === "zh" ? "zh-CN" : "en"}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="csrf-token" content="${csrf}">
<title>service-tunnels</title>
<style>
${CSS}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>🚀 ${L("ui.title")}</h1>
    <span class="dstat"><span class="dot off" id="daemonDot"></span><span id="daemonTxt">…</span></span>
    <span class="dstat" id="modeTxt"></span>
    <div class="spacer"></div>
    <span class="dstat" id="pollTxt"></span>
    <button class="btn btn-sm" id="refreshBtn">⟳</button>
    <button class="btn btn-sm" id="langBtn">${lang === "zh" ? "EN" : "中文"}</button>
  </header>
  <div class="tabs" id="tabs"></div>
  <main id="content"></main>
</div>
<div id="modalRoot"></div>
<div id="toastRoot"></div>
<script>
window.UI_MSG = ${JSON.stringify(CATALOG[lang])};
window.UI_CSRF = '${csrf}';
</script>
<script type="module" src="/ui/shared.js"></script>
<script src="/ui/core.js"></script>
<script src="/ui/ports.js"></script>
<script src="/ui/exposes.js"></script>
<script src="/ui/users.js"></script>
<script src="/ui/tokens.js"></script>
<script src="/ui/sites.js"></script>
<script src="/ui/tools.js"></script>
<script src="/ui/ddns.js"></script>
<script src="/ui/doctor.js"></script>
<script src="/ui/config.js"></script>
<script src="/ui/main.js"></script>
</body>
</html>`;
};

// ─────────────────────────────────────────────────────────────────────────────
// Request handler — CSRF/Host gate + static client + JSON API + SPA shell.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Pipe a provider-owned request (login page, POST /login, 2FA, logout, its
 * static assets) to the forward-auth service. Path and query stay untouched so
 * the provider's own routing applies; only the hop headers are adjusted.
 */
/** RFC 7230 §6.1 hop-by-hop headers: never forwarded to the next hop. Forwarding them
 *  let a client inject `Connection: x-forwarded-proto` (the provider then drops that
 *  header) or an `Upgrade` that never completes on our plain request. */
const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade",
]);

function pipeToProvider(gate: UiAuthGate, req: import("http").IncomingMessage, res: import("http").ServerResponse): void {
  const headers: Record<string, string | string[] | undefined> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (!HOP_BY_HOP.has(k.toLowerCase())) headers[k] = v;
  }
  // The provider signs its cookie for this host; keep the browser's view.
  headers.host = req.headers.host ?? `127.0.0.1:${gate.port}`;
  // Never trust a request header for the scheme here (same rule as the login redirect):
  // the socket decides, so a client cannot make the provider issue a Secure cookie over
  // plain http or vice versa.
  headers["x-forwarded-proto"] = (req.socket as { encrypted?: boolean }).encrypted ? "https" : "http";
  const upstream = httpRequest(
    {
      host: "127.0.0.1",
      port: gate.port,
      method: req.method,
      path: req.url ?? "/",
      headers,
      timeout: 10_000,
    },
    (up) => {
      res.writeHead(up.statusCode ?? 502, up.headers);
      up.pipe(res);
    },
  );
  upstream.on("error", () => {
    if (!res.headersSent) json(res, 503, { error: "auth provider unreachable" });
    else res.destroy();
  });
  upstream.on("timeout", () => {
    upstream.destroy();
    if (!res.headersSent) json(res, 504, { error: "auth provider timed out" });
  });
  req.pipe(upstream);
}

/**
 * The gate itself. Returns true when the response was already handled.
 *
 *   1. provider-owned paths  → piped to the provider (login page / POST /login / 2FA / logout)
 *   2. anything else         → authz probe with the request cookie
 *        ok       → continue (false)
 *        redirect → page: 302 to the login page (next = the original URL);
 *                   API:  401 JSON (a fetch must not receive the login HTML)
 *        deny     → 403 (policy denial or provider error — fail closed)
 */
async function runAuthGate(
  gate: UiAuthGate,
  req: import("http").IncomingMessage,
  res: import("http").ServerResponse,
  url: URL,
): Promise<boolean> {
  if (isBasePathPath(url.pathname, gate.basePath)) {
    pipeToProvider(gate, req, res);
    return true;
  }
  const proxyAuth: ProxyAuth = {
    port: gate.port,
    basePath: gate.basePath,
    // `next` carries the UI path back, so signing in lands where the user aimed
    loginRedirect: `http://$http_host${gate.basePath}/login?next=$request_uri`,
  };
  const verdict = await checkForwardAuthReq(proxyAuth, {
    host: req.headers.host,
    url: req.url ?? "/",
    method: req.method,
    cookie: req.headers.cookie,
    remoteAddress: req.socket.remoteAddress,
  });
  if (verdict === "ok") return false;
  if (verdict === "deny") {
    json(res, 403, { error: "access denied by the auth provider" });
    return true;
  }
  const next = encodeURIComponent(req.url ?? "/");
  const login = `http://${req.headers.host ?? `127.0.0.1:${gate.port}`}${gate.basePath}/login?next=${next}`;
  if (url.pathname.startsWith("/api/")) {
    json(res, 401, { error: "unauthorized", login });
    return true;
  }
  res.writeHead(302, { location: login, "cache-control": "no-store" });
  res.end();
  return true;
}

function createHandler(ctx: UiContext): RequestListener {
  return async (req, res) => {
    let url: URL;
    try {
      // A malformed Host header must not crash the process (the handler is async —
      // a throw here becomes an unhandled rejection and kills the UI server).
      url = new URL(req.url ?? "", `http://${req.headers.host ?? "localhost"}`);
    } catch {
      res.writeHead(400, { "content-type": "text/plain" });
      res.end("bad request");
      return;
    }
    const acceptLang = String(req.headers["accept-language"] ?? "");
    const lang: Lang = resolveLang(url.searchParams.get("lang") ?? undefined, { LANG: acceptLang.split(",")[0] ?? "" });
    const path = url.pathname;

    // ── Host allowlist (DNS-rebinding defence) for EVERY method ──
    // FIRST, before auth: a rebinding page must be turned away before it can even
    // reach the login flow (its Host would otherwise end up in the redirect).
    // A rebinding page connects to 127.0.0.1 but sends Host = the attacker domain, so the
    // TCP peer alone proves nothing (every local/forwarded request has a loopback peer).
    // Remote forwarders must be listed in allowedHosts; loopback hosts always pass.
    const hostOk = isLoopbackHost(req.headers.host) ||
      (ctx.allowedHosts ?? []).includes(String(req.headers.host ?? "").replace(/:\d+$/, "").toLowerCase());
    if (!hostOk) {
      json(res, 403, { error: "host rejected (not loopback / not in allowedHosts)" });
      return;
    }

    // ── Forward-auth gate (default: portal) ──
    // Runs for every request that passed the Host check: no UI page, API or asset is
    // served without a session. Paths under the provider's base path (login page,
    // POST /login, 2FA, logout, its assets) are piped to the provider verbatim; every
    // other request is probed at its authz endpoint. Unreachable provider = fail closed.
    // The CSRF gate below only applies to the UI's OWN POSTs — provider paths return
    // before it, because the provider brings its own form protection.
    if (ctx.auth) {
      const gated = await runAuthGate(ctx.auth, req, res, url);
      if (gated) return;
    }

    // ── POST CSRF / same-origin gate (allowedHosts remote allowance) ──
    // Forwarded requests from the local transport (TCP source = 127.0.0.1, portal auth already
    // completed in the transport) → the Origin check is relaxed. The TCP source address cannot be
    // forged (unlike the Host header) — but it does not authenticate, hence the Host gate above.
    const fromLocalTransport = /^(127\.0\.0\.1|::1|::ffff:127\.0\.0\.1)$/.test(req.socket.remoteAddress ?? "");
    if (req.method === "POST") {
      const declared = Number(req.headers["content-length"] ?? 0);
      if (Number.isFinite(declared) && declared > 1_048_576) {
        json(res, 413, { error: "request body too large" });
        return;
      }
      // fromLocalTransport: portal auth already completed in the transport, and requests forwarded locally
      // carry the origin the user used to reach the UI (public IP:port / LAN IP:port, not enumerable) —
      // so origin is not restricted (CSRF-token validation still applies; the essence of CSRF defense is the token, not origin).
      const origin = req.headers.origin;
      // A malformed Origin ("null" is what sandboxed iframes send) must be REJECTED, not
      // thrown: an uncaught URL error rejects the async handler and kills the whole panel
      // (any POST reaching this gate could take the admin UI down).
      const originOkay = (): boolean => {
        if (!origin) return true;
        try {
          const h = new URL(origin).host.replace(/:\d+$/, "").toLowerCase();
          return h === "127.0.0.1" || h === "localhost" || (ctx.allowedHosts ?? []).includes(h);
        } catch {
          return false;
        }
      };
      const originOk = fromLocalTransport || originOkay();
      if (!originOk) {
        json(res, 403, { error: "cross-origin request rejected" });
        return;
      }
      const sent = Buffer.from(String(req.headers["x-csrf-token"] ?? ""));
      const expected = Buffer.from(ctx.csrfToken);
      if (sent.length !== expected.length || !timingSafeEqual(sent, expected)) {
        json(res, 403, { error: "missing or invalid CSRF token" });
        return;
      }
    }

    try {
      // Shared display-semantics layer (the compiled ui-shared.ts; a module script sets window.__stShared;
      // client core.js has a local fallback when it is missing, so a 404 only degrades but never breaks the page)
      if (path === "/ui/shared.js") {
        try {
          const shared = readFileSync(join(dirname(import.meta.dirname), "dist", "ui-shared.js"), "utf8");
          res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "no-store" });
          res.end(shared);
        } catch {
          json(res, 404, { error: "shared layer not built (run npm run build)" });
        }
        return;
      }
      // Frontend module static files (/ui/*.js)
      if (path.startsWith("/ui/")) {
        const name = basename(path.slice(4));
        if (!CLIENT_FILES.includes(name)) {
          json(res, 404, { error: "unknown client file" });
          return;
        }
        res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "no-store" });
        res.end(readFileSync(join(clientDir(), name), "utf8"));
        return;
      }

      // JSON API
      if (path.startsWith("/api/")) {
        if (await createApiHandler(ctx, req, res, path, url, lang)) return;
        return; // createApiHandler already returned 404
      }

      // SPA shell (any other GET)
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(SHELL(lang, ctx.csrfToken));
    } catch (err) {
      console.error("UI error:", err);
      json(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  };
}

export interface UiServer {
  close(): void;
  /** Actual listening port (resolves 0 → random at bind time). */
  port: number;
  /** Actual bind address ("127.0.0.1" unless `listen` asked for more). */
  listen: string;
  /** Whether the forward-auth gate is active. */
  auth: boolean;
}

/** Start the UI server. Resolves once the listener is up (with the actual
 *  port, which is random when port: 0). The CSRF origin gate needs the REAL
 *  bound port, so the listener binds first and the handler is attached after. */
export async function startUi(st: ServiceTunnels, opts: UiServerOptions = {}): Promise<UiServer> {
  const port = opts.port ?? 4181;
  const csrfToken = randomBytes(32).toString("hex");
  // Auth gate FIRST: nothing may be served before it exists (a provider that cannot
  // start must fail the whole UI, never silently fall back to an open panel).
  let auth: UiAuthGate | undefined;
  if (opts.auth !== false) {
    const site = opts.auth?.site ?? "default";
    const provider = opts.auth?.provider ?? "auto";
    if (provider !== "auto" && provider !== "portal") {
      throw new Error(
        `the UI auth gate runs the built-in portal (zero-dependency forward-auth); ` +
        `"${provider}" is not supported there — use \`--auth none\` locally, or expose the UI through ` +
        `\`expose --auth ${provider}\``,
      );
    }
    let srv: { running: boolean; port?: number; basePath?: string };
    try {
      srv = await st.auth.server.start({ site, port: 0 });
    } catch (err) {
      throw new Error(
        `cannot start the UI auth gate (portal, site=${site}): ${err instanceof Error ? err.message : String(err)}. ` +
        `Fix the provider, or pass \`--auth none\` if this machine truly needs an unauthenticated panel.`,
      );
    }
    if (!srv.running || !srv.port || !srv.basePath) {
      throw new Error(`the UI auth gate (portal, site=${site}) did not report a listening port/basePath`);
    }
    auth = { port: srv.port, basePath: srv.basePath, type: "portal", site };
    console.log(
      `UI auth: portal gate on 127.0.0.1:${srv.port}${srv.basePath} (site=${site}) — sign in before the panel opens`,
    );
  } else {
    console.log("UI auth: DISABLED (--auth none) — loopback + Host allowlist + CSRF only");
  }
  const allowedHosts = (opts.allowedHosts ?? []).map((h) => h.replace(/:\d+$/, "").toLowerCase()).filter(Boolean);
  const server = createServer();
  // Slow-client hardening: the UI only serves small JSON/HTML. Bound the
  // header/body windows and the socket count (Node defaults: headers 60s,
  // request 300s, unlimited sockets — a slow client can park sockets for minutes).
  server.headersTimeout = 20_000;
  server.requestTimeout = 60_000;
  server.maxConnections = 128;
  // Bind address comes from `listen` ONLY (default loopback). The Host allowlist never moves the
  // listener: "which Host header is accepted" and "who may connect" are separate decisions — an
  // allowlisted external host normally arrives through a local proxy/tunnel, so no bind change
  // is needed, and remote exposure must be requested explicitly.
  const bindHost = opts.listen ?? "127.0.0.1";
  let boundHost = bindHost;
  const actualPort = await new Promise<number>((resolve, reject) => {
    const onError = (err: Error) => {
      const code = (err as NodeJS.ErrnoException).code;
      // "::" is dual-stack when available; on IPv4-only hosts it fails. Fall back visibly
      // (never silently — a bind address must not change behind the operator's back).
      if (bindHost === "::" && (code === "EADDRNOTAVAIL" || code === "EAFNOSUPPORT")) {
        console.warn(`UI listen: "${bindHost}" is unavailable (${code}) — falling back to 0.0.0.0`);
        boundHost = "0.0.0.0";
        server.once("listening", onListening);
        server.once("error", reject);
        server.listen(port, "0.0.0.0");
        return;
      }
      reject(err);
    };
    const onListening = () => {
      const addr = server.address();
      resolve(typeof addr === "object" && addr ? addr.port : port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, bindHost);
  });
  server.on("request", createHandler({ st, port: actualPort, csrfToken, allowedHosts, auth }));
  console.log(`UI server listening on http://${boundHost.includes(":") && !boundHost.startsWith("[") ? `[${boundHost}]` : boundHost}:${actualPort}`);
  if (opts.openBrowser !== false) {
    openBrowser(`http://127.0.0.1:${actualPort}`);
  }
  return {
    port: actualPort,
    listen: boundHost,
    auth: Boolean(auth),
    close: () => {
      server.close();
      console.log("UI server stopped");
    },
  };
}
