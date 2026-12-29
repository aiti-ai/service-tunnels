/**
 * port-identity — HTTP service identification (document title + favicon) for listening ports.
 *
 * The port list (dashboard / port.list) only has "port number + process cmdline", so users cannot easily tell
 * what each port serves. This module makes one lightweight HTTP(S) probe per port:
 *   - GET http://127.0.0.1:<port>/ (fall back to ::1 when v4 fails — the app may bind v6 only)
 *   - extract <title> and the favicon from <link rel*=icon>
 *   - convert the fetched favicon to a data: URL (the UI can use it in <img> without another request)
 *   - record status / Content-Type / Server headers for tooltips
 *
 * Security boundary:
 *   - probes only the **local loopback ports** the caller discovered (127.0.0.1 / ::1), never outbound;
 *   - redirects are followed only while the target is still loopback (a 302 to the public internet stops at the 30x —
 *     probing generates no external traffic, and the protocol is still reported truthfully as http/https);
 *   - response bodies are size-capped (doc 64KB / favicon 96KB) with strict timeouts and explicit socket
 *     destruction (the same L4 discipline as detectProtocol, preventing keep-alive hangs);
 *   - GET / is equivalent to the user opening that port in a browser and has no side-effect writes.
 *
 * Cost control: results are cached per port (5min on success / 30s on failure), so the UI's 10s poll is nearly free;
 * batch identification has a concurrency cap. `SERVICE_TUNNELS_NO_PORT_IDENTITY=1` disables probing entirely.
 *
 * Future direction (services tab / user-defined identification): identity is only "the detected default";
 * upper layers may add a user-defined label (priority label > title > process name > port),
 * see docs/port-identity-design.md.
 */

import http from "node:http";
import https from "node:https";

export interface PortIdentity {
  /** Detected protocol; "tcp" = not HTTP(S) or the probe failed (including no listener). */
  protocol: "http" | "https" | "tcp";
  /** User-defined service name (written by port.label.set, persisted in state.json; merged by
   *  port.list, not set by the probe layer). Display priority: label > title > cmdline. */
  label?: string;
  /** HTTP status code (http/https only). */
  status?: number;
  /** Document <title> (entities decoded, whitespace collapsed, truncated to 120 chars). */
  title?: string;
  /** favicon as a data: URL (already fetched; the UI can use it directly as <img src>). */
  favicon?: string;
  /** favicon source address (truncated display of the inlined link for data: URLs). */
  faviconUrl?: string;
  /** Content-Type response header (parameters stripped). */
  contentType?: string;
  /** Server response header (nginx / Express / …), truncated to 80 chars. */
  server?: string;
}

/** Single-probe options (internal; tests may tighten the timeout). */
export interface IdentifyOptions {
  timeoutMs?: number;
  maxDocBytes?: number;
  maxFaviconBytes?: number;
}

const DEFAULT_TIMEOUT_MS = 900;
const DEFAULT_MAX_DOC_BYTES = 64 * 1024;
// Converting a favicon to a data: URL ships it again on every /api/live poll, so its size is capped (when too large,
// only faviconUrl is kept for tooltips/details)
const DEFAULT_MAX_FAVICON_BYTES = 32 * 1024;
const MAX_REDIRECTS = 3;
const SUCCESS_TTL_MS = 5 * 60_000;
const FAILURE_TTL_MS = 30_000;

/** Global cache (globalThis: same style as the discovery cache, survives hot reload). */
declare global {
  var __stPortIdentityCache:
    | Map<string, { at: number; ttl: number; identity: PortIdentity }>
    | undefined;
}

function cacheMap(): Map<string, { at: number; ttl: number; identity: PortIdentity }> {
  return (globalThis.__stPortIdentityCache ??= new Map());
}

/** Test helper: clear the identity cache. */
export function clearIdentityCache(): void {
  globalThis.__stPortIdentityCache = undefined;
}

function identityDisabled(): boolean {
  return process.env.SERVICE_TUNNELS_NO_PORT_IDENTITY === "1";
}

// ── raw fetching (loopback only; redirects are followed only to loopback targets) ───────────────────

interface RawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  finalUrl: string;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || /^127\.\d+\.\d+\.\d+$/.test(h);
}

interface FetchOpts {
  timeoutMs: number;
  maxBytes: number;
  redirects?: number;
}

/** GET a (loopback) URL. When a redirect target is external or the budget is exhausted, return the current 30x response
 *  (empty body — honest labelling, no outbound traffic). Transport failures reject. */
function fetchLoopback(url: string, opts: FetchOpts): Promise<RawResponse> {
  const redirects = opts.redirects ?? 0;
  return new Promise((resolve, reject) => {
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      reject(new Error(`bad url: ${url}`));
      return;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      reject(new Error(`unsupported protocol: ${u.protocol}`));
      return;
    }
    if (!isLoopbackHostname(u.hostname)) {
      reject(new Error(`non-loopback target refused: ${u.hostname}`));
      return;
    }
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      {
        hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search,
        method: "GET",
        rejectUnauthorized: false, // local self-signed services are still identified
        timeout: opts.timeoutMs,
        headers: { "User-Agent": "service-tunnels-port-identity", Connection: "close" },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const loc = res.headers.location;
        if (status >= 300 && status < 400 && loc) {
          res.resume();
          req.destroy();
          let next: URL;
          try {
            next = new URL(loc, u);
          } catch {
            // A malformed Location (the peer can craft anything) must not throw here — an uncaught exception in
            // the response callback would take down the whole process (the daemon is long-running); stop at the 30x instead
            resolve({ status, headers: res.headers, body: Buffer.alloc(0), finalUrl: u.href });
            return;
          }
          if (redirects >= MAX_REDIRECTS || !isLoopbackHostname(next.hostname)) {
            resolve({ status, headers: res.headers, body: Buffer.alloc(0), finalUrl: u.href });
            return;
          }
          fetchLoopback(next.href, { ...opts, redirects: redirects + 1 }).then(resolve, reject);
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size <= opts.maxBytes) chunks.push(c);
          else req.destroy(); // over the limit → cut (title/favicon are in the document head)
        });
        res.on("end", () => {
          req.destroy(); // L4: prevent keep-alive hangs
          resolve({ status, headers: res.headers, body: Buffer.concat(chunks), finalUrl: u.href });
        });
        res.on("error", () => {
          req.destroy();
          // A truncated body is still enough (title/favicon are in the head)
          if (chunks.length) resolve({ status, headers: res.headers, body: Buffer.concat(chunks), finalUrl: u.href });
          else reject(new Error("response error"));
        });
      },
    );
    req.on("error", (e) => reject(e));
    // Belt and braces: besides the socket idle timeout, set an overall hard deadline (slow responses cannot outlast the idle timeout)
    const killer = setTimeout(() => req.destroy(new Error("timeout")), opts.timeoutMs + 250);
    req.on("close", () => clearTimeout(killer));
    req.end();
  });
}

// ── HTML parsing ──────────────────────────────────

function decodeEntities(s: string): string {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d: string) => String.fromCodePoint(Number(d)))
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'");
}

/** Extract <title> (give up when the body is truncated and the tag is unclosed). */
export function extractTitle(html: string): string | undefined {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (!m) return undefined;
  const t = decodeEntities(m[1]!).replace(/\s+/g, " ").trim();
  return t ? t.slice(0, 120) : undefined;
}

function attr(tag: string, name: string): string | undefined {
  const re = new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = re.exec(tag);
  if (!m) return undefined;
  return (m[2] ?? m[3] ?? m[4] ?? "").trim() || undefined;
}

/** Extract the favicon link href; plain icon/shortcut icon wins over apple-touch-icon. */
export function extractIconHref(html: string): string | undefined {
  const tags = html.match(/<link\b[^>]*>/gi) ?? [];
  let appleFallback: string | undefined;
  for (const tag of tags) {
    const rel = attr(tag, "rel")?.toLowerCase();
    const href = attr(tag, "href");
    if (!rel || !href) continue;
    if (!/(^|\s)icon(\s|$)|shortcut\s+icon|apple-touch-icon|mask-icon/.test(rel)) continue;
    if (/apple-touch-icon/.test(rel)) {
      appleFallback ??= href;
      continue;
    }
    return href;
  }
  return appleFallback;
}

// ── favicon → data URL ───────────────────────────────────────────────────────

function sniffMime(buf: Buffer): string | undefined {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return "image/png";
  if (buf.length >= 6 && buf.subarray(0, 3).toString("latin1") === "GIF") return "image/gif";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.length >= 4 && buf[0] === 0 && buf[1] === 0 && buf[2] === 1 && buf[3] === 0) return "image/x-icon";
  if (buf.length >= 12 && buf.subarray(0, 4).toString("latin1") === "RIFF" && buf.subarray(8, 12).toString("latin1") === "WEBP")
    return "image/webp";
  const head = buf.subarray(0, 64).toString("utf8").trimStart();
  if (head.startsWith("<svg") || head.startsWith("<?xml")) return "image/svg+xml";
  return undefined;
}

function toDataUrl(buf: Buffer, contentType: string | undefined): string | undefined {
  const declared = contentType?.split(";")[0]?.trim().toLowerCase();
  const sniffed = sniffMime(buf);
  // image/x-icon is a catch-all label (many servers use it for every icon): prefer sniffing the
  // magic bytes for a concrete type; other concrete image/* declarations win over sniffing.
  // Declared values must pass an allowlist — the Content-Type header is peer-controlled, and a value with
  // quotes/whitespace going into a data: URL would break out of the UI's src="..." attribute (XSS)
  const mime =
    declared && declared !== "image/x-icon" && /^image\/[a-z0-9.+-]+$/.test(declared)
      ? declared
      : sniffed;
  if (!mime) return undefined;
  return `data:${mime};base64,${buf.toString("base64")}`;
}

async function resolveFavicon(
  base: URL,
  iconHref: string | undefined,
  opts: IdentifyOptions,
): Promise<{ favicon?: string; faviconUrl?: string }> {
  // Inline data: URLs in the link tag (common for inline SVG) — convert everything to base64 (URL-encoded
  // SVG may contain quotes and would break out of the HTML attribute)
  if (iconHref?.startsWith("data:image/")) {
    const comma = iconHref.indexOf(",");
    if (comma > 0 && iconHref.length <= 160_000) {
      const head = iconHref.slice(0, comma);
      const payload = iconHref.slice(comma + 1);
      const mime = /^data:([^;,]+)/.exec(head)?.[1] ?? "image/png";
      let raw = payload;
      if (!/;base64$/i.test(head)) {
        try { raw = decodeURIComponent(payload); } catch { /* keep as-is */ }
      }
      return { favicon: `data:${mime};base64,${Buffer.from(raw, "utf8").toString("base64")}`, faviconUrl: iconHref.slice(0, 100) + "…" };
    }
    return {};
  }
  let u: URL;
  try {
    u = new URL(iconHref ?? "/favicon.ico", base);
  } catch {
    return {};
  }
  if (!isLoopbackHostname(u.hostname)) return {};
  try {
    const res = await fetchLoopback(u.href, {
      timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxBytes: opts.maxFaviconBytes ?? DEFAULT_MAX_FAVICON_BYTES,
    });
    if (res.status !== 200 || res.body.length === 0) return { faviconUrl: u.href };
    const favicon = toDataUrl(res.body, res.headers["content-type"] as string | undefined);
    return favicon ? { favicon, faviconUrl: u.href } : { faviconUrl: u.href };
  } catch {
    return { faviconUrl: u.href };
  }
}

// ── single-port probing ──────────────────────────────────

async function fromResponse(res: RawResponse, opts: IdentifyOptions): Promise<PortIdentity> {
  const identity: PortIdentity = {
    protocol: res.finalUrl.startsWith("https:") ? "https" : "http",
    status: res.status,
    server: (res.headers.server as string | undefined)?.slice(0, 80),
    contentType: ((res.headers["content-type"] as string | undefined)?.split(";")[0]?.trim() || undefined),
  };
  const text = res.body.toString("utf8");
  const title = extractTitle(text);
  if (title) identity.title = title;
  // HTML semantics (content-type / explicit tag / has a title) → only then parse the favicon
  if (identity.contentType?.includes("html") || title || /<html[\s>]/i.test(text)) {
    const fav = await resolveFavicon(new URL(res.finalUrl), extractIconHref(text), opts);
    if (fav.favicon) identity.favicon = fav.favicon;
    if (fav.faviconUrl) identity.faviconUrl = fav.faviconUrl;
  }
  return identity;
}

/** An HTTPS listener answers a plaintext request with a 400 page (nginx /
 *  Apache / Go). That is a real HTTP response, but the port is https — retry
 *  over TLS instead of labelling it http. */
function looksLikePlainHttpOnTls(res: RawResponse): boolean {
  if (res.status !== 400) return false;
  return /plain HTTP request was sent to HTTPS port|speaking plain HTTP to an SSL-enabled server port|Client sent an HTTP request to an HTTPS server/i.test(res.body.toString("utf8"));
}

async function probeHost(port: number, host: string, opts: IdentifyOptions): Promise<PortIdentity> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const literal = host.includes(":") ? `[${host}]` : host;
  // Plaintext HTTP first (a TLS port disconnects/alerts or answers its
  // plaintext-on-TLS 400 page → we retry over TLS below)
  try {
    const res = await fetchLoopback(`http://${literal}:${port}/`, { timeoutMs, maxBytes: opts.maxDocBytes ?? DEFAULT_MAX_DOC_BYTES });
    if (!looksLikePlainHttpOnTls(res)) return await fromResponse(res, opts);
  } catch {
    /* may be TLS or not HTTP */
  }
  try {
    return await fromResponse(
      await fetchLoopback(`https://${literal}:${port}/`, { timeoutMs, maxBytes: opts.maxDocBytes ?? DEFAULT_MAX_DOC_BYTES }),
      opts,
    );
  } catch {
    return { protocol: "tcp" };
  }
}

async function identifyPortUncached(port: number, opts: IdentifyOptions): Promise<PortIdentity> {
  const v4 = await probeHost(port, "127.0.0.1", opts);
  if (v4.protocol !== "tcp") return v4;
  // v4 judged tcp: it may only bind ::1 → try v6; still tcp → report it truthfully
  const v6 = await probeHost(port, "::1", opts);
  return v6.protocol !== "tcp" ? v6 : v4;
}

/** Probe one local loopback port (cached). No listener / not HTTP → { protocol: "tcp" }. */
export async function identifyPort(port: number, opts: IdentifyOptions = {}): Promise<PortIdentity> {
  const key = `|${port}`;
  const cached = cacheMap().get(key);
  const now = Date.now();
  if (cached && cached.at + cached.ttl > now) return cached.identity;
  const identity = await identifyPortUncached(port, opts);
  cacheMap().set(key, { at: now, ttl: identity.protocol === "tcp" ? FAILURE_TTL_MS : SUCCESS_TTL_MS, identity });
  return identity;
}

// ── batch: port list → attach identity ──────────────────────────

export interface IdentityTarget {
  port: number;
  addresses?: string[];
}

/**
 * Add identity to a port list (does not mutate the input, returns a new array). Probes loopback only;
 * with `SERVICE_TUNNELS_NO_PORT_IDENTITY=1` it returns the input unchanged (no identity attached).
 */
export async function enrichWithIdentity<T extends IdentityTarget>(
  ports: T[],
): Promise<Array<T & { identity?: PortIdentity }>> {
  if (identityDisabled() || ports.length === 0) return [...ports];
  const results = await Promise.all(ports.map((p) => identifyPort(p.port)));
  return ports.map((p, i) => ({ ...p, identity: results[i] }));
}

/** Read a cached identity (does not trigger a probe; returns undefined on a miss/expiry). */
export function peekIdentity(port: number): PortIdentity | undefined {
  const cached = cacheMap().get(`|${port}`);
  if (cached && cached.at + cached.ttl > Date.now()) return cached.identity;
  return undefined;
}
