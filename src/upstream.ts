/**
 * Upstream request override: per-expose customization of what the proxy sends
 * to the real service port.
 *
 * Defaults (no override) are exactly the historical behavior: the browser's
 * Host/headers/URL are forwarded unchanged. An override can replace the Host
 * header, add/replace/remove request headers, rewrite the path (strip prefix,
 * add prefix, regex replace) and let the proxy fix the matching response
 * headers (Location/Refresh, Set-Cookie Path, X-Forwarded-Prefix).
 *
 * Every value is validated here before it reaches an nginx config or an HTTP
 * request: header names are RFC tokens with a managed-header deny list, values
 * reject control characters (header/CRLF/config injection), and `$` is limited
 * to a documented variable set so the nginx and Node implementations agree.
 */

export interface UpstreamRewrite {
  /** Strip this path prefix (segment boundary) before forwarding. */
  stripPrefix?: string;
  /** Prepend this path prefix after stripping. */
  addPrefix?: string;
  /** Regex applied to the path after the prefix steps (JS-compatible). */
  pattern?: string;
  /** Regex replacement; only `$1`..`$9` capture references are allowed. */
  replacement?: string;
}

export interface UpstreamResponseFixes {
  /** Rewrite Location/Refresh from the upstream prefix to the external prefix (default true). */
  redirect?: boolean;
  /** Rewrite Set-Cookie Path from the upstream prefix to the external prefix (default true). */
  cookiePath?: boolean;
  /** Send X-Forwarded-Prefix with the external prefix (default true). */
  forwardedPrefix?: boolean;
}

export interface UpstreamRequestOverride {
  /** Host header sent upstream. Default: the browser host ($host). */
  host?: string;
  /** Request headers: string = set/replace, null = remove. Applied over the proxy defaults. */
  headers?: Record<string, string | null>;
  /** Path rewrite pipeline: stripPrefix -> addPrefix -> pattern/replacement (query preserved). */
  rewrite?: UpstreamRewrite;
  /** Response header fixes derived from the prefix mapping. */
  response?: UpstreamResponseFixes;
}

/** Variables accepted in Host/header values (same set in nginx and Node). */
export const UPSTREAM_TEMPLATE_VARIABLES = ["host", "http_host", "remote_addr", "scheme"] as const;

/** Error raised for any invalid override value (fail-closed, never sanitize silently). */
export class UpstreamOverrideError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamOverrideError";
  }
}

const MAX_HEADERS = 32;
const MAX_HEADER_NAME = 64;
const MAX_HEADER_VALUE = 4096;
const MAX_HOST = 255;
const MAX_PREFIX = 256;
const MAX_PATTERN = 512;
const MAX_REPLACEMENT = 512;
const CONTROL_RE = /[\x00-\x1f\x7f]/;
const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
/** Characters that would end/escape the unquoted nginx map token. */
const MAP_UNSAFE_RE = /[\s;{}#'"]/;
const ALLOWED_VARIABLES = new Set<string>(UPSTREAM_TEMPLATE_VARIABLES);

/** Headers the proxy owns; overriding them would break framing, upgrades or
 *  Host routing. Host is available through `upstream.host` instead. */
const MANAGED_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "upgrade",
  "keep-alive",
  "proxy-connection",
  "te",
  "trailer",
]);

function fail(message: string): never {
  throw new UpstreamOverrideError(message);
}

/** Validate a value template and its `$` references. */
function checkTemplate(value: string, label: string, max: number, mode: "request" | "capture"): string {
  if (value.length > max) fail(`${label}: too long (max ${max} chars)`);
  if (CONTROL_RE.test(value)) fail(`${label}: control characters are not allowed`);
  for (let i = 0; i < value.length; i++) {
    if (value[i] !== "$") continue;
    const rest = value.slice(i + 1);
    if (mode === "capture") {
      if (!/^[1-9]/.test(rest)) fail(`${label}: "$" must be followed by a capture number 1-9`);
      i += 1;
    } else {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(rest);
      if (!m || !ALLOWED_VARIABLES.has(m[1]!)) {
        fail(
          `${label}: unsupported variable $${m?.[1] ?? ""} (allowed: $host, $http_host, $remote_addr, $scheme)`,
        );
      }
      i += m[1]!.length;
    }
  }
  return value;
}

function validateHostValue(value: unknown): string {
  if (typeof value !== "string" || !value.trim()) fail("upstream.host must be a non-empty string");
  const v = checkTemplate(value.trim(), "upstream.host", MAX_HOST, "request");
  // Replace the allowed variables with a placeholder, then only host[:port] /
  // [ipv6][:port] characters may remain.
  const literal = v.replace(/\$(host|http_host|remote_addr|scheme)/g, "h");
  if (!/^[A-Za-z0-9._:[\]-]+$/.test(literal)) {
    fail(`upstream.host: invalid Host value ${JSON.stringify(v)}`);
  }
  return v;
}

function validateHeaderName(name: string): string {
  const n = name.trim();
  if (!n || n.length > MAX_HEADER_NAME || !HEADER_NAME_RE.test(n)) {
    fail(`upstream.headers: invalid header name ${JSON.stringify(name)}`);
  }
  if (MANAGED_HEADERS.has(n.toLowerCase())) {
    fail(
      `upstream.headers: ${n} is managed by the proxy` +
        (n.toLowerCase() === "host" ? " (use upstream.host)" : ""),
    );
  }
  return n;
}

function validateHeaderValue(value: unknown, name: string): string {
  if (typeof value !== "string") fail(`upstream.headers[${JSON.stringify(name)}] must be a string or null`);
  return checkTemplate(value, `upstream.headers[${JSON.stringify(name)}]`, MAX_HEADER_VALUE, "request");
}

function normalizePrefix(value: unknown, label: string, allowRoot: boolean): string {
  if (typeof value !== "string") fail(`${label} must be a string`);
  let v = value.trim();
  if (!v.startsWith("/")) fail(`${label} must start with "/"`);
  if (v.length > MAX_PREFIX) fail(`${label}: too long (max ${MAX_PREFIX} chars)`);
  if (CONTROL_RE.test(v) || /[?#]/.test(v)) fail(`${label}: only a plain URL path is allowed`);
  if (!/^[A-Za-z0-9._~%:@/+\-]+$/.test(v)) {
    fail(`${label}: only URL path characters are allowed (letters, digits, . _ ~ % : @ / + -)`);
  }
  if (v.split("/").some((s) => s === ".." || s === ".")) fail(`${label}: ".." and "." segments are not allowed`);
  v = v.replace(/\/+$/, "");
  if (!v) v = "/";
  if (!allowRoot && v === "/") fail(`${label} must not be "/" (nothing to strip)`);
  return v;
}

function validatePattern(value: unknown): string {
  if (typeof value !== "string" || !value) fail("upstream.rewrite.pattern must be a non-empty string");
  if (value.length > MAX_PATTERN) fail(`upstream.rewrite.pattern: too long (max ${MAX_PATTERN} chars)`);
  if (CONTROL_RE.test(value)) fail("upstream.rewrite.pattern: control characters are not allowed");
  if (MAP_UNSAFE_RE.test(value)) {
    fail("upstream.rewrite.pattern: whitespace, ;, {, }, #, quotes are not allowed (nginx map syntax) — use \\xHH escapes");
  }
  try {
    new RegExp(value);
  } catch (err) {
    fail(`upstream.rewrite.pattern is not a valid regular expression: ${err instanceof Error ? err.message : String(err)}`);
  }
  return value;
}

function validateReplacement(value: unknown): string {
  if (typeof value !== "string") fail("upstream.rewrite.replacement must be a string");
  if (value.length > MAX_REPLACEMENT) fail(`upstream.rewrite.replacement: too long (max ${MAX_REPLACEMENT} chars)`);
  if (CONTROL_RE.test(value)) fail("upstream.rewrite.replacement: control characters are not allowed");
  if (MAP_UNSAFE_RE.test(value)) {
    fail("upstream.rewrite.replacement: whitespace, ;, {, }, #, quotes are not allowed (nginx map syntax)");
  }
  return checkTemplate(value, "upstream.rewrite.replacement", MAX_REPLACEMENT, "capture");
}

function normalizeBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") fail(`${label} must be a boolean`);
  return value;
}

/**
 * Validate and normalize an untrusted upstream override (API body, preset file,
 * CLI flags). Throws UpstreamOverrideError on invalid input; returns undefined
 * when nothing is configured (so callers can keep the default code path).
 */
export function normalizeUpstreamOverride(raw: unknown): UpstreamRequestOverride | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) fail("upstream must be an object");
  const o = raw as Record<string, unknown>;
  const out: UpstreamRequestOverride = {};

  if (o.host !== undefined && o.host !== null && o.host !== "") out.host = validateHostValue(o.host);

  if (o.headers !== undefined && o.headers !== null) {
    if (typeof o.headers !== "object" || Array.isArray(o.headers)) fail("upstream.headers must be an object");
    const entries = Object.entries(o.headers as Record<string, unknown>);
    if (entries.length > MAX_HEADERS) fail(`upstream.headers: too many headers (max ${MAX_HEADERS})`);
    const headers: Record<string, string | null> = {};
    const canonical = new Map<string, string>(); // lower-case -> first spelling
    for (const [rawName, rawValue] of entries) {
      const name = validateHeaderName(rawName);
      const lower = name.toLowerCase();
      const existing = canonical.get(lower);
      const key = existing ?? name;
      if (!existing) canonical.set(lower, key);
      headers[key] = rawValue === null ? null : validateHeaderValue(rawValue, name);
    }
    if (Object.keys(headers).length) out.headers = headers;
  }

  if (o.rewrite !== undefined && o.rewrite !== null) {
    if (typeof o.rewrite !== "object" || Array.isArray(o.rewrite)) fail("upstream.rewrite must be an object");
    const r = o.rewrite as Record<string, unknown>;
    const rewrite: UpstreamRewrite = {};
    if (r.stripPrefix !== undefined && r.stripPrefix !== null && r.stripPrefix !== "") {
      rewrite.stripPrefix = normalizePrefix(r.stripPrefix, "upstream.rewrite.stripPrefix", false);
    }
    if (r.addPrefix !== undefined && r.addPrefix !== null && r.addPrefix !== "") {
      const add = normalizePrefix(r.addPrefix, "upstream.rewrite.addPrefix", true);
      if (add !== "/") rewrite.addPrefix = add;
    }
    const hasPattern = r.pattern !== undefined && r.pattern !== null && r.pattern !== "";
    const hasReplacement = r.replacement !== undefined && r.replacement !== null && r.replacement !== "";
    if (hasReplacement && !hasPattern) fail("upstream.rewrite.replacement requires upstream.rewrite.pattern");
    if (hasPattern) {
      rewrite.pattern = validatePattern(r.pattern);
      if (!hasReplacement) fail("upstream.rewrite.replacement is required when pattern is set");
      rewrite.replacement = validateReplacement(r.replacement);
    }
    if (Object.keys(rewrite).length) out.rewrite = rewrite;
  }

  if (o.response !== undefined && o.response !== null) {
    if (typeof o.response !== "object" || Array.isArray(o.response)) fail("upstream.response must be an object");
    const r = o.response as Record<string, unknown>;
    const response: UpstreamResponseFixes = {};
    if (r.redirect !== undefined) response.redirect = normalizeBoolean(r.redirect, "upstream.response.redirect");
    if (r.cookiePath !== undefined) response.cookiePath = normalizeBoolean(r.cookiePath, "upstream.response.cookiePath");
    if (r.forwardedPrefix !== undefined) {
      response.forwardedPrefix = normalizeBoolean(r.forwardedPrefix, "upstream.response.forwardedPrefix");
    }
    if (Object.keys(response).length) out.response = response;
  }

  return Object.keys(out).length ? out : undefined;
}

/** True when the override carries no effective setting. */
export function isEmptyUpstreamOverride(u: UpstreamRequestOverride | undefined): boolean {
  if (!u) return true;
  return (
    !u.host &&
    !(u.headers && Object.keys(u.headers).length) &&
    !(u.rewrite && Object.keys(u.rewrite).length) &&
    !(u.response && Object.keys(u.response).length)
  );
}

export interface UpstreamTemplateVars {
  host: string;
  httpHost: string;
  remoteAddr: string;
  scheme: string;
}

/** Expand the documented `$` variables in a Host/header value. */
export function expandUpstreamVariables(value: string, vars: UpstreamTemplateVars): string {
  return value.replace(/\$(host|http_host|remote_addr|scheme)/g, (_m, name: string) => {
    switch (name) {
      case "host":
        return vars.host;
      case "http_host":
        return vars.httpHost;
      case "remote_addr":
        return vars.remoteAddr;
      case "scheme":
        return vars.scheme;
      default:
        return "";
    }
  });
}

/** Apply the path rewrite pipeline (strip -> add -> regex) and keep the query. */
export function applyUpstreamRewrite(url: string, rewrite?: UpstreamRewrite): string {
  if (!rewrite) return url;
  const q = url.indexOf("?");
  let path = q >= 0 ? url.slice(0, q) : url;
  const query = q >= 0 ? url.slice(q) : "";
  const strip = rewrite.stripPrefix;
  if (strip && (path === strip || path.startsWith(`${strip}/`))) {
    path = path.slice(strip.length) || "/";
  }
  if (rewrite.addPrefix) {
    path = `${rewrite.addPrefix}${path.startsWith("/") ? path : `/${path}`}`;
  }
  if (rewrite.pattern) {
    try {
      path = path.replace(new RegExp(rewrite.pattern), rewrite.replacement ?? "");
    } catch {
      // Validated at the expose boundary; a corrupted persisted value must not
      // break forwarding (fail open to the un-rewritten path).
    }
  }
  return path + query;
}

export interface UpstreamPrefixMap {
  /** Prefix the app sees on its own redirects/cookies (always ends with "/"). */
  upstreamPrefix: string;
  /** Prefix the browser sees (always ends with "/"). */
  externalPrefix: string;
}

/**
 * Derive the upstream <-> external prefix mapping from the prefix steps.
 * Pure regex rewrites have no derivable mapping (returns null): the proxy does
 * not guess what a regex did.
 */
export function upstreamPrefixMap(rewrite?: UpstreamRewrite): UpstreamPrefixMap | null {
  if (!rewrite) return null;
  const strip = rewrite.stripPrefix && rewrite.stripPrefix !== "/" ? rewrite.stripPrefix : "";
  const add = rewrite.addPrefix && rewrite.addPrefix !== "/" ? rewrite.addPrefix : "";
  if (!strip && !add) return null;
  return {
    upstreamPrefix: add ? `${add}/` : "/",
    externalPrefix: strip ? `${strip}/` : "/",
  };
}

/** The external prefix without its trailing slash ("" for root). */
export function externalPrefixPath(map: UpstreamPrefixMap): string {
  return map.externalPrefix.replace(/\/+$/, "");
}

function joinPrefix(prefix: string, rest: string): string {
  if (!rest) return prefix;
  return prefix.endsWith("/") ? prefix + rest : `${prefix}/${rest}`;
}

/**
 * Map one upstream URL (absolute or relative) back to the external prefix.
 * Used for Location/Refresh in the Node proxy; nginx gets the equivalent
 * `proxy_redirect` directives.
 */
export function mapUpstreamLocation(location: string, appOrigin: string, map: UpstreamPrefixMap): string {
  const origin = appOrigin.replace(/\/+$/, "");
  const { upstreamPrefix, externalPrefix } = map;
  if (location.startsWith(origin)) {
    const rest = location.slice(origin.length);
    if (!rest) return externalPrefix;
    if (rest.startsWith(upstreamPrefix)) return joinPrefix(externalPrefix, rest.slice(upstreamPrefix.length));
    if (upstreamPrefix === "/" && rest.startsWith("/")) return joinPrefix(externalPrefix, rest.slice(1));
    return location;
  }
  if (location.startsWith(upstreamPrefix)) return joinPrefix(externalPrefix, location.slice(upstreamPrefix.length));
  return location;
}

/** Map one Set-Cookie header's Path attribute back to the external prefix. */
export function mapUpstreamCookiePath(cookie: string, map: UpstreamPrefixMap): string {
  return cookie.replace(/(;\s*path=)([^;]+)/i, (_m, key: string, value: string) => {
    const v = value.trim();
    const exact = map.upstreamPrefix.endsWith("/") ? map.upstreamPrefix.slice(0, -1) : map.upstreamPrefix;
    let mapped = v;
    if (v === map.upstreamPrefix || v === exact) {
      mapped = map.externalPrefix.endsWith("/") ? map.externalPrefix.slice(0, -1) : map.externalPrefix;
    } else if (v.startsWith(map.upstreamPrefix)) {
      mapped = joinPrefix(map.externalPrefix, v.slice(map.upstreamPrefix.length));
    }
    return `${key}${mapped || "/"}`;
  });
}

/**
 * Apply the request headers of an override to a Node request header object.
 * Returns a copy; the original is untouched.
 */
export function applyUpstreamRequestHeaders(
  headers: Record<string, string | string[] | undefined>,
  upstream: UpstreamRequestOverride,
  vars: UpstreamTemplateVars,
): Record<string, string | string[] | undefined> {
  const out = { ...headers };
  if (upstream.host) out.host = expandUpstreamVariables(upstream.host, vars);
  for (const [name, value] of Object.entries(upstream.headers ?? {})) {
    const key = name.toLowerCase();
    if (value === null) delete out[key];
    else out[key] = expandUpstreamVariables(value, vars);
  }
  const map = upstreamPrefixMap(upstream.rewrite);
  if (map && upstream.response?.forwardedPrefix !== false && map.externalPrefix !== "/" && !out["x-forwarded-prefix"]) {
    out["x-forwarded-prefix"] = externalPrefixPath(map);
  }
  return out;
}

/** Apply the response header fixes (Location/Refresh, Set-Cookie Path) in place. */
export function applyUpstreamResponseFixes(
  headers: Record<string, string | string[] | undefined>,
  appOrigin: string,
  upstream: UpstreamRequestOverride,
): void {
  const map = upstreamPrefixMap(upstream.rewrite);
  if (!map) return;
  if (upstream.response?.redirect !== false) {
    for (const key of ["location", "refresh"] as const) {
      const value = headers[key];
      if (typeof value !== "string") continue;
      headers[key] =
        key === "refresh"
          ? value.replace(/url\s*=\s*(\S+)/i, (_m, u: string) => `url=${mapUpstreamLocation(u, appOrigin, map)}`)
          : mapUpstreamLocation(value, appOrigin, map);
    }
  }
  if (upstream.response?.cookiePath !== false && headers["set-cookie"]) {
    const c = headers["set-cookie"];
    headers["set-cookie"] = Array.isArray(c)
      ? c.map((x) => mapUpstreamCookiePath(x, map))
      : mapUpstreamCookiePath(c, map);
  }
}
