import type { Server } from "http";
import { createServer as netServer } from "net";
import {
  createProxyServer,
  parseServiceHost,
  resolveServiceHost,
  DEFAULT_SUFFIXES,
  type ProxyAuth,
  type ProxySiteBackend,
  type ServiceHostMatch,
} from "./proxy.ts";
import type { AuthRegistry } from "./auth-registry.ts";
import type { GatewayController } from "./gateway.ts";
import type { AuthPolicy, AuthProvider } from "./auth-provider.ts";
import type { UpstreamRequestOverride } from "./upstream.ts";

/**
 * ProxyManager — the shared proxy transport + enrollment registry (D4).
 *
 * One instance per owner (library process / daemon). Lazily starts the Node
 * wildcard-host proxy on a fixed port (default 4180, 0 = random) and serves
 * ONLY enrolled bindings:
 *
 *   binding = (port, label, site, provider?, policy?)
 *     label ""      → open vhost  `<port>.<suffix>`      (auth mode "none")
 *     label "auth"  → default site `<port>-auth.<suffix>`
 *     label <site>  → named site  `<port>-<site>.<suffix>`
 *
 * Request-time resolution (sites-design.md §5.2):
 *   - open vhost  → binding exists ? direct : 403 (not enrolled)
 *   - labeled vhost → binding exists ? auth backend : 403; the backend is
 *     resolved LAZILY (first request starts the provider / registers the
 *     virtual host with it; basic → nginx gateway with auth_basic).
 *
 * P2 note: providers are the registry's per-type singleton (default site) —
 * per-site isolation (storageDir / type#site) lands in P1.
 */

export interface ProxyBinding {
  /** App port behind the vhost. */
  port: number;
  /** Transport listen port for IP-direct access (mode portmap) — a Host of IP:this-port maps to port. */
  ipDirectPort?: number;
  /** "" = open form; else the dash label (e.g. "portal", "host", "auth"). */
  label: string;
  /** Site name the binding belongs to ("default" for the reserved auth label). */
  site: string;
  /** Provider type (portal/authelia/basic/oauth2-proxy/...); "" for open. */
  provider: string;
  policy?: AuthPolicy;
  /** Extra provider options (schema-driven form params, dotted keys nested). */
  providerParams?: Record<string, unknown>;
  /** Auth bypass allowlist (URL path prefixes): these paths skip auth and forward straight to the app. */
  bypassPaths?: string[];
  /** Base path of the real service behind this vhost (defaults to ProxyManagerOptions.serviceBasePath). */
  serviceBasePath?: string;
  /** Local app upstream listen address (overrides ProxyManagerOptions.targetHost; pass
   *  ::1 when the app binds only ::1 — the forwarding target follows it). */
  targetHost?: string;
  /** Per-binding upstream request override (Host/headers/path rewrite + response fixes). */
  upstream?: UpstreamRequestOverride;
  /** Bind address of the proxy listener (default 127.0.0.1 — it carries open
   *  bindings, so remote exposure must go through a front proxy/tunnel). */
  listenHost?: string;
}

export interface ProxyManagerOptions {
  /** Accepted virtual-host suffixes (default DEFAULT_SUFFIXES). */
  suffixes?: string[];
  /** Response transform hook (proxy passthrough): inject an HTML fragment before `</head>` in text/html responses (generic injection) */
  transformResponse?: (info: { port: number; url: string; method: string }) => string | { html: string; position?: "head" | "prepend" } | null;
  /**
   * User's wildcard-DNS base domain (e.g. "example.com"): an ADDITIONAL
   * portless address `<port>[-<label>].<baseDomain>` is served (and returned
   * as baseUrl). The user reverse-proxies *.<baseDomain> to the proxy port.
   * Multi-domain form: first entry is the primary (returned as baseUrl); the
   * rest are served as extra suffixes (env SERVICE_TUNNELS_BASE_DOMAIN).
   */
  baseDomain?: string;
  /** Extra base domains (env SERVICE_TUNNELS_BASE_DOMAIN, comma-separated). */
  baseDomains?: string[];
  /** Strip this base path before forwarding — the embedder's deployment
   *  prefix (embedder's deployment base path, e.g. "/dev"). Provider login paths
   *  (e.g. portal "/portal/login") are MERGED under it: "/dev/portal/login",
   *  plain "/portal/login" when unset. */
  basePath?: string;
  /** Default base path of the real service (forwarding map, see mapServicePath): the URL carries basePath
   *  (/dev) while the service serves at the root ("/") by default. Per-expose override via ExposeOptions.serviceBasePath. */
  serviceBasePath?: string;
  /** Optional Basic password gate for OPEN vhosts. */
  password?: string;
  /** IP:port direct access (the external entry point of mode portmap), see ServiceHostResolveContext.allowIpDirect. */
  allowIpDirect?: boolean;
  /** Allow-list source (discovery). Default: allow all (caller must gate). */
  isPortAllowed?: (port: number) => boolean;
  /** Local app upstream listen address (127.0.0.1 by default; pass ::1 when the app binds only ::1).
   *  Overridable per binding (ProxyBinding.targetHost). */
  targetHost?: string;
  /** Bind address of the proxy listener itself (default 127.0.0.1). This listener
   *  carries open (unauthenticated) bindings as well as the auth gateway, so remote
   *  exposure must go through a front proxy/tunnel on loopback. */
  listenHost?: string;
  /** Host-alias passthrough entries: non-vhost hosts that authenticate and forward to a
   *  fixed port with the Host header untouched (see HostAlias). */
  hostAliases?: import("./proxy.ts").HostAlias[];
  /** Internal trusted-client token bypass (see ServiceHostResolveContext.verifyInternalToken).
   *  createServiceTunnels wires st.internal.verify automatically; custom managers pass it as needed. */
  verifyInternalToken?: (authorization: string | undefined) => boolean;
  /** Process-credential bypass (Linux, reserved; see ServiceHostResolveContext.verifyInternalProcess). */
  verifyInternalProcess?: (remoteAddress: string | undefined) => boolean;
  /** Auth provider registry (lazy provider starts). */
  registry?: AuthRegistry;
  /** Shared nginx gateway (basic backends); created lazily when omitted. */
  gateway?: GatewayController;
  /** Register the proxy transport port as a framework helper (discovery exclusion). */
  registerInternal?: (role: string, port: number) => void;
  /** Unregister the internal role on stop() (avoid stale registry entries when
   *  multiple ProxyManager instances share one InternalRegistry). */
  unregisterInternal?: (role: string) => void;
  /** Custom internal role (default "proxy"). When several ProxyManager instances share one
   *  InternalRegistry, each must use a unique role, otherwise they overwrite each other's entry. */
  internalRole?: string;
  /** Registered site names (label → site). P1: live getter over sites.json. */
  getSites?: () => Record<string, unknown>;
  /** Persistence hook: called after every binding add/remove (state.json). */
  onChange?: () => void;
  log?: (line: string) => void;
}

export interface ProxyManagerStatus {
  running: boolean;
  port: number;
  bindings: ProxyBinding[];
}

/** Local login-redirect template for the given provider (local http scheme). */
export function localLoginRedirect(provider: string, basePath: string): string {
  // Fallback only for plugin providers that do not implement loginRedirect — every built-in provider self-describes
  const p = basePath.replace(/\/+$/, "") || "";
  return `http://$http_host${p}/login?next=$request_uri`; // portal-style default
}

/** Split "host:port" (base domain form) into host + valid port ("" if none). */
function splitHostPort(d: string | undefined): { host: string; port: string } {
  const clean = (d ?? "").trim().toLowerCase().replace(/^\./, "");
  const m = clean.match(/^(.*?):(\d{1,5})$/);
  if (m) {
    const port = Number(m[2] ?? "");
    if (port >= 1 && port <= 65535) return { host: m[1] ?? "", port: m[2] ?? "" };
  }
  return { host: clean, port: "" };
}

export class ProxyManager {
  #opts: ProxyManagerOptions;
  #server: Server | null = null;
  #port = 0;
  #baseDomain = "";
  /** Optional port on the primary base domain (host:port form, e.g.
   *  "example.com:8080"): virtual hosts match the HOST only, but generated
   *  URLs (baseVhost/baseUrl) keep the port so they stay clickable. */
  #basePort = "";
  /** All base domains (primary first): config/CLI + env. Host only. */
  #baseDomains: string[] = [];
  #bindings = new Map<string, ProxyBinding>(); // key `${port}:${label}`
  /** Vhosts already registered with their provider/gateway (avoid re-register).
   *  Key `${port}:${label}:${vhost}` — one binding may serve multiple hosts
   *  (default localhost + base domain), each needs its own provider/gateway
   *  registration (authelia cookie domains are per host). */
  #registered = new Set<string>();
  #gateway: GatewayController | null;

  constructor(opts: ProxyManagerOptions = {}) {
    this.#opts = opts;
    this.#gateway = opts.gateway ?? null;
    const { host, port } = splitHostPort(opts.baseDomain);
    this.#baseDomain = host;
    this.#basePort = port;
    this.#baseDomains = [
      ...(host ? [host] : []),
      ...(opts.baseDomains ?? [])
        .map((d) => splitHostPort(d).host)
        .filter((d) => d && d !== host),
    ];
  }

  get port(): number {
    return this.#port;
  }

  status(): ProxyManagerStatus {
    return { running: this.#server !== null, port: this.#port, bindings: this.bindings() };
  }

  bindings(): ProxyBinding[] {
    return [...this.#bindings.values()];
  }

  binding(port: number, label: string): ProxyBinding | undefined {
    return this.#bindings.get(`${port}:${label}`);
  }

  addBinding(b: ProxyBinding): void {
    const key = `${b.port}:${b.label}`;
    const prev = this.#bindings.get(key);
    this.#bindings.set(key, b);
    // Same port:label re-enrolled with different auth semantics: the registered
    // provider/gateway config (provider, site, policy, bypass list, params) is baked
    // into the host registration, so drop the cache and let the next request re-register.
    if (
      prev &&
      (prev.provider !== b.provider ||
        prev.site !== b.site ||
        JSON.stringify(prev.policy ?? null) !== JSON.stringify(b.policy ?? null) ||
        JSON.stringify(prev.bypassPaths ?? null) !== JSON.stringify(b.bypassPaths ?? null) ||
        JSON.stringify(prev.upstream ?? null) !== JSON.stringify(b.upstream ?? null) ||
        JSON.stringify(prev.providerParams ?? null) !== JSON.stringify(b.providerParams ?? null))
    ) {
      for (const k of [...this.#registered]) {
        if (k.startsWith(`${key}:`)) this.#registered.delete(k);
      }
    }
    this.#opts.log?.(`proxy: enrolled ${b.port}${b.label ? `-${b.label}` : ""} → site ${b.site} (${b.provider || "open"})`);
    this.#opts.onChange?.();
  }

  removeBinding(port: number, label: string): void {
    this.#bindings.delete(`${port}:${label}`);
    for (const key of [...this.#registered]) {
      if (key.startsWith(`${port}:${label}:`)) this.#registered.delete(key);
    }
    this.#opts.onChange?.();
  }

  /** Restore persisted bindings (daemon restart). */
  restore(bindings: ProxyBinding[]): void {
    for (const b of bindings) {
      if (b && typeof b.port === "number" && typeof b.site === "string") {
        const label = typeof b.label === "string" ? b.label : "";
        this.#bindings.set(`${b.port}:${label}`, { ...b, label });
      }
    }
  }

  /** Persisted snapshot (state.json bindings). */
  persisted(): ProxyBinding[] {
    return this.bindings();
  }

  /** Any binding for the port (open or labeled)? Used as the allow-list when
   *  the transport can't see the caller's process tree (daemon mode). */
  hasBindingForPort(port: number): boolean {
    for (const key of this.#bindings.keys()) {
      if (key.startsWith(`${port}:`)) return true;
    }
    return false;
  }

  /** Default virtual-host suffix (without leading dot). */
  get #suffix(): string {
    return (this.#opts.suffixes?.[0] ?? DEFAULT_SUFFIXES[0] ?? ".st.localhost").replace(/^\./, "");
  }

  get baseDomain(): string {
    return this.#baseDomain;
  }

  /** Deployment base path (forwarding strip prefix), e.g. "/dev". */
  get basePath(): string {
    return this.#opts.basePath ?? "";
  }

  /** All base domains, primary first (empty when unset). */
  get baseDomains(): string[] {
    return [...this.#baseDomains];
  }

  /** All accepted suffixes (default + base domains + registered site domains). */
  get #allSuffixes(): string[] {
    const out = [...(this.#opts.suffixes ?? DEFAULT_SUFFIXES)];
    for (const d of this.#baseDomains) {
      if (d && !out.includes(`.${d}`)) out.push(`.${d}`);
    }
    const sites = this.#opts.getSites?.() ?? {};
    for (const cfg of Object.values(sites)) {
      const domain = (cfg as { domain?: string } | undefined)?.domain;
      if (domain && !out.includes(`.${domain}`)) out.push(`.${domain}`);
    }
    return out;
  }

  /** Update the base domains; restarts the transport when the suffix list
   *  changes while running (new host pattern must be accepted). Accepts
   *  "host" or "host:port" entries (port kept on generated URLs only). */
  async setBaseDomain(domain: string | string[] | undefined): Promise<void> {
    const list = (Array.isArray(domain) ? domain : domain ? [domain] : [])
      .map((d) => splitHostPort(d).host)
      .filter(Boolean);
    const prev = [...this.#baseDomains];
    const first = Array.isArray(domain) ? domain[0] : domain;
    this.#basePort = first ? splitHostPort(first).port : "";
    this.#baseDomain = list[0] ?? "";
    this.#baseDomains = list;
    const changed = JSON.stringify(prev) !== JSON.stringify(list);
    const wasRunning = this.#server !== null;
    if (changed && wasRunning) {
      await this.stop();
      await this.start();
    }
  }

  /** The virtual host a binding is served on (default localhost suffix). */
  vhost(port: number, label: string): string {
    return label ? `${port}-${label}.${this.#suffix}` : `${port}.${this.#suffix}`;
  }

  /** Portless virtual host under the user's base domain ("" when unset).
   *  Keeps the base-domain port (host:port form) so the URL stays complete. */
  baseVhost(port: number, label: string): string {
    if (!this.#baseDomain) return "";
    const host = label ? `${port}-${label}.${this.#baseDomain}` : `${port}.${this.#baseDomain}`;
    return this.#basePort ? `${host}:${this.#basePort}` : host;
  }

  /** Idempotent start. Default port 4180 (busy → random); explicit 0 = random;
   *  any other explicit port errors on conflict. */
  async start(port?: number): Promise<number> {
    if (this.#server) return this.#port;
    const wanted = port ?? 4180;
    let listenPort: number | null = null;
    // At most two attempts: the default 4180 is a preference, not a contract — another
    // process (nginx gateway, a second instance) can claim it between the probe and bind.
    for (let attempt = 0; attempt < 2; attempt++) {
      if (listenPort === null) {
        listenPort =
          wanted === 0
            ? await pickFreePort()
            : wanted === 4180 && (await tcpOpen(4180))
              ? await pickFreePort()
              : wanted;
      }
      const server = createProxyServer({
        port: listenPort,
        suffixes: this.#allSuffixes,
        basePath: this.#opts.basePath,
        serviceBasePath: this.#opts.serviceBasePath,
        password: this.#opts.password,
        allowIpDirect: this.#opts.allowIpDirect,
        targetHost: this.#opts.targetHost ?? "127.0.0.1",
        listenHost: this.#opts.listenHost, // default 127.0.0.1 inside createProxyServer
        hostAliases: this.#opts.hostAliases,
        resolveIpDirectPort: (tp) => this.#resolveIpDirectPort(tp),
        resolveIpDirectVhost: (p) => this.#resolveIpDirectVhost(p),
        resolveIpDirectSite: (p, s, l, v) => this.#resolveIpDirectSite(p, s, l, v),
        transformResponse: this.#opts.transformResponse,
        isPortAllowed: this.#opts.isPortAllowed,
        verifyInternalToken: this.#opts.verifyInternalToken,
        verifyInternalProcess: this.#opts.verifyInternalProcess,
        resolveLabel: (label) => this.#resolveLabel(label),
        resolveSuffixSite: (suffix) => this.#resolveSuffixSite(suffix),
        resolveSite: (p, site, label, vhost) => this.#resolveSite(p, site, label, vhost),
        log: this.#opts.log ?? (() => {}),
      });
      try {
        await new Promise<void>((resolve, reject) => {
          server.once("listening", resolve);
          server.once("error", reject);
        });
      } catch (err) {
        try {
          server.close();
        } catch {
          /* never started */
        }
        if (wanted === 4180 && attempt === 0) {
          listenPort = await pickFreePort();
          continue;
        }
        throw err;
      }
      this.#server = server;
      const addr = server.address();
      this.#port = typeof addr === "object" && addr ? addr.port : listenPort;
      this.#opts.registerInternal?.(this.#opts.internalRole ?? "proxy", this.#port);
      this.#opts.log?.(`proxy transport on 127.0.0.1:${this.#port}`);
      return this.#port;
    }
    throw new Error("proxy transport: failed to start");
  }

  async stop(): Promise<void> {
    if (!this.#server) return;
    const s = this.#server;
    this.#server = null;
    const role = this.#opts.internalRole ?? "proxy";
    const port = this.#port;
    this.#port = 0;
    await new Promise<void>((resolve) => {
      s.closeAllConnections?.();
      s.close(() => resolve());
    });
    // Deregister the internal role on close (avoiding leftover entries when several ProxyManager instances share a role)
    this.#opts.unregisterInternal?.(role);
  }

  /**
   * In-process decision for a service virtual-host request (embedded callers,
   * e.g. host's middleware): same suffixes / enrollment / auth resolution as
   * the listening transport, without requiring a request to reach its port.
   */
  resolve(input: import("./proxy.ts").ServiceHostResolveInput): Promise<import("./proxy.ts").ServiceHostDecision> {
    return resolveServiceHost(input, {
      suffixes: this.#allSuffixes,
      isAllowed: this.#opts.isPortAllowed ?? (() => true),
      resolveLabel: (label) => this.#resolveLabel(label),
      resolveSuffixSite: (suffix) => this.#resolveSuffixSite(suffix),
      resolveSite: (p, site, label, vhost) => this.#resolveSite(p, site, label, vhost),
      password: this.#opts.password ?? "",
      basePath: this.#opts.basePath ?? "",
      serviceBasePath: this.#opts.serviceBasePath,
      allowIpDirect: this.#opts.allowIpDirect,
      targetHost: this.#opts.targetHost ?? "127.0.0.1",
      verifyInternalToken: this.#opts.verifyInternalToken,
      verifyInternalProcess: this.#opts.verifyInternalProcess,
      resolveIpDirectPort: (tp) => this.#resolveIpDirectPort(tp),
      resolveIpDirectVhost: (p) => this.#resolveIpDirectVhost(p),
      resolveIpDirectSite: (p, s, l, v) => this.#resolveIpDirectSite(p, s, l, v),
    });
  }

  /** transportPort → appPort (the IP-direct mapping of mode portmap). */
  #resolveIpDirectPort(transportPort: number): number | null {
    for (const b of this.#bindings.values()) {
      if (b.ipDirectPort === transportPort) return b.port;
    }
    return null;
  }

  /** appPort → vhost form (the vhost corresponding to an IP-direct hit). */
  #resolveIpDirectVhost(port: number): string | null {
    for (const b of this.#bindings.values()) {
      if (b.port === port) return this.vhost(b.port, b.label);
    }
    return null;
  }

  /** Site resolution dedicated to IP-direct access: open bindings first; when none matches, labeled bindings are
   *  allowed to match (an IP has no label semantics — a portmap + auth binding is label="auth"),
   *  going through the labeled branch (site auth still applies). Open-form vhost requests are unaffected. */
  async #resolveIpDirectSite(
    port: number,
    _site: string | undefined,
    _label: string | undefined,
    vhost: string,
  ): Promise<ProxySiteBackend | null> {
    const open = await this.#resolveSite(port, undefined, undefined, vhost);
    if (open) return open;
    const labeled = [...this.#bindings.values()].find((x) => x.port === port && x.label);
    if (!labeled) return null;
    const backend = await this.#resolveSite(port, labeled.site, labeled.label, vhost);
    return backend ? { ...backend, serviceBasePath: labeled.serviceBasePath ?? backend.serviceBasePath } : null;
  }

  /** In-process vhost parse — same suffix set as the transport (#allSuffixes,
   *  incl. site domains), so parseHost agrees with what start() serves. */
  parseHost(host: string | undefined): ServiceHostMatch | null {
    return parseServiceHost(host, this.#allSuffixes);
  }

  // ── label → site ──────────────────────────────────────────────────────────
  /** "auth" = default site (reserved); registered site names; provider types
   *  (explicit provider without --site → vhost label = provider name, but the
   *  auth realm is the DEFAULT site, matching `auth user *` defaults);
   *  anything else → unknown label (403). */
  #resolveLabel(label: string): string | null {
    if (label === "auth") return "default";
    const sites = this.#opts.getSites?.() ?? {};
    if (Object.prototype.hasOwnProperty.call(sites, label)) return label;
    const types = this.#opts.registry?.list() ?? [];
    if (types.includes(label)) return "default";
    return null;
  }

  /** Suffix → site: a virtual host under a site's `domain` implies that site
   *  (`<port>.<site-domain>` → site, auth follows site.auth). */
  #resolveSuffixSite(suffix: string): string | null {
    const sites = this.#opts.getSites?.() ?? {};
    for (const [name, cfg] of Object.entries(sites)) {
      const domain = (cfg as { domain?: string } | undefined)?.domain;
      if (domain && domain.replace(/^\./, "").toLowerCase() === suffix) return name;
    }
    return null;
  }

  // ── enrollment + backend resolution (D4) ──────────────────────────────────
  async #resolveSite(
    port: number,
    site: string | undefined,
    label: string | undefined,
    vhost: string,
  ): Promise<ProxySiteBackend | null> {
    const log = this.#opts.log ?? (() => {});
    if (site === undefined) {
      // open form: needs an open binding; carries the binding's serviceBasePath —
      // an open vhost may also be deployed under a prefix (e.g. vite base=/dev/: the public URL carries deployBasePath
      // and the service itself serves under the same prefix), so the forward mapping must re-attach it after stripping.
      const b = this.#bindings.get(`${port}:`);
      return b ? { serviceBasePath: b.serviceBasePath, targetHost: b.targetHost, upstream: b.upstream } : null;
    }
    const binding = label !== undefined
      ? this.#bindings.get(`${port}:${label}`)
      : this.#findBySite(port, site);
    if (!binding || binding.site !== site) return null;
    // Empty provider → open labeled binding (e.g. an embedder's auth=none): no auth, exposed
    // directly without provider creation (registry.create("") would throw unknown provider).
    // serviceBasePath must be preserved: a labeled vhost is the app's full entry point (e.g. a basePath
    // app deployed at /dev), and the pipe mapping must re-attach the service's own path after stripping the deploy
    // prefix, otherwise forwarding loses /dev → Next 404 + a trailing-slash redirect loop.
    if (!binding.provider) return { serviceBasePath: binding.serviceBasePath, targetHost: binding.targetHost, upstream: binding.upstream };
    // registration is PER HOST: one binding serves both the default localhost
    // vhost and the base-domain vhost, and authelia cookie domains / nginx
    // server blocks are per host.
    const key = `${port}:${label}:${vhost}`;
    try {
      const provider = await this.#ensureProvider(binding);
      // basic: provider self-description (nginx auth_basic, no forward-auth probe)
      if ((provider.gatewayMode ?? "forward-auth") === "basic") {
        const gw = await this.#ensureGateway();
        const htpasswd = (provider as unknown as { htpasswdFile?: string }).htpasswdFile;
        if (!this.#registered.has(key)) {
          await gw.registerHost(vhost, binding.port, { authMode: "basic", htpasswdFile: htpasswd, scheme: "http", site: binding.site, ...(binding.upstream ? { upstream: binding.upstream } : {}) });
          this.#registered.add(key);
        }
        return { basicGatewayPort: gw.port, htpasswdFile: htpasswd, serviceBasePath: binding.serviceBasePath, targetHost: binding.targetHost, upstream: binding.upstream };
      }
      // token: provider self-description (nginx auth_request → Bearer probe; the decision API
      // verifies in-process, see proxy.ts gateBackend)
      if ((provider.gatewayMode ?? "forward-auth") === "token") {
        const gw = await this.#ensureGateway();
        const authPort = (provider as unknown as { port?: number }).port ?? 0;
        const tokensFile = (provider as unknown as { tokensFile?: string }).tokensFile;
        if (!this.#registered.has(key)) {
          await gw.registerHost(vhost, binding.port, { authMode: "token", authPort, scheme: "http", site: binding.site, ...(binding.upstream ? { upstream: binding.upstream } : {}) });
          this.#registered.add(key);
        }
        return { tokenFile: tokensFile, serviceBasePath: binding.serviceBasePath, targetHost: binding.targetHost, upstream: binding.upstream };
      }
      if (!this.#registered.has(key)) {
        await provider.registerHost(vhost, binding.policy);
        this.#registered.add(key);
      }
      const authPort = (provider as unknown as { port?: number }).port ?? 0;
      const basePath = (provider as unknown as { basePath?: string }).basePath ?? "";
      const o2Setup = provider.setupConfig?.();
      const fw: ProxyAuth = {
        port: authPort,
        basePath,
        // Login redirect when unauthenticated: provider self-description (oauth2-proxy goes to the pre-login setup page first)
        loginRedirect: provider.loginRedirect?.(basePath, "http") ?? localLoginRedirect(binding.provider, basePath),
        // Protocol adaptation is entirely provider self-description: oauth2-proxy probes /oauth2/auth, login/callback go
        // straight to the sidecar, domain verification files + the setup page are served without auth.
        ...(provider.authzPath ? { authzPath: provider.authzPath } : {}),
        ...(provider.providerPaths ? { providerPaths: provider.providerPaths } : {}),
        ...(o2Setup ? { setup: o2Setup } : {}),
        ...(binding.bypassPaths ? { bypassPaths: binding.bypassPaths } : {}),
      };
      return { forwardAuth: fw, serviceBasePath: binding.serviceBasePath, targetHost: binding.targetHost, upstream: binding.upstream };
    } catch (err) {
      log(`proxy: backend for ${vhost} failed: ${err instanceof Error ? err.message : String(err)}`);
      return null;
    }
  }

  /** Find the binding for (port, site) when no label is present (site-domain
   *  vhost form: `<port>.<site-domain>`). */
  #findBySite(port: number, site: string): ProxyBinding | undefined {
    for (const b of this.#bindings.values()) {
      if (b.port === port && b.site === site) return b;
    }
    return undefined;
  }

  /** Provider instance for the binding's site (per-site isolation, P1). */
  async #ensureProvider(binding: ProxyBinding): Promise<AuthProvider> {
    const registry = this.#opts.registry;
    if (!registry) throw new Error("proxy: no auth registry wired");
    const params = { ...(binding.providerParams ?? {}) };
    // Merge the deployment base path under the provider base path when the
    // binding carries one (daemon-restored bindings without an instance yet).
    const deploy = this.#opts.basePath ?? "";
    if (deploy) {
      params.deployBasePath ??= deploy;
      if (typeof params.basePath === "string" && params.basePath) {
        params.basePath = `${deploy.replace(/\/+$/, "")}${params.basePath}`;
      }
    }
    const provider = registry.create(binding.provider, params, binding.site);
    if (!provider.status().running) {
      const problems = (await provider.validate?.()) ?? [];
      if (problems.length) throw new Error(problems.join("; "));
      await provider.start();
    }
    return provider;
  }

  /** Shared nginx gateway for basic backends (created lazily when absent). */
  async #ensureGateway(): Promise<GatewayController> {
    if (this.#gateway) {
      if (!(await gatewayReady(this.#gateway))) await this.#gateway.start("basic");
      return this.#gateway;
    }
    const { GatewayController } = await import("./gateway.ts");
    const gw = new GatewayController({
      configDir: "", // unused by gateway internals beyond logs/nginxRoot
      cacheDir: (this.#opts as { cacheDir?: string }).cacheDir ?? "/tmp",
      registerInternal: this.#opts.registerInternal ?? (() => {}),
      unregisterInternal: () => {},
      log: this.#opts.log ?? (() => {}),
    });
    this.#gateway = gw;
    await gw.start("basic");
    return gw;
  }
}

async function gatewayReady(gw: GatewayController): Promise<boolean> {
  try {
    return await gw.ready();
  } catch {
    return false;
  }
}

function tcpOpen(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = netServer();
    s.once("error", () => resolve(true)); // in use
    s.listen(port, "127.0.0.1", () => {
      s.close(() => resolve(false));
    });
  });
}

function pickFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = netServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      s.close(() => resolve(port));
    });
  });
}
