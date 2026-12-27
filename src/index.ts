import {
  resolveDirs,
  cachePaths,
  readConfigFile,
  writeConfigFile,
  hardenDir,
  resolveBaseDomains,
  resolveAllowAuthNone,
  type DirOptions,
  type ServiceTunnelsDirs,
} from "./config.ts";
import { InternalRegistry } from "./internal.ts";
import { SshManager, type SshDomainConfig, type SshDomainInfo, type SshKeyInfo, type GeneratedKeyPair } from "./ssh/manager.ts";
import { listPresets, getPreset, savePreset, removePreset, loadPresetsKey, presetSummary, type Preset, type PresetKind } from "./presets.ts";
import { parseExposeEnv, exposeSelf as exposeSelfFlow, maybeExposeSelf as maybeExposeSelfFlow, createSelfGate, type SelfExposeOptions } from "./expose-self.ts";
import {
  discoverServicePorts,
  getServicePorts,
  isServicePortAllowed,
  expandListeningAddresses,
  decodeIpv4,
  decodeIpv6,
  parseLsofAddress,
  parseNetstatAddress,
  stripBasePath,
  type ServicePortInfo,
  type DiscoveryOptions,
} from "./discovery.ts";
import { ensureMarker } from "./marker.ts";
import { registerPid as registerPidToFile, registrationFilePath } from "./pid-registry.ts";
import {
  daemonStatus,
  startDaemon,
  stopDaemon,
  requestDaemon,
  type DaemonStatus,
} from "./daemon.ts";
import { readState } from "./state.ts";
import type { UpstreamRequestOverride } from "./upstream.ts";
import { platform } from "os";
import { join } from "path";
import { ensureTool, probeTool, resolveToolPath, findOnPath, TOOLS, mergeToolPaths, type ToolRegistryOptions } from "./tools.ts";
import { spawnGuardian } from "./guardian-spawn.ts";
import { createProxyServer, parseServiceHost, validBasicAuth, proxyTarget, DEFAULT_SUFFIXES, type ProxyOptions } from "./proxy.ts";
import { TunnelManager, extractTunnelUrl, tunnelSupportsTcp, tunnelParamSchema, tunnelParamSchemas, tunnelMeta, tunnelMetas, TUNNEL_LOGIN, type TunnelConfig, type TunnelInfo, type TunnelType, type ParamSpec, type TunnelMeta, type PhoneAccessInfo, TUNNEL_SCHEMAS_VERSION } from "./tunnels.ts";
import { CliLoginManager, type CliLoginState, type CliLoginEvent, type CliLoginStatus, type CliLoginTargetInfo } from "./cli-login.ts";
import { customTunnelTemplates } from "./tunnels-custom.ts";
import { readDdnsConfigs, updateBeacon } from "./ddns.ts";
import { readRegistryConfig, writeRegistryConfig, registerTunnel, registerPortmap, type RegistrationEntry } from "./ddns-registry.ts";
import { readTunnelConfigs, writeTunnelConfigs } from "./tunnels-config.ts";
import { expose as exposeFlow, listIpv6Transports, stopIpv6Transport, type ExposeOptions, type ExposeResult, sweepIpv6Firewall } from "./expose.ts";
import { probePortmap as portmapProbe, listPortmaps, stopPortmap, type PortmapProbe } from "./portmap/index.ts";
import { TunnelGatewayRegistry, type GatewayInject } from "./gateway.ts";
import { RedisController } from "./redis.ts";
import { AutheliaProvider } from "./authelia.ts";
import { AuthRegistry, loadProviderPlugins, authProviderSchemas, authProviderMetas, AUTH_SCHEMAS_VERSION } from "./auth-registry.ts";
import { localizeSchemas, localizeSpecs, localizeTunnelGroups, resolveLang } from "./i18n.ts";
import { ProxyManager, type ProxyBinding } from "./proxy-manager.ts";
import { InternalTokenRing, type InternalTokenRingOptions } from "./internal-token.ts";
import { createProcessProbe } from "./internal-process-probe.ts";
import { readSites, writeSites, defaultSiteConfig, validateSiteName, type SiteConfig, type SiteInfo } from "./sites.ts";
import { classifyIpv6, isGlobalIpv6, listIpv6Addresses, globalIpv6Addresses, detectPublicIpv6, ipv6Diagnose } from "./ipv6.ts";
import type { AuthProvider, AuthProviderFactory, ProviderContext } from "./auth-provider.ts";
import type { AuthUser, AuthToken } from "./auth-provider.ts";

export type { ServicePortInfo, DiscoveryOptions } from "./discovery.ts";
export type { ServiceTunnelsDirs, DirOptions } from "./config.ts";
export { listPresets, getPreset, savePreset, removePreset, loadPresetsKey, presetSummary, isSensitiveKey, maskSecret, type Preset, type PresetKind, type PresetFileRow } from "./presets.ts";
export type { DaemonStatus } from "./daemon.ts";
export type { ToolDef, ToolRegistryOptions } from "./tools.ts";
export type { TunnelConfig, TunnelInfo, TunnelType, ParamSpec, TunnelMeta, PhoneAccessInfo } from "./tunnels.ts";
export { extractTunnelUrl, tunnelSupportsTcp, tunnelParamSchema, tunnelParamSchemas, tunnelMeta, tunnelMetas, TUNNEL_META, TUNNEL_LOGIN, coerceParam, applyParamSets, TUNNEL_SCHEMAS_VERSION } from "./tunnels.ts";
export { TUNNEL_GROUPS, DEFAULT_TUNNEL_GROUP, DEFAULT_TUNNEL_ORDER, tunnelGroupOf, tunnelOrderOf, groupTunnelTypes, orderTunnelTypes } from "./tunnel-groups.ts";
export type { TunnelGroupId, TunnelGroupDef, GroupedTunnelTypes } from "./tunnel-groups.ts";
export type { TailscaleMode, TailscaleExternalInfo } from "./tailscale.ts";
export { CliLoginManager, parseCliLoginPrompt, parseCliLoginStatus } from "./cli-login.ts";
export type { CliLoginSpec, CliLoginState, CliLoginEvent, CliLoginStatus, CliLoginTargetInfo } from "./cli-login.ts";
export { CUSTOM_TUNNEL_ENV_PREFIX, customTunnelTemplates, customTunnelTemplate, isCustomTunnelType } from "./tunnels-custom.ts";
export { authProviderSchemas, authProviderMetas, AUTH_PARAM_SCHEMAS, AUTH_SCHEMAS_VERSION } from "./auth-registry.ts";
// i18n: zero-dependency, i18next-style interface (t/changeLanguage/getFixedT/…)
//   t(key, params) — default instance, language managed by setLang/changeLanguage
//   translate(lang, key, params) — explicit language
//   createI18n(initial?) — independent instance
//   resolveLang / localizeSpecs / localizeSchemas / withSchemaI18nKeys / CATALOG
export {
  t,
  translate,
  resolveLang,
  createI18n,
  i18n,
  setLang,
  getLang,
  I18n,
  localizeSpecs,
  localizeSchemas,
  localizeTunnelGroups,
  withSchemaI18nKeys,
  CATALOG,
} from "./i18n.ts";
export type { Lang, Resources } from "./i18n.ts";
export type { AuthProvider, ProviderContext, AuthPolicy, AuthProviderCapabilities, AuthUser, AuthToken, UserManager, TokenManager } from "./auth-provider.ts";
export { AutheliaProvider } from "./authelia.ts";
export {
  TunnelGateway,
  TunnelGatewayRegistry,
  generateTunnelNginx,
  generateTunnelNginxMain,
  detectProtocol,
  normalizeInject,
  nginxQuote,
  sanitizePublicHost,
  gatewayInstanceKey,
  waitForLocalPort,
  type GatewayInject,
  type GatewayAuthMode,
  type TunnelGatewaySpec,
} from "./gateway.ts";
export { ProxyManager } from "./proxy-manager.ts";
export type { ProxyBinding, ProxyManagerStatus, ProxyManagerOptions } from "./proxy-manager.ts";
export { RedisController } from "./redis.ts";
export { startUi } from "./ui.ts";

export {
  isBareIpv6,
  isIpv6Host,
  isIpv4Host,
  isIpHost,
  bracketHost,
  unbracketHost,
  hostnameOnly,
  parseHostPort,
  formatHostPort,
  resolveTargetHost,
} from "./net-utils.ts";

export {
  classifyIpv6,
  isGlobalIpv6,
  listIpv6Addresses,
  globalIpv6Addresses,
  detectPublicIpv6,
  ipv6Diagnose,
};
export type { Ipv6Scope, Ipv6AddressInfo } from "./ipv6.ts";

export {
  expandListeningAddresses,
  decodeIpv4,
  decodeIpv6,
  parseLsofAddress,
  parseNetstatAddress,
  stripBasePath,
} from "./discovery.ts";
export { findOnPath } from "./tools.ts";
export {
  DDNS_PROVIDERS,
  ddnsConfigPath,
  readDdnsConfigs,
  writeDdnsConfigs,
  resolvePublicIp,
  updateDdnsRecord,
  runDdnsOnce,
  startDdnsLoop,
  updateBeacon,
  beaconValue,
} from "./ddns.ts";
export type { DdnsProviderKind, DdnsRecordConfig, DdnsUpdateResult, DdnsLoopHandle, BeaconTarget, DdnsEntry } from "./ddns.ts";
export { readRegistryConfig, writeRegistryConfig, type DdnsRegistryConfig } from "./ddns-registry.ts";
export { enrichWithIdentity, identifyPort, peekIdentity, type PortIdentity, type IdentityTarget } from "./port-identity.ts";
export { createProxyServer, parseServiceHost, validBasicAuth, authHeader, proxyTarget, DEFAULT_SUFFIXES } from "./proxy.ts";
export type { ProxyOptions, ServiceHostMatch } from "./proxy.ts";
export {
  normalizeUpstreamOverride,
  applyUpstreamRewrite,
  applyUpstreamRequestHeaders,
  applyUpstreamResponseFixes,
  expandUpstreamVariables,
  upstreamPrefixMap,
  externalPrefixPath,
  mapUpstreamLocation,
  mapUpstreamCookiePath,
  UpstreamOverrideError,
  type UpstreamRequestOverride,
  type UpstreamRewrite,
  type UpstreamResponseFixes,
  type UpstreamPrefixMap,
  type UpstreamTemplateVars,
} from "./upstream.ts";

export { InternalRegistry } from "./internal.ts";
export { InternalTokenRing, type InternalTokenRingOptions } from "./internal-token.ts";
export { createProcessProbe, createLinuxProcessProbe, createMacProcessProbe, type ProcessProbeOptions } from "./internal-process-probe.ts";

export interface ServiceTunnelsOptions extends DirOptions {
  /** Child-process env marker prefix (default "service-tunnels"). */
  marker?: string;
  /** Response transform hook (proxy passthrough): inject an HTML fragment before `</head>` in text/html responses (generic injection) */
  transformResponse?: (info: { port: number; url: string; method: string }) => string | { html: string; position?: "head" | "prepend" } | null;
  /**
   * Static response injection (tunnel nginx path): traffic that goes browser →
   * tunnel edge → nginx gateway → app never passes through the node proxy, so
   * transformResponse cannot reach it — this option injects it in the nginx
   * gateway config instead (sub_filter / add_before_body). string → head mode;
   * { html, position } selects the mode. Only affects text/html main navigation
   * (Sec-Fetch-Mode: navigate / old clients without the header; XHR/fetch/
   * subresources are not injected) — so lazily loaded template fragments/files
   * are never corrupted. A per-expose `inject` argument overrides this global value.
   */
  inject?: string | GatewayInject;
  /** Auth provider plugins (M4+). */
  authPlugins?: unknown[];
  /** Explicit tool paths: { ngrok: "/opt/ngrok" }. Beats PATH and cache. */
  toolPaths?: Record<string, string>;
  /** China-mirror overrides per tool: { frpc: ["https://..."], default: [...] }. */
  toolMirrors?: Record<string, string[]>;
  /** Try mirrors before official sources (CN networks). */
  preferMirrors?: boolean;
  /** Allow on-demand tool downloads when a tool is missing (default true).
   *  False → only PATH/cache tools are usable. Persisted to config so the UI
   *  toggle survives restarts; library opts win over the config file. */
  allowToolDownload?: boolean;
  /** Spawn a parent-death guardian (default true): if this process exits
   *  without cleanup, a detached guardian kills our framework helpers. */
  guardian?: boolean;
  /**
   * Explicit node runtime path for spawning node scripts (daemon / guardian /
   * portal / token). Default: process.execPath. In Electron hosts (VS Code
   * extension host) process.execPath is the app binary, not node — spawns
   * automatically run with ELECTRON_RUN_AS_NODE=1 so the script runs on the
   * embedded Node runtime. Override when a dedicated node binary is desired.
   */
  nodePath?: string;
  /**
   * User's wildcard-DNS base domain (e.g. "example.com"): expose --mode
   * proxy also returns a PORTLESS base URL (`<port>[-<label>].<baseDomain>`)
   * and the proxy serves `<port>[-<label>].<baseDomain>`. Callers embedding
   * service-tunnels (host) pass their deployment domain here — beats env
   * SERVICE_TUNNELS_BASE_DOMAIN and the config file base-domain.
   */
  baseDomain?: string;
  /** Additional base domains served as proxy suffixes (primary first, beats
   *  env SERVICE_TUNNELS_BASE_DOMAIN). */
  baseDomains?: string[];
  /**
   * Embedder's deployment base path (e.g. "/dev").
   * App paths are stripped before forwarding, and auth-provider login paths
   * (portal "/portal/login", authelia ...) are merged under it:
   * "/dev/portal/login" — plain "/portal/login" when unset.
   */
  deployBasePath?: string;
  /** Process-credential bypass (Linux first): given a request's remoteAddress,
   *  look up whether the originating pid's environ carries SERVICE_TUNNELS_MARKER
   *  → allow it (child processes need no token).
   *  Mutually exclusive with autoWireProcessProbe: an explicit value wins. Returns
   *  false on non-Linux/macOS or when probing fails (falls back to pure token
   *  checks). createProcessProbe() dispatches per platform. */
  verifyInternalProcess?: (remoteAddress: string | undefined) => boolean;
  /** Automatically wire the process-credential probe (idea 2, token-free bypass).
   *  Defaults to false (do not enable, to keep process-table scanning out of the
   *  core path). When true, the library wires createProcessProbe() into
   *  verifyInternalProcess — Linux uses /proc (reliable), macOS uses lsof+ps
   *  (experimental), Windows is unsupported and always false. Mutually exclusive
   *  with an explicit verifyInternalProcess.
   *  Match condition: a loopback request whose originating process inherited the
   *  SERVICE_TUNNELS_MARKER env (descendants spawned by the host, including
   *  grandchild processes the AI creates itself). */
  autoWireProcessProbe?: boolean;
  /** Internal token ring configuration (TTL/rotation interval/ring size). */
  internalToken?: InternalTokenRingOptions;
  /** Default base path of the real service (forwarding map). */
  serviceBasePath?: string;
  /**
   * Forbid unauthenticated exposure (auth none) — a safety switch: false means
   * every expose on this instance (tunnel/proxy/both/tcp) must carry auth;
   * "none" no longer appears in auth providers(), and auth-none requests fail
   * outright. Any layer set to false takes effect (explicit option < env
   * SERVICE_TUNNELS_ALLOW_AUTH_NONE < config allow-auth-none); a per-call true
   * cannot override the env/config prohibition.
   */
  allowAuthNone?: boolean;
}

export interface ToolResolution {
  name: string;
  /** Where the tool resolves to (null = not found anywhere). */
  path: string | null;
  source: "toolPaths" | "path" | "cache" | null;
}

export interface ServiceTunnels {
  /** Resolved config/cache directories. */
  dirs: ServiceTunnelsDirs;
  /** Framework helper ports (nginx/authelia/redis) — separate from discovery. */
  internal: InternalRegistry;
  discovery: {
    discoverPorts(opts?: DiscoveryOptions): ServicePortInfo[];
    getPorts(opts?: DiscoveryOptions): ServicePortInfo[];
    isPortAllowed(port: number): boolean;
  };
  daemon: {
    status(): DaemonStatus;
    start(opts?: { foreground?: boolean; logFile?: string }): DaemonStatus;
    stop(): Promise<boolean>;
    request<T>(method: string, params?: unknown, timeoutMs?: number): Promise<T | null>;
    /** Same, but a daemon-side failure throws with its message. */
    requestOrThrow<T>(method: string, params?: unknown, timeoutMs?: number): Promise<T | null>;
  };
  tools: {
    /** Resolve a tool: caller path > PATH > cache; auto-downloads when missing. */
    ensure(name: string): Promise<string>;
    /** Resolve without downloading (null when absent everywhere). */
    resolve(name: string): string | null;
    /** All known tools + current resolution + source. */
    list(): ToolResolution[];
    /** Whether on-demand downloads are currently allowed. */
    allowDownload(): boolean;
    /** Toggle on-demand downloads (persisted to service-tunnels.json). */
    setAllowDownload(allowed: boolean): void;
  };
  proxy: {
    /** Create a wildcard-host reverse proxy (allow-list = discovery cache).
     *  Low-level transport; the shared D4-wired transport is st.proxy.start(). */
    create(opts?: ProxyOptions): import("http").Server;
    parseHost(host: string | undefined): import("./proxy.ts").ServiceHostMatch | null;
    /** In-process vhost decision for embedded callers (same suffixes/enrollment/
     *  auth as the listening transport; no port needed). */
    resolve(input: import("./proxy.ts").ServiceHostResolveInput): Promise<import("./proxy.ts").ServiceHostDecision>;
    /** Shared proxy transport + enrollment registry (D4, mode proxy/both).
     *  Idempotent start on the default port 4180 (busy → random); 0 = random. */
    start(opts?: { port?: number; refresh?: boolean; rootPid?: number }): Promise<number>;
    stop(): Promise<void>;
    status(): import("./proxy-manager.ts").ProxyManagerStatus;
    bindings(): import("./proxy-manager.ts").ProxyBinding[];
    addBinding(b: import("./proxy-manager.ts").ProxyBinding): void;
    removeBinding(port: number, label: string): void;
    /** Restore persisted bindings (daemon restart). */
    restore(bindings: import("./proxy-manager.ts").ProxyBinding[]): void;
    /** Persisted snapshot for state.json. */
    persisted(): import("./proxy-manager.ts").ProxyBinding[];
    /**
     * Open-binding enrollment (high-level convenience API: per-port enroll/unenroll,
     * with the binding itself as the single source of truth — callers keep no
     * registry files of their own).
     *
     * enroll(port, {serviceBasePath}) — enroll/update an open vhost (label="", site="default",
     *   no auth): the vhost <port>.<suffix> becomes reachable; serviceBasePath is the
     *   base path of the real service on that port (the deploy prefix is stripped
     *   before forwarding and re-attached afterwards, e.g. vite base=/dev/) — pass
     *   undefined to keep the current value, "" to clear it, or a value to override.
     *   Idempotent (re-enrolling the same port overwrites).
     * unenroll(port) — remove that port's open enrollment (other labeled bindings on
     *   the same port are unaffected).
     * enrolled() — all open enrollments: [{port, serviceBasePath}] (serviceBasePath
     *   is undefined when the binding inherits the global value).
     */
    enroll(port: number, opts?: { serviceBasePath?: string }): void;
    unenroll(port: number): void;
    enrolled(): Array<{ port: number; serviceBasePath?: string }>;
  };
  tunnels: {
    /** Declarative configs from configDir/tunnels.json. */
    configs(): TunnelConfig[];
    /** Persist the config list to configDir/tunnels.json. */
    saveConfigs(cfgs: TunnelConfig[]): void;
    add(cfg: TunnelConfig): void;
    remove(name: string): void;
    list(): TunnelInfo[];
    get(name: string): TunnelInfo | undefined;
    start(name: string): Promise<TunnelInfo>;
    stop(name: string): Promise<void>;
    stopAll(): Promise<void>;
    /** Restore URLs from state.json after a restart. */
    hydrate(): void;
    /** Tunnel types that support raw TCP (for the UI: only these selectable
     *  when exposing a tcp port). */
    tcpSupport(): string[];
  };
  /** Generic command-line sign-in for tunnel types declaring a TUNNEL_LOGIN spec. */
  login: {
    /** Login targets (tunnel types that need a CLI sign-in) with their variants. */
    targets(): CliLoginTargetInfo[];
    /** Run the target's status probe (never downloads the tool). */
    status(target: string): Promise<CliLoginStatus>;
    /** Current in-memory login flow state for one target. */
    state(target: string): CliLoginState;
    /** Start the login flow; progress arrives via subscribe(). */
    start(target: string, opts?: { variant?: string }): Promise<CliLoginState>;
    /** Cancel an in-flight login (kills the CLI process group). */
    cancel(target: string): Promise<CliLoginState>;
    /** Clear the target's cached CLI login. */
    logout(target: string): Promise<{ ok: boolean; output?: string; error?: string }>;
    /** Subscribe to login state/output events across all targets. */
    subscribe(cb: (ev: CliLoginEvent) => void): () => void;
  };
  /** User-defined service label (label > title on the main line): daemon port.label.set
   *  takes precedence, embedded mode writes state directly; an empty label clears it. */
  setServiceLabel(port: number, label: string): Promise<{ port: number; label?: string }>;
  /** Router port-mapping (mode "portmap"): capability probe + live mapping control. */
  portmap: {
    probe(opts?: { gateway?: string; ssdpTimeoutMs?: number }): Promise<PortmapProbe>;
    list(): Array<{ key: string; backend: "upnp" | "pcp" | "ssh-router"; gateway: string; externalIp: string; externalPort: number; internalPort: number }>;
    stop(key: string): Promise<boolean>;
  };
  /** IPv6 direct exposure (mode "ipv6"): public-address diagnosis + live
   *  dedicated-transport control. */
  ipv6: {
    /** Diagnose the machine's IPv6 situation (classified address list + whether a global address exists). */
    diagnose(): ReturnType<typeof ipv6Diagnose>;
    /** Detect usable public IPv6 addresses (explicit > enumerate > external probe). */
    detect(prefer?: string): Promise<string[]>;
    /** Currently live IPv6 direct transports. */
    list(): ReturnType<typeof listIpv6Transports>;
    /** Stop one IPv6 direct transport (revoke the firewall rule + close the transport). */
    stop(key: string): Promise<boolean>;
  };
  /** Provider/tunnel parameter schemas — data-driven forms for clients
   *  (host renders inputs from these; adding a type/provider needs no
   *  client changes). */
  schemas: {
    /** All tunnel-type schemas; lang: "zh" returns Chinese, default/"en" returns the English data defaults. */
    tunnels(lang?: string): Record<string, ParamSpec[]>;
    /** Single-type schema; lang as above. */
    tunnel(type: string, lang?: string): ParamSpec[];
    /** Display groups for tunnel pickers (VPN first), localized labels. */
    tunnelGroups(lang?: string): Array<{ id: string; label: string; order: number }>;
    authProviders(lang?: string): Promise<Record<string, ParamSpec[]>>;
    /** Provider page metadata (label/configured/missing params) — picker + "✓ configured" badge. */
    authMetas(): Record<string, import("./providers/oauth2-variants.ts").AuthProviderMeta>;
    metas(): Record<string, TunnelMeta>;
    /** Schema contract version (frozen promise, adaptation-kit §5): grow-only; bump only on breaking changes. */
    versions(): { tunnel: number; auth: number };
  };
  auth: {
    /** Built-in + plugin providers ("none" included when auth-none exposes
     *  are allowed; omitted when allowAuthNone is false). */
    providers(): string[];
    /** Whether unauthenticated (auth none) exposes are currently allowed
     *  (createServiceTunnels opts / SERVICE_TUNNELS_ALLOW_AUTH_NONE / config). */
    noneAllowed(): boolean;
    /** Register an extra provider factory (plugins). */
    registerProvider(factory: AuthProviderFactory): void;
    /** Expose with optional gateway auth (default provider: portal). */
    expose(port: number, opts?: Omit<ExposeOptions, "port">): Promise<ExposeResult>;
    /**
     * Provider-local users (no secrets). `provider` = "all" (default) →
     * [{provider, users}] for every provider supporting user management.
     * `site` scopes to an auth realm (default "default").
     */
    users(provider?: string, site?: string): Promise<{ provider: string; users: AuthUser[] }[]>;
    /**
     * Add/update a user across `provider` (default "all" → every supporting
     * provider; also accepts a single type or an array). Returns the
     * providers the user was written to. `site` scopes to an auth realm.
     */
    addUser(
      name: string,
      password: string,
      opts?: { provider?: string | string[]; site?: string; displayName?: string },
    ): Promise<string[]>;
    /** Change a user's password across `provider` (default "all"). */
    setUserPassword(
      name: string,
      password: string,
      provider?: string | string[],
      site?: string,
    ): Promise<string[]>;
    /** Update the user's display name (nickname) — leaves password/TOTP/biometric templates untouched. */
    setDisplayName(
      name: string,
      displayName: string,
      provider?: string | string[],
      site?: string,
    ): Promise<string[]>;
    /** Remove a user across `provider` (default "all"). */
    removeUser(name: string, provider?: string | string[], site?: string): Promise<string[]>;
    /** Provider types with local user databases (e.g. ["authelia","basic"]). */
    userManagers(): string[];
    /** Provider types that expose TOTP 2FA management (portal). */
    totpProviders(): string[];
    /**
     * Providers in UI-recommendation order: authelia > portal > basic >
     * oauth2-proxy, plugins appended. Clients render this list as-is — no
     * provider-specific knowledge in the caller.
     */
    providerOrder(): string[];
    /**
     * The provider a new expose should default to: the highest-priority
     * provider that is actually usable right now (authelia needs a binary +
     * non-Windows; portal/basic/oauth2-proxy always are). Clients use this
     * instead of hardcoding provider names.
     */
    defaultProvider(): string;
    /** Enroll TOTP 2FA for a user (portal) — returns secret + otpauth URL.
     *  `label` is the authenticator label (default `<name>@<host>`); the response contains the effective label. */
    totpEnroll(
      name: string,
      provider?: string,
      site?: string,
      label?: string,
    ): Promise<{ secret: string; otpauthUrl: string; label: string }>;
    /** Default TOTP label (prefill for UI enrollment): `<name>@<host>`. */
    totpDefaultLabel(name: string, provider?: string, site?: string): Promise<{ label: string }>;
    /** Disable TOTP 2FA for a user (portal). */
    totpDisable(name: string, provider?: string, site?: string): Promise<void>;
    /** TOTP enrollment status for a user (portal). */
    totpStatus(name: string, provider?: string, site?: string): Promise<{ enrolled: boolean; pending: boolean }>;
    /** Activate a pending TOTP enrollment with the user's first code. */
    totpActivate(name: string, code: string, provider?: string, site?: string): Promise<{ activated: boolean }>;
    /** Provider types exposing biometric 2FA management (portal, P1: face). */
    biometricProviders(): string[];
    /** Enrollment state of each biometric method for the user (active = usable; *Pending = template awaiting first verification; UI shows "pending"). */
    biometricStatus(name: string, provider?: string, site?: string): Promise<{ face: boolean; facePending: boolean; voice: boolean; voicePending: boolean }>;
    /** Enroll a face template (128-d descriptor captured in the admin UI browser) → pending until first verification. */
    biometricEnrollFace(name: string, samples: number[][], provider?: string, site?: string): Promise<{ pending: boolean }>;
    /** Verify face vectors (pending first-verification gate); distance = minimum pairwise L2 distance. */
    biometricVerifyFace(name: string, vectors: number[][], provider?: string, site?: string): Promise<{ matched: boolean; distance: number }>;
    /** Enroll a voice template (3 spoken digit strings → 78-d MFCC vectors; pending after the quality gate). */
    biometricEnrollVoice(name: string, utterances: number[][], provider?: string, site?: string): Promise<{ pending: boolean }>;
    /** Verify voice vectors (pending first-verification gate); similarity = maximum pairwise cosine. */
    biometricVerifyVoice(name: string, vectors: number[][], provider?: string, site?: string): Promise<{ matched: boolean; similarity: number }>;
    /** One-time enrollment ticket for the portal /enroll capture page (pre-setup path; the admin UI builds the page URL). */
    biometricEnrollTicket(name: string, method: "face" | "voice", provider?: string, site?: string): Promise<{ token: string; method: string; expiresInMs: number }>;
    /** Sign a ticket + the full local capture-page URL (the admin UI opens it directly; pre-setup path). */
    biometricEnrollUrl(name: string, method: "face" | "voice", provider?: string, site?: string): Promise<{ token: string; method: string; expiresInMs: number; url: string | null }>;
    /** Remove a biometric template (P1: face). */
    biometricDisable(name: string, method: "face" | "voice", provider?: string, site?: string): Promise<void>;
    /** Provider types with local token stores (e.g. ["token"]). */
    tokenManagers(): string[];
    /**
     * Provider-local tokens (no secrets). `provider` = "all" (default) →
     * [{provider, tokens}] for every provider supporting token management.
     * `site` scopes to an auth realm (default "default") — tokens are isolated per site
     * just like users.
     */
    tokens(provider?: string, site?: string): Promise<{ provider: string; tokens: AuthToken[] }[]>;
    /**
     * Create a token (description + optional expiry). The raw secret is
     * returned ONCE (token.token) — list/revoke never show it again.
     */
    createToken(opts?: {
      description?: string;
      /** epoch ms; null = never expires. */
      expiresAt?: number | null;
      provider?: string;
      site?: string;
    }): Promise<{ provider: string; token: AuthToken }[]>;
    /** Revoke a token by id across `provider` (default "all"). */
    revokeToken(id: string, provider?: string | string[], site?: string): Promise<string[]>;
    /**
     * Auth-only mode: starts a standalone forward-auth service
     * (portal provider, fixed port + basePath + site storage) that external
     * nginx `auth_request` can plug into (replacing authelia). The service has
     * no admin UI of its own. Users/sites are managed through the admin UI
     */
    server: {
      /** Start (idempotent: returns the current state when already running). port defaults to random; basePath defaults to
       *  the provider's random name; site defaults to "default". Returns the actual port/basePath. */
      start(opts?: {
        site?: string;
        port?: number;
        basePath?: string;
        policy?: "one_factor" | "two_factor" | "deny";
        /** Session key persistence file (default session.secret in the site storage dir, 0600). */
        secretFile?: string;
        /** Listen address (default 127.0.0.1). Pass explicitly when serving other machines. */
        host?: string;
        /** Trust X-Forwarded-For from a loopback proxy (default false). Enable it only in auth-only
         *  mode behind an external nginx — per-IP bans then use the real client IP. */
        trustProxy?: boolean;
      }): Promise<{ running: boolean; port: number; basePath: string; site: string }>;
      /** Stop the auth-only service for a site. */
      stop(site?: string): Promise<void>;
      /** Auth-only service status for a site. */
      status(site?: string): { running: boolean; port?: number };
    };
  };
  /** Auth realms (sites): independent provider instances + user dbs. */
  sites: {
    /** All sites (config + running status), including the implicit default. */
    list(): import("./sites.ts").SiteInfo[];
    get(name: string): import("./sites.ts").SiteInfo | undefined;
    /** Add/replace a site (configDir/sites.json, 0600). */
    add(name: string, cfg: Omit<import("./sites.ts").SiteConfig, "name">): void;
    /** Remove a site (default and reserved names rejected). */
    remove(name: string): void;
  };
  /** Site-scoped ssh public-key auth (M0b-ssh): domain = site, port auto-
   *  allocated. The caller only ever deals with site + keys. */
  ssh: {
    list(): SshDomainInfo[];
    get(domain: string): SshDomainInfo | undefined;
    ensure(cfg: SshDomainConfig): Promise<SshDomainInfo>;
    create(cfg: SshDomainConfig): Promise<SshDomainInfo>;
    remove(domain: string): Promise<{ ok: true }>;
    start(domain: string): Promise<SshDomainInfo>;
    stop(domain: string): Promise<{ ok: true }>;
    keys: {
      list(domain: string): SshKeyInfo[];
      add(domain: string, publicKey: string): Promise<{ fingerprint: string }>;
      generate(domain: string, opts?: { type?: "ed25519" | "rsa" | "ecdsa"; bits?: number; comment?: string; count?: number }): Promise<GeneratedKeyPair[]>;
      remove(domain: string, fingerprint: string): Promise<{ removed: boolean }>;
    };
  };
  /** Parameter presets (Presets, TODO-2): named common tunnel/auth parameters. list returns masked
   *  sensitive fields (for UI); get returns plaintext (for expose merging); save encrypts sensitive fields at rest. */
  presets: {
    list(kind: PresetKind, type?: string): Preset[];
    get(kind: PresetKind, type: string, name: string): Preset | undefined;
    save(kind: PresetKind, type: string, name: string, params: Record<string, string | number | boolean | undefined>): Preset;
    remove(kind: PresetKind, type: string, name: string): boolean;
    summary(params: Record<string, string>): string;
  };
  /** self-expose (TODO-5): the host exposes its own ports + allowlocal/allowHost direct-access gates. */
  self: {
    exposeSelf(opts: SelfExposeOptions): Promise<{ url: string | null; localUrl?: string; baseUrl?: string; domainUrl?: string; error?: string; name?: string }>;
    maybeExposeSelf(env?: string): Promise<{ exposed: boolean; error?: string }>;
    allowLocal(): boolean;
    setAllowLocalTemporary(v: boolean, ttlMs: number): void;
    confirmAllowLocal(v: boolean): void;
    getAllowLocalPending(): { pending: boolean; expiresAt: number };
    allowHosts(): string[];
    setAllowHosts(hosts: string[]): void;
    isDirectAccessAllowed(host: string | undefined): boolean;
  };
  /** Internal trusted-client bypass (in-memory rotating token, never persisted). Once an embedder (e.g. the aiti-ai
   *  service-tunnels extension) takes over login and intercepts every request, the AI's internal curl/fetch
   *  requests would be blocked too; the host injects the current token into child processes via envForChild(),
   *  child requests carrying `Authorization: Bearer $ST_INTERNAL_TOKEN` are let through
   *  (gateBackend's internal bypass, covering all vhosts). Named internalTokens
   *  to avoid the already-used internal (InternalRegistry). */
  internalTokens: {
    /** Current token (plaintext) for the host to inject into child-process env; stable within the TTL, updated on rotation. */
    currentToken(): string;
    /** Environment fragment: spawn(cmd, args, { env: { ...process.env, ...envForChild() } }).
     *  the child's curl just carries `Authorization: Bearer $ST_INTERNAL_TOKEN` are let through. */
    envForChild(): { ST_INTERNAL_TOKEN: string; ST_INTERNAL_TOKEN_EXPIRES: string };
    /** In-process check whether `Authorization` carries a valid internal token (embedder middleware can call it directly). */
    verify(authorization: string | undefined): boolean;
    /** Rotate immediately (tests / manual use when a leak is suspected). */
    rotate(): void;
    /** Ring status (debug/UI; contains no secrets). */
    status(): { size: number; ttlMs: number; rotateIntervalMs: number; current: { issuedAt: number; expiresAt: number; rotatesAt: number } | null };
    /** Stop the timer and clear the ring (shutdown). */
    stop(): void;
  };
  /** Current runtime state (tunnels/auth) from state.json. */
  state(): ReturnType<typeof readState>;
  /** Stop everything: all tunnels + the shared nginx gateway + redis.
   *  Call on normal shutdown so framework helpers don't outlive the host
   *  (the guardian only covers crash/SIGKILL). */
  shutdown(): Promise<void>;
  /** Exposes made in this process lifecycle with their metadata (port, tunnel
   *  type, auth provider, url, running, pid, startedAt). For display; not
   *  persisted (the daemon persists its own registry for the UI). */
  exposes(): Array<{ name: string; port: number; tunnelType?: string; provider?: string; loginUrl?: string; protocol?: string; url: string | null; running: boolean; pid: number | null; accessLog: string | null; errorLog: string | null; site?: string; label?: string; localUrl?: string; baseUrl?: string; domainUrl?: string; phoneAccess?: PhoneAccessInfo; upstream?: UpstreamRequestOverride; startedAt?: number | null }>;
}

/**
 * Create a service-tunnels instance. Library mode: the manager runs inside
 * the caller's process (host does this — helpers become its descendants,
 * discovery scopes to its process tree). CLI mode: use `st.daemon.start()`
 * and the daemon owns long-lived processes.
 */
function resolveUserTargets(
  registry: AuthRegistry,
  provider?: string | string[],
  /** Capability probe: default = user management; passing tokenManagers resolves token capabilities. */
  capable: (r: AuthRegistry) => string[] = (r) => r.userManagers(),
  what = "user management",
): string[] {
  const all = capable(registry);
  if (!provider || provider === "all") return all;
  const targets = Array.isArray(provider) ? provider : [provider];
  for (const t of targets) {
    if (!all.includes(t)) throw new Error(`provider ${t} does not support ${what} (available: ${all.join(", ")})`);
  }
  return targets;
}

export function createServiceTunnels(opts: ServiceTunnelsOptions = {}): ServiceTunnels {
  const dirs = resolveDirs(opts);
  // Hardening: the cache holds password hashes, session secrets and tunnel
  // tokens, the config dir holds the user db, the initial (break-glass)
  // credentials and the provider config — make both trees unreadable to other
  // users (umask may be 022).
  hardenDir(dirs.cacheDir, true);
  hardenDir(dirs.configDir, true);
  const file = readConfigFile(dirs.configDir);
  ensureMarker(opts.marker);
  // PID registration: framework processes register here; the guardian reads
  // this file on its low-frequency scan and reaps them on parent death.
  // Scoped per parent pid so multiple owners never share a file.
  const registerPid = (role: string, pid: number) => registerPidToFile(dirs.cacheDir, process.pid, role, pid);
  // Firewall residue sweep (leftover item 3): reconcile the ipv6-fw journal at startup — any ufw/ip6tables allow rules
  // the previous process left behind (including kill -9) are revoked. Runs asynchronously in the background, not blocking construction.
  void sweepIpv6Firewall(dirs.configDir).catch(() => {});
  if (opts.guardian !== false) {
    spawnGuardian(process.pid, { registrationFile: registrationFilePath(dirs.cacheDir, process.pid), cacheDir: dirs.cacheDir, nodePath: opts.nodePath });
  }
  const internal = new InternalRegistry();
  // auth-none ban (sticky): explicit createServiceTunnels opt > env
  // SERVICE_TUNNELS_ALLOW_AUTH_NONE > config file; any false wins, a per-call
  // true cannot re-enable an operator ban (resolveAllowAuthNone enforces).
  const allowAuthNone = resolveAllowAuthNone(dirs.configDir, opts.allowAuthNone);
  // Priority: explicit option > env SERVICE_TUNNELS_ALLOW_DOWNLOAD > config-file
  // fallback > default true. Never persisted — config file is a read-only
  // fallback, not a dependency.
  const envAllow = process.env.SERVICE_TUNNELS_ALLOW_DOWNLOAD;
  let allowToolDownload =
    opts.allowToolDownload ??
    (envAllow !== undefined
      ? !(envAllow === "0" || envAllow.toLowerCase() === "false" || envAllow.toLowerCase() === "off")
      : file.allowToolDownload ?? true);
  const toolOpts = {
    cacheDir: dirs.cacheDir,
    toolPaths: mergeToolPaths(opts.toolPaths),
    toolMirrors: opts.toolMirrors ?? file.toolMirrors,
    preferMirrors: opts.preferMirrors ?? file.preferMirrors,
    allowToolDownload,
  };
  // DDNS registration engine — dimension 2: tunnel discovery beacons +
  // portmap registration. ddns.json entries with `followTunnel` (or
  // kind:"tunnel") re-register the tunnel's current URL as CNAME/TXT;
  // kind:"portmap" entries register externalIp/port as A/TXT. Wired via
  // onEvent so tunnel restarts and expose() re-runs re-register
  // automatically.
  const ddnsRegistryCfg = readRegistryConfig(dirs.configDir);
  const ddnsEntries = readDdnsConfigs(dirs.configDir);
  // Legacy beacons: entries with `followTunnel` on a plain DdnsEntry. If the
  // registry already has a kind:"tunnel" entry for the same tunnel, skip the
  // legacy path (avoid double-registering the same record).
  const registryTunnelNames = new Set(
    (ddnsRegistryCfg.entries ?? []).filter((e) => e.kind === "tunnel" && e.followTunnel).map((e) => e.followTunnel!),
  );
  const beacons = ddnsEntries.filter(
    (e) => typeof (e as { followTunnel?: string }).followTunnel === "string" && !registryTunnelNames.has((e as { followTunnel?: string }).followTunnel as string),
  );
  // Generic CLI-login manager: TUNNEL_LOGIN declares which tunnel types need a
  // one-time sign-in and the tool/status/logout commands. Status probes resolve
  // without downloading; starting a login ensures the tool (may download).
  const cliLogin = new CliLoginManager({
    specs: TUNNEL_LOGIN,
    resolveTool: (tool) => resolveToolPath(tool, toolOpts),
    ensureTool: (tool) => st_tools_ensure(tool, toolOpts),
    registerPid,
  });
  const tm = new TunnelManager({
    cacheDir: dirs.cacheDir,
    configDir: dirs.configDir,
    nodePath: opts.nodePath,
    resolveTool: async (name: string) => st_tools_ensure(name, toolOpts),
    registerPid,
    log: () => {},
    onEvent: (evt) => {
      if (evt.type === "url" && evt.url) {
        // legacy beacon entries (followTunnel on a plain DdnsEntry)
        for (const b of beacons) {
          const follow = (b as { followTunnel?: string }).followTunnel;
          if (follow !== evt.name) continue;
          void updateBeacon(
            {
              provider: b.provider,
              token: b.token,
              secret: b.secret,
              accessKeyId: b.accessKeyId,
              zoneId: (b as { zoneId?: string }).zoneId,
              username: (b as { username?: string }).username,
              password: (b as { password?: string }).password,
              zone: b.zone ?? "",
              name: b.record,
              type: ((b as { beaconType?: string }).beaconType === "TXT" ? "TXT" : "CNAME") as "CNAME" | "TXT",
              baseUrl: b.baseUrl,
            },
            evt.url,
          ).then((r) => {
            if (!r.ok) console.error(`[ddns] beacon ${b.record} update failed: ${r.error}`);
          });
        }
        // registry entries (kind:"tunnel" with followTunnel)
        if (ddnsRegistryCfg.entries?.some((e) => e.kind === "tunnel" && e.followTunnel === evt.name)) {
          void registerTunnel(ddnsRegistryCfg, { tunnelName: evt.name, url: evt.url }).then((rs) => {
            for (const r of rs) {
              for (const a of r.actions) {
                if (!a.ok) console.error(`[ddns] ${r.name} ${a.type} ${a.name} failed: ${a.error}`);
                else console.error(`[ddns] ${r.name} registered ${a.type} ${a.name} → ${a.value}`);
              }
            }
          }).catch((err) => console.error(`[ddns] tunnel registration error: ${err instanceof Error ? err.message : String(err)}`));
        }
      }
    },
  });
  for (const cfg of readTunnelConfigs(dirs.configDir)) tm.add(cfg);
  tm.hydrate(readState(cachePaths(dirs.cacheDir).stateFile).tunnels);

  // Per-expose isolated nginx gateways (one instance per expose/tunnel) +
  // shared redis singleton. Both register their ports in `internal` so
  // discovery excludes framework helpers.
  const gateways = new TunnelGatewayRegistry({
    cacheDir: dirs.cacheDir,
    registerInternal: (role, p) => {
      const nginx = role.startsWith("nginx");
      internal.register(role, { port: p, pid: 0, process: nginx ? "nginx" : role, cmdline: nginx ? "nginx" : role, addresses: ["127.0.0.1"] });
    },
    unregisterInternal: (role) => internal.unregister(role),
    registerPid,
    log: () => {},
  });
  const redis = new RedisController({ cacheDir: dirs.cacheDir, port: 0, log: () => {}, registerPid });
  // Auth provider registry — hoisted so the proxy transport's lazy provider
  // wiring (mode proxy/both) shares the SAME instances as expose() (tunnel).
  const authRegistry = new AuthRegistry(
    {
      configDir: dirs.configDir,
      cacheDir: dirs.cacheDir,
      resolveTool: async (name: string) => st_tools_ensure(name, toolOpts),
      registerInternal: (role, port) =>
        internal.register(role, { port, pid: 0, process: role, cmdline: role, addresses: ["127.0.0.1"] }),
      unregisterInternal: (role) => internal.unregister(role),
      registerPid,
      pickPort,
      nodePath: opts.nodePath,
      log: () => {},
    },
    [...(opts.authPlugins as AuthProviderFactory[]) ?? []],
  );
  // M0b-ssh: in-process ssh manager — site-scoped public-key auth for exposes
  // (provider "ssh", any protocol). The ssh gateway port is registered as
  // internal so discovery excludes it from candidate services.
  const ssh = new SshManager({ cacheDir: dirs.cacheDir });
  void loadProviderPlugins(dirs.configDir).then((plugins) => {
    for (const f of plugins) authRegistry.register(f);
  });
  // Shared proxy transport + enrollment registry (D4) — the ONLY way ports are
  // served through the wildcard proxy (mode proxy/both): a binding must exist.
  // isPortAllowed is deliberately permissive: enrollment (resolveSite) is the
  // gate, and expose already verified port ownership at enrollment time; the
  // discovery allow-list still guards the low-level st.proxy.create().
  const { primary: primaryBase, list: baseDomains } = resolveBaseDomains(dirs.configDir, opts);
  // Internal trusted-client token ring (never persisted, TTL, periodic rotation + overlap). Wired into
  // ProxyManager as gateBackend's internal bypass: requests with a valid internal token skip
  // basic/token/forward-auth and are let through (covering all vhosts). The embedder injects the current
  // token into child processes via st.internalTokens.envForChild(); the AI's curl just carries it.
  const internalRing = new InternalTokenRing(opts.internalToken ?? {});
  // Process-credential probe: an explicit verifyInternalProcess wins; autoWireProcessProbe=true
  // wires the platform probe automatically (Linux /proc reliable, macOS lsof+ps experimental, Windows unsupported).
  const verifyInternalProcess =
    opts.verifyInternalProcess ??
    (opts.autoWireProcessProbe ? createProcessProbe() : undefined);
  const proxy = new ProxyManager({
    // Shared transport: loopback only (it carries open bindings). Front proxies/tunnels
    // reach it over 127.0.0.1; portmap/ipv6 use their own dedicated dual-stack managers.
    listenHost: "127.0.0.1",
    suffixes: DEFAULT_SUFFIXES,
    baseDomain: primaryBase,
    baseDomains,
    basePath: (opts.deployBasePath ?? "").replace(/\/+$/, ""),
    serviceBasePath: opts.serviceBasePath,
    registry: authRegistry,
    getSites: () => readSites(dirs.configDir),
    // IP:port direct access (the external entry point of mode portmap) — only hits enrolled open bindings;
    // enrollment (D4) and auth apply as usual, so the security surface does not grow.
    allowIpDirect: true,
    // persist enrollments (mode proxy/both) to state.json — the daemon restores
    // them on restart (P4). The arrow captures `proxy` (assigned after this
    // constructor returns; only ever invoked on later addBinding/removeBinding).
    onChange: () => _updateState(cachePaths(dirs.cacheDir).stateFile, (s) => {
      s.bindings = proxy.persisted();
    }),
    isPortAllowed: () => true,
    transformResponse: opts.transformResponse,
    verifyInternalToken: (auth) => internalRing.verify(auth),
    verifyInternalProcess,
    registerInternal: (role, p) => internal.register(role, { port: p, pid: 0, process: role, cmdline: role, addresses: ["127.0.0.1"] }),
    log: () => {},
  });
  // In-memory record of exposes made in THIS process lifecycle
/** Register a portmap/tunnel outcome from an expose's own ddns option.
 *  Resolves the profile/inline config and writes the records directly
 *  (no entry-matching — the expose itself IS the binding). */
async function registerExposeDdns(
  ddns: NonNullable<ExposeOptions["ddns"]>,
  info: { kind: "portmap" | "tunnel" | "ipv6"; externalIp?: string; externalPort?: number; url?: string },
): Promise<{ name: string; actions: Array<{ type: "A" | "AAAA" | "CNAME" | "TXT"; name: string; value: string; ok: boolean; error?: string }> } | null> {
  const { readRegistryConfig, resolveEntry, urlHost } = await import("./ddns-registry.ts");
  const { setBeacon, upsertRecord, resolvePublicIp } = await import("@aiti-ai/ddns");
  const cfg = readRegistryConfig(dirs.configDir);
  const entry: RegistrationEntry = {
    name: ddns.profile ?? ddns.providerProfile ?? "expose",
    profile: ddns.profile,
    providerProfile: ddns.providerProfile,
    provider: ddns.provider,
    token: ddns.token,
    secret: ddns.secret,
    accessKeyId: ddns.accessKeyId,
    zoneId: ddns.zoneId,
    username: ddns.username,
    password: ddns.password,
    zone: ddns.zone,
    record: ddns.record,
    txtName: ddns.txtName,
    kind: info.kind,
  };
  const resolved = resolveEntry(cfg, entry);
  if (!resolved) {
    return { name: "expose", actions: [{ type: "A", name: "?", value: "", ok: false, error: "unresolved ddns profile (check profile/providerProfile/zone)" }] };
  }
  const actions: Array<{ type: "A" | "AAAA" | "CNAME" | "TXT"; name: string; value: string; ok: boolean; error?: string }> = [];
  const provider = resolved.provider as never;
  const zone = resolved.zone;
  const base = resolved.record || `${entry.name}.${zone}`;
  const doWrite = async (type: "A" | "AAAA" | "CNAME" | "TXT", name: string, value: string) => {
    try {
      // A / AAAA are address records and go through upsert; CNAME/TXT are beacons.
      if (type === "A" || type === "AAAA") await upsertRecord(provider, zone, { type, name, value });
      else await setBeacon({ provider, zone, name, type, value });
      actions.push({ type, name, value, ok: true });
    } catch (err) {
      actions.push({ type, name, value, ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  };
  if (info.kind === "portmap" && info.externalIp) {
    if (ddns.ip) await doWrite("A", base, info.externalIp);
    if (ddns.aaaa) {
      const v6 = await resolvePublicIp(6);
      if (v6) await doWrite("AAAA", base, v6);
      else actions.push({ type: "AAAA", name: base, value: "", ok: false, error: "no IPv6 public address detected" });
    }
    if (ddns.txt) await doWrite("TXT", resolved.txtName || base, `${info.externalIp}:${info.externalPort}`);
  }
  if (info.kind === "ipv6" && info.externalIp) {
    // IPv6 direct: AAAA = public v6 address (directly usable, no probe needed); TXT = [v6]:port.
    // CNAME does not apply — CNAME must point to a domain, not an IP literal (there is no domain to point to).
    if (ddns.aaaa) await doWrite("AAAA", base, info.externalIp);
    if (ddns.txt) await doWrite("TXT", resolved.txtName || base, `[${info.externalIp}]:${info.externalPort}`);
  }
  if (info.kind === "tunnel" && info.url) {
    if (ddns.cname) await doWrite("CNAME", base, urlHost(info.url));
    if (ddns.txtUrl) await doWrite("TXT", resolved.txtName || base, info.url);
  }
  return { name: ddns.profile ?? ddns.providerProfile ?? "expose", actions };
}

const authExposeFn = async (port: number, o: Omit<ExposeOptions, "port"> = {}) => {
// per-call false tightens; per-call true can't loosen the instance/
// env/config ban (sticky) — exposeFlow re-resolves with env+config
const effAllowNone = o.allowAuthNone === false ? false : allowAuthNone;
// Global static injection (tunnel nginx path) — a per-expose inject argument wins
const effInject = o.inject ?? opts.inject;
const r = await exposeFlow(port, { ...o, inject: effInject, allowAuthNone: effAllowNone, port }, {
  configDir: dirs.configDir,
  cacheDir: dirs.cacheDir,
  resolveTool: async (name: string) =>
    // per-expose param beats the shared toolOpts (env > config fallback)
    o.allowToolDownload !== undefined
      ? st_tools_ensure(name, { ...toolOpts, allowToolDownload: o.allowToolDownload })
      : st_tools_ensure(name, toolOpts),
  internal,
  tunnels: tm,
  auth: authRegistry,
  gateways,
  proxy,
  redis,
  registerPid,
  onTunnelStop: unregisterExposeHost,
  log: () => {},
  // M0b-ssh: site-scoped public-key auth — auto-provision the site's
  // backing ssh domain (port auto-allocated) and resolve its port.
  sshEnsureDomain: async (site, forwardPort) => {
    const domain = site === "default" ? "default" : site;
    const existing = ssh.get(domain);
    try {
      const info = existing ?? (await ssh.ensure({ domain, site, forwardPort, sshPort: 0 }));
      return { port: info.port, created: !existing };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`ssh auth: cannot provision site "${site}": ${msg}`);
    }
  },
  sshRemoveDomain: async (site) => {
    const domain = site === "default" ? "default" : site;
    try {
      if (ssh.get(domain)) await ssh.remove(domain);
    } catch { /* best effort */ }
  },
  sshGatewayPort: (domain) => ssh.get(domain)?.port,
});
// record this expose's metadata for the lifecycle display (proxy-mode
// records have no tunnel → synthetic key `proxy:port:label`; portmap-mode
// records carry mode + portmap detail so the UI can tell them apart)
exposes.set(r.tunnel || `proxy:${port}:${r.label ?? ""}`, {
  port,
  mode: r.mode,
  tunnelName: r.tunnel || undefined,
  tunnelType: o.tunnelType,
  // ssh provider: the raw tcp tunnel records no provider on the
  // result — surface "ssh" so the UI/registry display it correctly.
  provider: o.provider === "ssh" || o.auth === "ssh" ? "ssh" : r.provider,
  loginUrl: r.loginUrl,
  protocol: r.protocol,
  host: r.url ? new URL(r.url).host : undefined,
  site: r.site ?? o.site,
  label: r.label,
  localUrl: r.localUrl,
  baseUrl: r.baseUrl,
  domainUrl: r.domainUrl,
  portmap: r.portmap,
  ipv6: r.ipv6,
  phoneAccess: r.phoneAccess,
  upstream: o.upstream,
  startedAt: Date.now(),
  });
  // DDNS dimension 2: registration bound to THIS expose — if the expose
  // carries a `ddns` option (profile + actions), register the portmap or
  // tunnel outcome to DNS records. Results are written back onto the
  // exposes record so the UI shows what this port registered.
  const ddnsOpt = o.ddns;
  if (ddnsOpt && (r.mode === "portmap" || r.mode === "ipv6" || r.url)) {
    void (async () => {
      try {
        const res = ddnsOpt.profile || ddnsOpt.providerProfile || ddnsOpt.provider
          ? await registerExposeDdns(ddnsOpt, {
              kind: r.mode === "portmap" ? "portmap" : r.mode === "ipv6" ? "ipv6" : "tunnel",
              externalIp: r.portmap?.externalIp ?? r.ipv6?.address,
              externalPort: r.portmap?.externalPort ?? r.ipv6?.transportPort,
              url: r.url ?? undefined,
            })
          : null;
        if (res?.actions?.length) {
          // write back onto the exposes record (find by port+label)
          for (const [k, v] of exposes) {
            if (v.port === port && (v.label ?? "") === (o.label ?? "")) {
              v.ddns = { profile: ddnsOpt.profile ?? ddnsOpt.providerProfile, actions: res.actions };
              break;
            }
          }
          for (const a of res.actions) {
            if (!a.ok) console.error(`[ddns] ${res.name} ${a.type} ${a.name} failed: ${a.error}`);
            else console.error(`[ddns] ${res.name} registered ${a.type} ${a.name} → ${a.value}`);
          }
        }
      } catch (err) {
        console.error(`[ddns] registration error: ${err instanceof Error ? err.message : String(err)}`);
      }
    })();
  }
  return r;
};

  // Exposes made in this process lifecycle (port + tunnel type + auth
  // provider + url), for display. Not persisted across restarts.
  const exposes = new Map<string, { port: number; mode?: string; tunnelName?: string; tunnelType?: string; provider?: string; loginUrl?: string; protocol?: string; host?: string; site?: string; label?: string; localUrl?: string; baseUrl?: string; domainUrl?: string; portmap?: { backend: string; gateway: string; externalIp: string; externalPort: number; internalPort: number; leaseSeconds: number }; ipv6?: { address: string; transportPort: number; addresses: string[] }; phoneAccess?: PhoneAccessInfo; upstream?: UpstreamRequestOverride; ddns?: { profile?: string; actions: Array<{ type: string; name: string; value: string; ok: boolean; error?: string }> }; startedAt?: number }>();

  /** Stop the per-expose isolated nginx gateway attached to an expose/tunnel. */
  const unregisterExposeHost = async (name: string): Promise<void> => {
    try { await gateways.stop(name); } catch { /* best effort */ }
  };

  return {
    dirs,
    internal,
    discovery: {
      discoverPorts(o: DiscoveryOptions = {}) {
        return [...discoverServicePorts(internal, o).values()];
      },
      getPorts(o: DiscoveryOptions = {}) {
        return getServicePorts(internal, o);
      },
      isPortAllowed(port: number) {
        return isServicePortAllowed(internal, port);
      },
    },
    daemon: {
      status: () => daemonStatus(dirs.cacheDir),
      start: (o) => startDaemon(dirs.cacheDir, { ...o, configDir: dirs.configDir, nodePath: opts.nodePath }),
      stop: () => stopDaemon(dirs.cacheDir),
      request: <T>(method: string, params?: unknown, timeoutMs = 5_000) =>
        requestDaemon<T>(dirs.cacheDir, method, params, timeoutMs),
      /** Same as request(), but a daemon-side failure throws with its message
       *  instead of collapsing to null (used where the reason must be shown). */
      requestOrThrow: <T>(method: string, params?: unknown, timeoutMs = 5_000) =>
        requestDaemon<T>(dirs.cacheDir, method, params, timeoutMs, { throwOnError: true }),
    },
    setServiceLabel: async (port: number, label: string) => {
      const trimmed = String(label ?? "").trim().slice(0, 80);
      // The daemon is the writer of state.json (preferred); when absent (embedded) this process writes directly
      const viaDaemon = await requestDaemon<{ ok?: boolean }>(dirs.cacheDir, "port.label.set", { port, label: trimmed }, 5_000).catch(() => null);
      if (viaDaemon === null) {
        const { updateState } = await import("./state.ts");
        const { cachePaths } = await import("./config.ts");
        updateState(cachePaths(dirs.cacheDir).stateFile, (st: { serviceLabels?: Record<string, string> }) => {
          st.serviceLabels ??= {};
          if (trimmed) st.serviceLabels[String(port)] = trimmed;
          else delete st.serviceLabels[String(port)];
        });
      }
      return { port, label: trimmed || undefined };
    },
    portmap: {
      probe: (o?: { gateway?: string; ssdpTimeoutMs?: number }) => portmapProbe(o),
      list: () =>
        listPortmaps().map(({ key, mapping, externalIp }) => ({
          key,
          backend: mapping.backend,
          gateway: mapping.gateway,
          externalIp,
          externalPort: mapping.externalPort,
          internalPort: mapping.internalPort,
        })),
      stop: (key: string) => stopPortmap(key),
    },
    ipv6: {
      diagnose: () => ipv6Diagnose(),
      detect: (prefer?: string) => detectPublicIpv6(prefer),
      list: () => listIpv6Transports(),
      stop: (key: string) => stopIpv6Transport(key),
    },
    tools: {
      ensure: (name: string) => {
        const def = TOOLS[name];
        if (!def) throw new Error(`unknown tool: ${name} (known: ${Object.keys(TOOLS).join(", ")})`);
        return ensureTool(def, toolOpts);
      },
      resolve: (name: string) => resolveToolPath(name, toolOpts),
      list: () =>
        Object.entries(TOOLS).map(([name, def]) => {
          const probed = probeTool(def, toolOpts);
          return { name, path: probed?.path ?? null, source: probed?.source ?? null };
        }),
      allowDownload: () => allowToolDownload,
      setAllowDownload: (allowed: boolean) => {
        // git-config style: persist to service-tunnels.json. Reads keep the
        // priority params > env > file > default, so per-expose params still
        // win; the file is the durable default, not a hard dependency.
        allowToolDownload = !!allowed;
        toolOpts.allowToolDownload = allowToolDownload;
        try {
          const f = readConfigFile(dirs.configDir);
          f.allowToolDownload = allowToolDownload;
          writeConfigFile(dirs.configDir, f);
        } catch {
          // config write failures must not break the toggle
        }
      },
    },
    proxy: {
      create: (o: Omit<ProxyOptions, "internal"> = {}) =>
        createProxyServer({
          ...o,
          isPortAllowed:
            o.isPortAllowed ??
            ((port: number) =>
              getServicePorts(internal, { force: o.refresh, rootPid: o.rootPid }).some(
                (p) => p.port === port,
              )),
        }),
      parseHost: (host: string | undefined) => proxy.parseHost(host),
      resolve: (input) => proxy.resolve(input),
      // P2: shared transport + enrollment registry (D4) — mode proxy/both
      start: (o: { port?: number; refresh?: boolean; rootPid?: number } = {}) =>
        proxy.start(o.port),
      stop: () => proxy.stop(),
      status: () => proxy.status(),
      bindings: () => proxy.bindings(),
      addBinding: (b: ProxyBinding) => proxy.addBinding(b),
      removeBinding: (port: number, label: string) => proxy.removeBinding(port, label),
      restore: (bindings: ProxyBinding[]) => proxy.restore(bindings),
      persisted: () => proxy.persisted(),
      // Open-binding high-level API (single source of truth: the persisted binding)
      enroll: (port: number, opts = {}) => {
        const existing = proxy.bindings().find((b) => b.port === port && b.label === "");
        const serviceBasePath = opts.serviceBasePath !== undefined
          ? (opts.serviceBasePath === "" ? undefined : opts.serviceBasePath)
          : existing?.serviceBasePath;
        proxy.addBinding({
          port,
          label: "",
          site: "default",
          provider: "",
          ...(serviceBasePath !== undefined ? { serviceBasePath } : {}),
        });
      },
      unenroll: (port: number) => {
        proxy.removeBinding(port, "");
      },
      enrolled: () => proxy.bindings()
        .filter((b) => b.label === "" && b.site === "default" && b.provider === "")
        .map((b) => ({ port: b.port, ...(b.serviceBasePath !== undefined ? { serviceBasePath: b.serviceBasePath } : {}) })),
    },
    tunnels: (() => {
      const persistState = () => {
        const { updateState } = require_state();
        updateState(cachePaths(dirs.cacheDir).stateFile, (s) => {
          s.tunnels = tm.persisted();
        });
      };
      return {
        configs: () => readTunnelConfigs(dirs.configDir),
        saveConfigs: (cfgs: TunnelConfig[]) => writeTunnelConfigs(dirs.configDir, cfgs),
        add: (cfg: TunnelConfig) => {
          tm.add(cfg);
          const all = readTunnelConfigs(dirs.configDir);
          const idx = all.findIndex((c) => c.name === cfg.name);
          if (idx >= 0) all[idx] = cfg;
          else all.push(cfg);
          writeTunnelConfigs(dirs.configDir, all);
        },
        remove: (name: string) => {
          tm.remove(name);
          writeTunnelConfigs(dirs.configDir, readTunnelConfigs(dirs.configDir).filter((c) => c.name !== name));
        },
        list: () => tm.list(),
        get: (name: string) => tm.get(name),
        start: async (name: string) => {
          const info = await tm.start(name);
          persistState();
          return info;
        },
        stop: async (name: string) => {
          const ex = exposes.get(name);
          if (ex && !ex.tunnelName) {
            // proxy-mode expose (no tunnel): drop the binding + record
            proxy.removeBinding(ex.port, ex.label ?? "");
            exposes.delete(name);
            await unregisterExposeHost(name);
            persistState();
            return;
          }
          await tm.stop(name);
          persistState();
          await unregisterExposeHost(name);
          // TODO-1 (fail-clean): stopping an ssh provider expose → clean up the backing ssh domain
          // (only when the site has no other running ssh expose, to avoid breaking a shared domain).
          if (ex?.provider === "ssh" && ex.site) {
            const others = [...exposes.values()].filter(
              (e) => e !== ex && e.provider === "ssh" && e.site === ex.site,
            );
            if (!others.length) {
              try { if (ssh.get(ex.site)) await ssh.remove(ex.site); } catch { /* best effort */ }
            }
          }
        },
        stopAll: async () => {
          for (const name of [...exposes.keys()]) await unregisterExposeHost(name);
          await tm.stopAll();
          persistState();
        },
        hydrate: () => tm.hydrate(readState(cachePaths(dirs.cacheDir).stateFile).tunnels),
        tcpSupport: () => {
          const fixed: TunnelType[] = ["ssh"]; // resolved via PATH, not TOOLS
          const fromTools = (Object.keys(TOOLS) as TunnelType[]).filter((t) => tunnelSupportsTcp(t));
          // custom command tunnels (env-registered) are assumed tcp-capable
          const custom = Object.keys(customTunnelTemplates());
          return [...new Set([...fixed, ...fromTools, ...custom])];
        },
      };
    })(),
    auth: (() => {
      // registry is hoisted (shared with the proxy transport's lazy wiring)
      const registry = authRegistry;
      return {
        providers: () => (allowAuthNone ? ["none", ...registry.list()] : [...registry.list()]),
        noneAllowed: () => allowAuthNone,
        registerProvider: (f: AuthProviderFactory) => registry.register(f),
        expose: authExposeFn,
        userManagers: () => registry.userManagers(),
        tokenManagers: () => registry.tokenManagers(),
        totpProviders: () => registry.totpProviders(),
        totpEnroll: async (name: string, provider?: string, site?: string, label?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as {
            totpEnroll(n: string, label?: string): Promise<{ secret: string; otpauthUrl: string; label: string }>;
          };
          return mgr.totpEnroll(name, label);
        },
        totpDefaultLabel: async (name: string, provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as {
            defaultTotpLabel?(n: string): string;
          };
          if (!mgr.defaultTotpLabel) throw new Error(`provider ${provider ?? "portal"} has no default TOTP label`);
          return { label: mgr.defaultTotpLabel(name) };
        },
        totpDisable: async (name: string, provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as {
            totpDisable(n: string): Promise<void>;
          };
          await mgr.totpDisable(name);
        },
        totpStatus: async (name: string, provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as {
            totpStatus(n: string): Promise<{ enrolled: boolean; pending: boolean }>;
          };
          return mgr.totpStatus(name);
        },
        totpActivate: async (name: string, code: string, provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as {
            totpActivate(n: string, code: string): Promise<{ activated: boolean }>;
          };
          return mgr.totpActivate(name, code);
        },
        biometricProviders: () => registry.biometricProviders(),
        /** Admin-side support: make sure the face browser assets (face-api.js + models, ~8.4MB) are downloaded;
         *  returns the asset dir + file list (loaded by the admin UI capture page; served by the host). */
        biometricAssetsEnsure: async (): Promise<{ dir: string; files: string[] }> => {
          const { faceAssetsDir, FACE_ASSETS } = await import("./providers/portal.ts");
          const dir = faceAssetsDir(dirs.cacheDir);
          const { mkdirSync } = await import("node:fs");
          mkdirSync(dir, { recursive: true });
          const inst = registry.create("portal", { biometrics: true } as never, "default") as unknown as { ensureFaceAssets?: () => Promise<void> };
          await inst.ensureFaceAssets?.();
          return { dir, files: FACE_ASSETS.map((a: { file: string }) => a.file) };
        },
        biometricStatus: async (name: string, provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          return mgr.biometricStatus(name);
        },
        biometricEnrollFace: async (name: string, samples: number[][], provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          return mgr.biometricEnrollFace(name, samples);
        },
        biometricVerifyFace: async (name: string, vectors: number[][], provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          return mgr.biometricVerifyFace(name, vectors);
        },
        biometricEnrollVoice: async (name: string, utterances: number[][], provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          return mgr.biometricEnrollVoice(name, utterances);
        },
        biometricVerifyVoice: async (name: string, vectors: number[][], provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          return mgr.biometricVerifyVoice(name, vectors);
        },
        biometricEnrollTicket: async (name: string, method: "face" | "voice", provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          return mgr.biometricEnrollTicket(name, method);
        },
        biometricEnrollUrl: async (name: string, method: "face" | "voice", provider?: string, site?: string) => {
          // Admin-side "enable face/voice" is one step: when the portal is not running (or biometrics
          // are off), start it on demand — drop the cached instance → rebuild with biometrics:true → start()
          // (downloads the face assets ~8.4MB on first use) → sign a ticket + capture-page URL.
          // Signing a ticket only needs the secret + user db; the portal is started only to serve the browser capture page.
          let mgr = registry.userManager(provider ?? "portal", site) as unknown as
            import("./auth-provider.ts").BiometricManager & { port?: number; basePath?: string };
          const port0 = mgr.port ?? 0;
          if (!port0 || port0 <= 0) {
            // Start on demand: reuse all of the site's provider config (sites.json providerParams
            // + deployBasePath — same merge rules as expose.ts), layer biometrics:true on top,
            // rebuild the instance and start it (downloads the face assets ~8.4MB on first use).
            const pType = provider ?? "portal";
            const sitesCfg: Record<string, { name: string; providerParams?: Record<string, unknown>; policy?: string }> = readSites(dirs.configDir) as never;
            const siteCfg = sitesCfg?.[site ?? "default"];
            const { unflattenParams: unflat } = await import("./expose.ts");
            await registry.evict(pType, site);
            const recreated = registry.create(
              pType,
              {
                ...unflat(siteCfg?.providerParams ?? {}),
                biometrics: true,
                deployBasePath: proxy.basePath || undefined,
                policy: siteCfg?.policy,
              } as never,
              site,
            );
            mgr = recreated as unknown as typeof mgr;
            // basePath decision chain matches expose.ts: a portal forward-auth gateway must have a
            // non-empty basePath (the server routes by BASE+path; an empty string falls into the SPA fallback →
            // authz probe 404). Defaults to the provider's self-reported random name.
            const pAny = recreated as unknown as {
              basePath?: string; defaultBasePath?: () => string;
              capabilities?: { nestedBasePath?: boolean };
              setBasePath?: (p: string) => Promise<void> | void;
            };
            if (!pAny.basePath) {
              const bp = pAny.defaultBasePath?.() ?? `/${pType}`;
              const nested = pAny.capabilities?.nestedBasePath === true;
              const deploy = proxy.basePath || "";
              const merged = nested && deploy ? deploy.replace(/\/+$/, "") + bp : bp;
              await pAny.setBasePath?.(merged);
            }
            await (recreated as unknown as { start: () => Promise<unknown> }).start();
          }
          const t = await mgr.biometricEnrollTicket(name, method);
          const port = (mgr as { port?: number }).port ?? 0;
          return { ...t, url: `http://127.0.0.1:${port}${(mgr as { basePath?: string }).basePath ?? ""}/enroll?m=${method}&t=${encodeURIComponent(t.token)}` };
        },
        biometricDisable: async (name: string, method: "face" | "voice", provider?: string, site?: string) => {
          const mgr = registry.userManager(provider ?? "portal", site) as unknown as import("./auth-provider.ts").BiometricManager;
          await mgr.biometricDisable(name, method);
        },
        providerOrder: () => {
          const KNOWN = ["authelia", "portal", "basic", "token", "oauth2-proxy"];
          const list = registry.list();
          const metas = authProviderMetas(dirs.configDir);
          // OAuth2 variants: configured ones first (credentials already carried by the config profile), then registration order
          const variants = list
            .filter((p) => metas[p]?.kind === "oauth2-variant")
            .sort((a, b) => Number(metas[b]?.configured) - Number(metas[a]?.configured));
          const rest = list.filter((p) => !KNOWN.includes(p) && metas[p]?.kind !== "oauth2-variant");
          return [...KNOWN.filter((p) => list.includes(p)), ...variants, ...rest];
        },
        defaultProvider: () => {
          // portal is the platform-agnostic default; authelia only when the
          // tool is present and explicitly preferred by callers iterating order
          const order = ["portal", "authelia", "basic", "token", "oauth2-proxy"].filter((p) => registry.list().includes(p));
          for (const p of order) {
            // authelia ships no Windows binary and needs the tool present
            if (p === "authelia" && (platform() === "win32" || !resolveToolPath("authelia", toolOpts))) continue;
            return p;
          }
          return "portal";
        },
        users: async (provider = "all", site = "default") => {
          const targets = resolveUserTargets(registry, provider);
          const out: { provider: string; users: AuthUser[] }[] = [];
          for (const t of targets) out.push({ provider: t, users: await registry.userManager(t, site).listUsers() });
          return out;
        },
        addUser: async (name: string, password: string, opts: { provider?: string | string[]; site?: string; displayName?: string } = {}) => {
          const targets = resolveUserTargets(registry, opts.provider);
          for (const t of targets) await registry.userManager(t, opts.site).addUser(name, password, opts.displayName);
          return targets;
        },
        setUserPassword: async (name: string, password: string, provider?: string | string[], site?: string) => {
          const targets = resolveUserTargets(registry, provider);
          const done: string[] = [];
          for (const t of targets) {
            try {
              await registry.userManager(t, site).setUserPassword(name, password);
              done.push(t);
            } catch (err) {
              // The provider has no such user → skip (the user exists in only one of the providers)
              if (!(err instanceof Error) || !/not (found|registered)|no such user/i.test(err.message)) throw err;
            }
          }
          if (!done.length) throw new Error(`user ${name} not registered`);
          return done;
        },
        setDisplayName: async (name: string, displayName: string, provider?: string | string[], site?: string) => {
          const targets = resolveUserTargets(registry, provider);
          const done: string[] = [];
          for (const t of targets) {
            try {
              await registry.userManager(t, site).setDisplayName(name, displayName);
              done.push(t);
            } catch (err) {
              // Providers such as basic that do not support displayName → skip ("not support");
              // user does not exist → skip (may exist only in another provider)
              if (!(err instanceof Error) || !/not (found|registered)|no such user|not support/i.test(err.message)) throw err;
            }
          }
          if (!done.length) throw new Error(`no provider supports display names for user ${name}`);
          return done;
        },
        removeUser: async (name: string, provider?: string | string[], site?: string) => {
          const targets = resolveUserTargets(registry, provider);
          const done: string[] = [];
          for (const t of targets) {
            try {
              await registry.userManager(t, site).removeUser(name);
              done.push(t);
            } catch (err) {
              if (!(err instanceof Error) || !/not (found|registered)|no such user/i.test(err.message)) throw err;
            }
          }
          if (!done.length) throw new Error(`user ${name} not registered`);
          return done;
        },
        // —— token management (same shape as users: isolated per site, see TokenManager) ——
        tokens: async (provider = "all", site = "default") => {
          const targets = resolveUserTargets(registry, provider, (r) => r.tokenManagers(), "token management");
          const out: { provider: string; tokens: AuthToken[] }[] = [];
          for (const t of targets) out.push({ provider: t, tokens: await registry.tokenManager(t, site).listTokens() });
          return out;
        },
        createToken: async (opts: { description?: string; expiresAt?: number | null; provider?: string; site?: string } = {}) => {
          const targets = resolveUserTargets(registry, opts.provider, (r) => r.tokenManagers(), "token management");
          const out: { provider: string; token: AuthToken }[] = [];
          for (const t of targets) out.push({ provider: t, token: await registry.tokenManager(t, opts.site ?? "default").createToken({ description: opts.description, expiresAt: opts.expiresAt }) });
          return out;
        },
        revokeToken: async (id: string, provider?: string | string[], site?: string) => {
          const targets = resolveUserTargets(registry, provider, (r) => r.tokenManagers(), "token management");
          for (const t of targets) await registry.tokenManager(t, site).revokeToken(id);
          return targets;
        },
        server: {
          start: async (o: { site?: string; port?: number; basePath?: string; policy?: "one_factor" | "two_factor" | "deny"; secretFile?: string; host?: string; trustProxy?: boolean } = {}) => {
            const site = o.site ?? "default";
            // Auth-only mode persists the session key by default (no mass logout on systemd restart) — session.secret
            // in the site storage dir (0600). Same siteOpts storage as userManager.
            const storageDir = site === "default"
              ? join(dirs.cacheDir, "tmp", "portal")
              : join(dirs.cacheDir, "tmp", "sites", site, "portal");
            const secretFile = o.secretFile ?? join(storageDir, "session.secret");
            const inst = registry.create(
              "portal",
              {
                port: o.port,
                basePath: o.basePath,
                policy: o.policy,
                secretFile,
                host: o.host,
                trustProxy: o.trustProxy,
              } as never,
              site,
            ) as unknown as PortalAuthProviderLike;
            if (inst.status().running) {
              return { running: true, port: inst.port, basePath: inst.basePath, site };
            }
            // basePath decision chain matches expose: explicit > site config > provider default random name
            const sitesCfg: Record<string, { basePath?: string }> = readSites(dirs.configDir) as never;
            const siteCfg = sitesCfg?.[site];
            if (!inst.basePath) {
              const bp = o.basePath ?? siteCfg?.basePath ?? inst.defaultBasePath?.() ?? "/portal";
              await inst.setBasePath?.(bp);
            }
            await inst.prepare();
            const st = await inst.start();
            return { running: st.running, port: inst.port, basePath: inst.basePath, site };
          },
          stop: async (site = "default") => {
            await registry.evict("portal", site);
          },
          status: (site = "default") => registry.siteStatus(site),
        },
      };
    })(),
    /** Auth realms (sites) — independent provider instances + user dbs. */
    sites: (() => {
      const all = (): Record<string, SiteConfig> => readSites(dirs.configDir);
      return {
        list: (): SiteInfo[] => {
          const sites = all();
          const names = new Set(["default", ...Object.keys(sites)]);
          const out: SiteInfo[] = [];
          for (const name of names) {
            const cfg = sites[name] ?? defaultSiteConfig();
            const status = authRegistry.siteStatus(name);
            out.push({ ...cfg, running: status.running, port: status.port, hosts: [] });
          }
          return out;
        },
        get: (name: string): SiteInfo | undefined => {
          const cfg = name === "default" ? defaultSiteConfig() : all()[name];
          if (!cfg) return undefined;
          const status = authRegistry.siteStatus(name);
          return { ...cfg, running: status.running, port: status.port, hosts: [] };
        },
        add: (name: string, cfg: Omit<SiteConfig, "name">): void => {
          validateSiteName(name);
          const sites = all();
          sites[name] = { ...cfg, name };
          writeSites(dirs.configDir, sites);
        },
        remove: (name: string): void => {
          validateSiteName(name);
          const sites = all();
          if (!sites[name]) throw new Error(`site ${name} not registered`);
          delete sites[name];
          writeSites(dirs.configDir, sites);
        },
      };
    })(),
    /** Site-scoped ssh public-key auth (M0b-ssh) — domain = site, port
     *  auto-allocated; keys managed per domain (per site). */
    ssh: {
      list: () => ssh.list(),
      get: (domain: string) => ssh.get(domain),
      ensure: (cfg: SshDomainConfig) => ssh.ensure(cfg),
      create: (cfg: SshDomainConfig) => ssh.create(cfg),
      remove: (domain: string) => ssh.remove(domain),
      start: (domain: string) => ssh.start(domain),
      stop: (domain: string) => ssh.stop(domain),
      keys: {
        list: (domain: string) => ssh.listKeys(domain),
        add: (domain: string, publicKey: string) => ssh.addKey(domain, publicKey),
        generate: (domain: string, opts?: { type?: "ed25519" | "rsa" | "ecdsa"; bits?: number; comment?: string; count?: number }) => ssh.generateKey(domain, opts),
        remove: (domain: string, fingerprint: string) => ssh.removeKey(domain, fingerprint),
      },
    },
    /** Parameter presets (Presets, TODO-2) — config read/write + AES-256-GCM encryption. */
    presets: {
      list: (kind: PresetKind, type?: string) => listPresets(readConfigFile(dirs.configDir), kind, type, loadPresetsKey(dirs.cacheDir)),
      get: (kind: PresetKind, type: string, name: string) => getPreset(readConfigFile(dirs.configDir), kind, type, name, loadPresetsKey(dirs.cacheDir)),
      save: (kind: PresetKind, type: string, name: string, params: Record<string, string | number | boolean | undefined>) => {
        const f = readConfigFile(dirs.configDir);
        savePreset(f, kind, type, name, params, loadPresetsKey(dirs.cacheDir));
        writeConfigFile(dirs.configDir, f);
        return getPreset(f, kind, type, name, loadPresetsKey(dirs.cacheDir))!;
      },
      remove: (kind: PresetKind, type: string, name: string) => {
        const f = readConfigFile(dirs.configDir);
        const removed = removePreset(f, kind, type, name);
        if (removed) writeConfigFile(dirs.configDir, f);
        return removed;
      },
      summary: presetSummary,
    },
    /** self-expose (TODO-5): the host exposes its own ports + allowlocal/allowHost gates.
     *  The allowlocal baseline comes from env SERVICE_TUNNELS_EXPOSE (default true). */
    self: (() => {
      const baseline = parseExposeEnv(process.env.SERVICE_TUNNELS_EXPOSE);
      const gate = createSelfGate(baseline?.allowlocal ?? true, baseline?.allowHost ?? []);
      const selfApi = {
        exposeSelf: (opts: SelfExposeOptions) => exposeSelfFlow(authExposeFn, opts),
        maybeExposeSelf: (env?: string) => maybeExposeSelfFlow({ self: selfApi, authExpose: authExposeFn }, env),
        allowLocal: () => gate.allowLocal(),
        setAllowLocalTemporary: (v: boolean, ttlMs: number) => gate.setAllowLocalTemporary(v, ttlMs),
        confirmAllowLocal: (v: boolean) => gate.confirmAllowLocal(v),
        getAllowLocalPending: () => gate.getAllowLocalPending(),
        allowHosts: () => gate.allowHosts(),
        setAllowHosts: (hosts: string[]) => gate.setAllowHosts(hosts),
        isDirectAccessAllowed: (host: string | undefined) => gate.isDirectAccessAllowed(host),
      };
      return selfApi;
    })(),
    /** Internal trusted-client bypass (in-memory rotating token, never persisted). The host injects it into child processes,
     *  child requests carrying `Authorization: Bearer $ST_INTERNAL_TOKEN` are let through
     *  (gateBackend's internal bypass, covering all vhosts). */
    internalTokens: {
      currentToken: () => internalRing.currentToken(),
      envForChild: () => internalRing.envForChild(),
      verify: (authorization: string | undefined) => internalRing.verify(authorization),
      rotate: () => internalRing.rotate(),
      status: () => internalRing.status(),
      stop: () => internalRing.stop(),
    },
    /** Provider/tunnel parameter schemas — data-driven forms for clients
     *  (host renders inputs from these; no client changes per provider).
     *  lang: "zh" returns localized (Chinese) strings; default/en returns
     *  the English data defaults. */
    schemas: {
      tunnels: (lang?: string) => localizeSchemas(tunnelParamSchemas(), resolveLang(lang)),
      tunnel: (type: string, lang?: string) => localizeSpecs(tunnelParamSchema(type), resolveLang(lang)),
      tunnelGroups: (lang?: string) => localizeTunnelGroups(lang),
      metas: () => tunnelMetas(),
      authProviders: async (lang?: string) => localizeSchemas(await authProviderSchemas(dirs.configDir), resolveLang(lang)),
      authMetas: () => authProviderMetas(dirs.configDir),
      /** Schema contract versions — clients assert compatibility (adaptation-kit §5). */
      versions: () => ({ tunnel: TUNNEL_SCHEMAS_VERSION, auth: AUTH_SCHEMAS_VERSION }),
    },
    login: {
      targets: () => cliLogin.targets(),
      status: (target) => cliLogin.status(target),
      state: (target) => cliLogin.state(target),
      start: (target, o) => cliLogin.start(target, o),
      cancel: (target) => cliLogin.cancel(target),
      logout: (target) => cliLogin.logout(target),
      subscribe: (cb) => cliLogin.subscribe(cb),
    },
    state: () => readState(cachePaths(dirs.cacheDir).stateFile),
    shutdown: async () => {
      try { cliLogin.stop(); } catch { /* best effort */ }
      await tm.stopAll();
      try { await authRegistry.stopAll(); } catch {}
      try { await gateways.stopAll(); } catch {}
      try { await redis.stop(); } catch {}
      try { await proxy.stop(); } catch {}
      try { internalRing.stop(); } catch {}
      // M0b-ssh: stop the in-process site ssh gateways so the listener closes
      for (const d of ssh.list()) {
        try { await ssh.stop(d.domain); } catch { /* best effort */ }
      }
    },
    /** Exposes made in this process lifecycle (port + tunnel type + auth
     *  provider + url + running + startedAt), for display. Not persisted
     *  (daemon persists its own registry for the UI — M0b). */
    exposes: () =>
      [...exposes.entries()].map(([name, m]) => {
        const tun = m.tunnelName ? tm.get(m.tunnelName) : null;
        const logs = m.tunnelName ? gateways.logPaths(m.tunnelName) : null;
        return {
          name,
          port: m.port,
          tunnelType: m.tunnelType,
          provider: m.provider,
          loginUrl: m.loginUrl,
          protocol: m.protocol,
          url: tun?.url ?? null,
          // proxy-mode records have no tunnel process — "running" means the
          // binding is enrolled (lazily starts its provider on first request).
          // For startTransport:false hosts (localUrl empty) this must be
          // binding-driven, not localUrl-driven (M0a-T3, fixes a pi-web host patch).
          running: m.tunnelName
            ? (tun?.running ?? false)
            : proxy.bindings().some((b) => b.port === m.port && (b.label ?? "") === (m.label ?? "")),
          pid: tun?.pid ?? null,
          accessLog: logs?.access ?? null,
          errorLog: logs?.error ?? null,
          site: m.site,
          label: m.label,
          localUrl: m.localUrl,
          baseUrl: m.baseUrl,
          domainUrl: m.domainUrl,
          mode: m.mode ?? null,
          ddns: m.ddns,
          portmap: m.portmap ?? null,
          phoneAccess: tun?.phoneAccess ?? m.phoneAccess,
          upstream: m.upstream,
          startedAt: m.startedAt ?? null,
        };
      }),
  };
}

/** Pre-assign a free local port. */
/** Portal instance view used by auth-only mode (the members auth.server operations need). */
interface PortalAuthProviderLike {
  port: number;
  basePath: string;
  status(): { running: boolean; port?: number };
  defaultBasePath?(): string;
  setBasePath?(p: string): Promise<void> | void;
  prepare(): Promise<{ running: boolean; port?: number }>;
  start(): Promise<{ running: boolean; port?: number }>;
}

async function pickPort(): Promise<number> {
  const { createServer } = await import("net");
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const p = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(p));
    });
  });
}

// helper: resolve tool via tools.ts (keeps the IIFE below minimal)
async function st_tools_ensure(name: string, toolOpts: ToolRegistryOptions): Promise<string> {
  const def = TOOLS[name];
  if (!def) throw new Error(`unknown tool: ${name}`);
  return ensureTool(def, toolOpts);
}

// lazy helper to avoid a circular import at module top
import { updateState as _updateState } from "./state.ts";
function require_state() {
  return { updateState: _updateState };
}
