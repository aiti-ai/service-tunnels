import { randomBytes } from "node:crypto";

/**
 * AuthProvider interface — pluggable auth for the gateway (design.md §5).
 *
 * Mainline is the LOCAL GATEWAY model: all tunnels are pure transports to the
 * local nginx gateway port; auth is decided 100% locally via nginx
 * auth_request → provider (default: portal). Edge-auth
 * providers (ngrok edge-oidc) are optional plugins that do not start local
 * processes.
 *
 * Portal is the built-in default, NOT the only option: providers are
 * registered via a factory (built-in portal/authelia/basic; plugins from the
 * providers/ directory, npm packages, or authPlugins at construction).
 */

export interface AuthPolicy {
  policy?: "one_factor" | "two_factor" | "deny";
  subject?: string[];
  methods?: string[];
}

export interface ProviderContext {
  configDir: string;
  cacheDir: string;
  /** Node runtime path for spawned helper scripts (portal/token). In Electron
   *  hosts (VS Code extension host) spawns auto-run with ELECTRON_RUN_AS_NODE
   *  so the app binary acts as node; an explicit path overrides execPath. */
  nodePath?: string;
  /** Resolve a tool (PATH > cache > download) — e.g. authelia. */
  resolveTool: (name: string) => Promise<string>;
  /** Register a framework helper port (nginx/authelia/redis). */
  registerInternal: (role: string, port: number) => void;
  unregisterInternal: (role: string) => void;
  /** Register a spawned helper PID for guardian cleanup (all active spawns). */
  registerPid: (role: string, pid: number) => void;
  /** Find a free local port (0 = kernel-assigned). */
  pickPort: () => Promise<number>;
  log: (line: string) => void;
}

export interface AuthProviderStatus {
  running: boolean;
  /** Local gateway port (authelia forward-auth endpoint behind nginx). */
  port?: number;
}

export interface AuthProviderCapabilities {
  /** Local nginx auth_request backend (mainline). */
  localGateway: boolean;
  /** Auth at the tunnel/edge (optional plugin, e.g. ngrok edge-oidc). */
  edgeAuth: boolean;
  /** Supports randomly-changing public hosts (dynamic registration). */
  randomDomain: boolean;
  /** One instance serves multiple hosts. */
  multiHost: boolean;
  /** Needs a session store (Redis for authelia; oauth2-proxy/basic don't). */
  needsSessionStore: boolean;
  /**
   * server.address / login path support multi-segment base paths (e.g. /dev/portal-xxx).
   * Defaults to false: single segment only (authelia's server.address must be a single subpath).
   * Providers that do not support nested paths never merge deployBasePath (in 0.3.11 portal merged
   * and passed /dev/autheliaxxx to authelia → config validate failed).
   */
  nestedBasePath?: boolean;
}

/** Auth-free direct content (domain verification files + pre-login setup page) — for oauth2-proxy and similar IdP integrations. */
export interface ProviderSetup {
  verification: Array<{ path: string; content: string }>;
  /** Pre-login setup page path (off by default). */
  infoPath?: string;
  /** Setup page HTML template (nginx $host/$arg_rd variables). */
  infoHtmlTemplate?: string;
  /** Setup page HTML rendering (the node proxy substitutes the variables itself). */
  infoHtml?: (host: string, next: string) => string;
}

/** Allowlist validation before verification entries go into the nginx config (prevents config injection):
 *  - path: URL path characters only (starts with `/`, letters/digits `._~-` and `/`), rejecting
 *    `;{}"'` whitespace/newlines (they break nginx directives) and `..`;
 *  - content: a single line, no single quotes/backslashes (`return 200 '...'` string boundary).
 *  Invalid → throw (registration fails and surfaces the config error instead of silently dropping it). */
export function validateSetupEntry(v: { path: string; content: string }): void {
  const path = typeof v?.path === "string" ? v.path : "";
  if (!/^\/[a-zA-Z0-9._~\/-]+$/.test(path) || path.includes("..") || path.length > 256) {
    throw new Error(`invalid verification path (must be a URL path of [a-zA-Z0-9._~/-]): ${JSON.stringify(path)}`);
  }
  const content = typeof v?.content === "string" ? v.content : "";
  if (content.length > 512 || /['\r\n\\]/.test(content)) {
    throw new Error("invalid verification content: must be a single-line string without quotes/backslashes");
  }
}

/** URL path-prefix allowlist validation (for auth bypass; inserted as nginx `location <path>`):
 *  URL path characters starting with `/` only; `;{}"'` whitespace/newlines (break nginx directives) and `..` are forbidden;
 *  **`/` (the root) is forbidden** — it would match every path and bypass auth entirely (Node proxy prefix matching
 *  always hits it; nginx refuses to start on a duplicate `location /`). To disable auth completely use
 *  `--auth none` instead of an allowlisted root path. */
export function validateBypassPaths(paths: unknown): string[] {
  const list = Array.isArray(paths) ? paths : typeof paths === "string" ? [paths] : [];
  return list.map((p) => {
    if (typeof p !== "string" || !/^\/[a-zA-Z0-9._~\/-]*$/.test(p) || p.includes("..") || p.length > 256) {
      throw new Error(`invalid bypass path (must be a URL path of [a-zA-Z0-9._~/-]): ${JSON.stringify(p)}`);
    }
    if (p === "/") {
      throw new Error("invalid bypass path: '/' would bypass ALL auth — use --auth none instead");
    }
    return p;
  });
}

export interface AuthProvider {
  readonly type: string;
  /** Site (auth realm) this instance belongs to ("default" when absent). */
  readonly site?: string;
  readonly capabilities: AuthProviderCapabilities;

  /** Green start / config prepare (idempotent). */
  prepare(): Promise<AuthProviderStatus>;
  start(): Promise<AuthProviderStatus>;
  stop(): Promise<void>;
  status(): AuthProviderStatus;

  /** Register a public host under auth (dynamic registration). */
  registerHost(host: string, policy?: AuthPolicy): Promise<void>;
  unregisterHost(host: string): Promise<void>;
  listHosts(): Promise<string[]>;

  /** Local gateway: nginx auth_request snippet (empty for edge providers). */
  renderNginxAuth?(): string;
  /**
   * Re-bind the provider's base path (registry instances are cached per type
   * and may have been created without one — expose() fixes it up so nginx
   * auth_request and the provider agree). Optional; providers without it keep
   * a fixed path.
   */
  setBasePath?(path: string): Promise<void>;
  /** Edge providers: tunnel auth params (e.g. ngrok traffic policy). */
  renderTunnelAuth?(): Record<string, unknown>;

  /** Login redirect target template when unauthenticated ($host/$request_uri variables; scheme is local http /
   *  tunnel https). Default: portal style `${basePath}/login?next=$request_uri`.
   *  Provider self-description — the wiring layer no longer branches on type (expose/proxy both call it). */
  loginRedirect?(basePath: string, scheme: "http" | "https"): string;

  /** Gateway/gate auth mode (nginx authMode + node proxy probe protocol). Defaults to
   *  "forward-auth" (probe style); "oauth2-proxy" (/oauth2/ protocol); "basic"
   *  (nginx auth_basic, no basePath, no login page); "token" (Bearer token,
   *  no basePath, no login page — verified in-process by the decision API, nginx via the auth_request
   *  probe). */
  readonly gatewayMode?: "forward-auth" | "oauth2-proxy" | "basic" | "token";
  /** Auth probe path (default `${basePath}/api/authz/auth-request`). oauth2-proxy uses the fixed
   *  `/oauth2/auth`. */
  readonly authzPath?: string;
  /** Path prefixes that go straight to the provider (oauth2-proxy: ["/oauth2"] — login/callback skip the probe). */
  readonly providerPaths?: string[];
  /** Default basePath naming strategy (default "/{type}"; basic → ""). */
  defaultBasePath?(): string;
  /** Address shown after login, loginUrl (default `${url}${basePath}/login`; basic has none → undefined). */
  loginUrl?(url: string, basePath: string): string | undefined;
  /** Auth-free direct access: domain verification files + the pre-login setup page (oauth2-proxy and similar IdP integrations). */
  setupConfig?(): ProviderSetup | undefined;

  /** Pre-flight: missing binary / missing OIDC registration → reject. */
  validate?(): Promise<string[]>;
}

export type AuthProviderFactory = (ctx: ProviderContext, opts?: Record<string, unknown>) => AuthProvider;

/** A registered user (no secrets) — provider-local meaning of displayName/email. */
export interface AuthUser {
  name: string;
  displayName: string;
  email?: string;
  /** 2FA enrolled (filled in when the UI is assembled). */
  totp?: boolean;
  /** Biometric 2FA enrollment state (filled in when the UI is assembled; P1: face, P2: voice). */
  biometrics?: { face: boolean; voice: boolean };
}

/**
 * Optional capability: provider keeps a LOCAL user database (authelia
 * users_database.yml, basic htpasswd, ...). Detect via `typeof provider
 * .listUsers === "function"` — providers without it simply don't appear in
 * user-management listings.
 */
export interface UserManager {
  /** Registered users under THIS provider (no secrets). */
  listUsers(): Promise<AuthUser[]>;
  /** Add or update (displayName/email only) a user. */
  addUser(name: string, password: string, displayName?: string, email?: string): Promise<void>;
  /** Change a user's password. */
  setUserPassword(name: string, password: string): Promise<void>;
  /** Update a user's display name (nickname) — password/totp/biometrics untouched. */
  setDisplayName(name: string, displayName: string): Promise<void>;
  /** Remove a user. */
  removeUser(name: string): Promise<void>;
}

export function isUserManager(p: AuthProvider): p is AuthProvider & UserManager {
  return typeof (p as unknown as UserManager).listUsers === "function";
}

/**
 * Optional capability: provider keeps a LOCAL token database (Bearer tokens
 * for tunnel API requests). Detect via `typeof provider.listTokens === "function"`
 * — providers without it simply don't appear in token-management listings.
 * Per-site management: tokens live in that provider instance's (= site) storage directory and are invisible
 * across sites (same as users).
 */
export interface AuthToken {
  /** Management id (for revoke/display); not the token itself. */
  id: string;
  /** Description (usage note supplied at creation). */
  description: string;
  /** Creation time (epoch ms). */
  createdAt: number;
  /** Expiry (epoch ms); null = never expires. */
  expiresAt: number | null;
  /** The real token, returned once at creation only (`sti_` prefix random string); listings/queries never return it. */
  token?: string;
}

export interface TokenManager {
  /** Registered tokens under THIS provider (no secrets). */
  listTokens(): Promise<AuthToken[]>;
  /** Create a token; returns the raw secret ONCE (this.token).
   *  expiresAt: epoch ms; null = never expires. */
  createToken(opts?: { description?: string; expiresAt?: number | null }): Promise<AuthToken>;
  /** Remove a token by id. */
  revokeToken(id: string): Promise<void>;
}

export function isTokenManager(p: AuthProvider): p is AuthProvider & TokenManager {
  return typeof (p as unknown as TokenManager).listTokens === "function";
}

/**
 * Optional capability: provider supports biometric 2FA (P1: face; voice P2
 * (the interface narrows to face first and adds enroll/verify voice in P2). Detect via
 * `isBiometricManager` — providers without it don't appear in biometric
 * management listings. Vectors only pass through during enroll/verify; raw media is never persisted.
 * (biometric-2fa-design.md §9).
 */
export interface BiometricManager {
  /** Enrollment state per method for the user (only active ones can be used to sign in). */
  biometricStatus(name: string): Promise<{ face: boolean; facePending: boolean; voice: boolean; voicePending: boolean }>;
  /** Enroll a face template (128-d descriptor samples captured in the admin UI browser): stored as pending and
   *  activated on first successful verification (biometricVerifyFace) — matching totpPending semantics. */
  biometricEnrollFace(name: string, samples: number[][]): Promise<{ pending: boolean }>;
  /** Verify face vectors; a pending template becomes active on first success. distance = minimum pairwise L2
   *  distance (≤ threshold means the same person). */
  biometricVerifyFace(name: string, vectors: number[][]): Promise<{ matched: boolean; distance: number }>;
  /** Enroll a voice template (3 spoken digit strings → 78-d MFCC vectors; pending after the quality gate passes). */
  biometricEnrollVoice(name: string, utterances: number[][]): Promise<{ pending: boolean }>;
  /** Verify voice vectors (pending first-verification gate); similarity = maximum pairwise cosine similarity. */
  biometricVerifyVoice(name: string, vectors: number[][]): Promise<{ matched: boolean; similarity: number }>;
  /** One-time enrollment ticket for the portal /enroll capture page (pre-setup path): HMAC-signed,
   *  valid for 10 minutes; the admin UI builds the portal capture-page URL from the returned token. */
  biometricEnrollTicket(name: string, method: "face" | "voice"): Promise<{ token: string; method: string; expiresInMs: number }>;
  /** Remove a method's template (voice is supported in P2). */
  biometricDisable(name: string, method: "face" | "voice"): Promise<void>;
}

export function isBiometricManager(p: AuthProvider): p is AuthProvider & BiometricManager {
  return typeof (p as unknown as BiometricManager).biometricEnrollFace === "function";
}

export const ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";
export function randomAlnum(len: number): string {
  // CSPRNG only — these strings feed provider base paths / bootstrap usernames
  // and must not be predictable (Math.random is not a security boundary).
  const buf = randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += ALNUM[buf[i]! % ALNUM.length];
  return out;
}

const BASE_ADJECTIVES = [
  "fuzzy", "wobbly", "sneaky", "cosmic", "jolly", "mellow", "zippy", "quirky",
  "lucky", "crimson", "brisk", "witty", "dizzy", "spicy", "frosty", "peachy",
  "snazzy", "twisty", "velvet", "bouncy",
];
const BASE_ANIMALS = [
  "narwhal", "wombat", "capybara", "platypus", "axolotl", "llama", "gecko",
  "badger", "otter", "moose", "panda", "raccoon", "sloth", "tapir", "lemur",
  "ferret", "ibex", "kitten", "puffin", "dragon",
];

/** Random friendly name (used for portal and similar providers' default basePath). */
export function randomName(): string {
  const b = randomBytes(4);
  const a = BASE_ADJECTIVES[b.readUInt16BE(0) % BASE_ADJECTIVES.length]!;
  const n = BASE_ANIMALS[b.readUInt16BE(2) % BASE_ANIMALS.length]!;
  return `${a}-${n}`;
}
