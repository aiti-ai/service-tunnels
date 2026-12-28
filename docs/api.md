# service-tunnels library API — reference

**English** | [简体中文](api.zh-CN.md)

Related: [configuration reference](config.md) · [CLI reference](cli.md) · [sites design](sites-design.md) ·
language rules: [i18n.md](i18n.md)

The npm package `service-tunnels` is a zero-dependency (runtime) Node library plus CLI. All
public surface is exported from the package entry:

```ts
import {
  createServiceTunnels,
  discoverPorts,
  stripBasePath,
  extractTunnelUrl,
  expandListeningAddresses,
  decodeIpv4,
  decodeIpv6,
  parseLsofAddress,
  parseNetstatAddress,
  type Options,
  type TunnelConfig,
  type TunnelInfo,
  type ServicePortInfo,
} from "service-tunnels";
```

`createServiceTunnels` returns the `st` object whose namespaces are documented below.
Directory precedence for every call:
`{configDir, cacheDir}` option > `SERVICE_TUNNELS_CONFIG`/`SERVICE_TUNNELS_CACHE` env >
platform default (`~/.config/service-tunnels` / `~/.cache/service-tunnels` on Linux/macOS;
roaming/local app-data on Windows). Details: [configuration reference §1](config.md#1-directories).

## Factory: `createServiceTunnels(options)`

```ts
const st = createServiceTunnels({
  /** Fixed configuration directory (operator-editable, 0600 files). */
  configDir: "...",
  /** Cache directory: downloads, generated artifacts, runtime state. */
  cacheDir: "...",
  /** Child-process env marker prefix (default "service-tunnels"). */
  marker?: string,
  /** Generic response-injection hook before `</head>` in text/html proxy responses. */
  transformResponse?: (info: {port:number;url:string;method:string}) => string | {html:string; position?:"head"|"prepend"} | null,
  /** Nginx-gateway static injection (tunnel edge path where the Node proxy never passes). */
  inject?: string | GatewayInject,
  /** Auth provider plugins (factory → type, de-duplicated by type). */
  authPlugins?: AuthProviderFactory[],
  /** Explicit tool paths `{tool: path}`; beats PATH and cache. */
  toolPaths?: Record<string,string>,
  /** Per-tool China mirror templates (see config.md §3). */
  toolMirrors?: Record<string,string[]>,
  /** Try mirrors before official sources (CN networks). */
  preferMirrors?: boolean,
  /** Allow on-demand tool downloads (default true). */
  allowToolDownload?: boolean,
  /** Spawn a parent-death guardian (default true). */
  guardian?: boolean,
  /** Node binary used for spawning daemon/guardian/portal scripts. */
  nodePath?: string,
  /** User's wildcard-DNS base domain; portal+authelia login paths merge under deployBasePath. */
  baseDomain?: string,
  /** Additional base domains served as proxy suffixes (primary first). */
  baseDomains?: string[],
  /** Embedder deploy base path (e.g. "/dev"); app paths stripped before forwarding. */
  deployBasePath?: string,
  /** Forbid unauthenticated exposure ("none"); any false layer is sticky. */
  allowAuthNone?: boolean,
  /** Connect to an existing daemon instead of managing helpers in-process. */
  connectDaemon?: string,
});

await st.init();   // create directories, read config, restore live processes from state.json
await st.shutdown(); // stop all child processes (also happens on process exit)
```

## `st.proxy` — wildcard-host reverse proxy

```ts
create(opts?: {
  port?: number;              // listen port (default 4180; 0 = random)
  suffixes?: string[];        // vhost suffixes (default [".st.localhost"])
  allowedHosts?: string[];    // public deployment hosts (port.<host> also accepted)
  basePath?: string;          // strip before forwarding: /dev/foo → /foo
  password?: string;          // Basic password gate (empty = off)
  rootPid?: number;           // discovery root pid (CLI scenario: user's shell process)
  refresh?: boolean;          // force re-scan of the allow-list on every check
}): http.Server
parseHost(host: string | undefined): ServiceHostMatch | null   // "<port>.<suffix>" → {port, suffix}
```

The allow-list is the discovery cache: ports not discovered get 403. SSE/streaming pass
through unbuffered; WebSocket upgrades forward (101 + data frames); the Host header is
preserved so applications generating absolute URLs use the vhost name.

`create()` is the low-level transport; `st.proxy.start(...)` is the shared D4-wired
transport used by `expose --mode proxy/both`.

## `st.tunnels` — tunnel management (daemon-held in CLI mode)

```ts
configs(): TunnelConfig[]                       // declarative list from configDir/tunnels.json
saveConfigs(cfgs: TunnelConfig[]): void          // persist to tunnels.json
add(cfg: TunnelConfig): void
remove(name: string): void
list(): TunnelInfo[]                             // {name,type,running,pid,url,lastOutput,error,declaredLocalPort?,phoneAccess?,external?}
get(name: string): TunnelInfo | undefined
start(name: string): Promise<TunnelInfo>         // resolve tool → spawn → capture output → parse URL
stop(name: string): Promise<void>
stopAll(): Promise<void>
hydrate(): void                                  // restore URLs from state.json after restart (Tailscale external rules stay running)
tcpSupport(): string[]                           // tunnel types that support raw TCP
```

Tunnels are pure transports — authentication is enforced at the local gateway and
declared per expose (`--auth`) or per site; a tunnel config has **no** `auth` field.

`TunnelConfig` fields: `name`, `type`, `target` (local port, normally the gateway port),
`domain`, `subdomain`, `server` (frpc `host:port` / bore target), `serverPort`,
`token`, `args[]`, `protocol` (`http`/`https`/`tcp`), `host`/`user`/`port` (ssh/serveo),
`remotePort`, `targetHost` (e.g. `::1` for IPv6-only apps), `vhostPort` (frps),
`publicUrl` (report your own published address), `env`, `cmd` + `dangerous` (custom
command tunnels), `sshGateway`, `expiration` (devtunnel lifetime, e.g. `4h` / `2d`).

## `st.login` — generic CLI sign-in

```ts
targets(): CliLoginTargetInfo[]              // tunnel types declaring a TUNNEL_LOGIN spec
status(target: string): Promise<CliLoginStatus>      // {installed, loggedIn, user?, detail?, error?}
state(target: string): CliLoginState         // current in-memory login flow state for one target
start(target: string, opts?: {variant?: string}): Promise<CliLoginState>
cancel(target: string): Promise<CliLoginState>
logout(target: string): Promise<{ok: boolean; output?: string; error?: string}>
subscribe(cb: (ev: {type: "state" | "output" | "done"; target: string; state: CliLoginState}) => void): () => void
```

Tunnel types that need a one-time command-line sign-in declare a `CliLoginSpec` in
`TUNNEL_LOGIN` (`tunnel type → {tool, loginArgs, variants?, statusArgs, logoutArgs}`). The
generic `CliLoginManager` (exported) owns those child processes: `start()` launches the
declared command (or a named variant), streams output and the parsed `verificationUrl` +
`deviceCode`, then verifies with the status probe and ends in `success` / `error` /
`cancelled`. `status()` never downloads the tool. `TUNNEL_LOGIN.devtunnel` is the built-in
example (`variants: github | microsoft`, `statusArgs: user show -j`, `logoutArgs: user
logout -j`); additional providers need only a spec entry.

## `st.auth` — authentication orchestration

```ts
providers(): string[]                            // ["portal","authelia","basic", …plugins]
registerProvider(factory): void                  // inject a custom provider
setDefault(type: string): Promise<void>
userManagers(): string[]                         // providers that maintain their own user store
users(provider?: string): Promise<{provider, users: AuthUser[]}[]>
addUser(name, password, {provider?, displayName?, site?}): Promise<string[]>
setUserPassword(name, password, provider?, site?): Promise<string[]>
removeUser(name, provider?, site?): Promise<string[]>
```

User management is a provider capability (`UserManager` interface): `authelia` writes
`cacheDir/tmp/authelia/users_database.yml` (argon2), `basic` writes `cacheDir/tmp/basic/htpasswd`
(APR1, nginx `auth_basic` compatible), `portal` writes `cacheDir/tmp/portal/users.json`
(scrypt). `provider="all"` (default) returns one entry per user-managing provider.

Per-provider base path is dynamic and configurable:
- portal → `/{type}-{adj}-{animal}` (e.g. `/portal-sneaky-capybara`, hyphens allowed);
- authelia → `/{type}{8 alnum}` (authelia `server.address` allows alnum only, no hyphens);
- oauth2-proxy → fixed `/oauth2/*`; basic → none.
- Override via `service-tunnels.json` `{basePath, basePathByProvider}` or CLI `--base-path`
  (CLI > config file > random name).

Portal login transport: each login page issues a one-time RSA-2048 keypair (5 min TTL);
the browser encrypts the password with WebCrypto RSA-OAEP-SHA256 — **the plaintext never
leaves the browser**. `keyId` is single-use; replay gets 401. Non-JS clients (curl/API)
fall back to a plaintext `password` field.

Portal brute-force protection: per-account + per-IP sliding window (5 failures / 5 min →
15 min ban, repeat bans escalate 2×/4×); persisted in `cacheDir/tmp/portal/brute.json`;
failures return a generic 401; constant-time scrypt checks even for unknown users.

Portal TOTP 2FA: `auth totp enroll <name>` returns base32 secret + otpauth URL; enrolled
users get a second 6-digit step after password validation (±1 time window); TOTP ticket is
5 min TTL and isolated from session-cookie signatures.

Provider registry and host registration:

```ts
providers: {
  list(): AuthProviderInfo[];                    // {type, capabilities, running}
  register(factory: AuthProviderFactory): void;   // plugin injection (npm/local provider)
  unregister(type: string): void;
}
setDefault(type: string): Promise<void>;          // global default provider
defaultProvider(): string;                        // highest-priority *usable* provider right now
providerOrder(): string[];                        // UI recommendation order
noneAllowed(): boolean;                           // is unauthenticated expose allowed here?

// dynamic host registration for the current provider
register(host: string, policy?: AuthPolicy): Promise<void>
unregister(host: string): Promise<void>
list(): Promise<{host: string; policy: string}[]>
```

Users, 2FA and tokens (all site-scoped, `default` when omitted):

```ts
setDisplayName(name, displayName, provider?, site?): Promise<string[]>   // password/TOTP untouched
totpProviders(): string[]                                     // providers with TOTP management
totpEnroll(name, provider?, site?, label?): Promise<{secret, otpauthUrl, label}>
totpDefaultLabel(name, provider?, site?): Promise<{label}>     // "<name>@<host>"
totpActivate(name, code, provider?, site?): Promise<{activated: boolean}>   // first code gates a pending enrollment
totpStatus(name, provider?, site?): Promise<{enrolled, pending}>
totpDisable(name, provider?, site?): Promise<void>

biometricProviders(): string[]                                 // portal (face/voice)
biometricStatus(name, provider?, site?): Promise<{face, facePending, voice, voicePending}>
biometricEnrollFace(name, samples: number[][], provider?, site?): Promise<{pending}>
biometricVerifyFace(name, vectors, provider?, site?): Promise<{matched, distance}>
biometricEnrollVoice(name, utterances: number[][], provider?, site?): Promise<{pending}>
biometricVerifyVoice(name, vectors, provider?, site?): Promise<{matched, similarity}>
biometricEnrollTicket(name, method: "face"|"voice", provider?, site?): Promise<{token, method, expiresInMs}>
biometricEnrollUrl(name, method, provider?, site?): Promise<{token, method, expiresInMs, url}>
biometricDisable(name, method, provider?, site?): Promise<void>

tokenManagers(): string[]
tokens(provider?, site?): Promise<{provider, tokens: AuthToken}[]>       // secrets never returned
createToken({description?, expiresAt?: number|null, provider?, site?}): Promise<{provider, token}[]>
revokeToken(id, provider?, site?): Promise<string[]>                     // raw secret shown once at create
```

Auth-only mode (`auth_request` for an external nginx) is available as
`st.auth.server.start/stop/status`; see the CLI `authsetup`/`authonly` sections in
[cli.md](cli.md) (`authsetup` / `authonly`).

```ts
// one-shot expose
expose(port, opts?: {
  auth?: boolean | "auto" | string;      // gateway auth; default false = direct
  provider?: string;                     // default "portal" (auto) / explicit provider
  tunnelType?: string;                   // default "ngrok"
  tunnelName?: string;
  policy?: "one_factor" | "two_factor" | "deny";
  readyTimeoutMs?: number;               // wait window for the local app port (default 5000; 0 = fail fast)
  nginxPort?: number;                    // 0 = random
  autheliaPort?: number;                 // 0 = random
  redisPort?: number;                    // 0 = random
  user?: {name, password};
  upstream?: UpstreamRequestOverride;    // Host/header/path override for the app upstream
}): Promise<{url, tunnel, provider, gateway: {nginx, authelia, redis}}>
```

Flow (design.md §4.7): local app port readiness wait (`readyTimeoutMs`, transient errors
retried, fail-clear error on timeout) → port ownership check → provider validate →
Redis (when the provider needs a session store) → authelia green start (config generation
/ argon2 / validate / spawn) → **per-expose isolated nginx gateway** (dedicated loopback
port, catch-all `server_name _`, config written once before the tunnel starts — no shared
multi-host gateway, no reload/restart) → tunnel pointed at that dedicated port → wait for
the public URL → provider-side `registerHost` only (portal policy / authelia dynamic
registration; nginx is untouched). `gateway.nginx` is this expose's own nginx port;
authelia/redis stay shared per site. All component ports are random and mutually known.

`upstream` customizes what is sent to the real app port (default = full browser passthrough):

```ts
upstream?: {
  host?: string;                          // Host header ($host default)
  headers?: Record<string, string|null>;   // set/replace; null removes
  rewrite?: { stripPrefix?, addPrefix?, pattern?, replacement? }; // $1..$9 captures
  response?: { redirect?, cookiePath?, forwardedPrefix? };       // default all true
}
```

Template values support `$host`, `$http_host`, `$remote_addr`, `$scheme`. Rewrites apply in
order strip → add → regex (query preserved). When a prefix mapping is derivable, the proxy
also fixes upstream `Location`/`Refresh` and `Set-Cookie` paths and sends
`X-Forwarded-Prefix` (each can be disabled via `response`).

## `st.discovery`

```ts
discoverPorts(opts?: {rootPid?: number; force?: boolean}): Promise<ServicePortInfo[]>
isPortAllowed(port: number): Promise<boolean>
```

`ServicePortInfo = {port, pid, process, cmdline, addresses[]}`. Framework helper ports
are excluded from the results.

## `st.internal` — framework helper ports

```ts
list(): Promise<InternalPort[]>          // [{role:"nginx"|"authelia"|"redis", pid, port, addresses[]}]
onRole(role, cb): () => void           // helper-port change events
```

Helper ports the framework starts itself — excluded from `discoverPorts()`; callers may
display or health-check them but must not proxy user traffic through them.

## nginx (isolated per expose)

`GatewayController` / `generateGatewayNginx` were removed. Each HTTP(S) expose owns an
isolated `TunnelGateway` (one nginx process + one dedicated loopback port + one config/log
directory) created by the library/daemon and torn down with the expose. Exported building
blocks: `TunnelGateway`, `TunnelGatewayRegistry`, `generateTunnelNginx`,
`generateTunnelNginxMain`, `waitForLocalPort`, `detectProtocol`. There is no runtime
reload/restart API.

## `st.expose` — one-shot public exposure

```ts
expose(opts: {port: number; tunnel?: string; auth?: boolean|"auto"|string;
              name?: string; domain?: string}): Promise<{url, host}>
stopExpose(port: number | string): Promise<void>
listExposes(): Promise<ExposeInfo[]>
```

## Events

```ts
st.on("tunnel:start" | "tunnel:url" | "tunnel:stop" |
      "authelia:restart" | "auth:register", (e) => {});
```

## Pure function exports

```ts
import {discoverPorts, isPortAllowed, stripBasePath, extractTunnelUrl,
        expandListeningAddresses, decodeIpv4, decodeIpv6,
        parseLsofAddress, parseNetstatAddress} from "service-tunnels";
```

- `discoverPorts(rootPid?)` — scan without an instance (no cache write).
- `stripBasePath(pathname, basePath)` — `/dev/foo → /foo`.
- `extractTunnelUrl(output)` — known tunnel domains first, else first non-localhost URL.
- `parseCliLoginPrompt(output, spec?)` / `parseCliLoginStatus(stdout, stderr, code)` — generic
  login prompt + status-probe parsers; `TUNNEL_LOGIN` exposes the declarative login specs.
- Decoders are exposed for tests/debugging.

## Errors and semantics

- Port not in discovery allow-list → `Error("port not in discovery allow-list")`.
- Tunnel already running → `start()` is idempotent and returns the current state.
- Auth not configured while `--auth` requested → green start attempted; failure rolls
  back cleanly (no leftover processes).
- All spawned children are registered in `state.json` + memory; `shutdown()` / process
  exit cleans everything up.
