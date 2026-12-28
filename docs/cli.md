# service-tunnels CLI reference

**English** | [简体中文](cli.zh-CN.md)

Related: [configuration reference](config.md) · [library API](api.md) · [sites design](sites-design.md) ·
[download mirrors](mirrors.md) · language rules: [i18n.md](i18n.md)

> `docs/` design notes are written in Chinese (the project's working language); this CLI
> reference exists in English with a `.zh-CN.md` mirror.

Every command resolves directories by precedence: CLI `--config-dir`/`--cache-dir` >
`SERVICE_TUNNELS_CONFIG`/`SERVICE_TUNNELS_CACHE` > platform default (`~/.config/service-tunnels` /
`~/.cache/service-tunnels` on Linux/macOS). See [configuration reference §1](config.md#1-directories).

```
service-tunnels <command>
```

## Global flags

Most commands also accept `--config-dir <dir>`, `--cache-dir <dir>` and `--json`
(machine-readable output where supported).

## daemon — common daemon (long-running processes)

```
service-tunnels daemon start [--foreground]   # detached, or foreground for debug/containers
service-tunnels daemon stop
service-tunnels daemon status
service-tunnels daemon logs                     # print the daemon log file path
service-tunnels daemon call <method> [--params <json>]   # arbitrary daemon RPC
```

nginx/authelia/redis/tunnel processes are long-lived; each CLI invocation is short-lived
and talks to the daemon over its IPC socket (Unix socket on POSIX, TCP + per-instance
secret on Windows).

- Daemon PID + IPC address are written to `~/.cache/service-tunnels/state.json` (`0600`).
- Commands other than `discover`/`status`/`config` forward through the daemon IPC.
- If the daemon isn't running, operational commands prompt `daemon start` (or the call
  is routed to auto-daemon semantics where documented).
- Library mode (host applications) keeps the manager in-process — no daemon needed.

## discover — port queries

```
service-tunnels discover                        # listening ports of the caller's process tree
service-tunnels discover --pid 1234             # ports under pid 1234's descendants
service-tunnels discover --port 5173            # is this port owned by our tree?
service-tunnels discover --json                 # machine-readable
service-tunnels discover --refresh              # bypass the 5s cache
```

Output fields: `port, pid, process, cmdline, addresses[]` (wildcard binds expanded to
`127.0.0.1`/`::1`/LAN IPs). Framework helper ports (nginx/authelia/redis) are excluded —
they show up under `internal list` instead.

## proxy — wildcard-host reverse proxy (LAN, zero external deps)

```
service-tunnels proxy start [--port <p>] [--suffix <s>] [--base-path <bp>]
                            [--password <pw>] [--foreground]
service-tunnels proxy stop | status
```

- Default: `127.0.0.1:<p>` with `p = 4180`; `<port><suffix>` virtual hosts map to the
  matching app port (`5173.st.localhost → :5173`); repeat `--suffix` for more suffixes.
- `--base-path` strips a deploy prefix before forwarding (`/dev/foo → /foo`).
- `--password <pw>` enables a global Basic gate on open vhosts (user `pi`); omit it
  for an ungated local proxy.

Proxy management is transport-only; enrolling a port behind auth goes through
`expose --mode proxy` (see below).

### Host aliases — use the proxy as an auth-only layer

A host that is **not** a `<port>[-<label>].<suffix>` virtual host can still be served through
the proxy: declare it in `<configDir>/host-aliases.json` and the request is authenticated
against the named site and then forwarded to a **fixed** port with the `Host` header left
untouched — the app behind keeps doing its own routing.

```json
[{ "host": "app.example.com",  "port": 20341, "site": "public" },
 { "host": "*.app.example.com", "port": 20341, "site": "public" }]
```

- Aliases are matched **before** the vhost grammar, so an app that serves its own
  `<port>-<label>.<domain>` hosts still receives them (they would otherwise be parsed as
  proxy vhosts and answered `403 not enrolled`).
- Exact hosts win over `*.suffix`; the wildcard does **not** cover the bare suffix. Invalid
  entries (bad host, port out of range, empty site) are skipped with a warning.
- **The target binding must have an auth backend.** `port`+`site` must be enrolled with
  `expose <port> --mode proxy --auth <provider> --site <site>`; an alias pointing at a
  `--auth none` binding is refused with `403 … has no auth backend` rather than becoming an
  anonymous open proxy. The internal trusted bypass still passes.
- The daemon loads the file at start, so it survives restarts; edit it and restart the
  daemon (or reload) to apply.
- Typical use: front the panel/app with nginx or a tunnel that passes the original Host
  through, and let the proxy be nothing but the login gate.

## expose — one-shot public exposure (tunnel / proxy / both / portmap / ipv6)

```
service-tunnels expose 5173                          # default: tunnel mode, no auth
service-tunnels expose 5173 --tunnel frpc --auth     # frpc + default provider (portal)
service-tunnels expose 5173 --auth basic             # minimal Basic auth
service-tunnels expose 5173 --auth oauth2-proxy      # explicit provider
service-tunnels expose 5173 --auth oauth2-github     # oauth2 variant: zero-input (creds from config archive)
service-tunnels expose 5173 --tunnel ssh --auth --name web
service-tunnels expose stop 5173
service-tunnels expose status
```

Defaults:
- **mode**: `tunnel` (public tunnel). Alternatives: `proxy` (local vhost, no tunnel),
  `both` (local + public, same site/users), `portmap` (router port mapping),
  `ipv6` (direct IPv6 exposure, no tunnel).
- **auth**: omitted/`--auth none` = no auth (subject to `allow-auth-none`). `--auth` =
  `--auth auto` = default provider `portal`. Explicit: `basic`, `oauth2-proxy`,
  `token`, `oauth2-<variant>`, plugin name.
- **tunnel**: `ngrok` by default; `--tunnel <type>` picks `frpc`, `cloudflared`,
  `ssh`, `serveo`, `bore`, `natapp`, `localtunnel`, `command`.

### Options

| Option | Meaning |
|---|---|
| `--tunnel-set k=v` | Tunnel provider parameters (e.g. `subdomain=app`) |
| `--provider-set k=v` | Auth provider form params (flat `"oidc.issuerUrl=..."` → nested) |
| `--portmap-set k=v` | Port-mapping probe options (gateway, method…) |
| `--name <n>` | Expose/tunnel name |
| `--nginx-port <p>` | Gateway nginx port (0 = random) |
| `--mode tunnel\|proxy\|both\|portmap\|ipv6` | Exposure mode |
| `--ipv6-address <addr>` | Force an IPv6 address for mode ipv6 |
| `--site ` | Auth realm; `default` if omitted |
| `--proxy-port <p>` | Proxy transport port |
| `--base-domain <d>` | Wildcard-DNS base domain (portless vhost URLs) |
| `--bypass-path <path>` | Repeatable URL-prefix auth bypass (`/health`, `/metrics`); never `/` |
| `--upstream-host <h>` | Host header sent to the app (default: browser host) |
| `--upstream-header 'Name: value'` | Repeatable request header override; `Name:` removes it |
| `--strip-prefix <p>` | Strip this path prefix before forwarding |
| `--add-prefix <p>` | Prepend this path prefix after stripping |
| `--rewrite-pattern <re>` | Regex path rewrite (applied after the prefix steps) |
| `--rewrite-replacement <r>` | Regex replacement (`$1`..`$9`) |
| `--no-response-rewrite` | Keep upstream Location/Cookie/X-Forwarded-Prefix untouched |
| `--inject-html <fragment>` | HTML fragment injected into proxied responses |
| `--inject-position head\|prepend` | Where to inject (`head` default) |
| `--allow-tool-download <true\|false>` | Override on-demand download for this call |
| `--allow-auth-none <true\|false>` | Override unauth-expose ban for this call |
| `--force` | Skip confirmation prompts |

`--auth` semantics: plain `--auth` / `--auth true` = `auto`; `--auth none` = disabled;
any other string names the provider (`provider` is derived from it).

### oauth2 variants (`--auth oauth2-<name>`)

Declaration-based provider variants built on oauth2-proxy — endpoints/scope fixed by the
variant definition, credentials carried in `service-tunnels.json` (`auth.oauth2.variants`) so the
page form is pre-filled and exposure needs zero input:

```
service-tunnels expose 5173 --auth oauth2-github   # endpoints/scope fixed; creds from config
service-tunnels expose 5173 --auth oauth2-keycloak --provider-set issuerUrl=https://auth.example.com/realms/r \
                          --provider-set clientId=myapp --provider-set clientSecret=***
```

Custom variants can be registered via env without code:

```
export SERVICE_TUNNELS_OAUTH2_VARIANT_MYIDP=\
  "provider=oidc;issuerUrl=https://auth.example.com/realms/r;clientId={{clientId}};clientSecret={{clientSecret}}"
service-tunnels expose 5173 --auth oauth2-myidp   # {{token}}-style template params
```

### Auth bypass allowlist

`--bypass-path <path>` may be repeated; matching prefixes skip auth and forward directly
(`/health`, `/metrics`...). Rules:
- prefix match (`/health` covers `/health/...`);
- path validated (`[a-zA-Z0-9._~/-]`, no `;{}'"\` whitespace/newline or `..`);
- **`/` is forbidden** — it would match every path and escape auth entirely; use
  `--auth none` for fully unauthenticated exposure;
- allowlisted paths are publicly reachable — only expose genuinely public endpoints.

### Input validation

All tunnel parameters are fail-closed checked at both `start()` and the daemon RPC
boundary (see [input-validation-security.md](input-validation-security.md)):
- ssh `host`/`user` starting with `-` (option injection → local RCE) is rejected;
- token/server/domain with newlines/control characters (frpc INI injection) rejected;
- tunnel names forbid path separators (path traversal); ports must be 1–65535;
- `--type command` is the only shell-executed type — CLI submission requires explicit
  opt-in (`dangerous: true`), the daemon RPC rejects it without it, and the UI shows a
  confirmation dialog;
- placeholder values (`--set`/forms/defaults) are single-quote-escaped before shell
  injection (`'` → `'\''`) so `;`/`|`/`$`/backticks/space stay inert; control characters
  including NUL are rejected at both validation entry points;
- `tunnel add --type ngrok --token <authtoken>` injects the token via `NGROK_AUTHTOKEN`
  env (never argv/shell); unauthenticated ngrok won't ERR_NGROK_4018;
- `--arg <a>` passes through verbatim — explicit feature, no content filtering.

URL declaration: tunnel output containing `ST_TUNNEL_URL:<url>` (accepts `=`/space
separators, quotes, CRLF) is treated as an explicit URL declaration, preferred over
output parsing; a scheme-less `host:port` gets `http://` prepended, `tcp://` kept as-is.
Typical: `echo ST_TUNNEL_URL:https://myapp.example.com && <real tunnel command>`. A
non-zero process exit revokes the URL (no false success).

## run — launch a command and expose the port it binds

```
service-tunnels run -- npx -y @aiti-ai/pi-web --port 12345
service-tunnels run --tunnel frpc --auth -- pnpm dev
service-tunnels run --port 5173 --wait 60000 -- vite --port 5173
service-tunnels run --no-expose -- npm start        # launch only, nothing exposed
```

Everything **after `--`** is passed to the child process verbatim (no shell rewriting),
so the child's own flags never collide with `service-tunnels`' flags. Expose options are
the same as `expose` (`--tunnel`, `--tunnel-set`, `--auth`, `--provider-set`, `--mode`,
`--site`, `--proxy-port`, `--base-domain`, `--bypass-path`, `--inject-html`, `--name`…).

> **`--auth` is not implied by `--tunnel`.** Like `expose`, `run` without `--auth` exposes the
> port **unauthenticated** (subject to the `allow-auth-none` switch). For anything reachable from
> the internet, pass `--auth auto` (default provider) or a named provider — see the demo scripts in
> [`examples/vue-demo`](../examples/vue-demo), which pair `--tunnel localtunnel` with `--auth auto`.

### How the port is chosen

1. `--port <p>` — explicit, wins over detection (still waits until the socket accepts).
2. Otherwise the **child's process tree** is scanned for a listening port that was **not
   listening before the spawn** (a neighbour dev server can never be claimed by mistake).
   `npx`/`pnpm` spawn several layers of children — the whole subtree is scanned.
3. Several candidates → the lowest port is used and the full list is printed to stderr.
4. Nothing before `--wait` (default 30000 ms) → the child is torn down and the command
   exits 1. A child that exits first passes its own exit code through.

### Options

| Option | Meaning |
|---|---|
| `--port <p>` | App port (skips detection) |
| `--wait <ms>` | Readiness deadline, default `30000` |
| `--keep` | Keep the tunnel after the app exits (prints the record name to stop it later) |
| `--no-expose` | Launch only — no expose, no daemon needed |
| `--cwd <dir>` | Child working directory |
| `--app-env k=v` | Extra env for the child (repeatable; avoids POSIX-only `VAR=x cmd`). On Windows a `%` in the command line is refused: cmd.exe expands `%VAR%` even inside quotes, so `run` fails closed instead of silently substituting the machine's environment |

### Lifetime and teardown

Foreground: the command stays attached to the child. When the child exits or you press
Ctrl-C, the **whole child process tree** is killed (POSIX process group → SIGTERM, then
SIGKILL; Windows `taskkill /T /F`) and the exposure is stopped — unless `--keep`. The
command's exit code is the child's (`130` on SIGINT).

Output: with `--json` the child's stdout/stderr are forwarded to stderr and the final
summary (port / url / record name) is a single JSON object on stdout; otherwise the
public (or local) URL is printed alone on the last stdout line and can be piped.

> The readiness wait is a one-shot, bounded startup window (no `setInterval`, no
> long-lived state poller) — see the design note in the internal plan document.

## login / logout — generic CLI sign-in

```
service-tunnels login <type> [--variant <name>]   # run the declared login command
service-tunnels login <type> --status [--json]    # CLI installed? signed in? account
service-tunnels logout <type> [--json]            # clear the cached CLI login
```

The login commands come from `TUNNEL_LOGIN` (tunnel type → `{tool, loginArgs, variants?,
statusArgs, logoutArgs}`) — the CLI contains no provider-specific branches. `login <type>`
streams the command output, highlights the extracted verification URL + code, and
verifies completion via the status probe. One sign-in covers every later tunnel of
that type (the provider CLI caches it per OS user). The web panel shows the same
generic flow when a tunnel type declares a login spec.

Example (`devtunnel`, variants `github`/`microsoft`):

```
service-tunnels login devtunnel              # devtunnel user login -d -g
service-tunnels login devtunnel --variant microsoft   # devtunnel user login -d -e
service-tunnels login devtunnel --status
service-tunnels logout devtunnel
```

For `devtunnel`: the CLI binary is auto-downloaded (~57 MB) if missing, and
`expose --tunnel devtunnel` runs `devtunnel host -p <target> --protocol http
--allow-anonymous --host-header unchanged --origin-header unchanged` (`--tunnel-set
expiration=2d` adds a lifetime limit).

## tunnel — tunnel list management

```
service-tunnels tunnel list [--json]
service-tunnels tunnel add web --type ngrok --target 4180 [--domain x.ngrok-free.app]
service-tunnels tunnel add api --type frpc --target 8080 [--auth authelia]
service-tunnels tunnel add ssh1 --type ssh --target 3000       # ssh -R 80:127.0.0.1:3000 serveo.net
service-tunnels tunnel add lt1 --type localtunnel --target 5173 [--domain x]
service-tunnels tunnel add b1 --type bore --target 5173 [--server localhost] [--remote-port 8080] [--token rsec_…]
service-tunnels tunnel add nat1 --type natapp --target 5173 --token <authtoken>   # natapp.cn CN tunneling
service-tunnels tunnel add ssh2 --type ssh --target 5173 --host localhost --user <you> --remote-port 8080
service-tunnels tunnel add cf1 --type cloudflared --target 4180
service-tunnels tunnel start|stop|remove <name>
```

`target` is the local port the tunnel forwards to — typically the nginx gateway port
when auth is on (auth lives at the gateway, decoupled from the tunnel tool; there is no
`auth` field in a tunnel config).

Known types: `ngrok`, `frpc`, `cloudflared`, `ssh`, `serveo`, `localtunnel`, `bore`,
`natapp`, `devtunnel` (requires `login devtunnel` first), `easytier`, `tailscale`, `command`.

`tailscale` drives the system Tailscale CLI (never downloaded): install Tailscale and run
`tailscale up` first; on Linux/macOS grant the operator once (`sudo tailscale set --operator=$USER`)
so `serve`/`funnel` work without root. `easytier` is the phone-access provider (local setup page
plus portal pairing; it has no public URL).

## internal — framework helper ports

```
service-tunnels internal list [--json]
```

Helper ports the framework starts itself (nginx, authelia, redis) — excluded from
`discover` results; useful for health checks and for showing "framework services" in a
UI.

## tools — tool resolution & download

```
service-tunnels tools list                  # every tool + current resolution (path / cache / PATH / -)
service-tunnels tools resolve frpc          # resolve without downloading
service-tunnels tools download ngrok        # fetch when missing (official → mirrors, cache to bin/)
service-tunnels tools path authelia
```

Resolution chain: `toolPaths.<name>` (config/env `SERVICE_TUNNELS_TOOLPATHS`) >
system PATH > `cacheDir/bin/` > auto-download. Known tools:
`ngrok`, `frpc`, `nginx`, `cloudflared`, `authelia`, `localtunnel`, `bore`, `natapp`,
`devtunnel`, `oauth2-proxy`. Downloads are `--version`-verified and atomically stored; `allowToolDownload
false` (or `SERVICE_TUNNELS_ALLOW_DOWNLOAD=0`) disables step 4 entirely. Mirrors and the
public Gitee mirror set are configured in `service-tunnels.json` `toolMirrors` — see
[mirrors.md](mirrors.md).

## gateway — auth infrastructure (per-expose nginx + shared Authelia/Redis)

Each HTTP(S) expose starts its own isolated nginx gateway before its tunnel; there is no
shared gateway, reload, or restart command. `expose` also accepts `--ready-timeout <ms>`
(default 5000) for the local app port wait window. Framework-managed nginx/authelia/redis
helper ports appear under `internal list`, not `discover`.

## site — auth realms

```
service-tunnels site list
service-tunnels site show <name>
service-tunnels site add services [--provider basic] [--auth true|false] [--base-path /p]
       [--policy one_factor|two_factor|deny] [--domain d.example.com] [--suffix services]
       [--provider-set k=v ...]
service-tunnels site remove <name>
```

A site = one provider instance + its own user store + base path + policy (+ optional
domain/vhost label), fully isolated from other sites. The implicit `default` site always
exists and keeps legacy storage paths. Details: [sites-design.md](sites-design.md).

## ssh — ssh-provider domains & keys (M0b-ssh)

```
service-tunnels ssh domain list | create <name> --forward-port <p>
       [--ssh-port <p>] [--reverse-port <p>] [--host <h>] | remove <name>
service-tunnels ssh key list|add|generate|remove
service-tunnels ssh host fingerprints [--domain <d>] [--public-key <k>] [--fingerprint <fp>]
       [--type ed25519|rsa|ecdsa] [--bits <n>] [--count <n>] [--comment <c>]
```

Site-scoped public-key auth: any protocol tunneled through the site's ssh domain is
authorized only for keys enrolled under that domain. Data lives under `cacheDir/ssh/`
(survives `tmp/` cleanup) and `cacheDir/ssh-domains.json`.

## auth — users, tokens, 2FA, biometrics

```
service-tunnels auth user list [--provider portal|authelia|basic|all] [--site ]
service-tunnels auth user add <name> [--password <pw>] [--display-name <n>]
       [--provider basic|authelia|all] [--site ]
service-tunnels auth user set-password <name> [--password <pw>]
       [--provider ...] [--site ]
service-tunnels auth user remove <name> [--provider ...] [--site ]

service-tunnels auth token list [--provider token|all] [--site ]
service-tunnels auth token create [--description "ci api"] [--expires +7d] [--site ]
service-tunnels auth token revoke <id> [--site ]

service-tunnels auth totp enroll <name> [--provider portal] [--site ] [--label <label>]
service-tunnels auth totp disable <name> [--site ]
service-tunnels auth totp status <name> [--site ]

service-tunnels auth biometric status|disable|enroll-url <name>
       [--method face|voice] [--provider portal] [--site ]
```

- `provider=all` (default) covers every provider that maintains its own user store
  (`authelia` → `users_database.yml` with argon2; `basic` → APR1 `htpasswd`; `portal` →
  `users.json` with scrypt). A `list` response masks secrets.
- Token format: `st_` prefixed Bearer tokens, shown **once** at creation; clients send
  `Authorization: Bearer <token>` — no login page, no cookies. Stored as SHA-256 hashes
  only; expired tokens lazily purged.
- `--expires` accepts ISO dates (`2030-01-01`), relative durations (`+2h`, `+30d`, `+1y`),
  or `never` (default).
- `--site` scopes users/tokens to one realm; `default` if omitted.
- Portal first-login: the break-glass user is created by `expose` on the first
  initialization (`initial-user.txt` in configDir), or by `auth user add`; 2FA enrollment
  happens after the first password login.

## authsetup / authonly — auth-only mode (external nginx via auth_request)

`authsetup` generates scripts + nginx fragments for an **auth-only gateway** (no tunnel
process, no management UI, smaller attack surface):

```
service-tunnels authsetup [--admin-port <p>] [--auth-port <p>] [--base-path <p>]
       [--site ] [--listen <ip>] [--policy one_factor|two_factor|deny]
       [--bin-dir <dir>] [--out <dir>] [--with-systemd] [--force]
```

Outputs:
- `auth-admin-<base>.sh` — web management UI (users/sites);
- `auth-server-<base>.sh` — foreground auth-only service (systemd `ExecStart`);
- `nginx-auth-<base>.conf` — nginx `auth_request` inclusion fragment;
- `auth-server-<base>.service` — systemd unit;
- `fail2ban-auth/jail-<base>.conf` — optional fail2ban filter/jail.

Lifecycle: run `auth-admin-*` to provision users/sites, then run `auth-server-*` in
production; adjust by stopping the auth service, opening the admin UI, restarting.

```
service-tunnels authonly start [--port <p>] [--base-path <p>] [--site ]
        [--listen <ip>] [--policy <p>]
service-tunnels authonly stop   [--site ]
service-tunnels authonly status [--site ]
```

Portal brute-force protection is built in (per-account + per-IP sliding windows,
5 failures/5 min → 15 min ban with exponential escalation; `brute.json` persisted;
failures return a generic 401 without revealing user existence; constant-time scrypt
checks; login passwords travel RSA-OAEP encrypted to the portal). fail2ban adds a nginx
-layer drop.

## ddns — DDNS integration

```
service-tunnels ddns list | add <name> --provider <cloudflare|dnspod|aliyun|duckdns>
       --record <fqdn> --zone <z> [--token <t>] [--secret ]
       [--access-key-id <k>] [--ttl <n>] [--interval <sec>] | remove <name>
service-tunnels ddns update [--name <n>] [--loop] | ip
service-tunnels ddns provider-profile-add <name> --provider <p> [--token <t>]
       [--secret ] [--zone-id <zid>]
service-tunnels ddns profile-add <name> --provider-profile <pp> --zone <z>
       [--record <r>] [--txt-name <tn>]
service-tunnels ddns entry-add <name> --profile <p>|(--provider-profile <pp> --zone <z>)
       --kind portmap|tunnel [--follow-tunnel <t>] [--ip] [--txt] [--cname] [--txt-url]
service-tunnels ddns registry-list
```

Configuration lives in `~/.config/service-tunnels/ddns.json` (`0600`), in the same
shape as the `ddns` package registry. See [ddns-integration.md](ddns-integration.md).

## portmap — router port mapping (mode portmap)

```
service-tunnels portmap probe [--gateway <ip>]   # UPnP / NAT-PMP / ssh-router discovery
service-tunnels portmap list                       # live mappings
service-tunnels portmap stop <key>                 # revoke one mapping
```

Backend chain: UPnP → NAT-PMP → ssh-router, with half-life lease renewal. External IP +
gateway are persisted so leases can be renewed after restart. See
[portmap-analysis.md](portmap-analysis.md) and [stun-punchthrough-design.md](stun-punchthrough-design.md).

## ipv6 — public IPv6 diagnosis & direct exposure (mode ipv6)

```
service-tunnels ipv6 diagnose | list | stop <key>
```

No tunnel, no router mapping — when the machine has a public (global-unicast) IPv6,
`expose --mode ipv6` binds a local transport port directly at `[<v6>]:<port>`.
Firewall rules opened for the transport are journaled in
`cacheDir/ipv6-fw-journal.json` so they can be revoked exactly. See
[ipv6-direct.md](ipv6-direct.md) / [ipv6-direct-expose-design.md](ipv6-direct-expose-design.md).

## status / config / stop-all / ui

```
service-tunnels status [--json]      # overview: processes, tunnels, URLs, auth
service-tunnels stop-all             # graceful shutdown of daemon + all children
service-tunnels config path          # resolved configDir / cacheDir
service-tunnels config show          # effective config, secrets masked
service-tunnels config get|set <key> [<value>]
                                     # keys: allow-tool-download | prefer-mirrors | allow-auth-none
                                     #      | base-path | base-path-by-provider <prov:path>
                                     #      | base-domain <domain> | proxy-port <port>
                                     #      | tool-mirrors <tool:url>
service-tunnels ui [--port <p>] [--no-browser] [--auth auto|none|<provider>] [--site <s>] [--ui-host <h>] [--listen <addr>]
```

## ui — web admin panel (sign-in required by default)

The panel can create users, change passwords and read tokens, so it is **behind a
forward-auth gate by default**: the built-in `portal` provider runs as an auth-only service
and every request is probed against it.

```
$ service-tunnels ui
UI auth: portal gate on 127.0.0.1:44733/portal-dizzy-dragon (site=default) — sign in before the panel opens
UI server listening on http://127.0.0.1:4181
```

- Unauthenticated page requests → `302` to `<basePath>/login?next=<the page asked for>`.
- Unauthenticated `/api/*` → `401` JSON carrying that login URL (a fetch never receives HTML).
- Paths under the gate's base path (login page, `POST /login`, 2FA, logout) are piped to the
  provider, so its own form protection and rate limiting apply unchanged.
- Provider unreachable → fail closed (`403`/`503`); there is no "degrade to open".
- The Host allowlist (loopback by default) and the per-session CSRF token still apply on top.

First sign-in on a fresh install uses the **break-glass** user the portal prints at startup and
saves to `<configDir>/initial-user.txt`; it stops working as soon as a real user exists
(`service-tunnels auth user add <name> --password <pw>`). Sign-in uses the same user store as
exposed apps, but cookies are per-host, so the panel and an exposed vhost ask separately.

| Option | Meaning |
|---|---|
| `--auth auto\|none\|<provider>` | `auto` (default) = portal gate. `none` = **explicitly** disable the gate (loopback + Host allowlist + CSRF only). Any other provider is refused — use `expose --auth <provider>` to put that gate in front of the panel |
| `--site <s>` | Auth realm the gate authenticates against (default `default`) |
| `--port <p>` / `--no-browser` | Panel port (default 4181) / do not open a browser |
| `--ui-host <h>` | Extra allowed `Host` header (repeatable via one value at a time). **Only a Host allowlist — it never moves the listener**: a reverse proxy or tunnel forwarding to the loopback port passes its own external Host, which is what you allowlist here |
| `--listen <addr>` | Bind address (default `127.0.0.1`). `0.0.0.0` / `::` / a specific IP accepts remote connections — a deliberately separate switch, so "which Host is accepted" and "who may connect" stay independent. Keep the auth gate on when you bind beyond loopback |
```

## upgrade — upgrade assistant

```
service-tunnels upgrade run --config <upgrade.json> [--yes] [--manager <id>]
       [--no-expose] [--expose <mode>] [--port <p>] [--max-runtime <t>]
       [--resume|--abort] [--cleanup-config]
service-tunnels upgrade prefetch --config <cf> [--detach] [--json]
service-tunnels upgrade prefetch status [--json]
service-tunnels upgrade status [--json]
service-tunnels upgrade version
service-tunnels service install|uninstall|start|stop|restart|status|logs|enable|disable
       --config <upgrade.json> [--manager <id>] [--tail <n>]
```

Assistant state lives in `~/.svc-assistant` by default, overridable via
`SERVICE_TUNNELS_ASSISTANT_DIR` ([configuration reference §11](config.md#11-upgrade-assistant-state)).

