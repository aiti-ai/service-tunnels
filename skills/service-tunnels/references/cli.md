# service-tunnels CLI map

The CLI is `service-tunnels` with the short alias `sts` (identical). `sts` with no arguments prints the command list. Global flags: `--config-dir <dir>`, `--cache-dir <dir>`, `--json`, `--lang zh|en`.

## Daemon

The daemon owns nginx/authelia/redis, tunnels, the proxy and the panel. Each CLI call is short-lived and forwards to it over IPC (Unix socket on POSIX; TCP + per-instance secret on Windows).

```bash
sts daemon start [--foreground]   # detached by default
sts daemon stop
sts daemon status
sts daemon logs                  # prints the log file path
sts daemon call <method> [--params <json>]
```

State lives in `<cacheDir>/state.json` (0600). If the daemon is not running, operational commands prompt to start it (or auto-start where documented). `discover`, `status` and `config` do not need it.

## Discovery

```bash
sts discover                     # listening ports of the caller's process tree
sts discover --pid 1234
sts discover --port 5173
sts discover --json [--refresh]
```

Returns `port, pid, process, cmdline, addresses[]`. Framework helper ports (nginx, authelia, redis) are excluded; they show under `sts internal list`.

## Expose

```bash
sts expose <port> [options]       # default: --mode tunnel, --tunnel ngrok, no auth
sts expose stop <port>
sts expose status
```

Key options:

| Option | Meaning |
|---|---|
| `--mode tunnel\|proxy\|both\|portmap\|ipv6` | Reachability model (default `tunnel`) |
| `--tunnel <type>` | Tunnel provider for `tunnel`/`both` (default `ngrok`) |
| `--tunnel-set k=v` | Tunnel provider parameters |
| `--auth [auto\|none\|<provider>]` | `auto` = default provider (`portal`); omitted = no auth |
| `--provider-set k=v` | Auth provider form parameters (`oidc.issuerUrl=...` nests) |
| `--site <s>` | Auth realm (default `default`) |
| `--name <n>` | Exposure/tunnel record name |
| `--proxy-port <p>` | Proxy transport port (default `4180`) |
| `--nginx-port <p>` | Gateway nginx port (0 = random) |
| `--base-domain <d>` | Wildcard-DNS base for portless vhost URLs |
| `--bypass-path <p>` | Repeatable auth bypass prefix; never `/` |
| `--upstream-host <h>` | Host header sent to the app (default: browser host) |
| `--upstream-header 'Name: value'` | Repeatable request header override; `Name:` removes it |
| `--strip-prefix <p>` / `--add-prefix <p>` | Upstream path prefix rewrite (strip first, then add) |
| `--rewrite-pattern <re>` / `--rewrite-replacement <r>` | Regex path rewrite after the prefix steps (`$1`..`$9`) |
| `--no-response-rewrite` | Keep upstream Location/Cookie/X-Forwarded-Prefix untouched |
| `--inject-html <fragment>` / `--inject-position head\|prepend` | Response injection |
| `--allow-tool-download <true\|false>` | Override on-demand tool download |
| `--allow-auth-none <true\|false>` | Tighten/override the unauth-expose ban |
| `--force` | Skip confirmation prompts |

Auth values: plain `--auth` or `--auth true` = `auto`; `--auth none` = disabled; any other string names the provider (`basic`, `authelia`, `token`, `oauth2-proxy`, `oauth2-<variant>`, plugin name).

## Run

```bash
sts run [expose options] -- <command> [args...]
sts run --port 5173 --wait 60000 -- vite --port 5173
sts run --no-expose -- npm start
```

| Option | Meaning |
|---|---|
| `--port <p>` | App port (skips detection) |
| `--wait <ms>` | Readiness deadline (default `30000`) |
| `--keep` | Keep the tunnel after the app exits |
| `--no-expose` | Launch only (no daemon needed) |
| `--cwd <dir>` | Child working directory |
| `--app-env k=v` | Extra child env (repeatable) |

Expose options are the same as `expose`. Without `--auth`, the port is exposed unauthenticated. On Windows a `%` in the command line is refused (cmd.exe would expand it).

## Tunnels

```bash
sts tunnel list [--json]
sts tunnel add <name> --type <t> --target <port> [type options]
sts tunnel start|stop|remove <name>
```

Types: `ngrok`, `frpc`, `cloudflared`, `ssh`, `serveo`, `localtunnel`, `bore`, `natapp`, `command`. `--target` is the local port the tunnel forwards to (normally the gateway port when auth is on). There is no `auth` field in a tunnel record. See `tunnels.md`.

## Proxy

```bash
sts proxy start [--port <p>] [--suffix <s>] [--base-path <bp>] [--password <pw>] [--foreground]
sts proxy stop
sts proxy status
```

Transport only. Enroll hosts with `expose --mode proxy|both`. Host aliases (auth-only layer) are declared in `<configDir>/host-aliases.json` as `[{ "host", "port", "site" }]`; the target binding must have an auth backend.

## Gateway / internal

```bash
sts gateway start [--nginx-port 4180] [--authelia-port 9091]
sts gateway stop | status [--json] | reload
sts internal list [--json]
```

## Sites

```bash
sts site list
sts site show <name>
sts site add <name> [--provider <p>] [--auth true|false] [--base-path <p>] [--policy one_factor|two_factor|deny] [--domain <d>] [--suffix <s>] [--provider-set k=v ...]
sts site remove <name>
```

A site = provider instance + own user store + base path + policy (+ optional domain/vhost label). The implicit `default` site always exists.

## Auth

```bash
sts auth user list|add|set-password|remove [--provider portal|authelia|basic|all] [--site <s>]
sts auth token list|create|revoke [--site <s>] [--description <d>] [--expires <ISO|+2h|never>]
sts auth totp enroll|disable|status <user> [--site <s>] [--provider ...]
sts auth biometric status|disable|enroll-url <user> [--site <s>] [--method face|voice]
```

Tokens are shown once at creation; clients send `Authorization: Bearer <token>`.

## Auth-only mode

```bash
sts authsetup [--admin-port <p>] [--auth-port <p>] [--base-path <p>] [--site <s>] [--out <dir>] [--with-systemd]
sts authonly start|stop|status [--port <p>] [--base-path <p>] [--site <s>]
```

`authsetup` generates nginx fragments, an admin UI script, an auth-only server script and an optional systemd unit for external nginx `auth_request`.

## Panel, status, config

```bash
sts ui [--port 4181] [--no-browser] [--auth auto|none|<provider>] [--site <s>] [--ui-host <h>] [--listen <addr>]
sts status [--json]
sts stop-all
sts config path
sts config show                       # secrets masked
sts config get|set <key> [<value>]
```

Config keys: `allow-tool-download`, `prefer-mirrors`, `allow-auth-none`, `base-path`, `base-path-by-provider <prov:path>`, `base-domain`, `proxy-port`, `tool-mirrors <tool:url>`.

## Tools, portmap, IPv6, SSH, DDNS, upgrade

```bash
sts tools list|resolve <name>|download <name>|path <name>
sts portmap probe|list|stop <key>
sts ipv6 diagnose|list|stop <key>
sts ssh domain list|create|remove | key list|add|generate|remove | host fingerprints
sts ddns list|add|update|ip|provider-profile-add|profile-add|entry-add|registry-list
sts upgrade run|prefetch|status|version
sts service install|uninstall|start|stop|restart|status|logs|enable|disable --config <upgrade.json>
```

Tool resolution order: `toolPaths.<name>` (config/env) > system PATH > `<cacheDir>/bin` > on-demand download (disabled by `allowToolDownload=false`).
