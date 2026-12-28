# service-tunnels

**English** | [简体中文](README.zh-CN.md)

Service port discovery + wildcard reverse proxy + tunnel management (ngrok/frpc/ssh/serveo/cloudflared/localtunnel/bore/natapp/devtunnel/easytier/tailscale/command) + pluggable auth orchestration (nginx + Authelia + Redis + portal). **npm package + CLI**.

> Architecture principle: **authentication always lives on the local port side** (nginx gateway / built-in proxy); every tunnel is a pure pass-through transport, independent of the tunnel tool. **Site (auth domain)**: each site gets its own provider instances and user store (`st.sites` / `site` subcommand) with no shared config or users. Exposure modes combine freely: `--mode tunnel|proxy|both` × `--auth none|auto|<provider>` (see [sites-design.md](docs/sites-design.md)).

## About aiti

This package is part of the **aiti** ecosystem (<https://aiti.pw>) — a personal AI development workbench powered by [pi](https://pi.dev): **aiti-agent** (a self-hosted web workbench built on the open-source [pi-web](https://github.com/aiti-ai/aiti-ai)) plus debug injection into mainstream dev tools (aiti-devtools) and a rich extension system. Inside aiti it powers authenticated port sharing — exposing local ports for previews and remote access.

- Workbench & monorepo: <https://github.com/aiti-ai/aiti-ai>
- Site: <https://aiti.pw>

## Quick start

```bash
npm install -g service-tunnels

service-tunnels daemon start          # long-running daemon (owns tunnel/gateway processes)
service-tunnels discover              # discover service ports in the caller's process tree
service-tunnels tunnel add web --type ngrok --target 4180
service-tunnels tunnel add loc --type bore --target 4180     # self-hosted bore server (local/LAN), no account
service-tunnels tunnel add nat --type natapp --target 4180 --token <authtoken>  # China-friendly tunneling (natapp.cn)
service-tunnels tunnel add ssh1 --type ssh --target 4180 --host localhost --user <you> --remote-port 8080  # ssh -R to this host
service-tunnels tunnel start web      # start the tunnel → URL is parsed automatically

# expose = four modes × optional auth (D4: proxy forwards nothing by default; explicit enrollment required)
service-tunnels expose 5173 --mode tunnel --auth auto     # public tunnel + auth (default)
service-tunnels expose 5173 --mode proxy --auth portal    # local vhost (no tunnel) → http://5173-portal.st.localhost:4180
service-tunnels expose 5173 --mode both --auth auto       # local + public, same site, same users
service-tunnels expose 5173 --mode portmap --auth auto    # router port mapping → http://<public-ip>:<random-port> (auth enforced)
service-tunnels expose 5173 --mode proxy --auth none      # local only (explicit enrollment; --password optional)
service-tunnels expose 5173 --auth authelia --bypass-path /health --bypass-path /metrics  # auth bypass allowlist (health checks/metrics)

# run = launch + auto-detect the port + expose it (Ctrl-C tears down the child tree and the tunnel)
service-tunnels run -- npx -y @aiti-ai/pi-web --port 12345     # child flags after `--` reach the child verbatim
service-tunnels run --tunnel frpc --auth -- pnpm dev           # expose options are the same as `expose`
service-tunnels run --port 5173 --wait 60000 -- vite --port 5173   # explicit port + longer readiness window
service-tunnels run --no-expose -- npm start                   # launch only, nothing exposed

# Sites (auth domains): host process vs child processes with separate user stores
service-tunnels site add host --provider portal --domain web.example.com
service-tunnels site add services --provider basic
service-tunnels expose 5173 --mode proxy --auth auto --site services   # child process → http://5173-services.st.localhost:4180

service-tunnels auth user list | add | set-password | remove [--site <s>]   # user management (per site)
service-tunnels auth totp enroll|disable|status <user> [--site <s>]         # 2FA management
service-tunnels auth token list | create [--description <d>] [--expires <ISO|+2h|never>] | revoke <id> [--site <s>]  # bearer token (tunnel API requests)
curl -H "Authorization: Bearer st_xxx..." https://<tunnel-url>/api/...   # machine clients only need the header
service-tunnels ui                    # web admin UI (127.0.0.1, opens the browser; includes site management)
service-tunnels stop-all              # stop the daemon + clean up all child processes
```

> **Short alias `sts`**: `npm install -g service-tunnels` also installs the `sts` command, fully equivalent to
> `service-tunnels` — both spellings work in the examples below (e.g. `sts expose 5173 --mode tunnel`):
> `sts daemon start` / `sts tunnel list` / `sts status`.
> (The `st` alias is not published: `st` on npm is a static server package with millions of monthly downloads; publishing it would collide on global installs.)

> **Scoped alias**: `npm install -g @aiti-ai/service-tunnels` installs the same tool — the wrapper package pins
> `"service-tunnels": "*"` and pulls the **latest** `service-tunnels` at install time; its API and the
> `service-tunnels`/`sts` commands are identical (the unscoped global name `service-tunnels` always remains the real package).

**Virtual host syntax** (local/domain access; `st.localhost` default suffix + baseDomain + site.domain):

```
5173.st.localhost              → open direct access (needs an open binding)
5173-auth.st.localhost         → default-site auth
5173-portal.st.localhost       → portal provider site
5173-host.st.localhost        → site host (the host process itself)
5173.web.example.com          → domain of the site host (implies the site)
```

**baseDomain** (your own wildcard domain, hiding the local port):

```bash
service-tunnels expose 5173 --mode proxy --auth portal --base-domain example.com   # one command: DNS *.<domain> → this machine + nginx reverse proxy to the proxy port
  # → localUrl: http://5173-portal.st.localhost:4180   (default fallback, with port)
  # → baseUrl:  http://5173-portal.example.com      (no port)
```

## Exposure modes: tunnel / proxy / both / portmap

`expose` distinguishes four modes by "does traffic need a public tunnel / router mapping"; the auth switch (`--auth none|auto|<provider>`) is orthogonal:

| Mode | Reachability | Typical use |
|---|---|---|
| `tunnel` | Public URL (ngrok/cloudflared/bore/natapp…) | Public demos, temporary sharing, machines without a public IP |
| `proxy` | Local/LAN virtual hosts only (`*.st.localhost:4180`, baseDomain, site domain) | Fixed domains for multiple services, self-hosted sites, development |
| `both` | Both at once, same site and same users | Fixed local entry point plus public access |
| `portmap` | Public IP:port (router UPnP/NAT-PMP/ssh-router dynamic mapping) | Public IP + manageable router, direct IP:port access |

**portmap mode**: probe router capabilities (`sts portmap probe`) → create the mapping automatically (external port →
local proxy transport, auth still applies) → renew at half-life + clean up on exit → open the local firewall
(ufw/firewalld/iptables). External traffic to `http://<public-ip>:<port>` hits the binding directly
(enrollment and auth gates unchanged). See [docs/portmap-analysis.md](docs/portmap-analysis.md).

**What proxy mode is**: a built-in reverse proxy listens on the proxy port (4180 by default) and routes
`<port>[-<label>][.<site-domain>].<suffix>` by `Host` header to the corresponding local service port; auth is
handled uniformly by the local gateway (nginx) or the built-in proxy. Tunnels (ngrok/cloudflared, etc.) are always a
**pure pass-through** from "public URL → local gateway" — unrelated to auth or routing, which is the architectural
principle "authentication always lives on the local port side".

The proxy **forwards nothing by default** (D4): virtual hosts must be explicitly enrolled (`expose --mode proxy/both`
registers a binding); anything not enrolled gets 403 (not enrolled).

## Tunnel types at a glance

| Type | Public reachability | TCP support | Account/dependency | Notes |
|---|---|---|---|---|
| `ngrok` | ✓ | ✓ (tcp) | ngrok account authtoken | Official tunnel, stable and mature |
| `cloudflared` | ✓ | ✗ | none | One command for a random `trycloudflare.com` URL, no account |
| `localtunnel` | ✓ | ✗ | none | Free random subdomain (localtunnel.me) |
| `bore` | depends on your server | ✗ | none | Self-hosted single-binary `bore server`, no-account tunneling on a LAN |
| `devtunnel` | ✓ | ✗ | Microsoft/GitHub account sign-in | Microsoft Dev Tunnels relay: one-time CLI sign-in (`login devtunnel` / panel Sign in), then temporary HTTP(S) tunnels |
| `easytier` | ✓ (private EasyTier network, no public URL) | ✗ | none (auto-downloads `easytier-core`) | **VPN group · phone access**: starts EasyTier + local TLS gate (pin) + one-time login code + setup page; auth stays at the local portal gateway; portal pairing requires a `one_factor` user without 2FA |
| `tailscale` | ✓ (Serve: tailnet only; Funnel: public HTTPS) | ✗ | Tailscale installed & signed in (`tailscale up`) | **VPN group**: `access=serve` (default, tailnet HTTPS) or `access=funnel` (public HTTPS, ports 443/8443/10000); system CLI only (never auto-downloaded); state lives in tailscaled, stop removes only its own HTTPS port rule |
| `natapp` | ✓ | ✗ | natapp.cn account (authtoken) | **China-friendly tunneling**: low latency on CN networks, no ICP filing needed, VIP can bind custom domains |
| `ssh` | depends on the remote | ✓ (`-R`) | remote ssh account | `ssh -R` reverse tunnel to any host / your own jump box |
| `serveo` | ✓ | ✗ | none | serveo.net free SSH hosting (HTTP subdomain) |
| `frpc` | ✓ | ✓ (tcp) | self-hosted frps server | Self-hosted frp server, fully under your control |
| `command` | depends on the command | depends on the command | — | Any command as a fallback; the URL is parsed from its output |

> **Phone access (`easytier`)**: `st expose <port> --mode tunnel --tunnel easytier --auth portal` starts a loopback-only setup page (returned as `phoneAccess` metadata; no public URL). Phones run the EasyTier app with the shown configuration and open `http://127.0.0.1:<port>`, signing in through the local portal gateway. The gate/pin/one-time-code/portal-pairing backend is retained for compatibility but the setup page does not advertise an upstream phone app (aiti-ai ships none). The setup helper is spawned as `node` (source TS during tests, compiled JS after `npm run build`).

> **VPN group (`easytier`, `tailscale`)**: pickers group providers with **VPN first** (EasyTier, then Tailscale); recommendation priority stays vhost → tunnel → easytier → tailscale. Tailscale is a system-only CLI — install Tailscale and run `tailscale up` first (MagicDNS/HTTPS enabled); on Linux/macOS run `sudo tailscale set --operator=$USER` once so serve/funnel work without root. `serve` keeps access inside the tailnet; `funnel` publishes a public HTTPS URL limited to ports 443, 8443 and 10000. Tailscale forwarding lives in tailscaled (no child process): start/stop only manage that tunnel's `--https=<port>` rule and never reset global Tailscale config; logs and state report `external` metadata.

> **Grouping metadata (clients)**: `TunnelMeta` carries optional `group` (`"vpn"` | `"tunnel"`) and `order`; `schemas.tunnelGroups(lang)` returns localized `{id,label,order}` groups (also included in `/api/status` and daemon `schemas`). `groupTunnelTypes()` / `orderTunnelTypes()` produce the canonical VPN-first ordering.

> **Custom command tunnels (env registration)**: set `SERVICE_TUNNELS_TUNNEL_COMMAND_<NAME>` to register your own tunneling method.
> NAME shows up automatically in every schema-driven client (forms/dropdowns). The value is a shell command template where `{{token}}`
> placeholders are form parameters: `{{port}}` is a required input; `{{port:8080}}` is a fixed default; `{{localport}}` is filled with the exposed local port.
> For example `SERVICE_TUNNELS_TUNNEL_COMMAND_sshbox="ssh -R {{port}}:127.0.0.1:{{localport}} myuser@host"`
> → `sshbox` appears in the tunnel list, asks for `port`, and at start expands to `ssh -R <port>:127.0.0.1:<local-port> myuser@host`.
> **URL reporting**: a command that prints `ST_TUNNEL_URL:<url>` declares its tunnel URL (colon/equals/space separators accepted, quotes and CRLF tolerated, case-insensitive;
> a scheme-less `host:port` gets `http://`). Useful to declare the URL before running the real command:
> `SERVICE_TUNNELS_TUNNEL_COMMAND_box="echo ST_TUNNEL_URL:https://myapp.example.com && ssh -R 80:127.0.0.1:{{localport}} u@h"`.
> On Windows (cmd): `set "SERVICE_TUNNELS_TUNNEL_COMMAND_win=echo ST_TUNNEL_URL:http://127.0.0.1:8080 && ssh -R {{port}}:127.0.0.1:{{localport}} u@h"`
> (avoid cmd metacharacters such as `& | < > ^ ( )` in the URL; in PowerShell `$env:SERVICE_TUNNELS_TUNNEL_COMMAND_win='...'` is still executed by cmd).
> **Security**: every placeholder value (form input/default/localport) is injected as a single-quoted literal (`'`→`'\''`, POSIX),
> so spaces, `$`, backticks, `;`, `|`, `&` and friends are all inert — values are data and can never become shell syntax; control characters are rejected fail-closed.

> Binary tools are downloaded automatically: official source → Gitee/ghproxy/npmmirror mirror fallback; disable with `config set allow-tool-download false`.

### CLI sign-in (`login <type>`) — one-time login per tunnel type

Some tunnel providers need a one-time account sign-in through their own CLI before
they can create tunnels (e.g. Microsoft Dev Tunnels: anonymous tunnel creation is not
supported). These login specs live in `TUNNEL_LOGIN` (tunnel type → login command,
status probe, logout command, optional variants) and are driven by one generic flow:

```bash
service-tunnels login devtunnel               # run the declared login command (device-code prompt)
service-tunnels login devtunnel --variant microsoft   # pick a named command variant
service-tunnels login devtunnel --status [--json]     # installed? signed in? account
service-tunnels logout devtunnel
service-tunnels expose 5173 --tunnel devtunnel --tunnel-set expiration=2d
```

`login <type>` launches the declared CLI command, streams its output, extracts the
verification URL + code from the prompt, and verifies completion with the status
probe. The web panel shows the same generic flow (command, live output, open/copy
link + code, cancel) whenever the selected tunnel type is listed in `loginTargets`.
Adding another login-required provider only needs a spec entry — no provider-specific
branches in the login manager, API or UI.

For `devtunnel`: the CLI binary is auto-downloaded (~57 MB) on first sign-in; tunnels
run with `--allow-anonymous` (so the devtunnel edge requires no Microsoft login) and
preserve Host/Origin headers so the local gateway still enforces auth. Public URLs look
like `https://<id>-<port>.<region>.devtunnels.ms/`; only HTTP(S)/WS(S) is supported (no
raw TCP), traffic relays through Microsoft, and the service is in public preview
without an SLA.

## Usage scenarios

- **Fixed domains for multiple local services** (proxy): each local service keeps its own port and is reachable at
  `5173.st.localhost`, `8080-portal.st.localhost`, etc., with auth isolated per site — development/LAN work never touches the public internet.
- **Public demos / temporary sharing** (tunnel): `expose 5173 --mode tunnel --auth auto` gives you a random public URL
  with auth (Authelia/portal + 2FA) in one command, keeping casual visitors out.
- **Direct access on Chinese networks** (natapp + mirrors): natapp's domestic nodes have low latency; tool downloads
  automatically use Gitee/ghproxy mirrors, and `preferMirrors` forces mirror-first.
- **No-account LAN tunneling** (bore): zero-config tunneling between LAN machines (self-hosted bore server).
- **Fixed public domain, hidden port** (baseDomain): own wildcard domain `*.example.com → this machine`; after
  proxy + `config set base-domain`, access `http://<port>-portal.example.com` (no port number).
- **Launch and expose in one command** (`run`): `service-tunnels run -- npm run dev` starts the dev server, detects
  the port it binds and exposes it; Ctrl-C tears the whole child tree down. See
  [`examples/vue-demo`](examples/vue-demo) for a complete Vue 3 + Vite app wired to three npm scripts
  (local vhost / public tunnel / public + auth).
- **Embedding in your own app** (library mode): use service-tunnels as a library and make vhost decisions in-process
  with `st.proxy.resolve()` / `st.proxy.parseHost()`; `expose(..., { startTransport: false })` uses no extra port —
  your middleware *is* the gateway.

**Library-mode example (host application policy)**: the host application runs service-tunnels as an in-process
singleton — its own admin UI and the child dev servers belong to **two independent sites (auth domains)** with separate
user stores; each service registers a binding via `expose`, and the host's own HTTP middleware uses `st.proxy.resolve()`
for vhost decisions (forward / pipe / redirect / deny); `startTransport: false` uses no extra port —
**middleware is the gateway**:

```ts
const st = createServiceTunnels();
st.sites.add("host",     { provider: "portal", domain: "web.example.com" });  // own UI: portal + 2FA
st.sites.add("services", { provider: "basic",  domain: "dev.example.com" });  // child processes: lightweight basic
await st.auth.expose(3000, { mode: "proxy", site: "host", auth: true, startTransport: false }); // no extra port
await st.auth.expose(5173, { mode: "both",  site: "services", auth: true, tunnelType: "cloudflared" });

app.use(async (req, res) => {                    // middleware is the gateway
  const d = await st.proxy.resolve({ host: req.headers.host, url: req.url ?? "/" });
  if (d.kind === "forward")  return proxyTo(d.target);          // authenticated → service port
  if (d.kind === "pipe")     return pipeTo(d.port, req, res);   // login page / auth provider
  if (d.kind === "redirect") return res.redirect(d.location);   // unauthenticated → 302 login
  res.statusCode = d.status; res.end(d.body);                   // deny / deny-auth
});
```

## Library usage

```ts
import { createServiceTunnels } from "service-tunnels";

const st = createServiceTunnels({
  configDir: "~/.config/service-tunnels", // persistent config (0600)
  cacheDir: "~/.cache/service-tunnels",   // downloads + temp artifacts + state
  marker: "service-tunnels",              // child-process env marker
  // toolPaths: { ngrok: "/opt/ngrok" },   // explicit tool paths
  // preferMirrors: true,                  // Chinese networks: mirror-first
  // allowAuthNone: false,                 // forbid unauthenticated exposes (auth none)
  // inject: `<script src="https://x.dev/launcher.js"></script>`, // tunnel injection (see below)
});

const ports = st.discovery.getPorts();          // discover service ports (framework internals excluded)
await st.tunnels.start("web");                   // tunnels (tools are resolved/downloaded automatically)
await st.auth.expose(5173, { auth: true });      // one-call expose + auth (tunnel)

// Site isolation (auth domains)
st.sites.add("host", { provider: "portal", domain: "web.example.com" });
st.sites.add("services", { provider: "basic" });
await st.auth.addUser("alice", "pw", { site: "services" });       // child-process user
await st.auth.expose(5173, { mode: "proxy", site: "services" });  // → http://5173-services.st.localhost:4180
```

## Response injection (two paths)

- **node proxy path** (mode proxy/both, browser → node proxy → app):
  the `createServiceTunnels({ transformResponse })` callback decides injection per request
  (`{ port, url, method }` → `string` | `{ html, position }` | `null`).
  head = before `</head>`; prepend = at the start of the response (streamed, not buffered).
- **tunnel nginx path** (browser → tunnel edge → nginx gateway → app, bypassing the node
  proxy): `createServiceTunnels({ inject })` / `st.expose(port, { inject })` /
  CLI `--inject-html <fragment> [--inject-position head|prepend]`. The nginx config is
  static, so a fixed HTML fragment is passed: head = `sub_filter`; prepend = `add_before_body`
  (requires the nginx addition module).

  Both modes **only inject into main-navigation text/html responses**: Sec-Fetch-Mode navigate / old clients
  without that header → inject; XHR/fetch/subresources (cors/no-cors/same-origin) and old-style
  `X-Requested-With` → no injection — this avoids corrupting lazily loaded template fragments and JS/JSON files.

```ts
await st.auth.expose(5173, { auth: "none", inject: `<script src="https://x.dev/launcher.js"></script>` });
// or prepend mode (runs first):
await st.auth.expose(5173, { auth: "none", inject: { html: `<script>init()</script>`, position: "prepend" } });
```

## Tool resolution (uniform across all commands)

```
1. toolPaths.<name> (explicitly set by the caller)
2. already on the system PATH (used as-is, no download)
3. cacheDir/bin (previously downloaded)
4. automatic download: official source → Chinese mirrors (ghproxy / npmmirror) fallback
```

## Commands

```
daemon start [--foreground] | stop | status | logs
discover [--pid <pid>] [--json] [--refresh]
internal list [--json]                  # framework helper ports (nginx/authelia/redis/proxy)
tools list | resolve <n> | download <n> | path <n>
login <type> [--variant <name>] | login <type> --status [--json] | logout <type> [--json]   # generic CLI sign-in
proxy start|stop|status [--port] [--suffix] [--base-path] [--password] [--foreground]  # transport layer only
tunnel list | add | start | stop | remove
site list | show <name> | add <name> [--provider <p>] [--auth true|false] [--base-path <p>] [--policy <p>] [--domain <d>] | remove <name>
expose <port> [--mode tunnel|proxy|both] [--site <s>] [--tunnel <t>] [--proxy-port <p>] [--base-domain <d>] [--auth [auto|none|<provider>]] [--name <n>] [--allow-auth-none <true|false>]
run [--port <p>] [--wait <ms>] [--keep] [--no-expose] [--cwd <dir>] [--app-env k=v] [expose options] -- <command> [args...]   # launch a command, auto-detect its port, expose it
auth provider list | register <host> | unregister <host>
auth user list | add | set-password | remove [--site <s>] [--provider ...]   # user management (per site)
auth totp enroll | disable | status <user> [--site <s>] [--provider ...]     # 2FA management
ui [--port <p>] [--no-browser] [--auth auto|none] [--site <s>] [--ui-host <h>] [--listen <addr>]
                                        # web admin UI (loopback + sign-in by default)
gateway start|stop|status
status [--json]
stop-all
config path | show | get <key> | set <key> <value>   # base-domain / proxy-port / base-path / allow-auth-none / ...
```

## The admin panel requires a sign-in

`service-tunnels ui` serves a panel that can create users, change passwords and read tokens, so it is
**behind a forward-auth gate by default**: the built-in `portal` provider runs as an auth-only service
and every request is probed against it (unauthenticated pages `302` to the login page, `/api/*`
answers `401`). The Host allowlist and the per-session CSRF token still apply on top, and an
unreachable provider fails closed.

```
$ service-tunnels ui
UI auth: portal gate on 127.0.0.1:44733/portal-dizzy-dragon (site=default) — sign in before the panel opens
UI server listening on http://127.0.0.1:4181
```

A fresh install prints a **break-glass** user (also saved to `~/.config/service-tunnels/initial-user.txt`)
so the first sign-in is possible; create a real user (`auth user add <name> --password <pw>`) and the
break-glass one stops working. `--auth none` is the explicit opt-out for a single-user machine;
`--site <s>` picks another realm.

Two independent switches decide exposure, deliberately not one:

```bash
service-tunnels ui --ui-host ui.example.com          # only allowlists that Host header — still binds 127.0.0.1
service-tunnels ui --listen 0.0.0.0 --ui-host 203.0.113.10   # accept remote connections AND allow that Host
```

`--ui-host` is a Host allowlist (DNS-rebinding defence + POST same-origin check) and never moves the
listener; a tunnel/proxy forwarding to the loopback port is the normal case. `--listen` is the bind
address. See the [CLI reference](docs/cli.md#ui--web-admin-panel-sign-in-required-by-default).

## Forbidding unauthenticated exposes (auth none switch)

`--auth none` (unauthenticated exposure) is allowed by default. Environments with strict security requirements can
forbid it entirely: any layer set to **false** takes effect (a safety switch; a per-call `true` cannot override it):

1. **API option**: `createServiceTunnels({ allowAuthNone: false })`, or per call
   `st.auth.expose(port, { allowAuthNone: false })`
2. **Environment variable**: `SERVICE_TUNNELS_ALLOW_AUTH_NONE=0|false|off`
3. **Config file**: `config set allow-auth-none false`

Once forbidden:

- `auth providers list` / `st.auth.providers()` no longer return `"none"`; the UI auth dropdown hides the
  "none (no auth)" option and requires auth; the daemon `schemas` RPC exposes an `authNoneAllowed` field for clients.
- Every unauthenticated expose fails outright: `expose <port>` (without `--auth`), `--auth none`,
  `--mode proxy` open bindings, `protocol tcp` (TCP has no auth). The error message suggests
  `--auth auto/<provider>` instead.

## Agent skills

The `service-tunnels` agent skill teaches coding agents to expose ports safely (public URLs always get auth), choose a tunnel, and troubleshoot the daemon/gateway/proxy. It is installable from the [skills.sh](https://skills.sh) ecosystem:

```sh
npx skills add aiti-ai/service-tunnels
```

The npm package ships the skill under `skills/`, so after `npm install -D service-tunnels skills` you can also run `npx skills sync`.

## Documentation

> Public design/architecture documents under `docs/` are written in Chinese; [`docs/i18n.md`](docs/i18n.md) states the
> language policy in English (English defaults, zh catalog, language selection). The three user-facing references
> below exist in English and Chinese (`*.zh-CN.md`) and cross-link to each other.

**Reference**

- [`docs/api.md`](docs/api.md) — library API · [中文](docs/api.zh-CN.md)
- [`docs/cli.md`](docs/cli.md) — CLI reference · [中文](docs/cli.zh-CN.md)
- [`docs/config.md`](docs/config.md) — configuration and directory layout · [中文](docs/config.zh-CN.md)
- [`docs/adaptation-kit.md`](docs/adaptation-kit.md) — integration kit: CLI / library / daemon IPC protocol / env hooks + frozen schema contract
- [`docs/auth-provider.md`](docs/auth-provider.md) — guide to writing an AuthProvider (self-describing fields / example / checklist)

**Guides**

- [`docs/ipv6-direct.md`](docs/ipv6-direct.md) — IPv6 direct exposure (mode `ipv6`, no tunnel, no router mapping)
- [`docs/oauth2-variants.md`](docs/oauth2-variants.md) — declarative OAuth2 variants on top of oauth2-proxy
- [`docs/ddns-integration.md`](docs/ddns-integration.md) — DDNS integration (IP-follow + tunnel beacons)
- [`docs/mirrors.md`](docs/mirrors.md) — download mirror configuration

**Design**

- [`docs/design.md`](docs/design.md) — architecture / modules / auth provider model / platform matrix
- [`docs/sites-design.md`](docs/sites-design.md) — site (auth domain) isolation + proxy exposure mode
- [`docs/token-auth-design.md`](docs/token-auth-design.md) — bearer token auth for tunnel API requests
- [`docs/portmap-analysis.md`](docs/portmap-analysis.md) — router port mapping (UPnP/NAT-PMP/ssh-router) analysis and design
- [`docs/ipv6-direct-expose-design.md`](docs/ipv6-direct-expose-design.md) — IPv6 direct exposure design
- [`docs/port-identity-design.md`](docs/port-identity-design.md) — listening-port service identification (title + favicon)
- [`docs/biometric-2fa-design.md`](docs/biometric-2fa-design.md) — face/voice 2FA + remember-me (portal provider)
- [`docs/user-fab-inject-design.md`](docs/user-fab-inject-design.md) — injected login-info button
- [`docs/stun-punchthrough-design.md`](docs/stun-punchthrough-design.md) — STUN hole punching backend (design draft)

**Security**

- [`docs/input-validation-security.md`](docs/input-validation-security.md) — tunnel parameter input security (audit + hardening)
- [`SECURITY.md`](SECURITY.md) — threat model, security posture, known risks, reporting

## Security model

- **D4 no forwarding by default**: the proxy forwards nothing unless a virtual host is explicitly enrolled (`expose --mode proxy/both`); anything not enrolled gets 403 (not enrolled)
- Proxy/tunnel targets are restricted to 127.0.0.1; unknown site labels → 403; the suffix is the host allowlist (DNS rebinding protection)
- Per-site user stores/keys (`cacheDir/tmp/sites/<site>/...`); state.json never contains secrets
- Framework helper processes carry a `SERVICE_TUNNELS_ROLE` marker: excluded from discovery, cleaned up when the daemon exits
- **Tunnel parameter validation** (`src/validation.ts`): every user input is fail-closed at both `start()` and the daemon RPC — ssh `host/user` starting with `-` (option injection → local RCE) is rejected, control characters in token/server/domain (frpc INI injection) are rejected, tunnel names with path traversal are rejected; built-in tunnels spawn without a shell and pass tokens only via env/a single argv; the `command` type (the only shell-backed one) requires an explicit `dangerous: true` over the daemon RPC; `tunnel add --type ngrok --token x` injects the `NGROK_AUTHTOKEN` env automatically
- **Admin panel CSRF protection** (`src/ui.ts`): every POST requires a same-origin Origin plus a random CSRF token; **Windows IPC** requires a per-instance secret (state.json 0600)
- Tunnel tools (especially frpc) may be flagged as HackTool/RiskWare by security software — that is a property of the tools themselves, see design.md §8.1

## License

MIT
