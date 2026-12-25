# service-tunnels configuration reference

**English** | [简体中文](config.zh-CN.md)

Related: [CLI reference](cli.md) · [library API](api.md) · [download mirrors](mirrors.md) ·
[sites design](sites-design.md)

> Design/architecture notes under `docs/` are written in Chinese (the project's working
> language); the user-facing references — `README`, `SECURITY`, and `docs/config.md` /
> `docs/cli.md` / `docs/api.md` — exist in English with a `.zh-CN.md` translation.
> Language policy: [i18n.md](i18n.md).

This page documents **where** service-tunnels keeps its state, **which files** are
operator-editable, and **every configuration key / environment variable** with its
precedence. Values are verified against `src/config.ts`, `src/tunnels-config.ts`,
`src/sites.ts` and `src/tools.ts`.

## 1. Directories

Two directories, both XDG-compatible (Windows uses the roaming/local app-data split):

| Directory | Contents | Nature |
|---|---|---|
| **configDir** | `service-tunnels.json`, `tunnels.json`, `sites.json`, `ddns.json`, `ipv6-fw-journal.json`, `initial-user.txt` | **Fixed configuration** — operator-editable, files `0600`, directory `0700` |
| **cacheDir** | `bin/` (downloaded tools), `tmp/` (generated configs, per-site state, logs), `data/` (SQLite, Redis AOF), `state.json`, `presets.key`, `daemon.sock` | **Downloads + generated artifacts + runtime state** — rebuildable (deleting `data/` loses sessions/users; deleting `bin/` forces a re-download) |

Platform defaults:

| Platform | configDir | cacheDir |
|---|---|---|
| Linux / macOS | `$XDG_CONFIG_HOME/service-tunnels` (`~/.config/…`) | `$XDG_CACHE_HOME/service-tunnels` (`~/.cache/…`) |
| Windows | `%APPDATA%\service-tunnels` | `%LOCALAPPDATA%\service-tunnels` |

Resolution precedence (highest first):

```
1. constructor options { configDir, cacheDir }   /  CLI --config-dir <dir> --cache-dir <dir>
2. environment SERVICE_TUNNELS_CONFIG / SERVICE_TUNNELS_CACHE
3. platform default (table above)
```

## 2. Files in configDir

| File | Purpose | Written by |
|---|---|---|
| `service-tunnels.json` | Main config (§3): base path/domain, proxy port, mirror templates, security toggles, presets, auth credential profile | `st config set`, presets UI/API, runtime prefs |
| `tunnels.json` | Declarative tunnel list (§5) | `st tunnel add/remove` |
| `sites.json` | Auth realms — site = provider instance + own user store + policy (§6) | `st site add/set/remove` |
| `ddns.json` | DDNS registry + profiles (owned by the `ddns` package; used by `mode ipv6` / `--ddns`) | `st ddns …` |
| `ipv6-fw-journal.json` | Journal of host-firewall rules opened for `mode ipv6`, so they can be revoked exactly | `st ipv6 …` |
| `initial-user.txt` | Break-glass portal credentials generated on first install (printed once, then disposable) | portal bootstrap |

Every file is written atomically (`tmp` + `rename`) and chmod'ed `0600`; the directory is
folded to `0700`. Secrets (tokens, `clientSecret`, presets) never leave this directory —
`state.json` in cacheDir holds no secrets by design.

## 3. `service-tunnels.json` — main config

```jsonc
{
  // ── virtual hosts / proxy ──────────────────────────────────────────────
  "basePath": "",                    // deploy prefix stripped before forwarding (/dev/foo → /foo)
  "basePathByProvider": {            // per-provider base-path override
    "portal": "/login"               //   (authelia: alnum only; empty = random per instance)
  },
  "baseDomain": "example.com",       // wildcard-DNS base: proxy also returns a PORTLESS URL
                                     //   <port>[-<label>].example.com — point *.<domain> here
                                     //   and reverse-proxy it to the proxy port
  "proxyPort": 4180,                 // default proxy transport port (mode proxy/both); 0 = random

  // ── tool resolution / download ─────────────────────────────────────────
  "toolMirrors": {                   // China mirror templates per tool (see mirrors.md)
    "default": ["https://mirror.ghproxy.com/{official}"],
    "frpc": ["https://gitee.com/<you>/frp/releases/download/v{version}/frp_{version}_{platform}_{arch}.{ext}"]
  },
  "preferMirrors": false,            // true = try mirrors before official sources (CN networks)
  "allowToolDownload": true,         // false = never download on demand (PATH/cache only)

  // ── security toggles ───────────────────────────────────────────────────
  "allowAuthNone": true,             // false = ban unauthenticated exposes on this host
                                     //   (--auth none / open proxy bindings / raw tcp) — sticky

  // ── saved parameter groups ("save as favorite") ─────────────────────────
  "tunnelPresets": [
    { "name": "my ngrok", "type": "ngrok", "params": { "token": "enc:v1:…" },
      "createdAt": 0, "updatedAt": 0 }
  ],
  "authPresets": [],

  // ── auth credential profile (pre-fill only; never wins over explicit input) ──
  "auth": {
    "oidc": {                        // oauth2-proxy raw path (backward compatible)
      "issuerUrl": "https://auth.example.com",
      "clientId": "", "clientSecret": "", "cookieSecret": ""
    },
    "oauth2": {                      // per-variant credentials for oauth2-<variant> providers
      "clientId": "", "clientSecret": "", "cookieSecret": "",
      "variants": {
        "oauth2-github": { "clientId": "", "clientSecret": "" },
        "oauth2-keycloak": { "issuerUrl": "https://auth.example.com/realms/myrealm" }
      }
    }
  }
}
```

Notes:

- **Precedence is git-config style**: explicit parameter (CLI flag / library option) >
  environment variable > this file > built-in default. The file is the *lowest* priority
  fallback, so a stale entry never overrides what the caller just asked for.
- **Security toggles are sticky bans**: for `allowAuthNone` and `allowToolDownload`, *any*
  `false` at any layer wins — a per-call `true` can never re-enable something the operator
  banned via env or file. A per-call `false` can still tighten one call.
- **Presets are encrypted**: sensitive fields are AES-256-GCM ciphertext
  (`enc:v1:<iv>:<tag>:<data>`); the key lives in `cacheDir/presets.key` (`0600`, generated
  on first use). A decryption failure is treated as corruption and skipped, never fatal.
  `list()` returns masked values; `get()` returns plaintext for merging at expose time.
- **`auth.oidc` / `auth.oauth2` only pre-fill forms** — `--provider-set` and form input
  always win. See [oauth2-variants.md](oauth2-variants.md).
- **`auth.enabled` / `auth.provider` / `redis` / `suffixes` / `allowedHosts` no longer
  exist** in this file: auth is configured per *site* (`sites.json`, §6), proxy suffixes
  come from the code defaults (`.st.localhost`) plus `baseDomain`, and the Redis port is
  allocated per gateway run.
- Writing: `st config set <key> <value>` maps kebab-case to these fields —
  `allow-tool-download`, `allow-auth-none`, `prefer-mirrors`, `base-path`,
  `base-path-by-provider`, `base-domain`, `proxy-port`, `tool-mirrors`.
  `st config show` prints the effective config with secrets masked; `st config path`
  prints the resolved directories.

## 4. Environment variables

| Variable | Effect |
|---|---|
| `SERVICE_TUNNELS_CONFIG` / `SERVICE_TUNNELS_CACHE` | Override configDir / cacheDir |
| `SERVICE_TUNNELS_BASE_DOMAIN` | Comma-separated base domains (first = primary); same effect as `baseDomain`, higher priority |
| `SERVICE_TUNNELS_ALLOW_AUTH_NONE` | `0`/`false`/`off` bans unauthenticated exposes (sticky) |
| `SERVICE_TUNNELS_ALLOW_DOWNLOAD` | `0`/`false`/`off` disables on-demand tool downloads |
| `SERVICE_TUNNELS_TOOLPATHS` | JSON map `{"frpc":"/opt/frpc"}` — highest-priority tool paths |
| `SERVICE_TUNNELS_EXPOSE` | Self-expose at process start: `mode=proxy,port=5173,provider=portal` (`k=v,k2=v2`; unknown keys warn and are skipped, an invalid `mode` fails closed) |
| `SERVICE_TUNNELS_PORTAL_INITIAL_USER` / `_PASSWORD` | Break-glass portal credentials (only while the site has zero users; empty = auto-generate into `initial-user.txt`) |
| `SERVICE_TUNNELS_TUNNEL_COMMAND_<NAME>` | Register a custom command tunnel type (template with `{{token}}` / `{{localport}}`) |
| `SERVICE_TUNNELS_OAUTH2_VARIANT_<NAME>` | Register a custom oauth2 provider variant (`provider=oidc;issuerUrl=…;clientId={{clientId}}`) |
| `SERVICE_TUNNELS_FRPC_SERVER` / `SERVICE_TUNNELS_FRPC_TOKEN` | frpc defaults when a tunnel config omits them |
| `SERVICE_TUNNELS_BORE_SERVER` / `SERVICE_TUNNELS_BORE_SECRET` | bore server / shared-secret defaults |
| `SERVICE_TUNNELS_NATAPP_TOKEN` | natapp authtoken default |
| `SERVICE_TUNNELS_CLOUDFLARED_EDGE` | `1` always pin the edge IP, `0` never pin (default: pin only when needed) |
| `SERVICE_TUNNELS_CLOUDFLARED_EDGE_IPVERSION` | Address family for edge pinning (`4` / `6`) |
| `SERVICE_TUNNELS_FACE_MIRROR` | Mirror base for the face-recognition models (portal biometrics) |
| `SERVICE_TUNNELS_NO_PORT_IDENTITY` | Disable HTTP service identification (title + favicon probing) |
| `SERVICE_TUNNELS_ASSISTANT_DIR` | State directory of the upgrade assistant (default `~/.svc-assistant`, §9) |

Internal (set by the tool on child processes — not for users): `SERVICE_TUNNELS_ROLE`
(helper role: `nginx` / `authelia` / `redis` / tunnel) and `SERVICE_TUNNELS_MARKER`
(instance marker used to find and reap helpers).

## 5. `tunnels.json` — declarative tunnel list

```jsonc
[
  { "name": "web", "type": "ngrok", "target": 4180 },              // target = nginx gateway port
  { "name": "api", "type": "frpc", "target": 8080,
    "server": "frp.example.com:7000", "token": "…", "domain": "api.example.com" },
  { "name": "cf1", "type": "cloudflared", "target": 4180 },
  { "name": "ssh1", "type": "ssh", "target": 3000, "host": "my-host.example.com",
    "user": "deploy", "remotePort": 8080 },
  { "name": "bore1", "type": "bore", "target": 3000, "server": "localhost",
    "remotePort": 8080, "token": "rsec_…" },
  { "name": "serveo1", "type": "serveo", "target": 3000 }
]
```

Fields (`TunnelConfig` in `src/tunnels.ts`): `name`, `type`, `target`, `domain`,
`subdomain`, `server`, `serverPort`, `token`, `args[]`, `protocol` (`http`/`https`/`tcp`),
`host` / `user` / `port` (ssh, serveo), `remotePort`, `targetHost` (e.g. `::1` for
IPv6-only apps), `vhostPort` (frps), `publicUrl` (report your own published address),
`env`, `cmd` + `dangerous` (custom command tunnels), `sshGateway`.

Tunnel configs carry **transport only** — there is no `auth` field: authentication is
enforced at the local gateway and declared per expose (`--auth …`) or per site.

## 6. `sites.json` — auth realms

```jsonc
{
  "default": { "name": "default" },              // implicit, keeps the legacy storage paths
  "services": {
    "name": "services",
    "provider": "basic",                         // portal (default) | authelia | basic | token | oauth2-* | plugin
    "auth": true,                                // vhosts of this site require auth by default
    "basePath": "",                              // empty = auto-generated per instance
    "policy": "one_factor",                      // one_factor | two_factor | deny
    "domain": "services.example.com",            // pre-registered public domain (also a suffix)
    "suffix": "services",                        // vhost label → 5173-services.st.localhost
    "providerParams": {}                         // schema-driven provider form params (dotted keys nested)
  }
}
```

Every site owns its provider instance, user store, session secret and policy — nothing is
shared with other sites. Details: [sites-design.md](sites-design.md).

## 7. cacheDir layout (generated, runtime-managed)

```
cacheDir/
├── bin/                   downloaded tools (ngrok, frpc, cloudflared, authelia, nginx, …)
├── tmp/
│   ├── nginx/             nginx.conf + access.log / error.log
│   ├── authelia/          configuration.yml, config-tunnels.yml (dynamic), users_database.yml
│   ├── basic/             htpasswd (APR1, nginx auth_basic compatible)
│   ├── portal/            users.json (scrypt), brute.json
│   └── sites/<site>/      per-site provider state (portal users.json, session.secret, …)
├── data/
│   ├── authelia/          sqlite/authelia.db, notification.txt (filesystem notifier)
│   └── redis/             appendonlydir/ (AOF)
├── ssh/                   ssh-provider host keys / per-domain data (survives tmp/ cleanup)
├── ssh-domains.json       ssh-provider domain registry
├── presets.key            AES-256-GCM key for encrypted presets (0600)
├── state.json             runtime state (§8, 0600)
├── state.json.daemon.log  daemon stdout/stderr log
└── daemon.sock            Unix socket for daemon IPC (TCP + per-instance secret on Windows)
```

Each expose's isolated nginx config is generated once and validated with `nginx -t` before nginx/tunnel start; there is no runtime reload/restart.
Authelia's dynamic file (`config-tunnels.yml`) carries `session.cookies` (registered
domains) and `access_control` (`domain_regex` per domain class); the static
`configuration.yml` deliberately omits both sections (they are not merged across files).

## 8. `state.json` — runtime state

```jsonc
{
  "daemon": { "pid": 1111, "ipc": "unix:///home/me/.cache/service-tunnels/daemon.sock",
              "marker": "service-tunnels-1111-k3f9a" },
  "internal": [ { "role": "nginx", "pid": 2345, "port": 4180, "addresses": ["127.0.0.1"] } ],
  "tunnels": { "web": { "pid": 1234, "url": "https://x.ngrok-free.app" } },
  "auth": { "registered": ["alice.ngrok-free.app"] },
  "bindings": [ { "port": 5173, "label": "", "site": "default", "provider": "portal" } ],
  "exposes": [ { "name": "ipv6:39405:", "port": 39405, "mode": "ipv6",
                 "url": "http://[2001:db8::1]:4444" } ],
  "serviceLabels": { "5173": "my vite app" }
}
```

- `daemon` — CLI-mode daemon PID + IPC address (other commands connect through it);
- `internal` — helper-port registry; `discover` filters these out, `st internal list` prints them;
- `bindings` — persisted proxy enrollments (mode proxy/both), restored on daemon restart;
- `exposes` — expose metadata for display/restore (secrets masked at list time);
- `serviceLabels` — operator-defined service labels (they outrank probed titles);
- Cleanup happens when processes exit; `st stop-all` does the same on demand.

## 9. Tool resolution and mirrors

Every command resolves tools through the same chain:

```
1. explicit path      toolPaths.<name> config / --tool-paths / SERVICE_TUNNELS_TOOLPATHS
2. system PATH        used as-is, never downloaded
3. cacheDir/bin/      already-downloaded copy
4. auto-download      official source → China mirrors, in order
```

Known tools: `ngrok`, `frpc`, `nginx`, `cloudflared`, `authelia`, `localtunnel`, `bore`,
`natapp`, `oauth2-proxy`. Downloads are verified (`--version`) and written atomically;
`st tools list` shows each tool's resolution and source, `st tools download <name>` forces
a fetch. `allowToolDownload: false` (or `SERVICE_TUNNELS_ALLOW_DOWNLOAD=0`) turns step 4
off entirely.

Mirror templates accept three forms, auto-detected by `candidateUrls`:

1. contains `{official}` → proxy-prefix wrapping (`https://mirror.ghproxy.com/{official}`);
2. contains version/platform placeholders → full template (Gitee releases);
3. bare prefix → plain concatenation.

`preferMirrors: true` puts mirrors ahead of official sources. Available placeholders,
the public Gitee mirror repositories and the update procedure live in
[mirrors.md](mirrors.md).

## 10. Library usage (directory override)

```ts
// A host application that wants its own isolated directories
const st = createServiceTunnels({
  configDir: path.join(process.env.HOME!, ".pi", "service-tunnels"),
  cacheDir: path.join(process.env.HOME!, ".pi", "service-tunnels-cache"),
});
```

## 11. Upgrade assistant state

`st upgrade …` and the daemon RPCs `upgrade.*` keep their lock/history in `~/.svc-assistant`
by default; `SERVICE_TUNNELS_ASSISTANT_DIR` overrides it (tests, containers, multiple
instances):

```bash
SERVICE_TUNNELS_ASSISTANT_DIR=/var/lib/service-tunnels/assistant service-tunnels upgrade status
```

- `upgrade.status` / `upgrade.stop` and the vendored core (run directory, lock/history,
  `bin` cache, win-service/win-task/launchd state) read the same variable, and
  `upgrade.run` children inherit it — the whole chain stays consistent.
- Unset keeps the legacy `~/.svc-assistant` path (backward compatible).
