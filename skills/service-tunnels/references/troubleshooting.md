# Troubleshooting service-tunnels

## Component model

```
CLI (short-lived) --IPC--> daemon (long-lived)
                            ├── nginx gateway / auth providers (portal, authelia, oauth2-proxy)
                            ├── redis (authelia sessions)
                            ├── tunnel processes (ngrok, frpc, cloudflared, ssh, ...)
                            ├── wildcard proxy (default 127.0.0.1:4180)
                            └── admin panel (sts ui, default 127.0.0.1:4181)
```

## Triage order (one step at a time)

```bash
sts status                 # overview: daemon, internal ports, tunnels, IPv6
sts daemon status          # is the daemon running? pid + IPC address
sts internal list          # nginx/authelia/redis/helper ports
sts proxy status           # proxy port + enrolled bindings
sts gateway status         # nginx/authelia/redis health
sts daemon logs            # log file path; read the tail
```

Only then restart or clean up.

## Symptom table

| Symptom | Check first | Likely cause / fix |
|---|---|---|
| `daemon not running` | `sts daemon status` | `sts daemon start`; on Windows check the per-instance secret in `state.json` |
| Port already in use | `sts discover`, `ss -tlnp` / `lsof -i` | Another dev server owns the port; stop it or use another port |
| Public URL 502 | `sts status`, gateway status, app still listening | App died or gateway not running; restart the app/exposure |
| 403 `not enrolled` | `sts proxy status` | No binding: enroll with `sts expose <port> --mode proxy|both` |
| Auth redirect loop | site/domain, proxy/gateway logs | Cookie domain or `--base-domain` mismatch; provider base path wrong |
| Panel 401 / 302 | `sts status`, `initial-user.txt` | Sign in with the portal user; break-glass only works before a real user exists |
| Panel unreachable from another host | `--listen` and `--ui-host` | Listener is loopback by default; `--ui-host` only allowlists the Host header |
| Tunnel started but no URL | `sts tunnel list`, `sts daemon logs` | Provider failed or output not parseable; declare `ST_TUNNEL_URL:<url>` |
| Tool download fails | `sts tools list`, `sts tools resolve <name>` | No network/mirror; set `toolMirrors`, or install the binary on PATH |
| `expose` refused | `sts config show` | `allow-auth-none=false` (add auth) or `allow-tool-download=false` |
| Auth provider unreachable | `sts gateway status`, provider port | Fail closed by design: fix the provider, never disable auth to "make it work" |

## Safe operations

- Read-only: `status`, `daemon status`, `proxy status`, `gateway status`, `internal list`, `config path|show`, `tools list`.
- Low risk: `daemon start`, `daemon logs`, `expose stop <port>`, `tunnel stop <name>`.
- Higher risk (confirm with the user first): `daemon stop`, `stop-all`, `gateway stop`, `proxy stop`, `config set`, deleting data directories.
- Never stop a production instance without explicit consent.

## Data directories

```bash
sts config path            # prints configDir and cacheDir
```

- **configDir** (operator-editable, 0700/0600): `service-tunnels.json`, `tunnels.json`, `sites.json`, `ddns.json`, `initial-user.txt`. Back it up; do not delete.
- **cacheDir** (rebuildable): `bin/` downloads, `tmp/` generated configs and per-site state, `data/` SQLite/Redis, `state.json`, `daemon.sock`, `presets.key`. Deleting `data/` loses sessions/users; deleting `bin/` forces re-download. Deleting `presets.key` makes encrypted presets unreadable.

## Ports and processes

- Default proxy port: `4180`. Default panel port: `4181`.
- Find the exact owner before killing anything: `ss -tlnp` or `lsof -i :<port>`; kill the exact PID. Never use broad `pkill -f` patterns.

## Upgrade

```bash
sts upgrade version        # vendored upgrade assistant version
sts upgrade status [--json]
sts upgrade run --config <upgrade.json> [--yes]
```

`--yes` is the production gate; do not pass it without the user's approval. Assistant state lives in `~/.svc-assistant` by default.
