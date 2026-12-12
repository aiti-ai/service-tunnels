---
name: service-tunnels
description: Expose a local dev port through service-tunnels (sts) with a tunnel, a wildcard local proxy, or a router/IPv6 mapping, and put authentication in front of it. Use when the user wants to share or preview a local server, needs a public URL, wants a stable local vhost, or asks how to configure sites, users, tokens, or 2FA for an exposed service.
license: MIT
metadata:
  author: aiti-ai
  repository: https://github.com/aiti-ai/service-tunnels
---

# service-tunnels

`service-tunnels` (short alias `sts`) discovers local listening ports, exposes them through a tunnel or a wildcard reverse proxy, and orchestrates authentication in front of them (nginx gateway or the built-in proxy). A long-running daemon owns the child processes; every CLI call is short-lived and talks to it.

## Safety rules (do not skip)

1. **Public exposure always gets auth.** For `--mode tunnel`, `both`, `portmap`, and `ipv6`, pass `--auth auto` (default provider) or a named provider. Omitting `--auth` exposes the port unauthenticated.
2. `--auth none` is only for `--mode proxy` on the local machine. Never use it for a public URL.
3. `--bypass-path` is only for genuinely public endpoints (`/health`, `/metrics`); never `/`.
4. Treat bearer tokens, provider secrets and `initial-user.txt` as credentials: never echo them into logs, commits, or chat.
5. Identify the port before exposing it: run `sts discover` and `sts status` first.
6. If the operator banned unauthenticated exposes (`allow-auth-none=false`), do not override it per call; ask why it is banned.

## Mental model

- **Auth lives on the local port side** (nginx gateway or the built-in proxy). A tunnel is a pure pass-through transport; the tunnel type never changes how auth works.
- **A site is an auth realm**: one provider instance + its own user store + base path + policy. `default` always exists; `--site <name>` isolates users and tokens per realm.
- **Proxy virtual hosts** use `<port>.<suffix>` (open direct), `<port>-auth.<suffix>` (default site) or `<port>-<label>.<suffix>` (named site); the default suffix is `st.localhost` and the default proxy port is `4180`, e.g. `5173-portal.st.localhost:4180`. A site with a configured domain also answers `<port>.<domain>`. Nothing is forwarded unless enrolled: unknown hosts get `403 not enrolled`.
- **Enrollment** happens through `expose ... --mode proxy|both`; `proxy start` only runs the transport.

## Workflow A: expose a running dev server

```bash
sts discover --json                 # find the port in this process tree
sts expose 5173 --auth auto         # public tunnel (ngrok default) + portal auth
sts status                          # URL, tunnel, auth state
sts expose stop 5173                # tear down
```

Variants:

- Local-only vhost: `sts expose 5173 --mode proxy --auth auto`.
- Local only, no auth (explicit enrollment): `sts expose 5173 --mode proxy --auth none`.
- Local and public, same site and users: `--mode both`.
- Choose a tunnel: `--tunnel cloudflared` (no account), `--tunnel bore` (self-hosted server), `--tunnel natapp` (China-friendly), `--tunnel frpc` (own frps), `--tunnel ssh`, `--tunnel serveo`, `--tunnel localtunnel`, `--tunnel command`.
- Portless vhost: `--base-domain example.com` after pointing `*.example.com` at this machine.
- Router mapping: `sts portmap probe` then `sts expose 5173 --mode portmap --auth auto`.
- Direct IPv6: `sts ipv6 diagnose` then `sts expose 5173 --mode ipv6 --auth auto`.

## Workflow B: launch a command and expose its port

```bash
sts run --auth auto -- pnpm dev
sts run --tunnel frpc --auth auto -- vite --port 5173
sts run --port 5173 --wait 60000 -- npm start
sts run --no-expose -- npm start
```

The port is detected from the child's process tree (or `--port` is used), and Ctrl-C or child exit tears down the child tree and the exposure unless `--keep`. Everything after `--` goes to the child verbatim.

## Workflow C: site-scoped auth

```bash
sts site add services --provider basic
sts expose 5173 --mode proxy --auth auto --site services
sts auth user add alice --site services
sts auth token create --site services --description "ci"
sts auth totp enroll alice --site services
```

Providers: `portal` (built-in login + 2FA, default), `authelia`, `basic`, `oauth2-<variant>` (oauth2-proxy), `token` (Bearer for machine clients).

## Workflow D: operate and troubleshoot

```bash
sts status
sts daemon status
sts proxy status && sts gateway status
sts daemon logs
```

Triage order and the symptom table live in `references/troubleshooting.md`. Start with read-only checks; restarting the daemon interrupts active tunnels, and a production instance must never be stopped without the operator's consent.

## Command map (short)

| Need | Command |
|---|---|
| Find a port | `sts discover [--pid P] [--port P] [--json]` |
| Expose / stop | `sts expose <port> ...` / `sts expose stop <port>` |
| Launch + expose | `sts run [options] -- <cmd>` |
| Tunnel records | `sts tunnel list\|add\|start\|stop\|remove` |
| Local proxy | `sts proxy start\|stop\|status` |
| Auth infra | `sts gateway start\|stop\|status`, `sts internal list` |
| Sites / users / 2FA | `sts site ...`, `sts auth user\|token\|totp ...` |
| Admin panel | `sts ui` |
| Config | `sts config path\|show\|get\|set` |
| Cleanup | `sts stop-all` |

## References

- `references/cli.md` - command and flag map with defaults.
- `references/tunnels.md` - tunnel type selection, setup, China-network notes, URL parsing.
- `references/auth.md` - providers, sites, users, TOTP, bearer tokens, bypass rules.
- `references/troubleshooting.md` - daemon/gateway/proxy/panel symptoms and safe fixes.
