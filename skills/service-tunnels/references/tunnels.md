# Tunnel types

A tunnel is a pure pass-through from a public URL to the local gateway. Choose by reachability, account requirements and network conditions; auth is configured separately with `--auth`.

## Selection table

| Type | Use when | Account / dependency | TCP |
|---|---|---|---|
| `ngrok` | Default; stable public URL | ngrok authtoken (`--token`) | yes |
| `cloudflared` | Zero-account quick URL (`trycloudflare.com`) | none | no |
| `localtunnel` | Zero-account quick URL | none | no |
| `bore` | Self-hosted single binary on a LAN/VPS | own `bore server` | no |
| `natapp` | China networks; low latency; no ICP filing | natapp.cn authtoken | no |
| `ssh` | Reverse tunnel to any SSH host / jump box | remote SSH account | yes (`-R`) |
| `serveo` | Free SSH hosting (`serveo.net`) | none | no |
| `frpc` | Full control via your own frps | self-hosted frps | yes |
| `command` | Fallback: any command that prints a URL | the command itself | depends |

China-network hints: prefer `natapp` or a mirror-backed tool download; configure `toolMirrors` / `preferMirrors` when downloads are slow (see `docs/mirrors.md` in the repo). `frpc` and `bore` need your own server, which is often the most reliable option on constrained networks.

## Common setup

```bash
# ngrok (token is passed via NGROK_AUTHTOKEN, never argv)
sts tunnel add web --type ngrok --target 4180 --token <authtoken>

# cloudflared (no account)
sts tunnel add cf --type cloudflared --target 4180

# bore against your own server
sts tunnel add loc --type bore --target 4180 --server bore.example.com --remote-port 8080

# natapp (China-friendly)
sts tunnel add nat --type natapp --target 4180 --token <authtoken>

# frpc with your own frps
sts tunnel add frp --type frpc --target 4180 --server frps.example.com --port 7000

# ssh -R to a host you control
sts tunnel add ssh1 --type ssh --target 4180 --host jump.example.com --user me --remote-port 8080

sts tunnel start web
sts tunnel list
```

`--target` is the local port the tunnel forwards to. With auth enabled, point it at the gateway (nginx) port, not directly at the app.

## URL handling

- The URL is parsed from the tunnel process output.
- An explicit declaration wins over parsing: print `ST_TUNNEL_URL:<url>` (space or `=` separator, quotes and CRLF tolerated) from the command.
- A scheme-less `host:port` gets `http://`; `tcp://` is kept.
- A non-zero process exit revokes the URL, so a failed tunnel never reports a stale success.

## `command` type

The only shell-executed type. It requires explicit opt-in (`dangerous: true` over the daemon RPC; the CLI asks), and the UI shows a confirmation dialog. Use it only for trusted commands:

```bash
sts tunnel add custom --type command --target 4180 --cmd 'my-tunnel --port $PORT'
```

## Tool resolution

`sts tools list` shows each tool's path and source (`path`, `cache`, ...). Resolution: `toolPaths.<name>` (config/env) > system PATH > `<cacheDir>/bin` > on-demand download. `sts tools download <name>` fetches it; `allowToolDownload=false` (or `SERVICE_TUNNELS_ALLOW_DOWNLOAD=0`) disables downloads. Downloads are `--version`-verified and stored atomically.

## Validation rules (fail closed)

- ssh `host`/`user` starting with `-` is rejected (option injection).
- Tokens/servers/domains with control characters are rejected (config injection).
- Tunnel names cannot contain path separators; ports must be 1-65535.
- Placeholder values are single-quote escaped before shell injection.
- `--arg <a>` passes through verbatim by design; never build it from untrusted input.
