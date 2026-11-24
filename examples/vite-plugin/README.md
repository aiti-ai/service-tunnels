# @service-tunnels/vite — Vite plugin reference implementation (L2)

Exposes a Vite dev server to the public internet with one option (auth on by default).

## Usage

```ts
// vite.config.ts
import { serviceTunnels } from "./service-tunnels-vite.mjs";

export default defineConfig({
  plugins: [
    serviceTunnels({ auth: "auto" }),   // Windows → portal (no binaries); Linux/macOS → authelia
  ],
});
```

Zero-config CLI switch: `SERVICE_TUNNELS_EXPOSE=1 npm run dev` (no config edits needed).

## Options

| Option | Default | Description |
|---|---|---|
| `enabled` | `true` | Boolean or function; works with env `SERVICE_TUNNELS_EXPOSE=1` |
| `tunnelType` | `cloudflared` | ngrok / natapp / bore / serveo / ssh / frpc… |
| `auth` | `"auto"` | `"auto"` / `"none"` (needs host permission) / a provider name |
| `tunnelName` | `"vite"` | Tunnel name (visible and manageable in daemon mode) |
| `configDir` / `cacheDir` | `~/.config` / `~/.cache` | Overridable (0600) |

## Output

```
[service-tunnels] Public URL: https://xxxx.trycloudflare.com
[service-tunnels] Login page: https://xxxx.trycloudflare.com/portal-xxx
```

When the dev server stops or the process exits, `shutdown()` cleans up all child processes.

## Security

- Port ownership is verified by the library (same OS user); `auth: "none"` only
  takes effect when the host allows auth-none; auth is on by default, so the
  public URL is never unauthenticated; no telemetry.
- Distribution: depends on `service-tunnels` (public npm); this example can be
  used as-is after `npm i -D service-tunnels`.
