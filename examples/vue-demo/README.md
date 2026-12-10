# Vue demo — the running target for `service-tunnels run`

English · [简体中文](./README.zh-CN.md)

A real Vue 3 + Vite app (a 15×15 gomoku board) used to demonstrate the point of
`service-tunnels run`: **one command starts the app and publishes the port it binds** — no
"start it, find the port, expose it" dance.

```bash
node ../../dist/cli.js run --mode proxy --auth none -- npm run dev
```

The demo's npm scripts wrap exactly that command:

```bash
npm install          # once
cd ../.. && npm run build   # build service-tunnels' CLI (the scripts use ../../dist/cli.js)
cd examples/vue-demo
```

| Script | Exposure | Result |
|---|---|---|
| `npm run sts` | local vhost (`--mode proxy --auth none`) | <http://5173.st.localhost:4180> — no tunnel, no account, works offline |
| `npm run sts:public` | public tunnel, no auth (`--tunnel localtunnel`) | `https://<random>.loca.lt` — reachable from anywhere, no account needed |
| `npm run sts:auth` | public tunnel + sign-in (`--tunnel localtunnel --auth auto`) | same tunnel, but the portal asks for a login first (create a user with `service-tunnels auth user add …`) |

Extra exposure flags go after `--`:

```bash
npm run sts -- --tunnel frpc --auth auto    # any tunnel type + any auth provider
npm run sts -- --port 5180                  # pin the port instead of detecting it
```

## What `run` does here

1. Spawns the command (`npm run dev` → `vite`) and watches its **whole process tree** — the
   nested npm/sh/node layers are scanned, not just the direct child.
2. Picks the listening port that **appeared after the spawn**, so a dev server you already
   had running on another port can never be exposed by mistake. `--port` overrides this.
   Because detection is dynamic, `vite` moving from 5173 to 5174 (port taken) is followed
   automatically.
3. Waits for the socket to actually accept connections (bounded, `--wait`, default 30s), then
   exposes it through the normal `expose` flow.
4. Stays in the foreground: Ctrl-C (or the app exiting) tears down the **whole child tree**
   and stops the exposure. `--keep` leaves the tunnel up and prints its record name.

The port, URL and exposure record are printed on stderr; the URL alone lands on stdout, so
`URL=$(npm run sts 2>/dev/null | tail -1)` works too.

## Playing the demo

- Play black and move first, or white and move second (switch at the bottom).
- **Level 1–9** (top right) sets the computer's strength.
- Undo / restart sit at the top right.
- The interface ships in English, 简体中文, 繁體中文 and 한국어 (`pi-locale` drives it, same
  key and browser-detection rules as the aiti workbench).

### Optional: aiti-devtools integration

`vite.config.js` mounts `@aiti-ai/aiti-devtools-vite`, which turns the page into something an
AI agent can inspect and drive (the crosshair in the page corner). It is **not required** for
the tunnel demo — drop the plugin (and the `launcherTag` helper) and `npm run sts` keeps
working unchanged. It points at `http://127.0.0.1:30141` by default; override with
`AITI_AI_URL`. MCP endpoint registration is disabled here (`mcp: { register: false }`) so
running the demo never rewrites your agent CLI configs.

## Layout

- `src/game.js` — pure rules (moves, win detection, undo, computer strength levels).
- `src/brief.js` — the AI brief text, in the active locale.
- `src/i18n/` — locale registry, translation helper and message packs.
- `src/App.vue`, `src/style.css` — the board UI.
- `test/` — `node --test` suites for the rules and the i18n key parity.

## License

MIT — same as the package.