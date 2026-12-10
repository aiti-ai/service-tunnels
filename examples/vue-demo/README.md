# Vue demo — the running target for `service-tunnels run`

English · [简体中文](./README.zh-CN.md)

A real Vue 3 + Vite app (a 15×15 gomoku board) used to demonstrate the point of
`service-tunnels run`: **one command starts the app and publishes the port it binds** — no
"start it, find the port, expose it" dance — **with the auth gateway in front by default**.

```bash
node ../../dist/cli.js run --mode proxy --auth auto -- npm run dev
```

The demo's npm scripts wrap exactly that command.

## Setup

```bash
npm install                 # once
cd ../.. && npm run build   # build the CLI (the scripts use ../../dist/cli.js)
cd examples/vue-demo
```

## 1. Create a user first (otherwise nobody can sign in)

```bash
npm run sts:ui              # web admin UI → http://127.0.0.1:4181
```

In the browser, open **Users** → add a user (pick the `portal` provider, site `default`) and
set a password. The same thing from the CLI:

```bash
node ../../dist/cli.js auth user add demo --password 'DemoPass123!' --site default
node ../../dist/cli.js auth user list --site default          # verify
```

> `sts:ui` itself has **no login**: it binds `127.0.0.1` only, rejects foreign `Host` headers
> (DNS rebinding) and requires a per-session CSRF token on every POST — the local loopback is the
> trust boundary. Do not expose that port as-is: if you need to manage users remotely, put auth in
> front of it (`sts run --ui-host <host> -- auth …` via the proxy, or a tunnel with `--auth auto`).

> On a brand-new install, `portal` also arms a **break-glass** user (printed when the gateway
> starts, saved to `~/.config/service-tunnels/initial-user.txt`) so the very first sign-in is
> possible before any user exists. It stops working the moment a real user is created.

## 2. Expose it

| Script | Exposure | URL you get |
|---|---|---|
| `npm run sts` | local vhost **+ sign-in** (`--mode proxy --auth auto`) | <http://5173-auth.st.localhost:4180> — asks for the user from step 1 |
| `npm run sts:open` | local vhost, **no auth** (`--mode proxy --auth none`) | <http://5173.st.localhost:4180> — handy for comparing the two |
| `npm run sts:public` | public tunnel **+ sign-in** (`--tunnel localtunnel --auth auto`) | `https://<random>.loca.lt` — same login, reachable from anywhere, no account needed |

The board is the app; the interesting part is in front of it:

```bash
$ curl -sI http://5173-auth.st.localhost:4180/ | head -2
HTTP/1.1 302 Found
location: http://5173-auth.st.localhost/portal-<realm>/login?next=/
```

After signing in, the same request returns the page — the dev server is never reachable
without a session. Extra exposure flags go after `--`:

```bash
npm run sts -- --site services        # a separate auth realm (its own user store)
npm run sts -- --tunnel frpc --auth auto
npm run sts -- --port 5180            # pin the port instead of detecting it
```

## What `run` does here

1. Spawns the command (`npm run dev` → `vite`) and watches its **whole process tree** — the
   nested npm/sh/node layers are scanned, not just the direct child.
2. Picks the listening port that **appeared after the spawn**, so a dev server you already had
   running on another port can never be exposed by mistake. `--port` overrides this. Detection
   is dynamic, so `vite` moving from 5173 to 5174 (port taken) is followed automatically.
3. Waits for the socket to actually accept connections (bounded, `--wait`, default 30s), then
   runs the normal `expose` flow — vhost + auth gateway for `--mode proxy --auth auto`.
4. Stays in the foreground: Ctrl-C (or the app exiting) tears down the **whole child tree** and
   stops the exposure. `--keep` leaves the tunnel up and prints its record name.

Port, URL and exposure record go to stderr; the URL alone lands on stdout, so
`URL=$(npm run sts 2>/dev/null | tail -1)` works too.

## Playing the demo

- Play black and move first, or white and move second (switch at the bottom).
- **Level 1–9** (top right) sets the computer's strength.
- Undo / restart sit at the top right.
- The interface ships in English, 简体中文, 繁體中文 and 한국어 (`pi-locale` drives it, same key
  and browser-detection rules as the aiti workbench).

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