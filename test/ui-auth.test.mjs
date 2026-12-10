/**
 * UI auth gate — the panel must not serve anything without a session.
 *
 * Covered here:
 *   - unauthenticated page → 302 to the provider's login page (next carried)
 *   - unauthenticated API  → 401 JSON (a fetch must never receive login HTML)
 *   - logging in through the provider → session cookie → page + API work
 *   - the CSRF gate still applies to the UI's own POSTs once authenticated
 *   - a foreign Host is rejected before the auth flow (DNS rebinding)
 *   - `auth: false` (explicit --auth none) keeps the old open behaviour
 *   - a provider that cannot be started fails the whole UI (no silent open panel)
 */
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServiceTunnels } from "../src/index.ts";
import { startUi } from "../src/ui.ts";

/** Minimal HTTP client with a cookie jar (fetch's cookie handling is not usable here). */
function client(port) {
  const jar = new Map();
  const cookieHeader = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const req = (opts) => new Promise((resolve) => {
    const { request } = require("node:http");
    const headers = { ...(opts.headers ?? {}) };
    if (jar.size) headers.cookie = cookieHeader();
    const r = request({ host: "127.0.0.1", port, method: opts.method ?? "GET", path: opts.path ?? "/", headers }, (res) => {
      for (const c of res.headers["set-cookie"] ?? []) {
        const m = /^([^=]+)=([^;]*)/.exec(c);
        if (m) jar.set(m[1], m[2]);
      }
      let body = "";
      res.on("data", (d) => { body += d; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    r.on("error", (err) => resolve({ status: 0, headers: {}, body: String(err) }));
    if (opts.body) r.write(opts.body);
    r.end();
  });
  return { req, jar, cookieHeader };
}

/* eslint-disable @typescript-eslint/no-require-imports */
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);

/** Break-glass credentials the portal writes on a fresh install. */
function initialUser(configDir) {
  const txt = readFileSync(join(configDir, "initial-user.txt"), "utf8");
  return {
    username: /^username\s*:\s*(\S+)/m.exec(txt)?.[1],
    password: /^password\s*:\s*(\S+)/m.exec(txt)?.[1],
  };
}

async function withUi(opts, fn) {
  const dir = mkdtempSync(join(tmpdir(), "st-ui-auth-"));
  const st = createServiceTunnels({ configDir: dir, cacheDir: join(dir, "cache"), guardian: false });
  const ui = await startUi(st, { port: 0, openBrowser: false, ...opts });
  try {
    await fn({ st, ui, dir });
  } finally {
    ui.close();
    try { await st.shutdown(); } catch { /* best effort */ }
    rmSync(dir, { recursive: true, force: true });
  }
}

test("gate on: nothing is served without a session, and login unlocks it", { timeout: 60_000 }, async () => {
  await withUi({ auth: { site: "default" } }, async ({ ui, dir }) => {
    const c = client(ui.port);
    // 1. unauthenticated page → 302 to the provider login with next
    const page = await c.req({ path: "/" });
    assert.equal(page.status, 302);
    assert.match(page.headers.location, /\/portal-[^/]+\/login\?next=%2F|\/portal-[^/]+\/login\?next=\//);
    // 2. unauthenticated API → 401 JSON (never the login page)
    const api = await c.req({ path: "/api/status" });
    assert.equal(api.status, 401);
    assert.match(api.body, /unauthorized/);
    // 3. the login page itself is reachable (provider-owned path, no auth)
    const loginPath = new URL(page.headers.location).pathname;
    const login = await c.req({ path: loginPath });
    assert.equal(login.status, 200, "login page must render");
    assert.match(login.body, /<form|<input/i);
    // 4. sign in with the break-glass user (fresh install has no real users yet)
    const who = initialUser(dir);
    assert.ok(who.username && who.password, "the portal must arm a break-glass user");
    const post = await c.req({
      method: "POST",
      path: loginPath,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: `username=${encodeURIComponent(who.username)}&password=${encodeURIComponent(who.password)}&next=/`,
    });
    assert.equal(post.status, 302, "successful login redirects");
    // 5. the session unlocks the page and the API
    assert.equal((await c.req({ path: "/" })).status, 200);
    const status = await c.req({ path: "/api/status" });
    assert.equal(status.status, 200);
    assert.match(status.body, /providers/);
    // 6. the UI's own CSRF gate still applies to POSTs
    const postNoCsrf = await c.req({
      method: "POST",
      path: "/api/expose",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    assert.equal(postNoCsrf.status, 403);
    assert.match(postNoCsrf.body, /csrf/i);
  });
});

test("gate on: a foreign Host is rejected before the auth flow", { timeout: 30_000 }, async () => {
  await withUi({ auth: { site: "default" } }, async ({ ui }) => {
    const c = client(ui.port);
    const res = await c.req({ path: "/", headers: { host: "attacker.example.com" } });
    assert.equal(res.status, 403);
    assert.match(res.body, /host rejected/);
  });
});

test("gate off (--auth none): the old loopback-only panel still opens", { timeout: 30_000 }, async () => {
  await withUi({ auth: false }, async ({ ui }) => {
    const c = client(ui.port);
    assert.equal((await c.req({ path: "/" })).status, 200, "explicit --auth none keeps the panel open");
    assert.equal((await c.req({ path: "/api/status" })).status, 200);
    // the Host gate and CSRF gate are unchanged
    assert.equal((await c.req({ path: "/", headers: { host: "attacker.example.com" } })).status, 403);
    assert.equal((await c.req({ method: "POST", path: "/api/expose", body: "{}", headers: { "content-type": "application/json" } })).status, 403);
  });
});

test("gate on: a provider other than portal is refused instead of silently opening", { timeout: 30_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ui-auth-"));
  try {
    const st = createServiceTunnels({ configDir: dir, cacheDir: join(dir, "cache"), guardian: false });
    await assert.rejects(
      () => startUi(st, { port: 0, openBrowser: false, auth: { provider: "authelia" } }),
      /portal|not supported/,
    );
    try { await st.shutdown(); } catch { /* best effort */ }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});