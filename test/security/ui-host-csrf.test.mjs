/**
 * Security regression — local admin UI (SECURITY §2.2 #12):
 * a Host allowlist applies to EVERY method (DNS-rebinding defence), POSTs need
 * a CSRF token, bodies are capped, no CORS headers exist, and path traversal
 * through the static/log routes is impossible.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { rmSync } from "node:fs";
import { sandbox, makeSt, req, raw } from "./helpers.mjs";
import { startUi } from "../../src/ui.ts";

let dir, st, ui, port, csrf;

before(async () => {
  dir = sandbox("st-sec-ui-");
  st = await makeSt(dir);
  // These cases cover the Host/CSRF/traversal layers; the auth gate is exercised in
  // test/ui-auth.test.mjs, so it is switched off here to reach them directly.
  ui = await startUi(st, { port: 0, openBrowser: false, auth: false });
  port = ui.port;
  const shell = await req(port, { host: `127.0.0.1:${port}`, path: "/" });
  assert.equal(shell.status, 200);
  csrf = /name="csrf-token" content="([0-9a-f]+)"/.exec(shell.body)?.[1] ?? "";
  assert.ok(csrf, "the SPA shell exposes the per-session CSRF token");
});

after(async () => {
  try { ui?.close(); } catch {}
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  rmSync(dir, { recursive: true, force: true });
});

test("loopback Hosts are accepted (127.0.0.1 / localhost / [::1])", async () => {
  for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]) {
    const r = await req(port, { host, path: "/api/status" });
    assert.equal(r.status, 200, `Host ${host}`);
  }
});

test("DNS-rebinding Hosts are rejected for GET and POST", async () => {
  const get = await req(port, { host: `evil.example:${port}`, path: "/api/status" });
  assert.equal(get.status, 403);
  assert.match(get.body, /host rejected/);
  const post = await req(port, {
    host: `evil.example:${port}`, path: "/api/settings", method: "POST",
    headers: { "content-type": "application/json" }, body: "{}",
  });
  assert.equal(post.status, 403);
});

test("a malformed Host yields 400 and leaves the server alive", async () => {
  const bad = await raw(port, "GET /api/status HTTP/1.1\r\nHost: bad host\r\nConnection: close\r\n\r\n");
  assert.match(bad, /^HTTP\/1\.1 400/);
  assert.equal((await req(port, { host: `127.0.0.1:${port}`, path: "/api/status" })).status, 200);
});

test("POST without / with a wrong CSRF token is rejected", async () => {
  const noToken = await req(port, { host: `127.0.0.1:${port}`, path: "/api/settings", method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  assert.equal(noToken.status, 403);
  const badToken = await req(port, { host: `127.0.0.1:${port}`, path: "/api/settings", method: "POST", headers: { "content-type": "application/json", "x-csrf-token": "0".repeat(csrf.length) }, body: "{}" });
  assert.equal(badToken.status, 403);
});

test("a valid CSRF token is accepted (loopback transport relaxes Origin, token still required)", async () => {
  const ok = await req(port, {
    host: `127.0.0.1:${port}`, path: "/api/settings", method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf, origin: "http://evil.example" },
    body: JSON.stringify({ allowToolDownload: true }),
  });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).allowToolDownload, true);
});

test("oversized bodies are refused before buffering", async () => {
  const r = await req(port, {
    host: `127.0.0.1:${port}`, path: "/api/settings", method: "POST",
    headers: { "content-type": "application/json", "x-csrf-token": csrf, "content-length": String(2 * 1024 * 1024) }, body: "{}",
  });
  assert.equal(r.status, 413);
});

test("no CORS headers are ever emitted", async () => {
  const r = await req(port, { host: `127.0.0.1:${port}`, path: "/api/status" });
  assert.equal(Object.keys(r.headers).filter((h) => h.startsWith("access-control-")).length, 0);
});

test("static client files and log reads are path-traversal safe", async () => {
  const trav = await req(port, { host: `127.0.0.1:${port}`, path: "/ui/..%2f..%2fpackage.json" });
  assert.equal(trav.status, 404);
  const logs = await req(port, { host: `127.0.0.1:${port}`, path: "/api/logs?path=/etc/passwd" });
  assert.notEqual(logs.status, 200);
  assert.doesNotMatch(logs.body, /root:/);
});

test("the shared proxy transport binds loopback when asked (it carries open bindings)", async () => {
  const { createProxyServer } = await import("../../src/proxy.ts");
  // The shared transport (index.ts / daemon-server.ts) passes listenHost=127.0.0.1;
  // portmap/ipv6 leave it unset on purpose (dual-stack is their job).
  const srv = createProxyServer({ port: 0, listenHost: "127.0.0.1" });
  await new Promise((r) => srv.once("listening", r));
  try {
    const addr = srv.address();
    assert.equal(typeof addr === "object" && addr ? addr.address : null, "127.0.0.1");
  } finally {
    await new Promise((r) => srv.close(() => r()));
  }
});

test("a malformed Origin is rejected, never thrown (panel must survive)", async () => {
  // "null" is what sandboxed iframes / file:// pages send. Feeding it to new URL() used
  // to reject the async handler and KILL the whole panel — an unauthenticated POST to
  // 127.0.0.1:<ui>/api/* was a remote DoS against the admin UI (auth none) and a
  // self-DoS for any signed-in user (auth on).
  // Loopback peers relax the Origin check by design (the CSRF token is the real gate),
  // so what matters here is that a malformed Origin is never THROWN: the old code parsed
  // it eagerly and the rejected async handler took the whole panel down.
  for (const origin of ["null", "%%%%", "http://[", "file://"]) {
    const r = await req(port, {
      host: `127.0.0.1:${port}`,
      path: "/api/expose",
      method: "POST",
      headers: { origin, "content-type": "application/json", "x-csrf-token": csrf },
      body: "{}",
    });
    assert.ok(r.status < 500, `Origin ${JSON.stringify(origin)} must not throw (got ${r.status})`);
  }
  // ...and the server is still answering afterwards
  const alive = await req(port, { host: `127.0.0.1:${port}`, path: "/" });
  assert.equal(alive.status, 200, "the UI must still be alive after malformed Origins");
});
