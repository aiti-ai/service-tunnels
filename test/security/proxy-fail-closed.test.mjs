/**
 * Security regression — forward-auth probe is fail-closed (SECURITY §2.1 #5):
 * any 2xx allows; 401/302 → login redirect; 403 (policy deny) and ANY other
 * status/error/timeout denies with 403 (never a login loop, never a bypass).
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { createServer } from "node:http";
import { rmSync } from "node:fs";
import { sandbox, makeSt, req, listenApp, freePort } from "./helpers.mjs";

let dir, st, app, mock, mockPort, provider, srv, srvPort;

/** Switch the mock provider's verdict; a delay > 3s exercises the probe timeout. */
function verdict(status, delayMs = 0) {
  provider = { status, delayMs };
}

before(async () => {
  dir = sandbox("st-sec-failclosed-");
  st = await makeSt(dir);
  app = await listenApp("app");
  provider = { status: 200, delayMs: 0 };
  mock = createServer((rq, rs) => {
    const respond = () => {
      const headers = provider.status === 302 ? { location: "/login" } : {};
      rs.writeHead(provider.status, headers);
      rs.end("x");
    };
    if (provider.delayMs) setTimeout(respond, provider.delayMs);
    else respond();
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  mockPort = mock.address().port;
  srv = st.proxy.create({
    port: 0,
    isPortAllowed: () => true,
    auth: { port: mockPort, basePath: "/p", loginRedirect: "http://$host/p/login?next=$request_uri" },
  });
  await new Promise((r) => srv.once("listening", r));
  srvPort = srv.address().port;
});

after(async () => {
  try { srv?.close(); } catch {}
  try { mock?.close(); } catch {}
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  await app?.close();
  rmSync(dir, { recursive: true, force: true });
});

const probe = (headers = {}) => req(srvPort, { host: `${app.port}.st.localhost`, path: "/z", headers });

test("2xx allows (200 and oauth2-proxy's 202)", async () => {
  verdict(200);
  assert.equal((await probe()).status, 200);
  verdict(202);
  assert.equal((await probe()).status, 200);
});

test("401/302 redirect to the login page", async () => {
  verdict(401);
  const r = await probe();
  assert.equal(r.status, 302);
  assert.match(String(r.headers.location), /\/p\/login\?next=/);
  verdict(302);
  assert.equal((await probe()).status, 302);
});

test("403 (policy deny) fails closed without a login redirect", async () => {
  verdict(403);
  const r = await probe();
  assert.equal(r.status, 403);
  assert.equal(r.headers.location, undefined);
  assert.doesNotMatch(r.body, /app:/);
});

test("unexpected statuses fail closed (500/404/204-free)", async () => {
  for (const status of [500, 404, 418, 301]) {
    verdict(status);
    const r = await probe();
    assert.equal(r.status, 403, `provider ${status} must deny`);
  }
});

test("slow provider (>3s) fails closed and answers promptly", async () => {
  verdict(200, 4000);
  const t0 = Date.now();
  const r = await probe();
  const elapsed = Date.now() - t0;
  assert.equal(r.status, 403);
  assert.ok(elapsed < 3600, `denied after ${elapsed}ms (probe timeout)`);
  verdict(200);
});

test("provider unreachable (ECONNREFUSED) fails closed", async () => {
  const dead = await freePort();
  const s = st.proxy.create({
    port: 0,
    isPortAllowed: () => true,
    auth: { port: dead, basePath: "/p", loginRedirect: "http://$host/p/login?next=$request_uri" },
  });
  await new Promise((r) => s.once("listening", r));
  try {
    const r = await req(s.address().port, { host: `${app.port}.st.localhost`, path: "/z" });
    assert.equal(r.status, 403);
  } finally {
    s.close();
  }
});

test("the probe carries the session cookie and nginx-style metadata", async () => {
  verdict(200);
  const seen = [];
  const spy = createServer((rq, rs) => { seen.push({ url: rq.url, headers: rq.headers }); rs.writeHead(200); rs.end(); });
  await new Promise((r) => spy.listen(0, "127.0.0.1", r));
  const s = st.proxy.create({
    port: 0,
    isPortAllowed: () => true,
    auth: { port: spy.address().port, basePath: "/p", loginRedirect: "http://$host/p/login?next=$request_uri" },
  });
  await new Promise((r) => s.once("listening", r));
  try {
    await req(s.address().port, { host: `${app.port}.st.localhost`, path: "/z?q=1", headers: { cookie: "s=1" } });
    assert.equal(seen.at(-1)?.url, "/p/api/authz/auth-request");
    assert.equal(seen.at(-1)?.headers.cookie, "s=1");
    assert.match(String(seen.at(-1)?.headers["x-original-url"]), /\/z\?q=1$/);
    assert.equal(seen.at(-1)?.headers["x-original-method"], "GET");
  } finally {
    s.close(); spy.close();
  }
});
