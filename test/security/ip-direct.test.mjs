/**
 * Security regression — IP-direct entry (the portmap external surface, audit
 * round 3): a DNAT'ed request that arrives on a transport port must go through
 * the SAME site auth gate as a vhost request — no pipe without a valid session,
 * no pipe on a forged cookie, and unmapped transport ports are denied.
 *
 * Also pins the IPv6 fail-closed behaviour on hosts without a global address.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { sandbox, makeSt, listenApp, req } from "./helpers.mjs";

let dir, st, app, portalHost, portalBase, ipDirectPort;

before(async () => {
  dir = sandbox("st-sec-ipdirect-");
  st = await makeSt(dir);
  app = await listenApp("app");
  await st.auth.addUser("ipu", "Ip-Pass-1", { provider: "portal" });
  const ex = await st.auth.expose(app.port, { mode: "proxy", auth: "portal" });
  assert.equal(ex.error, undefined);
  portalHost = `${app.port}-portal.st.localhost`;
  const first = await req(st.proxy.status().port, { host: portalHost, path: "/x" });
  portalBase = new URL(String(first.headers.location)).pathname.replace(/\/login$/, "");
  ipDirectPort = 49500 + Math.floor(Math.random() * 1000);
  st.proxy.addBinding({ port: app.port, label: "auth", site: "default", provider: "portal", ipDirectPort });
});

after(async () => {
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  await app?.close();
});

const decide = (opts = {}) => st.proxy.resolve({ host: `127.0.0.1:${ipDirectPort}`, url: "/", localPort: ipDirectPort, ...opts });

test("IP-direct: unauthenticated → login redirect (never a pipe)", async () => {
  const d = await decide();
  assert.equal(d.kind, "redirect");
  assert.match(String(d.location), /\/login\?next=/);
});

test("IP-direct: a valid portal session pipes to the app port", async () => {
  const login = await req(st.proxy.status().port, {
    host: portalHost, path: `${portalBase}/login`, method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "username=ipu&password=Ip-Pass-1&next=%2F",
  });
  const cookie = [login.headers["set-cookie"]].flat().find((c) => c?.startsWith("st_portal_session="))?.split(";")[0] ?? "";
  assert.ok(cookie);
  const d = await decide({ cookie });
  assert.equal(d.kind, "pipe");
  assert.equal(d.port, app.port);
});

test("IP-direct: a forged session cookie is redirected, not piped", async () => {
  const d = await decide({ cookie: "st_portal_session=e30.bad" });
  assert.equal(d.kind, "redirect");
});

test("IP-direct: an unmapped transport port is denied", async () => {
  const d = await st.proxy.resolve({ host: `127.0.0.1:${ipDirectPort + 1}`, url: "/", localPort: ipDirectPort + 1 });
  assert.equal(d.kind, "deny");
  assert.equal(d.status, 403);
});

test("IPv6 direct exposure refuses a non-global address on a host without global v6", async (t) => {
  const detected = await st.ipv6.detect().catch(() => []);
  if (Array.isArray(detected) && detected.length > 0) {
    t.diagnostic(`host has a global IPv6 (${detected[0]}) — the no-global branch is not exercised`);
    return;
  }
  for (const addr of ["::1", "2001:db8::1"]) {
    const r = await st.auth.expose(app.port, { mode: "ipv6", ipv6Address: addr, auth: false });
    assert.equal(r.url ?? "", "", `no exposure for ${addr}`);
    assert.match(String(r.error), /no public IPv6|global unicast/i, `clear refusal for ${addr}`);
  }
});
