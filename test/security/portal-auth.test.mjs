/**
 * Security regression — portal auth boundary (SECURITY §2.1/§2.3, audit A group):
 * unauthenticated → 302, forged headers ignored, session cookie integrity,
 * brute-force lockout scoped to the account (no global loopback lockout),
 * body caps, session revocation on password change, 2FA ticket binding.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { rmSync } from "node:fs";
import { sandbox, makeSt, req, listenApp } from "./helpers.mjs";
import { totp } from "./totp.mjs";

let dir, st, app, port, host, bp;

const form = (o) => new URLSearchParams(o).toString();
const at = (path, opts = {}) => req(port, { host, path, ...opts });
const post = (path, body, headers = {}) =>
  at(path, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", ...headers }, body: form(body) });
function setCookies(r) {
  const list = [r.headers["set-cookie"]].flat().filter(Boolean);
  const kv = {};
  for (const c of list) {
    const [pair] = c.split(";");
    const i = pair.indexOf("=");
    kv[pair.slice(0, i)] = pair.slice(i + 1);
  }
  return { list, kv };
}

before(async () => {
  dir = sandbox("st-sec-portal-");
  st = await makeSt(dir);
  app = await listenApp("app");
  for (const [name, pw] of [["alice", "Alice-Pass-1"], ["bob", "Bob-Pass-1"], ["brutus", "Brutus-Pass-1"], ["carol", "Carol-Pass-1"], ["erin", "Erin-Pass-1"]]) {
    await st.auth.addUser(name, pw, { provider: "portal" });
  }
  const ex = await st.auth.expose(app.port, { mode: "proxy", auth: "portal" });
  assert.equal(ex.error, undefined);
  port = st.proxy.status().port;
  host = `${app.port}-portal.st.localhost`;
  const redirect = await at("/secret");
  bp = new URL(String(redirect.headers.location)).pathname.replace(/\/login$/, "");
  assert.match(bp, /^\/portal/);
});

after(async () => {
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 3000))]); } catch {}
  await app?.close();
  rmSync(dir, { recursive: true, force: true });
});

test("unauthenticated requests get a login redirect, never app content", async () => {
  const r = await at("/secret");
  assert.equal(r.status, 302);
  assert.match(String(r.headers.location), /\/login\?next=/);
  assert.doesNotMatch(r.body, /app:/);
});

test("forged / malformed Authorization headers do not authenticate", async () => {
  const alice = "Basic " + Buffer.from("alice:Alice-Pass-1").toString("base64");
  for (const header of [alice, alice.toLowerCase(), "Basic !!!not-base64!!!", "Bearer " + "A".repeat(4096), ""]) {
    const r = await at("/secret", { headers: { authorization: header } });
    assert.equal(r.status, 302, `authorization ${JSON.stringify(header.slice(0, 24))} must not pass`);
  }
});

test("spoofed forwarding headers change neither the decision nor the redirect scheme", async () => {
  const r = await at("/secret", {
    headers: { "x-forwarded-for": "8.8.8.8", "x-forwarded-proto": "https", "x-original-url": "https://x/", "x-orig-user": "alice" },
  });
  assert.equal(r.status, 302);
  assert.match(String(r.headers.location), /^http:\/\//, "no https upgrade from a request header");
});

test("login sets a hardened session cookie that actually works", async () => {
  const r = await post(`${bp}/login`, { username: "alice", password: "Alice-Pass-1", next: "/" });
  assert.equal(r.status, 302);
  const raw = setCookies(r).list.find((c) => c.startsWith("st_portal_session="));
  assert.ok(raw, "session cookie is set");
  assert.match(raw, /HttpOnly/);
  assert.match(raw, /SameSite=Strict/);
  assert.match(raw, /Path=\//);
  assert.doesNotMatch(raw, /Secure/, "no Secure flag on plain http (the tunnel provider sets it)");
  const session = setCookies(r).kv.st_portal_session;
  const ok = await at("/secret", { headers: { cookie: `st_portal_session=${session}` } });
  assert.equal(ok.status, 200);
  assert.match(ok.body, /^app:/);
});

test("tampered session cookies are refused", async () => {
  const session = setCookies(await post(`${bp}/login`, { username: "alice", password: "Alice-Pass-1", next: "/" })).kv.st_portal_session;
  const badSig = session.slice(0, -2) + (session.endsWith("AA") ? "BB" : "AA");
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${badSig}` } })).status, 302);
  const [body, sig] = session.split(".");
  const payload = Buffer.from(body, "base64url").toString("utf8");
  const forgedBody = Buffer.from(payload.replace(/^\d+/, String(Number(payload.split(".")[0]) + 315360000000))).toString("base64url");
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${forgedBody}.${sig}` } })).status, 302);
});

test("only the provider's own base path is piped to the provider", async () => {
  const session = setCookies(await post(`${bp}/login`, { username: "alice", password: "Alice-Pass-1", next: "/" })).kv.st_portal_session;
  const nearMiss = await at(`${bp}x`, { headers: { cookie: `st_portal_session=${session}` } });
  assert.equal(nearMiss.status, 200);
  assert.match(nearMiss.body, /^app:/);
});

test("login bodies are capped at 64KB", async () => {
  const r = await at(`${bp}/login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "username=bob&password=" + "x".repeat(70 * 1024),
  });
  assert.equal(r.status, 413);
});

test("5 failures lock the account only (no loopback-wide lockout)", async () => {
  const statuses = [];
  for (let i = 0; i < 5; i++) statuses.push((await post(`${bp}/login`, { username: "brutus", password: `wrong-${i}`, next: "/" })).status);
  assert.deepEqual(statuses, [401, 401, 401, 401, 401]);
  const locked = await post(`${bp}/login`, { username: "brutus", password: "Brutus-Pass-1", next: "/" });
  assert.equal(locked.status, 429, "the account stays locked even with the right password");
  const other = await post(`${bp}/login`, { username: "bob", password: "Bob-Pass-1", next: "/" });
  assert.equal(other.status, 302, "another account is unaffected");
});

test("logout clears both cookies", async () => {
  const r = await at(`${bp}/logout?next=%2F`);
  const list = [r.headers["set-cookie"]].flat().filter(Boolean);
  assert.equal(r.status, 302);
  assert.ok(list.length >= 2);
  assert.ok(list.every((c) => /Max-Age=0/.test(c)));
});

test("password change revokes outstanding sessions", async () => {
  const session = setCookies(await post(`${bp}/login`, { username: "carol", password: "Carol-Pass-1", next: "/" })).kv.st_portal_session;
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${session}` } })).status, 200);
  await st.auth.setUserPassword("carol", "Carol-Pass-2", "portal");
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${session}` } })).status, 302);
});

// addUser() doubles as an update entry point: a password rewrite through it must
// revoke old sessions exactly like setUserPassword (and never re-validate an
// earlier, already-revoked session).
test("addUser(existing) revokes sessions (S-01)", async () => {
  const s0 = setCookies(await post(`${bp}/login`, { username: "erin", password: "Erin-Pass-1", next: "/" })).kv.st_portal_session;
  assert.ok(s0, "initial session");
  await st.auth.setUserPassword("erin", "Erin-Pass-2", "portal");
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${s0}` } })).status, 302, "revoked after set-password");
  const s1 = setCookies(await post(`${bp}/login`, { username: "erin", password: "Erin-Pass-2", next: "/" })).kv.st_portal_session;
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${s1}` } })).status, 200, "the new session works");
  await st.auth.addUser("erin", "Erin-Pass-3", { provider: "portal" });
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${s0}` } })).status, 302, "the revoked session stays revoked");
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_session=${s1}` } })).status, 302, "the session issued before addUser is revoked too");
});

test("TOTP: activation requires a valid code; the ticket alone never authenticates", async () => {
  const enr = await st.auth.totpEnroll("bob");
  const good = totp(enr.secret);
  const wrongCode = good === "000000" ? "111111" : "000000";
  await assert.rejects(() => st.auth.totpActivate("bob", wrongCode), /invalid verification code/);
  const act = await st.auth.totpActivate("bob", good);
  assert.equal(act.activated, true);
  const r = await post(`${bp}/login`, { username: "bob", password: "Bob-Pass-1", next: "/" });
  const { kv } = setCookies(r);
  assert.equal(r.status, 200);
  assert.ok(kv.st_portal_2fa, "a 2FA ticket is issued");
  assert.equal(kv.st_portal_session, undefined, "no full session before the second factor");
  assert.equal((await at("/secret", { headers: { cookie: `st_portal_2fa=${kv.st_portal_2fa}` } })).status, 302);

  const noTicket = await post(`${bp}/login/2fa`, { code: totp(enr.secret), next: "/" });
  assert.equal(noTicket.status, 401, "a valid code without the ticket is refused");
  const wrong = await post(`${bp}/login/2fa`, { code: "000000", next: "/" }, { cookie: `st_portal_2fa=${kv.st_portal_2fa}` });
  assert.equal(wrong.status, 401);
  const ok = await post(`${bp}/login/2fa`, { code: totp(enr.secret), next: "/" }, { cookie: `st_portal_2fa=${kv.st_portal_2fa}` });
  assert.equal(ok.status, 302);
  assert.ok(setCookies(ok).kv.st_portal_session, "ticket + valid code → session");
  const tampered = kv.st_portal_2fa.slice(0, -3) + "AAA";
  assert.equal((await post(`${bp}/login/2fa`, { code: totp(enr.secret), next: "/" }, { cookie: `st_portal_2fa=${tampered}` })).status, 401);
});

// S-03 (open): the 2FA ticket is a stateless 5-minute token and stays replayable.
test("S-03: a used 2FA ticket must not be replayable", { skip: "open finding S-03 — no used-ticket registry" }, async () => {
  const enr = await st.auth.totpEnroll("alice");
  await st.auth.totpActivate("alice", totp(enr.secret));
  const ticket = setCookies(await post(`${bp}/login`, { username: "alice", password: "Alice-Pass-1", next: "/" })).kv.st_portal_2fa;
  const first = await post(`${bp}/login/2fa`, { code: totp(enr.secret), next: "/" }, { cookie: `st_portal_2fa=${ticket}` });
  assert.equal(first.status, 302);
  const replay = await post(`${bp}/login/2fa`, { code: totp(enr.secret), next: "/" }, { cookie: `st_portal_2fa=${ticket}` });
  assert.equal(replay.status, 401);
});
