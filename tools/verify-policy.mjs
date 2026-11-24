#!/usr/bin/env node
/**
 * verify-policy.mjs — end-to-end verification of portal auth policies
 *
 * Verifies the behavior of three exposure policies on a real gateway (vhost):
 *   one_factor  : a password login alone grants access
 *   two_factor  : TOTP (2FA) is required after the password; incomplete 2FA is always 401
 *   deny        : 403 even after a successful login (policy-level denial)
 *
 * Usage: node tools/verify-policy.mjs
 * Exit code: 0 = all passed; 1 = something failed
 */
import { mkdtempSync, rmSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, request as httpRequest } from "node:http";
import { createHmac } from "node:crypto";

/** Raw HTTP request with a custom Host header (no DNS needed). */
function raw(method, port, host, path, body, cookie) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: {
          host,
          ...(cookie ? { cookie } : {}),
          ...(body ? { "content-type": "application/x-www-form-urlencoded", "content-length": Buffer.byteLength(body) } : {}),
          connection: "close",
        },
      },
      (res) => {
        let b = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (b += c));
        res.on("end", () =>
          resolve({ status: res.statusCode, location: res.headers.location, setCookie: String(res.headers["set-cookie"] ?? ""), body: b }),
        );
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

const get = (port, host, path, cookie) => raw("GET", port, host, path, undefined, cookie);
const post = (port, host, path, body, cookie) => raw("POST", port, host, path, body, cookie);

/** Extract the portal session/2fa ticket from Set-Cookie (site-name suffix: cookie name st_portal_[site]_session). */
function portalCookie(setCookie, kind) {
  const m = setCookie.match(new RegExp(`(st_portal_[a-z0-9]*_${kind})=([^;]+)`));
  return m ? `${m[1]}=${m[2]}` : null;
}

/** Extract the login page path from an unauthenticated 302 Location (e.g. /portal-xxx/login). */
function loginPath(res) {
  try { return new URL(res.location).pathname; } catch { return res.location?.split("?")[0] ?? null; }
}

/** RFC 6238 TOTP (SHA-1, 6 digits, 30s, ±1 window) — same as the portal. */
function totpCodes(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = String(secret).toUpperCase().replace(/=+$/, "");
  const key = Buffer.alloc((clean.length * 5) >> 3);
  let bits = 0, value = 0, idx = 0;
  for (const ch of clean) {
    value = (value << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) { key[idx++] = (value >>> (bits - 8)) & 0xff; bits -= 8; }
  }
  const out = [];
  for (let off = -1; off <= 1; off++) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + off));
    const h = createHmac("sha1", key).update(counter).digest();
    const o = h[h.length - 1] & 0x0f;
    const num = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
    out.push(String(num % 1_000_000).padStart(6, "0"));
  }
  return out;
}

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: Boolean(ok) });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  —  " + detail : ""}`);
}
function section(s) { console.log(`\n── ${s} ──`); }

const base = mkdtempSync(join(tmpdir(), "st-policy-"));
let st;
// Cleanup on crash/interrupt: an unhandled exception or Ctrl-C would leave orphan portal/nginx processes holding ports;
// accumulating port pressure makes later portal port races probe 403 (not a library bug).
const cleanup = () => { try { st?.shutdown?.(); } catch { /* best-effort */ } rmSync(base, { recursive: true, force: true }); };
process.on("unhandledRejection", (e) => { console.error("\n⚠ crash:", String((e && e.message) || e).slice(0, 120)); cleanup(); process.exit(1); });
process.on("SIGINT", () => { cleanup(); process.exit(130); });
process.on("exit", cleanup);
try {
  const { createServiceTunnels } = await import("../src/index.ts");
  st = createServiceTunnels({
    configDir: join(base, "config"),
    cacheDir: join(base, "cache"),
    guardian: false,
  });

  const app = createServer((_q, r) => {
    r.writeHead(200, { "content-type": "text/plain" });
    r.end("echo:" + _q.url);
  });
  await new Promise((res) => app.listen(0, "127.0.0.1", res));
  const appPort = app.address().port;

  const tp = await st.proxy.start({ port: 0 });

  // Three sites with three policies (each with its own portal instance/user store)
  // Sites must be registered in sites.json first (proxy resolve looks the site up by label)
  const configDir = join(base, "config");
  mkdirSync(configDir, { recursive: true });
  writeFileSync(join(configDir, "sites.json"), JSON.stringify({
    a: { name: "a", auth: true },
    b: { name: "b", auth: true },
    c: { name: "c", auth: true },
  }));
  const users = {
    a: { name: "alice", password: "pw-a" },
    b: { name: "bob", password: "pw-b" },
    c: { name: "carol", password: "pw-c" },
  };
  const vhosts = {};
  for (const [site, policy] of [["a", "one_factor"], ["b", "two_factor"], ["c", "deny"]]) {
    const r = await st.auth.expose(appPort, {
      mode: "proxy",
      auth: true,
      provider: "portal",
      site,
      policy,
      user: { name: users[site].name, password: users[site].password },
      proxyPort: 0,
    });
    if (!r.localUrl) throw new Error(`expose site ${site} failed: ${JSON.stringify(r)}`);
    vhosts[site] = { host: new URL(r.localUrl).host.split(":")[0], policy };
    console.log(`expose ${site} (${policy}) → ${vhosts[site].host}`);
  }

  section("one_factor (password only)");
  const va = vhosts.a.host;
  const unauthA = await get(tp, va, "/app");
  check("unauthenticated visit → 302 login", unauthA.status === 302 && unauthA.location.includes("/login?next="), `status=${unauthA.status} loc=${unauthA.location}`);
  const loginA = await post(tp, va, loginPath(unauthA), `username=${users.a.name}&password=${users.a.password}`);
  const cookieA = portalCookie(loginA.setCookie, "session");
  check("password login issues a session cookie directly (no 2FA step)", Boolean(cookieA), `cookie=${cookieA ? "yes" : "no"} status=${loginA.status}`);
  const authedA = await get(tp, va, "/secret", cookieA);
  check("visit with cookie → 200 and reaches the service", authedA.status === 200 && authedA.body === "echo:/secret", `status=${authedA.status} body=${authedA.body.slice(0, 20)}`);

  section("two_factor (password + TOTP)");
  const vb = vhosts.b.host;
  const unauthB = await get(tp, vb, "/app");
  check("unauthenticated visit → 302 login", unauthB.status === 302 && unauthB.location.includes("/login?next="), `status=${unauthB.status}`);
  const loginB = await post(tp, vb, loginPath(unauthB), `username=${users.b.name}&password=${users.b.password}`);
  const cookie2B = portalCookie(loginB.setCookie, "2fa");
  check("after password login → 2FA step (2fa ticket issued, no session cookie)", Boolean(cookie2B) && !portalCookie(loginB.setCookie, "session"), `2faCookie=${cookie2B ? "yes" : "no"}`);
  // 2FA not completed: a direct visit with the 2fa ticket → auth fails → 302 login (never 200)
  const pre2fa = await get(tp, vb, "/secret", cookie2B);
  check("visit without completing 2FA → 302 login", pre2fa.status === 302 && pre2fa.location.includes("/login"), `status=${pre2fa.status}`);

  // Enroll and activate bob's TOTP (via the library's totpEnroll/totpActivate)
  const enr = await st.auth.totpEnroll(users.b.name, "portal", "b");
  const code = totpCodes(enr.secret)[0];
  const act = await st.auth.totpActivate(users.b.name, code, "portal", "b");
  check("TOTP enrolled + activated", act.activated === true, `secret=${enr.secret.slice(0, 8)}…`);
  const loginB2 = await post(tp, vb, loginPath(await get(tp, vb, "/app")), `username=${users.b.name}&password=${users.b.password}`);
  const cookie2B2 = portalCookie(loginB2.setCookie, "2fa");
  const totpPath = loginB2.body.match(/action="([^"]*\/login\/2fa)"/)?.[1];
  check("second password login → 2FA page (form posts to /login/2fa)", Boolean(totpPath), `action=${totpPath ?? "(none)"}`);
  const codeNow = totpCodes(enr.secret)[0];
  const twofaRes = await post(tp, vb, totpPath || "/2fa", `code=${codeNow}`, cookie2B2);
  const cookieB = portalCookie(twofaRes.setCookie, "session");
  check("correct TOTP submitted → session cookie issued", Boolean(cookieB), `cookie=${cookieB ? "yes" : "no"} status=${twofaRes.status}`);
  const authedB = await get(tp, vb, "/secret", cookieB);
  check("visit with 2FA session → 200 and reaches the service", authedB.status === 200 && authedB.body === "echo:/secret", `status=${authedB.status} body=${authedB.body.slice(0, 20)}`);

  section("deny (reject everything)");
  const vc = vhosts.c.host;
  const unauthC = await get(tp, vc, "/app");
  check("unauthenticated visit → 302 login", unauthC.status === 302, `status=${unauthC.status}`);
  const loginC = await post(tp, vc, loginPath(unauthC), `username=${users.c.name}&password=${users.c.password}`);
  const cookieC = portalCookie(loginC.setCookie, "session");
  const deniedC = await get(tp, vc, "/secret", cookieC);
  check("even a successful login with cookie → 403 (policy denial)", deniedC.status === 403, `status=${deniedC.status} body=${deniedC.body.slice(0, 30)}`);

  await st.shutdown();
  app.close();
} finally {
  cleanup();
}

const failed = results.filter((r) => !r.ok);
console.log(`\n==== result: ${results.length} checks, ${failed.length} failed ====`);
if (failed.length) {
  for (const f of failed) console.log("  FAIL:", f.name);
  process.exit(1);
}
// Child processes (portal/nginx) close asynchronously; exit explicitly so the CLI does not hang
process.exit(0);
