/**
 * Security regression — auth provider file formats & credential handling
 * (audit 802a37c, round 2 group F): htpasswd line injection / APR1, YAML
 * escaping and round-trip for authelia, TOML escaping for oauth2-proxy, and
 * Bearer-token lifecycle/hash storage.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { sandbox, makeSt, listenApp } from "./helpers.mjs";

let dir, ctx, st, app;
const mode = (p) => statSync(p).mode & 0o777;

before(async () => {
  dir = sandbox("st-sec-providers-");
  ctx = {
    configDir: join(dir, "cfg"), cacheDir: join(dir, "cache"),
    resolveTool: async () => "", registerInternal: () => {}, unregisterInternal: () => {},
    registerPid: () => {}, pickPort: async () => 19999, log: () => {},
  };
  st = await makeSt(dir);
  app = await listenApp("app");
});

after(async () => {
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  await app?.close();
});

test("basic: usernames with ':' / newline / traversal / spaces are rejected", async () => {
  const { BasicAuthProvider } = await import("../../src/providers/basic.ts");
  const basic = new BasicAuthProvider(ctx, { user: { name: "admin", password: "Admin-Pass-1" } });
  await basic.prepare();
  for (const name of ["a:b", "a\nb", "../evil", "a b"]) {
    await assert.rejects(() => basic.addUser(name, "pw"), /invalid user name/, name);
  }
  await basic.stop().catch(() => {});
});

test("basic: passwords with control characters are rejected (openssl -stdin hashes one line)", async () => {
  const { BasicAuthProvider, verifyHtpasswd } = await import("../../src/providers/basic.ts");
  const basic = new BasicAuthProvider(ctx, { user: { name: "admin", password: "Admin-Pass-1" } });
  await basic.prepare();
  await assert.rejects(() => basic.addUser("bob2", "Bob:Pass\nWithNewline"), /invalid password/);
  await basic.addUser("bob", "Bob:Pass-with-colon");
  const file = join(dir, "cache/tmp/basic/htpasswd");
  const text = readFileSync(file, "utf8").trim().split("\n").filter(Boolean);
  assert.equal(text.length, 2, "one line per user");
  assert.ok(!text.some((l) => l.includes("Bob:Pass")), "no plaintext password in htpasswd");
  if (process.platform !== "win32") assert.equal(mode(file), 0o600);
  assert.equal(verifyHtpasswd("Basic " + Buffer.from("bob:Bob:Pass-with-colon").toString("base64"), file), true);
  assert.equal(verifyHtpasswd("basic " + Buffer.from("bob:Bob:Pass-with-colon").toString("base64"), file), true, "scheme is case-insensitive");
  assert.equal(verifyHtpasswd("Basic " + Buffer.from("bob:nope").toString("base64"), file), false);
  await basic.stop().catch(() => {});
});

test("authelia: YAML values are escaped and quotes survive a round-trip", async () => {
  const { serializeUsers, AutheliaProvider } = await import("../../src/authelia.ts");
  const displayName = 'Eve "the \\ admin"';
  const yaml = serializeUsers([{ name: "u1", displayName, passwordHash: "$argon2id$v=19$m=65536,t=3,p=4$abc$def", email: "u1@localhost" }]);
  assert.match(yaml, /displayname: "Eve \\"the \\\\ admin\\""/);

  const storage = join(dir, "au");
  mkdirSync(storage, { recursive: true });
  writeFileSync(join(storage, "users_database.yml"), yaml);
  const au = new AutheliaProvider({ ...ctx, cacheDir: join(dir, "au-cache") }, { storageDir: storage });
  const listed = await au.listUsers();
  assert.equal(listed[0]?.name, "u1");
  assert.equal(listed[0]?.displayName, displayName, "escaped scalars parse back unchanged");
});

test("authelia: displayName/email control characters are rejected (YAML line breaks)", async () => {
  const v = await import("../../src/validation.ts");
  assert.throws(() => v.validateDisplayName("a\nb: c"), /invalid display name/);
  assert.throws(() => v.validateEmail("a@b\nc: d"), /invalid email/);
});

test("authelia: hashing passes the plaintext as an argv element (documented known gap)", { skip: process.platform === "win32" ? "the fake authelia binary is a POSIX shell script" : false }, async () => {
  const { AutheliaProvider } = await import("../../src/authelia.ts");
  const log = join(dir, "au-argv.log");
  const fake = join(dir, "fake-authelia");
  writeFileSync(fake, `#!/bin/sh\nprintf '%s\\n' "$@" >> "${log}"\nprintf '%s\\n' '$argon2id$v=19$m=65536,t=3,p=4$aaaa$bbbb'\nexit 0\n`, { mode: 0o755 });
  const au = new AutheliaProvider({ ...ctx, cacheDir: join(dir, "au2-cache"), resolveTool: async () => fake }, { storageDir: join(dir, "au2") });
  await au.addUser("v1", "Secret-Pass-1").catch(() => {});
  // The upstream CLI only accepts --password <value>; the window is the hash call.
  // Documented in SECURITY.md known risks (same-user shepherds only).
  assert.match(readFileSync(log, "utf8"), /--password\nSecret-Pass-1|--password Secret-Pass-1/);
});

test("oauth2-proxy: TOML secrets are escaped, newlines rejected, provider type not interpolated", async () => {
  const { OAuth2ProxyProvider } = await import("../../src/providers/oauth2-proxy.ts");
  const storage = join(dir, "o2");
  const p = new OAuth2ProxyProvider(ctx, {
    oidc: { issuerUrl: "https://idp.example.com", clientId: 'cid"x', clientSecret: 'sec"ret\\value', cookieSecret: 'cookie"secret\\1' },
    storageDir: storage,
  });
  await p.prepare().catch(() => {});
  await p.stop().catch(() => {});
  const conf = readFileSync(join(storage, "oauth2-proxy.conf"), "utf8");
  assert.match(conf, /client_secret = "sec\\"ret\\\\value"/);
  assert.match(conf, /cookie_secret = "cookie\\"secret\\\\1"/);
  assert.equal(conf.split("\n").filter((l) => l.startsWith("client_secret")).length, 1, "one key, one line");

  await assert.rejects(
    () => new OAuth2ProxyProvider(ctx, { oidc: { issuerUrl: "https://idp.example.com", clientId: "c", clientSecret: "a\nb" }, storageDir: join(dir, "o2b") }).prepare(),
    /control characters/,
  );

  await assert.rejects(
    () => st.auth.expose(app.port, { mode: "proxy", auth: 'oauth2-proxy"; rm -rf / #' }),
    /unknown auth provider/,
  );
});

test("token: only the hash is stored; scheme case, revocation and expiry are enforced", async () => {
  const { verifyBearerToken } = await import("../../src/providers/token.ts");
  const [{ token: created }] = await st.auth.createToken({ provider: "token" });
  const file = join(dir, "cache/tmp/token/tokens.json");
  const store = readFileSync(file, "utf8");
  assert.ok(!store.includes(created.token), "the raw token never touches disk");
  assert.match(store, /"hash"/);
  assert.equal(verifyBearerToken(`Bearer ${created.token}`, file), true);
  assert.equal(verifyBearerToken(`bearer   ${created.token}`, file), true, "scheme is case-insensitive with extra spaces");
  assert.equal(verifyBearerToken(`Bearer ${created.token} extra`, file), false);
  assert.equal(verifyBearerToken(`Basic ${created.token}`, file), false);

  await st.auth.revokeToken(created.id, "token");
  assert.equal(verifyBearerToken(`Bearer ${created.token}`, file), false, "revoked tokens stop immediately");

  const [{ token: expiring }] = await st.auth.createToken({ provider: "token", expiresAt: Date.now() + 50 });
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(verifyBearerToken(`Bearer ${expiring.token}`, file), false, "expired tokens are rejected");
  assert.ok(existsSync(file));
});
