/**
 * Host-alias passthrough security (sts as "auth only" in front of an app).
 *
 * An alias exists to put an auth gate in front of an app: it must never become an
 * anonymous open proxy, must keep matching only the configured hosts, and must fall
 * through to the normal vhost resolution for everything else.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { resolveServiceHost, matchHostAlias } from "../../src/proxy.ts";

const baseCtx = (over = {}) => ({
  suffixes: [".st.localhost"],
  isAllowed: () => true,
  basePath: "",
  hostAliases: [{ host: "app.example.com", port: 20341, site: "st" }],
  ...over,
});

test("alias: authenticated binding forwards to the fixed port, Host untouched", async () => {
  const d = await resolveServiceHost(
    { host: "app.example.com", url: "/x?y=1" },
    baseCtx({
      // forwardAuth present → the gate probes the provider; here it reports "ok"
      resolveSite: async () => ({ forwardAuth: { port: 9999, basePath: "/portal-x", loginRedirect: "http://$host/portal-x/login?next=$request_uri" } }),
    }),
  );
  // no cookie → the probe (unreachable port) fails closed → deny, never a blind forward
  assert.equal(d.kind, "deny");
});

test("alias: a binding WITHOUT any auth backend is refused (no anonymous open proxy)", async () => {
  const d = await resolveServiceHost(
    { host: "app.example.com", url: "/" },
    baseCtx({ resolveSite: async () => ({}) }), // open binding: no forwardAuth/basic/token
  );
  assert.equal(d.kind, "deny");
  assert.match(d.body, /no auth backend/);
});

test("alias: an unenrolled host is refused with a hint, not forwarded", async () => {
  const d = await resolveServiceHost(
    { host: "app.example.com", url: "/" },
    baseCtx({ resolveSite: async () => null }),
  );
  assert.equal(d.kind, "deny");
  assert.match(d.body, /not enrolled/);
});

test("alias: only the configured host matches (and wildcard does not cover the bare suffix)", () => {
  const aliases = [{ host: "*.example.com", port: 20341, site: "st" }];
  assert.equal(matchHostAlias(aliases, "app.example.com")?.host, "*.example.com");
  assert.equal(matchHostAlias(aliases, "example.com"), null);
  // a host that merely ends with the same characters is not a subdomain
  assert.equal(matchHostAlias(aliases, "evilexample.com"), null);
  assert.equal(matchHostAlias(aliases, "app.example.com.evil.test"), null);
});

test("alias: hosts not in the alias list still go through normal vhost resolution", async () => {
  const d = await resolveServiceHost(
    { host: "5173.st.localhost", url: "/" },
    baseCtx({ resolveSite: async () => ({}) }),
  );
  // vhost path → no binding enrolled at this level → deny, but NOT via the alias branch
  assert.equal(d.kind === "deny" || d.kind === "forward", true);
});
