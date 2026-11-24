import assert from "node:assert/strict";
import test from "node:test";
import { resolveServiceHost, DEFAULT_SUFFIXES } from "../src/proxy.ts";
import { InternalTokenRing } from "../src/internal-token.ts";

/** Build a decision context with an open vhost + password gate and an internal token ring wired into verifyInternalToken. */
function ctxOf({ verifyInternalToken, password = "secret", resolveSite } = {}) {
  return {
    suffixes: DEFAULT_SUFFIXES,
    isAllowed: () => true,
    password,
    basePath: "",
    serviceBasePath: "",
    ...(verifyInternalToken ? { verifyInternalToken } : {}),
    ...(resolveSite ? { resolveSite } : {}),
  };
}

const VHOST = "5173.st.localhost";

test("internal bypass: open vhost + password gate, no token → 401 deny-auth", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const decision = await resolveServiceHost(
    { host: VHOST, url: "/", method: "GET", authorization: undefined },
    ctxOf({ verifyInternalToken: (a) => ring.verify(a) }),
  );
  assert.equal(decision.kind, "deny-auth");
  assert.match(decision.wwwAuthenticate, /Basic/);
  ring.stop();
});

test("internal bypass: open vhost + password gate, valid internal token → forward bypass allowed", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const token = ring.currentToken();
  const decision = await resolveServiceHost(
    { host: VHOST, url: "/", method: "GET", authorization: `Bearer ${token}` },
    ctxOf({ verifyInternalToken: (a) => ring.verify(a) }),
  );
  assert.equal(decision.kind, "forward");
  assert.match(decision.target, /127\.0\.0\.1:5173/);
  ring.stop();
});

test("internal bypass: a wrong token still gets 401 (fail-closed)", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const decision = await resolveServiceHost(
    { host: VHOST, url: "/", method: "GET", authorization: "Bearer sti_wrong" },
    ctxOf({ verifyInternalToken: (a) => ring.verify(a) }),
  );
  assert.equal(decision.kind, "deny-auth");
  ring.stop();
});

test("internal bypass: enrollment is not bypassed — an unenrolled port (resolveSite null) with a token still gets 403", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const token = ring.currentToken();
  const decision = await resolveServiceHost(
    { host: VHOST, url: "/", method: "GET", authorization: `Bearer ${token}` },
    ctxOf({ verifyInternalToken: (a) => ring.verify(a), resolveSite: async () => null }),
  );
  assert.equal(decision.kind, "deny");
  assert.equal(decision.status, 403);
  assert.match(decision.body, /not enrolled/);
  ring.stop();
});

test("internal bypass: the allowlist is not bypassed — isAllowed=false with a token still gets 403", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const token = ring.currentToken();
  const decision = await resolveServiceHost(
    { host: VHOST, url: "/", method: "GET", authorization: `Bearer ${token}` },
    { ...ctxOf({ verifyInternalToken: (a) => ring.verify(a) }), isAllowed: () => false },
  );
  assert.equal(decision.kind, "deny");
  assert.equal(decision.status, 403);
  assert.match(decision.body, /not allowed/);
  ring.stop();
});

test("internal bypass: labeled vhost + token provider gate, internal token → pipe bypassing tokenFile", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const token = ring.currentToken();
  // resolveSite returns a backend with tokenFile (simulating the token provider); gateBackend
  // would otherwise verifyBearerToken by reading the file — internalBypass must skip it and pipe directly.
  const resolveSite = async () => ({ tokenFile: "/nonexistent/tokens.json", serviceBasePath: "" });
  const decision = await resolveServiceHost(
    { host: "5173-portal.st.localhost", url: "/", method: "GET", authorization: `Bearer ${token}` },
    {
      suffixes: DEFAULT_SUFFIXES,
      isAllowed: () => true,
      basePath: "",
      serviceBasePath: "",
      resolveLabel: (l) => (l === "portal" ? "default" : null),
      resolveSite,
      verifyInternalToken: (a) => ring.verify(a),
    },
  );
  assert.equal(decision.kind, "pipe");
  assert.equal(decision.port, 5173);
  ring.stop();
});

test("internal bypass: labeled vhost + token provider gate, no internal token → 401 deny-auth (tokenFile gate)", async () => {
  const ring = new InternalTokenRing({ autoRotate: false });
  const resolveSite = async () => ({ tokenFile: "/nonexistent/tokens.json", serviceBasePath: "" });
  const decision = await resolveServiceHost(
    { host: "5173-portal.st.localhost", url: "/", method: "GET", authorization: undefined },
    {
      suffixes: DEFAULT_SUFFIXES,
      isAllowed: () => true,
      basePath: "",
      serviceBasePath: "",
      resolveLabel: (l) => (l === "portal" ? "default" : null),
      resolveSite,
      verifyInternalToken: (a) => ring.verify(a),
    },
  );
  assert.equal(decision.kind, "deny-auth");
  assert.match(decision.wwwAuthenticate, /Bearer/);
  ring.stop();
});

test("internal bypass: after rotate the old token still bypasses within the overlap window", async () => {
  const ring = new InternalTokenRing({ ttlMs: 60_000, rotateIntervalMs: 20_000, autoRotate: false });
  const t0 = ring.currentToken();
  ring.rotate();
  const decision = await resolveServiceHost(
    { host: VHOST, url: "/", method: "GET", authorization: `Bearer ${t0}` },
    ctxOf({ verifyInternalToken: (a) => ring.verify(a) }),
  );
  assert.equal(decision.kind, "forward");
  ring.stop();
});
