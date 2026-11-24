import assert from "node:assert/strict";
import test from "node:test";
import { InternalTokenRing } from "../src/internal-token.ts";

const bearer = (t) => `Bearer ${t}`;

test("InternalTokenRing: currentToken returns the sti_-prefixed plaintext, envForChild injects it into child processes", () => {
  const ring = new InternalTokenRing({ ttlMs: 60_000, rotateIntervalMs: 20_000, autoRotate: false });
  const t = ring.currentToken();
  assert.match(t, /^sti_/);
  const env = ring.envForChild();
  assert.equal(env.ST_INTERNAL_TOKEN, t);
  assert.ok(Number(env.ST_INTERNAL_TOKEN_EXPIRES) > Date.now());
  ring.stop();
});

test("InternalTokenRing: verify accepts the current token (Bearer) and rejects empty/wrong/non-Bearer values", () => {
  const ring = new InternalTokenRing({ ttlMs: 60_000, rotateIntervalMs: 20_000, autoRotate: false });
  const t = ring.currentToken();
  assert.equal(ring.verify(bearer(t)), true);
  assert.equal(ring.verify(undefined), false);
  assert.equal(ring.verify(""), false);
  assert.equal(ring.verify(bearer("sti_wrong")), false);
  assert.equal(ring.verify(`Basic ${t}`), false);
  // the scheme is case-insensitive
  assert.equal(ring.verify(`bearer ${t}`), true);
  assert.equal(ring.verify(`BEARER ${t}`), true);
  ring.stop();
});

test("InternalTokenRing: after rotate the old token stays valid within its TTL (overlap) and expires afterwards", async () => {
  // fake timers are not portable; use a real short TTL + short rotation.
  const ring = new InternalTokenRing({ ttlMs: 200, rotateIntervalMs: 70, autoRotate: false });
  const t0 = ring.currentToken();
  ring.rotate(); // old entries are demoted (plaintext cleared) but their hashes stay in the ring and remain valid within the TTL
  const t1 = ring.currentToken();
  assert.notEqual(t0, t1);
  // the old token is still let through during its overlap window
  assert.equal(ring.verify(bearer(t0)), true, "old token still valid within overlap");
  assert.equal(ring.verify(bearer(t1)), true, "new token valid");
  // once the TTL passes the old token is invalid
  await new Promise((r) => setTimeout(r, 260));
  assert.equal(ring.verify(bearer(t0)), false, "old token expired");
  assert.equal(ring.verify(bearer(t1)), false, "new token also expired after TTL");
  ring.stop();
});

test("InternalTokenRing: after rotate the old entry's plaintext is cleared (hash only), currentToken returns the new plaintext", () => {
  const ring = new InternalTokenRing({ ttlMs: 60_000, rotateIntervalMs: 20_000, autoRotate: false });
  const t0 = ring.currentToken();
  ring.rotate();
  const t1 = ring.currentToken();
  assert.notEqual(t0, t1);
  // two envForChild calls return the same (newest) token, so repeated injection is stable
  assert.deepEqual(ring.envForChild(), ring.envForChild());
  assert.equal(ring.envForChild().ST_INTERNAL_TOKEN, t1);
  ring.stop();
});

test("InternalTokenRing: ringSize trims the ring + status never leaks secrets", () => {
  const ring = new InternalTokenRing({ ttlMs: 60_000, rotateIntervalMs: 20_000, ringSize: 3, autoRotate: false });
  for (let i = 0; i < 6; i++) ring.rotate();
  const st = ring.status();
  assert.equal(st.size, 3, "ring capped to ringSize");
  assert.equal(st.ttlMs, 60_000);
  assert.equal(st.rotateIntervalMs, 20_000);
  assert.ok(st.current && st.current.expiresAt > Date.now());
  // status contains no plaintext/hash
  assert.equal(JSON.stringify(st).includes("sti_"), false);
  ring.stop();
});

test("InternalTokenRing: the automatic rotation timer mints a new token at the interval", async () => {
  const ring = new InternalTokenRing({ ttlMs: 2_000, rotateIntervalMs: 50, autoRotate: true });
  const t0 = ring.currentToken();
  await new Promise((r) => setTimeout(r, 140));
  const t1 = ring.currentToken();
  assert.notEqual(t0, t1, "auto-rotate produced a new token");
  assert.equal(ring.verify(bearer(t0)), true, "old still valid within TTL (overlap)");
  assert.equal(ring.verify(bearer(t1)), true);
  ring.stop();
});

test("InternalTokenRing: stop clears the ring and verify always returns false", () => {
  const ring = new InternalTokenRing({ ttlMs: 60_000, rotateIntervalMs: 20_000, autoRotate: false });
  const t = ring.currentToken();
  assert.equal(ring.verify(bearer(t)), true);
  ring.stop();
  assert.equal(ring.verify(bearer(t)), false);
  // after stop, currentToken respawns one (the ring is no longer empty) — that is by design,
  // so callers never get an empty value after stop; to disable it fully, drop the ring reference.
  assert.match(ring.currentToken(), /^sti_/);
  ring.stop();
});

test("InternalTokenRing: rotateIntervalMs > ttlMs is clamped to the TTL (no throw)", () => {
  const ring = new InternalTokenRing({ ttlMs: 1_000, rotateIntervalMs: 5_000, autoRotate: false });
  assert.equal(ring.status().rotateIntervalMs, 1_000, "clamped to ttl");
  ring.stop();
});
