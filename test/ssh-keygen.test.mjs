/**
 * Regression: the vendored ssh2 ed25519 keygen used to strip leading 0x00 bytes from
 * the DER BIT STRING value. The first byte of that value is the DER unused-bits count,
 * but any further leading 0x00 is key material (~1/256 of keys) — stripping it produced
 * a 31-byte public key, i.e. an OpenSSH private key that ssh2/ssh-keygen reject as
 * malformed. Effect: ~0.4% of generated SSH host/user keys were silently invalid
 * (nondeterministic ssh domain / gateway failures).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { generateKeyPairSync, parseKey } from "../src/ssh/vendor.ts";

test("ed25519 keygen: keys with a leading 0x00 public-key byte stay parseable (4096 samples)", { timeout: 30_000 }, async () => {
  let leadingZeroKeys = 0;
  for (let i = 0; i < 4096; i++) {
    const { private: pk } = generateKeyPairSync("ed25519", { comment: "k" });
    const parsed = parseKey(pk);
    assert.ok(parsed && parsed.type === "ssh-ed25519", `ed25519 key #${i} failed to parse`);
    const blob = parsed.getPublicSSH();
    // ssh-ed25519 public blob = string name (4+11) + string key (4+32) = 51 bytes
    assert.equal(blob.length, 51, `key #${i}: public blob must be 51 bytes (got ${blob.length})`);
    if (blob[19] === 0x00) leadingZeroKeys++; // first byte of the raw 32-byte key
  }
  // ~1/256 of keys start with 0x00; 4096 samples make "none seen" astronomically unlikely.
  assert.ok(leadingZeroKeys > 0, "the sample set must contain leading-zero keys (they were the broken case)");
});
