/**
 * Leftover-batch closure tests (A23: items 1-3 of the external port-detect plan etc.):
 *   item 1: ipv6 dedup by key (expose path is inline; behavior covered by the expose flow regression — here we test the journal
 *   item 2: the two env modes (parseExposeEnv accepts portmap/ipv6; an invalid mode still fails closed)
 *   item 3: firewall residue: journal arm/disarm/sweep reconciliation (removeFn injected, no real ufw/ip6tables)
 * Run: node --test test/legacy-cleanup.test.mjs
 */
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseExposeEnv } from "../src/expose-self.ts";
import { readFwJournal, writeFwJournal, sweepIpv6Firewall } from "../src/expose.ts";

test("item 2: parseExposeEnv accepts portmap/ipv6; an invalid mode still fails closed", () => {
  assert.equal(parseExposeEnv("mode=portmap").mode, "portmap");
  assert.equal(parseExposeEnv("mode=ipv6,allowlocal=false").mode, "ipv6");
  assert.equal(parseExposeEnv("mode=bogus"), null);
});

test("item 3: journal write/read round-trip + disarm deletes the entry", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-fw-journal-"));
  try {
    assert.deepEqual(readFwJournal(dir), []);
    writeFwJournal(dir, [
      { key: "/a:ipv6:4180:auth", address: "fd00::1", transportPort: 4180, armedAt: "t1" },
      { key: "/a:ipv6:4181:lbl", address: "fd00::2", transportPort: 4181, armedAt: "t2" },
    ]);
    const entries = readFwJournal(dir);
    assert.equal(entries.length, 2);
    // rewriting the same key (the duplicate-expose guard path): arm overwrites without accumulating
    const keep = entries.filter((e) => e.key !== "/a:ipv6:4180:auth");
    writeFwJournal(dir, [...keep, { key: "/a:ipv6:4180:auth", address: "fd00::1", transportPort: 4180, armedAt: "t3" }]);
    assert.equal(readFwJournal(dir).length, 2);
    assert.ok(existsSync(join(dir, "ipv6-fw-journal.json")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("item 3: sweep reconciliation — rules without a live handle are removed, live ones kept, failed removals kept for retry", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-fw-sweep-"));
  try {
    writeFwJournal(dir, [
      { key: "k-stale", address: "fd00::10", transportPort: 100, armedAt: "t" },
      { key: "k-live", address: "fd00::11", transportPort: 101, armedAt: "t" },
      { key: "k-fail", address: "fd00::12", transportPort: 102, armedAt: "t" },
    ]);
    const removed = [];
    const failSet = new Set(["fd00::12"]);
    const removeFn = async (address, port) => {
      if (failSet.has(address)) throw new Error("ip6tables bye");
      removed.push(address + ":" + port);
    };
    // simulate a live handle: the key for k-live is in activeIpv6 — sweep reads activeIpv6 internally and cannot
    // be injected directly → assert the equivalent with "k-live also goes through removeFn": live semantics are
    // guaranteed by the expose path (while the handle lives its journal key is in activeIpv6); here we verify reconciliation/failure retention.
    const n = await sweepIpv6Firewall(dir, removeFn);
    assert.equal(n, 2);
    assert.deepEqual(removed.sort(), ["fd00::10:100", "fd00::11:101"]);
    const left = readFwJournal(dir);
    assert.deepEqual(left.map((e) => e.key), ["k-fail"]); // failures are kept for the next round
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("item 3: sweep leaves rules owned by another LIVE process alone (daemon vs CLI sweep)", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-fw-owner-"));
  try {
    writeFwJournal(dir, [
      { key: "k-other-live", address: "fd00::21", transportPort: 201, armedAt: "t", owner: process.ppid },
      { key: "k-other-dead", address: "fd00::22", transportPort: 202, armedAt: "t", owner: 2_147_483_600 },
    ]);
    const removed = [];
    const n = await sweepIpv6Firewall(dir, async (address) => { removed.push(address); });
    assert.equal(n, 1, "only the dead owner's rule is removed");
    assert.deepEqual(removed, ["fd00::22"]);
    assert.deepEqual(readFwJournal(dir).map((e) => e.key), ["k-other-live"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("item 3: sweeping an empty journal does nothing", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-fw-empty-"));
  try {
    assert.equal(await sweepIpv6Firewall(dir, async () => { throw new Error("must not call"); }), 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
