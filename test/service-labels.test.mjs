import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { mkdtempSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** daemon e2e: port.label.set → merged into port.list → survives a restart → cleared. */
test("service labels: set → merge into port.list → persist across restart → clear", { timeout: 60_000 }, async () => {
  const { startDaemon, requestDaemon, stopDaemon } = await import("../src/daemon.ts");
  const cacheDir = join(mkdtempSync(join(tmpdir(), "st-labels-")), "cache");
  const stateFile = join(cacheDir, "state.json");

  // simulate a user's HTTP service
  const app = createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><head><title>Probed Title</title></head><body></body></html>");
  });
  const port = await new Promise((resolve) => app.listen(0, "127.0.0.1", () => resolve(app.address().port)));

  const waitDaemon = async () => {
    // note: requestDaemon resolves null (does not reject) on failure — always check the return value
    for (let i = 0; i < 50; i++) {
      if (await requestDaemon(cacheDir, "ping")) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("daemon did not come up");
  };

  try {
    // ── first start: set → merged into the listing ───────────────────
    startDaemon(cacheDir);
    await waitDaemon();

    const set1 = await requestDaemon(cacheDir, "port.label.set", { port, label: "  我的记账本  " });
    assert.equal(set1.label, "我的记账本"); // trimmed

    // invalid ports are rejected: requestDaemon resolves null (does not reject) on error
    assert.equal(await requestDaemon(cacheDir, "port.label.set", { port: 0, label: "x" }), null);
    assert.equal(await requestDaemon(cacheDir, "port.label.set", { port: 99999, label: "x" }), null);

    // port.list merge: the label overrides the probed identity (the probed title is still there)
    const ports = await requestDaemon(cacheDir, "port.list", { scope: "current-user" });
    const hit = (ports ?? []).find((p) => p.port === port);
    assert.ok(hit, "service port should be listed");
    assert.equal(hit.identity.label, "我的记账本");
    assert.equal(hit.identity.title, "Probed Title");

    // persisted to state.json
    assert.ok(existsSync(stateFile));
    const persisted = JSON.parse(readFileSync(stateFile, "utf8"));
    assert.equal(persisted.serviceLabels?.[String(port)], "我的记账本");

    await stopDaemon(cacheDir);

    // ── restart: the label is still merged into the listing (state.json rehydrate) ──────────────
    startDaemon(cacheDir);
    await waitDaemon();
    const ports2 = await requestDaemon(cacheDir, "port.list", { scope: "current-user" });
    const hit2 = (ports2 ?? []).find((p) => p.port === port);
    assert.equal(hit2?.identity?.label, "我的记账本");

    // ── clear: an empty label removes the entry ──────────────────────
    await requestDaemon(cacheDir, "port.label.set", { port, label: "" });
    const ports3 = await requestDaemon(cacheDir, "port.list", { scope: "current-user" });
    const hit3 = (ports3 ?? []).find((p) => p.port === port);
    assert.equal(hit3?.identity?.label, undefined);
    assert.equal(hit3?.identity?.title, "Probed Title"); // the probed identity is still there
    const persisted2 = JSON.parse(readFileSync(stateFile, "utf8"));
    assert.equal(persisted2.serviceLabels?.[String(port)], undefined);
  } finally {
    await stopDaemon(cacheDir).catch(() => {});
    app.close();
  }
});
