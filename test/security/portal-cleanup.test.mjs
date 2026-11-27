/**
 * Security regression — helper-process cleanup (SECURITY §2.4 #28, audit §4 #10):
 * the portal provider is a spawned local auth server; shutting the library down
 * must stop it, otherwise every run leaves a stale loopback login endpoint.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { sandbox, makeSt, listenApp } from "./helpers.mjs";

/** PIDs whose cmdline mentions the sandbox path (the portal helper's server.mjs). */
function pidsFor(marker) {
  const out = [];
  if (process.platform === "linux") {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      try {
        const cmd = readFileSync(`/proc/${entry}/cmdline`, "utf8").replace(/\0/g, " ");
        if (cmd.includes(marker)) out.push(Number(entry));
      } catch { /* pid vanished / not ours */ }
    }
    return out;
  }
  // macOS / other POSIX: ps is the portable view (Windows has no /proc/ps)
  try {
    const ps = execFileSync("ps", ["-axo", "pid=,command="], { encoding: "utf8" });
    for (const line of ps.split("\n")) {
      const m = /^\s*(\d+)\s+(.*)$/.exec(line);
      if (m && m[2].includes(marker)) out.push(Number(m[1]));
    }
  } catch { /* ps unavailable */ }
  return out;
}

test("shutdown() stops the spawned portal helper (no stale loopback auth server)", { skip: process.platform === "win32" ? "process listing here needs /proc or ps" : false }, async () => {
  const dir = sandbox("st-sec-cleanup-");
  const st = await makeSt(dir);
  const app = await listenApp("app");
  try {
    await st.auth.addUser("u1", "U1-Pass-1", { provider: "portal" });
    const ex = await st.auth.expose(app.port, { mode: "proxy", auth: "portal" });
    assert.equal(ex.error, undefined);
    assert.ok(pidsFor(dir).length > 0, "the provider helper is running inside the sandbox");
  } finally {
    await app.close();
  }

  await st.shutdown();
  await new Promise((r) => setTimeout(r, 200));
  try {
    assert.deepEqual(pidsFor(dir), [], "no helper process may outlive shutdown()");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
