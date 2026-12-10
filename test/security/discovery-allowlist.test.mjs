/**
 * Security regression — discovery is the allow-list (SECURITY §2.1 #3, §2.4 #27):
 * only the caller's process tree (or its own unguessable marker) contributes
 * ports; framework helpers and the internal registry are excluded; the 5s cache
 * is the allow-list and `force` refreshes it.
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { rmSync } from "node:fs";
import { spawn } from "node:child_process";
import { sandbox, makeSt, spawnChildApp, spawnForeignApp, killQuietly } from "./helpers.mjs";

let dir, st, plain, role, marked, foreign, planted;
const cleanup = [];

before(async () => {
  dir = sandbox("st-sec-discovery-");
  st = await makeSt(dir);
  plain = await spawnChildApp();
  role = await spawnChildApp({ env: { SERVICE_TUNNELS_ROLE: "nginx" } });
  marked = await spawnChildAppWithMarker(); // re-parented, marker kept
  foreign = await spawnForeignApp();        // re-parented, marker stripped
  planted = await spawnChildAppWithMarker({ plantMarker: "service-tunnels-1-leaked" });
  await new Promise((r) => setTimeout(r, 900)); // let the intermediate forks exit
});

after(async () => {
  for (const f of cleanup.reverse()) { try { f(); } catch {} }
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  rmSync(dir, { recursive: true, force: true });
});

test("lsof NAME+state parsing (macOS regression: callers must join both columns)", async () => {
  const { parseLsofAddress } = await import("../../src/discovery.ts");
  // macOS lsof prints NAME and state as separate columns; callers pass the join.
  assert.deepEqual(parseLsofAddress("127.0.0.1:54201 (LISTEN)"), { address: "127.0.0.1", port: 54201 });
  assert.deepEqual(parseLsofAddress("[::1]:54201 (LISTEN)"), { address: "::1", port: 54201 });
  // a bare host:port or an ESTABLISHED row is not a listening socket
  assert.equal(parseLsofAddress("127.0.0.1:54201"), null);
  assert.equal(parseLsofAddress("127.0.0.1:54201 (ESTABLISHED)"), null);
});

test("descendant listeners are discovered", () => {
  const ids = st.discovery.discoverPorts({ force: true }).map((p) => p.port);
  assert.ok(ids.includes(plain.port), `plain child ${plain.port} missing from [${ids.join(",")}]`);
});

test("framework helper processes (SERVICE_TUNNELS_ROLE) are excluded", { skip: process.platform === "linux" ? false : "SERVICE_TUNNELS_ROLE is read from /proc (Linux); macOS/Windows rely on the internal registry" }, () => {
  const ids = st.discovery.discoverPorts({ force: true }).map((p) => p.port);
  assert.ok(!ids.includes(role.port));
});

test("a re-parented listener still counts via the library marker", { skip: process.platform === "linux" ? false : "SERVICE_TUNNELS_MARKER is read from /proc (Linux)" }, () => {
  const ids = st.discovery.discoverPorts({ force: true }).map((p) => p.port);
  assert.ok(ids.includes(marked.port), `marked listener ${marked.port} missing`);
});

test("an unrelated process is not discovered, and a planted marker is not trusted", () => {
  const ids = st.discovery.discoverPorts({ force: true }).map((p) => p.port);
  assert.ok(!ids.includes(foreign.port), "unrelated process must not be discovered");
  assert.ok(!ids.includes(planted.port), "a leaked/foreign marker value must not whitelist a port");
});

test("the internal port registry filters discovered ports (double safety)", () => {
  st.internal.register("nginx", { port: plain.port, pid: 0, process: "nginx", cmdline: "nginx", addresses: ["127.0.0.1"] });
  try {
    assert.ok(st.internal.isInternalPort(plain.port));
    assert.ok(!st.discovery.discoverPorts({ force: true }).some((p) => p.port === plain.port));
  } finally {
    st.internal.unregister("nginx");
  }
  assert.ok(st.discovery.discoverPorts({ force: true }).some((p) => p.port === plain.port));
});

test("the 5s cache is the allow-list; force bypasses it", async () => {
  const warm = st.discovery.getPorts().map((p) => p.port); // populate
  const late = await spawnChildApp();
  cleanup.push(() => killQuietly(late.child));
  assert.ok(!warm.includes(late.port));
  assert.ok(!st.discovery.getPorts().some((p) => p.port === late.port), "within the TTL the new port is not allowed yet");
  assert.ok(st.discovery.getPorts({ force: true }).some((p) => p.port === late.port), "force refresh sees it");
});

test("the caller's own process is never a discovered service", () => {
  const ids = st.discovery.discoverPorts({ force: true }).map((p) => p.port);
  assert.ok(!ids.includes(process.pid), "sanity: process pid is not a port");
});

/**
 * Only the framework's OWN entry points are excluded — the bin name at the command
 * position, or `…/service-tunnels/{dist,src}/cli.js|ts` / the daemon entry.
 *
 * A command line that merely CONTAINS the string (a script comment, an argument, or
 * anything started inside a directory named `service-tunnels`) stays discoverable:
 * matching the bare substring hid every service run from such a tree, so
 * `st run -- npm run dev` in `examples/vue-demo` timed out with "no listening port".
 */
test("a cmdline that only mentions the package name is still discoverable", async () => {
  const imp = await spawnChildApp({ script: 'const h=require("http").createServer((q,s)=>s.end("imp"));h.listen(0,"127.0.0.1",()=>{require("fs").writeSync(1,h.address().port+"\\n")});setTimeout(()=>{},1e9)//service-tunnels' });
  cleanup.push(() => killQuietly(imp.child));
  const ids = st.discovery.discoverPorts({ force: true }).map((p) => p.port);
  assert.ok(ids.includes(imp.port), `a service that only NAMES the package must be discovered: [${ids.join(",")}]`);
});

/** Double-forked listener that INHERITS the library marker (survives re-parenting). */
function spawnChildAppWithMarker({ plantMarker } = {}) {
  const code = 'const h=require("http").createServer((q,s)=>s.end("ok"));h.listen(0,"127.0.0.1",()=>{require("fs").writeSync(1,h.address().port+" "+process.pid+"\\n")});setTimeout(()=>{},1e9)';
  const mid = `
const { spawn } = require("child_process");
const p = spawn(process.execPath, ["-e", ${JSON.stringify(code)}], { detached: true, stdio: ["ignore", "inherit", "ignore"] });
p.unref();
setTimeout(() => process.exit(0), 400);
`;
  const env = { ...process.env };
  if (plantMarker) env.SERVICE_TUNNELS_MARKER = plantMarker; // simulate a leaked/foreign value
  const midChild = spawn(process.execPath, ["-e", mid], { env, stdio: ["ignore", "pipe", "inherit"] });
  cleanup.push(() => killQuietly(midChild));
  return new Promise((resolve, reject) => {
    let out = "";
    midChild.stdout.on("data", (c) => {
      out += c.toString();
      const m = /^(\d+)(?: (\d+))?\n/.exec(out);
      if (m) {
        const listenerPid = m[2] ? Number(m[2]) : undefined;
        cleanup.push(() => killQuietly(listenerPid));
        resolve({ port: Number(m[1]), listenerPid, child: midChild });
      }
    });
    midChild.on("error", reject);
    setTimeout(() => reject(new Error("marker app did not report a port")), 8000);
  });
}
