import assert from "node:assert/strict";
import test from "node:test";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { createLinuxProcessProbe, createProcessProbe, createMacProcessProbe } from "../src/internal-process-probe.ts";
import { ensureMarker, getMarker } from "../src/marker.ts";

const isLinux = process.platform === "linux";

test("probe: non-Linux degrades (no /proc/net/tcp) → always false", { skip: isLinux }, () => {
  // on non-Linux existsSync("/proc/net/tcp") is false → the probe is always false
  const probe = createLinuxProcessProbe();
  assert.equal(probe("127.0.0.1:54321"), false);
  assert.equal(probe(undefined), false);
});

test("probe: non-loopback remoteAddress → false (public/LAN requests never bypass)", { skip: !isLinux }, () => {
  ensureMarker();
  const probe = createLinuxProcessProbe();
  assert.equal(probe("10.203.10.5:54321"), false);
  assert.equal(probe("10.0.0.1:54321"), false);
  assert.equal(probe(undefined), false);
  assert.equal(probe("not-an-address"), false);
});

test("probe: no marker → always false", { skip: !isLinux }, () => {
  // a probe with marker="" matches no process
  const probe = createLinuxProcessProbe({ marker: "" });
  assert.equal(probe("127.0.0.1:54321"), false);
});

test("probe: real Linux loopback connection, child inherits the marker → matched and allowed", { skip: !isLinux }, async () => {
  ensureMarker();
  const marker = getMarker();
  assert.ok(marker, "marker should be set by ensureMarker()");

  const server = createServer((req, res) => {
    const remote = req.socket.remoteAddress
      ? `${req.socket.remoteAddress}:${req.socket.remotePort}`
      : undefined;
    const probe = createLinuxProcessProbe({ marker, cacheTtlMs: 0 });
    const verdict = probe(remote);
    res.end(JSON.stringify({ remote, verdict }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;

  // the child inherits process.env (including SERVICE_TUNNELS_MARKER) → its environ carries the marker
  const child = spawn(process.execPath, ["-e", `
    const http = require("http");
    http.get("http://127.0.0.1:${port}/", (res) => {
      let d = "";
      res.on("data", (c) => d += c);
      res.on("end", () => process.stdout.write(d));
    });
  `], { env: { ...process.env } });
  const out = await new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (c) => (buf += c));
    child.on("error", reject);
    child.on("close", () => resolve(buf));
    setTimeout(() => { child.kill("SIGKILL"); resolve(buf); }, 5_000).unref();
  });
  server.close();
  const result = JSON.parse(out);
  assert.equal(result.verdict, true, `child (inherits marker env) should be bypassed; remote=${result.remote}`);
});

test("probe: child does not inherit the marker env → no match", { skip: !isLinux }, async () => {
  ensureMarker();
  const marker = getMarker();
  const server = createServer((req, res) => {
    const remote = req.socket.remoteAddress
      ? `${req.socket.remoteAddress}:${req.socket.remotePort}`
      : undefined;
    const probe = createLinuxProcessProbe({ marker, cacheTtlMs: 0 });
    res.end(JSON.stringify({ verdict: probe(remote) }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;

  // the child env deliberately strips SERVICE_TUNNELS_MARKER → no marker in environ → must not match
  const cleanEnv = { ...process.env };
  delete cleanEnv.SERVICE_TUNNELS_MARKER;
  delete cleanEnv.SERVICE_TUNNELS_ROLE;
  const child = spawn(process.execPath, ["-e", `
    const http = require("http");
    http.get("http://127.0.0.1:${port}/", (res) => {
      let d = ""; res.on("data", (c) => d += c); res.on("end", () => process.stdout.write(d));
    });
  `], { env: cleanEnv });
  const out = await new Promise((resolve) => {
    let buf = "";
    child.stdout.on("data", (c) => (buf += c));
    child.on("close", () => resolve(buf));
    setTimeout(() => { child.kill("SIGKILL"); resolve(buf); }, 5_000).unref();
  });
  server.close();
  const result = JSON.parse(out);
  assert.equal(result.verdict, false, "child without marker env must not be bypassed");
});

test("probe: relaxed loopback range — 127.0.0.2 counts like 127.0.0.1 (Linux accepts all of 127.0.0.0/8)", { skip: !isLinux }, async () => {
  ensureMarker();
  const marker = getMarker();
  const server = createServer((req, res) => {
    const remote = req.socket.remoteAddress
      ? `${req.socket.remoteAddress}:${req.socket.remotePort}`
      : undefined;
    const probe = createProcessProbe({ marker, cacheTtlMs: 0 });
    res.end(JSON.stringify({ remote, verdict: probe(remote) }));
  });
  // listen on 127.0.0.2 (any address in the Linux loopback range reaches this machine)
  await new Promise((resolve) => server.listen(0, "127.0.0.2", resolve));
  const port = server.address().port;

  const child = spawn(process.execPath, ["-e", `
    const http = require("http");
    http.get("http://127.0.0.2:${port}/", (res) => {
      let d = ""; res.on("data", (c) => d += c); res.on("end", () => process.stdout.write(d));
    });
  `], { env: { ...process.env } });
  const out = await new Promise((resolve) => {
    let buf = "";
    child.stdout.on("data", (c) => (buf += c));
    child.on("close", () => resolve(buf));
    setTimeout(() => { child.kill("SIGKILL"); resolve(buf); }, 5_000).unref();
  });
  server.close();
  const result = JSON.parse(out);
  assert.equal(result.verdict, true, `child via 127.0.0.2 should still be bypassed; remote=${result.remote}`);
});

test("probe: createProcessProbe platform dispatch — equals createLinuxProcessProbe on Linux", () => {
  const a = createProcessProbe({ marker: "x", cacheTtlMs: 0 });
  // both are false off Linux; on Linux createProcessProbe uses the /proc implementation
  // (disabled without a marker → false, matching createLinuxProcessProbe)
  const b = createLinuxProcessProbe({ marker: "x", cacheTtlMs: 0 });
  assert.equal(a("127.0.0.1:54321"), b("127.0.0.1:54321"));
});

test("probe: createMacProcessProbe is always false off macOS", { skip: process.platform === "darwin" }, () => {
  const probe = createMacProcessProbe({ marker: "any" });
  assert.equal(probe("127.0.0.1:54321"), false);
});

test("probe: Windows unsupported — createProcessProbe is always false on win32", { skip: process.platform !== "win32" }, () => {
  const probe = createProcessProbe({ marker: "any" });
  assert.equal(probe("127.0.0.1:54321"), false);
});
