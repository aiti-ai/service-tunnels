/**
 * ui-api new endpoints (P0b): /api/status version+netcheck, /api/portmap-probe,
 * /api/ipv6-addresses. Probe implementations are injected through ctx._probePortmap/_listIpv6/_detectPublicIpv6
 * (e2e never does real SSDP/outbound calls).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createApiHandler } from "../src/ui-api.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Minimal mock st (only the surface the status endpoint touches). */
function mockSt() {
  return {
    daemon: { status: () => ({ running: false }) },
    auth: {
      providers: () => ["portal"], providerOrder: () => ["portal"], defaultProvider: () => "portal",
      userManagers: () => ["portal"], totpProviders: () => ["portal"], biometricProviders: () => [],
      noneAllowed: () => false,
    },
    schemas: {
      tunnels: () => ({}), metas: () => ({}), authProviders: async () => ({}), authMetas: () => ({}),
    },
    tunnels: { tcpSupport: () => [] },
    sites: { list: () => [{ name: "default" }] },
    tools: { list: () => [], allowDownload: () => false },
    internal: { list: () => [] },
    exposes: () => [],
    proxy: { status: () => ({}) },
    dirs: { configDir: "/tmp/cfg", cacheDir: "/tmp/cache" },
    state: () => ({}),
  };
}

/** Fake ServerResponse capturing json() output. */
function mockRes() {
  return {
    statusCode: 0,
    headers: null,
    body: null,
    writeHead(status, headers) { this.statusCode = status; this.headers = headers; return this; },
    end(body) { this.body = body; },
  };
}

async function call(ctx, method, pathAndQuery) {
  const res = mockRes();
  // the server passes path = url.pathname (without the query); simulate that faithfully
  const u = new URL(pathAndQuery, "http://127.0.0.1");
  await createApiHandler(ctx, { method }, res, u.pathname, u, "en");
  return { status: res.statusCode, data: res.body ? JSON.parse(res.body) : null };
}

test("GET /api/status includes version + the netcheck capability flag", async () => {
  const { status, data } = await call({ st: mockSt(), port: 0, csrfToken: "x" }, "GET", "/api/status");
  assert.equal(status, 200);
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(data.version, pkg.version);
  // the library netcheck is not implemented (greenfield) → always false; once it lands, st.netcheck.run lights it up
  assert.equal(data.netcheck, false);
});

test("GET /api/status netcheck lights up with the st.netcheck.run capability", async () => {
  const st = mockSt();
  st.netcheck = { run: async () => ({}) };
  const { data } = await call({ st, port: 0, csrfToken: "x" }, "GET", "/api/status");
  assert.equal(data.netcheck, true);
});

test("GET /api/status includes localized tunnelGroups (VPN first)", async () => {
  const { data } = await call({ st: mockSt(), port: 0, csrfToken: "x" }, "GET", "/api/status");
  assert.deepEqual(data.tunnelGroups.map((g) => g.id), ["vpn", "tunnel"]);
  assert.equal(data.tunnelGroups[0].label, "VPN");
});

test("GET /api/portmap-probe — injected probe implementation passes the report through; the gateway parameter is forwarded", async () => {
  const seen = [];
  const ctx = {
    st: mockSt(), port: 0, csrfToken: "x",
    _probePortmap: async (opts) => {
      seen.push(opts);
      return { gateway: opts.gateway ?? "10.203.10.1", ipClass: "private", upnp: { ok: true }, recommended: "upnp" };
    },
  };
  const { status, data } = await call(ctx, "GET", "/api/portmap-probe?gateway=10.0.0.1&ssdpTimeoutMs=800");
  assert.equal(status, 200);
  assert.equal(data.upnp.ok, true);
  assert.equal(data.recommended, "upnp");
  assert.deepEqual(seen[0], { gateway: "10.0.0.1", ssdpTimeoutMs: 800 });
});

test("GET /api/portmap-probe — ssdpTimeoutMs is clamped to 500–10000", async () => {
  const seen = [];
  const ctx = {
    st: mockSt(), port: 0, csrfToken: "x",
    _probePortmap: async (opts) => { seen.push(opts); return {}; },
  };
  await call(ctx, "GET", "/api/portmap-probe?ssdpTimeoutMs=1");
  assert.equal(seen[0].ssdpTimeoutMs, 500);
  await call(ctx, "GET", "/api/portmap-probe?ssdpTimeoutMs=999999");
  assert.equal(seen[1].ssdpTimeoutMs, 10000);
});

test("GET /api/portmap-probe — a probe error → 500 + error", async () => {
  const ctx = {
    st: mockSt(), port: 0, csrfToken: "x",
    _probePortmap: async () => { throw new Error("ssdp boom"); },
  };
  const { status, data } = await call(ctx, "GET", "/api/portmap-probe");
  assert.equal(status, 500);
  assert.match(data.error, /ssdp boom/);
});

test("GET /api/ipv6-addresses — candidate list + public egress (empty array when probing fails)", async () => {
  const ctx = {
    st: mockSt(), port: 0, csrfToken: "x",
    _listIpv6: () => [
      { address: "fe80::1", scope: "link-local", iface: "eth0", internal: false },
      { address: "2001:db8::10", scope: "global", iface: "eth0", internal: false },
    ],
    _detectPublicIpv6: async () => ["2001:db8::10"],
  };
  const { status, data } = await call(ctx, "GET", "/api/ipv6-addresses");
  assert.equal(status, 200);
  assert.equal(data.addresses.length, 2);
  assert.equal(data.addresses[1].scope, "global");
  assert.deepEqual(data.public, ["2001:db8::10"]);
});

test("GET /api/ipv6-addresses — outbound timeout/rejection → empty public array, the request never hangs", async () => {
  const ctx = {
    st: mockSt(), port: 0, csrfToken: "x",
    _listIpv6: () => [],
    _detectPublicIpv6: () => new Promise((_ok, bad) => setTimeout(() => bad(new Error("slow net")), 50)),
  };
  const t0 = Date.now();
  const { status, data } = await call(ctx, "GET", "/api/ipv6-addresses");
  assert.equal(status, 200);
  assert.deepEqual(data.public, []);
  // the failure path falls back immediately (does not wait out the 4s timeout)
  assert.ok(Date.now() - t0 < 3000, "detect rejection should resolve immediately");
});

test("unknown paths still 404 (the new endpoints do not break the fallback)", async () => {
  const { status } = await call({ st: mockSt(), port: 0, csrfToken: "x" }, "GET", "/api/none");
  assert.equal(status, 404);
});
