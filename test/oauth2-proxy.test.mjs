/**
 * oauth2-proxy provider live test (node:test version, hooked into `npm test`):
 *  A) sidecar against the mock IdP directly (mock IdP + a standalone oauth2-proxy process) — verifies the config/binary itself
 *  B) library integration (st.auth.expose mode=proxy, auth=oauth2-proxy) — verifies the wiring really works
 *
 * External dependency: the oauth2-proxy binary. Skipped via t.skip when missing (resolveToolPath only checks
 * PATH / SERVICE_TUNNELS_TOOLPATHS / the tool cache and never triggers a network download).
 * The mock IdP is built in (scripts/mock-idp.mjs: node:crypto generates RSA, zero external dependencies).
 * All ports are random (pickFreePort / proxyPort: 0), so parallel tests never conflict.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createServer as httpServer, request as httpRequest } from "node:http";
import { connect } from "node:net";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { startMockIdp } from "../scripts/mock-idp.mjs";

const LOG = (tag, s) => console.log(`[${tag}] ${s}`);

function tempDirs(tag) {
  const base = mkdtempSync(join(tmpdir(), `st-${tag}-`));
  return { base, cacheDir: join(base, "cache"), configDir: join(base, "config") };
}

/** Random free port (internal convention: e2e never uses fixed ports). */
function pickFreePort() {
  return new Promise((resolve, reject) => {
    const s = httpServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

/** Wait until a TCP port is ready (oauth2-proxy startup probe). */
async function waitTcp(port, tries = 40, gap = 200) {
  for (let i = 0; i < tries; i++) {
    const ok = await new Promise((r) => {
      const s = connect(port, "127.0.0.1");
      s.once("connect", () => { s.destroy(); r(true); });
      s.once("error", () => { s.destroy(); r(false); });
      s.setTimeout(300, () => { s.destroy(); r(false); });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, gap));
  }
  return false;
}

/** Whether oauth2-proxy is available locally (PATH/TOOLPATHS/cache) → its path; otherwise null. */
async function oauth2ProxyBin(cacheDir) {
  const { resolveToolPath, readEnvToolPaths } = await import("../src/tools.ts");
  return resolveToolPath("oauth2-proxy", { cacheDir, toolPaths: readEnvToolPaths() });
}

/** Minimal cookie-jar HTTP client: records set-cookie automatically and follows redirects (keeping the Host header). */
function client() {
  const jar = new Map();
  function req(method, url, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
      const u = new URL(url);
      // *.localhost does not resolve on this test machine → connect to loopback but keep the vhost in the Host header
      const connHost = /(^|\.)localhost$/.test(u.hostname) ? "127.0.0.1" : u.hostname;
      const headers = { ...extraHeaders, host: extraHeaders.host ?? u.host };
      if (jar.size) {
        headers.cookie = [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
      }
      const r = httpRequest(
        { host: connHost, port: Number(u.port || 80), path: u.pathname + u.search, method, headers },
        (res) => {
          const sc = (res.headers["set-cookie"] ?? []).map((line) => {
            // split only on the first = and ; (cookie values may contain base64 padding = and | separators)
            const eq = line.indexOf("=");
            const semi = line.indexOf(";");
            const k = line.slice(0, eq);
            const v = line.slice(eq + 1, semi === -1 ? undefined : semi);
            return [k, v];
          });
          for (const [k, v] of sc) jar.set(k, v);
          let body = "";
          res.on("data", (c) => (body += c));
          res.on("end", () => resolve({ status: res.statusCode, location: res.headers.location ?? null, body }));
        },
      );
      r.on("error", reject);
      r.end();
    });
  }
  return {
    jar,
    req,
    /** Follow redirects until stable (returns the last response + hop count). */
    async follow(method, url, max = 8) {
      let cur = url, hops = [];
      for (let i = 0; i < max; i++) {
        const r = await req(method, cur);
        hops.push({ status: r.status, to: r.location ?? "" });
        if (!r.location) return { ...r, hops };
        cur = new URL(r.location, cur).href;
      }
      return { status: 0, location: null, body: "LOOP", hops };
    },
  };
}

// ── A) sidecar direct ──────────────────────────────────────────────────────────────
test("oauth2-proxy sidecar against the mock IdP (part A)", { timeout: 60_000 }, async (t) => {
  const dirs = tempDirs("o2p-sidecar");
  const bin = await oauth2ProxyBin(dirs.cacheDir);
  if (!bin) {
    rmSync(dirs.base, { recursive: true, force: true });
    t.skip("oauth2-proxy binary not installed");
    return;
  }

  const idp = await startMockIdp();
  LOG("A", `mock IdP ready: ${idp.issuer}`);
  const sidecarPort = await pickFreePort();
  writeFileSync(
    join(dirs.base, "oauth2-proxy.conf"),
    [
      `http_address = "127.0.0.1:${sidecarPort}"`,
      `upstreams = ["static://200"]`,
      `provider = "oidc"`,
      `oidc_issuer_url = "${idp.issuer}"`,
      `client_id = "test-client"`,
      `client_secret = "test-secret"`,
      `cookie_secret = "0123456789abcdef0123456789abcdef"`,
      `email_domains = ["*"]`,
      `set_xauthrequest = true`,
      `cookie_secure = false`,
    ].join("\n") + "\n",
    "utf8",
  );
  const sidecar = spawn(bin, ["--config", join(dirs.base, "oauth2-proxy.conf")], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  sidecar.stderr.on("data", (d) => process.stderr.write(`[sidecar] ${d}`));
  t.after(async () => {
    sidecar.kill("SIGKILL");
    idp.close();
    rmSync(dirs.base, { recursive: true, force: true });
  });
  assert.ok(await waitTcp(sidecarPort), "oauth2-proxy sidecar did not become ready in time");

  const base = `http://127.0.0.1:${sidecarPort}`;
  const c = client();

  // hit the authz endpoint without logging in (the path gateway/node probes use)
  const probe = await c.req("GET", `${base}/api/authz/auth-request`, { host: `127.0.0.1:${sidecarPort}` });
  LOG("A", `unauthenticated probe /api/authz/auth-request → ${probe.status}`);
  assert.ok(probe.status === 401 || probe.status === 403, `unauthenticated probe should be rejected, got ${probe.status}`);

  // full browser flow (starting at /oauth2/start, matching the gateway redirect target)
  const full = await c.follow("GET", `${base}/oauth2/start?rd=/`, 8);
  LOG("A", `sidecar full login flow: ${full.hops.map((h) => `${h.status}→${h.to}`).join("  |  ")}`);
  assert.equal(full.status, 200, `sidecar login did not complete (final ${full.status})`);
  LOG("A", "✅ PASS: sidecar + mock IdP login dance complete (static upstream returns 200)");

  const authed = await c.req("GET", `${base}/oauth2/auth`, { host: `127.0.0.1:${sidecarPort}` });
  LOG("A", `after login /oauth2/auth → ${authed.status} (204=allowed, 401=still rejected)`);
});

// ── B) library integration (mode=proxy) ─────────────────────────────────────────────
test("library integration: st.auth.expose mode=proxy auth=oauth2-proxy (part B)", { timeout: 90_000 }, async (t) => {
  const dirs = tempDirs("o2p-lib");
  const bin = await oauth2ProxyBin(dirs.cacheDir);
  if (!bin) {
    rmSync(dirs.base, { recursive: true, force: true });
    t.skip("oauth2-proxy binary not installed");
    return;
  }

  const { createServiceTunnels } = await import("../src/index.ts");
  const st = createServiceTunnels({
    cacheDir: dirs.cacheDir,
    configDir: dirs.configDir,
    log: (m) => process.stderr.write(`[st-log] ${m}\n`),
  });
  const app = httpServer((req, res) => res.end("app-ok"));
  await new Promise((r) => app.listen(0, "127.0.0.1", r));
  const appPort = app.address().port;
  const idp = await startMockIdp();
  const cookieSecret = "0123456789abcdef0123456789abcdef";
  t.after(async () => {
    await st.shutdown().catch(() => {});
    app.close();
    idp.close();
    rmSync(dirs.base, { recursive: true, force: true });
  });
  LOG("B", `app port: ${appPort}`);

  const res = await st.auth.expose(appPort, {
    mode: "proxy",
    proxyPort: 0, // random port, avoiding contention over 4180 with parallel tests
    auth: "oauth2-proxy",
    providerParams: {
      "oidc.issuerUrl": idp.issuer,
      "oidc.clientId": "test-client",
      "oidc.clientSecret": "test-secret",
      "oidc.cookieSecret": cookieSecret,
      // pre-login setup page + domain verification files (random strings from the mock IdP)
      "oidc.setup.infoPage": true,
      "oidc.setup.verification.0.path": idp.verificationPath,
      "oidc.setup.verification.0.content": idp.verificationContent,
    },
    // auth bypass allowlist: /health and /metrics reach the app without auth
    bypassPaths: ["/health", "/metrics"],
  });
  LOG("B", `expose → localUrl=${res.localUrl} provider=${res.provider}`);
  const c2 = client();

  // 0.5) allowlist passthrough: /health returns app-ok directly (no cookie, no redirect)
  const health = await c2.req("GET", new URL("/health", res.localUrl).href);
  LOG("B", `allowlist /health → ${health.status} ${JSON.stringify(health.body)} (no cookie)`);
  assert.equal(health.status, 200, "the allowlisted path was not let through");
  assert.ok(health.body.includes("app-ok"), "the allowlist did not reach the app");

  // 0) domain verification file: the proxy returns the random string without auth
  const vf = await c2.req("GET", new URL(idp.verificationPath, res.localUrl).href);
  LOG("B", `verification file ${idp.verificationPath} → ${vf.status} ${JSON.stringify(vf.body)}`);
  assert.equal(vf.status, 200, "the domain verification file was not returned as expected");
  assert.equal(vf.body, idp.verificationContent, "verification file content mismatch");

  // 1) unauthenticated visit to / → must first redirect to the pre-login setup page /oauth2-setup?rd=/ (not straight to oauth2-proxy)
  const hop1 = await c2.req("GET", res.localUrl);
  LOG("B", `GET / → ${hop1.status} ${hop1.location ?? ""}`);
  assert.equal(hop1.status, 302, "did not redirect to the pre-login setup page first");
  assert.ok((hop1.location ?? "").includes("/oauth2-setup?rd="), "did not redirect to /oauth2-setup?rd=");

  // 2) setup page: shows the callback URL + verification file list + a continue-login link
  const setup = await c2.req("GET", new URL(hop1.location, res.localUrl).href);
  LOG("B", `setup page → ${setup.status} (callback=${setup.body.includes("/oauth2/callback")} verification file=${setup.body.includes(idp.verificationPath)})`);
  assert.equal(setup.status, 200, "the setup page is unreachable");
  assert.ok(setup.body.includes("/oauth2/callback"), "the setup page is missing the callback URL");
  assert.ok(setup.body.includes("/oauth2/start?rd="), "the setup page is missing the continue-login link");

  // 3) simulate the user: register the dynamic callback with the IdP (allowlist) → click "continue" → IdP authorizes (verifying the domain) → callback → app
  const cbUrl = `${new URL(res.localUrl).origin}/oauth2/callback`;
  idp.registerCallback(cbUrl);
  LOG("B", `callback registered: ${cbUrl}`);
  const startUrl = new URL("/oauth2/start?rd=/", res.localUrl).href;
  const flow = await c2.follow("GET", startUrl, 10);
  LOG("B", `login flow: ${flow.hops.map((h) => `${h.status}→${h.to}`).join("  |  ")}`);
  LOG("B", `final: ${flow.status} body=${JSON.stringify(flow.body)}`);
  assert.equal(flow.status, 200, `did not reach the app with 200 (final ${flow.status})`);
  assert.ok(flow.body.includes("app-ok"), "not let through to the app");
  LOG("B", "✅ PASS: setup page → callback allowlist → domain verification → IdP login → allowed with cookie → app 200");
});
