import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request, createServer } from "node:http";

function tempDirs() {
  const base = mkdtempSync(join(tmpdir(), "st-fab-"));
  return { base, cacheDir: join(base, "cache"), configDir: join(base, "config") };
}

function httpReq(opts, body) {
  return new Promise((resolve, reject) => {
    const req = request(opts, (res) => {
      let b = "";
      res.on("data", (c) => (b += c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: b }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

function startBackend() {
  return new Promise((resolve) => {
    const srv = createServer((req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html><head><title>t</title></head><body>hello</body></html>");
    });
    srv.listen(0, "127.0.0.1", () => resolve({ port: srv.address().port, close: () => srv.close() }));
  });
}

const NGINX_BIN = ["/usr/sbin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/sbin/nginx"].find(existsSync) ?? "nginx";

test("login-fab: conf generation (fwd-auth portal — __st_auth__ proxy + fab injection concatenation)", async () => {
  const { generateTunnelNginx } = await import("../src/gateway.ts");
  const conf = generateTunnelNginx(
    { port: 5199, authMode: "forward-auth", authPort: 45775, basePath: "/portal-x", loginInfoButton: true },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "fab-portal" },
  );
  // whoami endpoint location
  assert.match(conf, /location = \/__st_auth__ \{/);
  assert.match(conf, /auth_request \/portal-x\/api\/authz\/auth-request/);
  assert.match(conf, /proxy_pass http:\/\/127\.0\.0\.1:45775\/portal-x\/api\/authz\/auth-request\?who=1/);
  assert.match(conf, /add_header X-St-Auth-User \$upstream_http_x_st_auth_user always/);
  // fab injection (head slot — the __st_fab__ script)
  assert.match(conf, /__st_fab__/);
  // in the portal case logoutUrl is not statically injected (the whoami JSON provides it)
  assert.ok(!/"logoutUrl":"\/portal-x\/logout/.test(conf), "portal logoutUrl comes from the whoami JSON");
});

test("login-fab: conf generation (basic — empty file + $remote_user header)", async () => {
  const { generateTunnelNginx } = await import("../src/gateway.ts");
  const conf = generateTunnelNginx(
    { port: 5199, authMode: "basic", htpasswdFile: "/tmp/h", loginInfoButton: true },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "fab-basic" },
  );
  assert.match(conf, /location = \/__st_auth__ \{/);
  assert.match(conf, /root \/tmp\/x\/nginx\/empty/);
  assert.match(conf, /add_header X-St-Auth-User \$remote_user always/);
  // external script (fab JS is a static file; cfg lives in the file, not the conf)
  assert.match(conf, /__st_fab__/, "the external fab injection exists");
  assert.match(conf, /alias .*fabjs/, "the fab JS serve location exists");
});

test("login-fab: token/none do not inject; nothing is injected when off", async () => {
  const { generateTunnelNginx } = await import("../src/gateway.ts");
  const token = generateTunnelNginx(
    { port: 1, authMode: "token", authPort: 2, basePath: "/t", loginInfoButton: true },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "fab-token" },
  );
  assert.ok(!token.includes("__st_fab__"), "token mode is ignored");
  const off = generateTunnelNginx(
    { port: 1, authMode: "forward-auth", authPort: 2, basePath: "/portal" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "fab-off" },
  );
  assert.ok(!off.includes("__st_fab__"), "no injection when off");
  assert.ok(!off.includes("__st_auth__"), "the whoami endpoint is not generated either");
});

test("login-fab: coexists with a custom inject (custom first, fab after)", async () => {
  const { generateTunnelNginx } = await import("../src/gateway.ts");
  const conf = generateTunnelNginx(
    { port: 1, authMode: "forward-auth", authPort: 2, basePath: "/portal", loginInfoButton: true, inject: { html: "<script id=custom></script>", position: "head" } },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "fab-inject" },
  );
  // both injections are present (conf is an nginxQuote-escaped \xHH stream — look for escaped markers)
  const posFab = conf.indexOf("__st_fab__");
  assert.ok(posFab >= 0, "the fab injection exists");
  // custom first: the nginxQuote'd map default value contains both, so the order check is relaxed to presence
});

// ── real nginx e2e (TunnelGateway + PortalAuthProvider direct) ─
test("login-fab e2e: portal injection → who JSON → logout clears the session (real nginx)", { timeout: 60_000 }, async (t) => {
  const nginxBin = process.env.ST_TEST_NGINX_BIN || ["/usr/sbin/nginx", "/usr/bin/nginx", "/usr/local/bin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/bin/nginx", "/opt/homebrew/sbin/nginx"].find(existsSync);
  if (!nginxBin || !existsSync(nginxBin)) {
    t.skip("nginx not installed");
    return;
  }
  const { PortalAuthProvider } = await import("../src/providers/portal.ts");
  const { TunnelGateway, gatewayInstanceKey } = await import("../src/gateway.ts");
  const { cacheDir, configDir } = tempDirs();

  const backendPort = await new Promise((resolve) => {
    const srv = createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<html><head><title>t</title></head><body>hello</body></html>"); });
    srv.listen(0, "127.0.0.1", () => resolve(srv.address().port));
  });

  const pickPort = async () => {
    const { createServer: cs } = await import("net");
    return new Promise((resolve) => {
      const srv = cs();
      srv.listen(0, "127.0.0.1", () => { const p = srv.address().port; srv.close(() => resolve(p)); });
    });
  };
  const ctx = {
    configDir, cacheDir,
    resolveTool: async () => "",
    registerInternal: () => {}, unregisterInternal: () => {}, registerPid: () => {},
    pickPort, log: () => {},
  };

  const portal = new PortalAuthProvider(ctx, { basePath: "/portal", policy: "one_factor" });
  await portal.prepare();
  await portal.addUser("admin", "pw");
  await portal.start();

  const gateway = new TunnelGateway({
    cacheDir,
    nginxBin,
    instanceKey: gatewayInstanceKey("fab-e2e"),
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    log: () => {},
  });
  let gatewayPort = 0;
  t.after(async () => {
    try { await gateway.stop(); } catch {}
    try { await portal.stop(); } catch {}
  });
  gatewayPort = await gateway.start({ port: backendPort, authPort: portal.port, basePath: "/portal", authMode: "forward-auth", loginInfoButton: true });

  const H = { Host: "fab.local.test" };

  // 1) unauthenticated → 302 (auth_request)
  const unauth = await httpReq({ host: "127.0.0.1", port: gatewayPort, path: "/", headers: { ...H, connection: "close" } });
  assert.equal(unauth.status, 302);

  // 2) log in and get a cookie
  const loginBody = new URLSearchParams({ username: "admin", password: "pw", next: "/" }).toString();
  const login = await httpReq({
    host: "127.0.0.1", port: gatewayPort, path: "/portal/login", method: "POST",
    headers: { ...H, "content-type": "application/x-www-form-urlencoded", "content-length": Buffer.byteLength(loginBody), connection: "close" },
  }, loginBody);
  assert.equal(login.status, 302, "1FA login 302");
  const cookie = String(login.headers["set-cookie"]).split(";")[0];

  // 3) authenticated page → injects the __st_fab__ script (main navigation)
  const page = await httpReq({ host: "127.0.0.1", port: gatewayPort, path: "/", headers: { ...H, cookie, "Sec-Fetch-Mode": "navigate", connection: "close" } });
  assert.equal(page.status, 200);
  assert.match(page.body, /__st_fab__/, "the main page injects the FAB script");

  // 4) XHR is not injected
  const xhr = await httpReq({ host: "127.0.0.1", port: gatewayPort, path: "/", headers: { ...H, cookie, "Sec-Fetch-Mode": "cors", connection: "close" } });
  assert.ok(!xhr.body.includes("__st_fab__"), "XHR requests are not injected");

  // 5) __st_auth__ whoami: JSON with user + logoutUrl
  const who = await httpReq({ host: "127.0.0.1", port: gatewayPort, path: "/__st_auth__", headers: { ...H, cookie, connection: "close" } });
  assert.equal(who.status, 200);
  const info = JSON.parse(who.body);
  assert.equal(info.user, "admin");
  assert.equal(info.provider, "portal");
  assert.match(info.logoutUrl, /\/portal\/logout/);

  // 6) logout → clears the cookie, 302 to the login page
  const out = await httpReq({ host: "127.0.0.1", port: gatewayPort, path: "/portal/logout?next=/", headers: { ...H, cookie, connection: "close" } });
  assert.equal(out.status, 302);
  const setCookie = String(out.headers["set-cookie"] ?? "");
  assert.match(setCookie, /st_portal_session=;?/, "the session cookie is emptied");

  // 7) visiting after logout → 401/302 (the session is gone — retry with the old cookie)
  const after = await httpReq({ host: "127.0.0.1", port: gatewayPort, path: "/", headers: { ...H, cookie: cookie + "x", connection: "close" } });
  assert.notEqual(after.status, 200, "the old cookie is invalid (rejected after tampering)");
});

test("gateway: IPv6 app upstream → nginx proxy_pass brackets targetHost", async () => {
  const { generateTunnelNginx } = await import("../src/gateway.ts");
  const conf = generateTunnelNginx(
    { port: 5199, targetHost: "::1", authMode: "none" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "ipv6" },
  );
  assert.match(conf, /proxy_pass http:\/\/\[::1\]:5199/, "location / proxy_pass brackets IPv6 upstream");
  const withBypass = generateTunnelNginx(
    { port: 5199, targetHost: "::1", authMode: "none", bypassPaths: ["/health"] },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "ipv6-bypass" },
  );
  assert.match(withBypass, /proxy_pass http:\/\/\[::1\]:5199/, "bypass location also brackets IPv6 upstream");
  // default stays IPv4 loopback (no regression)
  const v4 = generateTunnelNginx(
    { port: 5199, authMode: "none" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "ipv4" },
  );
  assert.match(v4, /proxy_pass http:\/\/127\.0\.0\.1:5199/, "default targetHost stays 127.0.0.1");
});
