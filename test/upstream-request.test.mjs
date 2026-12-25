import assert from "node:assert/strict";
import test from "node:test";
import { createServer, request as httpRequest } from "node:http";
import { existsSync } from "node:fs";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

async function load() {
  return import("../src/upstream.ts");
}

test("upstream: empty input normalizes to undefined", async () => {
  const { normalizeUpstreamOverride } = await load();
  assert.equal(normalizeUpstreamOverride(undefined), undefined);
  assert.equal(normalizeUpstreamOverride(null), undefined);
  assert.equal(normalizeUpstreamOverride({}), undefined);
  assert.equal(normalizeUpstreamOverride({ headers: {}, rewrite: {}, response: {} }), undefined);
});

test("upstream: normalizes host, headers, rewrite and response", async () => {
  const { normalizeUpstreamOverride } = await load();
  const u = normalizeUpstreamOverride({
    host: "app.internal:8080",
    headers: { "X-Tenant": "acme", "X-Drop": null },
    rewrite: { stripPrefix: "/ext/", addPrefix: "/bar/", pattern: "^/v(\\d+)", replacement: "/version/$1" },
    response: { redirect: false },
  });
  assert.deepEqual(u, {
    host: "app.internal:8080",
    headers: { "X-Tenant": "acme", "X-Drop": null },
    rewrite: { stripPrefix: "/ext", addPrefix: "/bar", pattern: "^/v(\\d+)", replacement: "/version/$1" },
    response: { redirect: false },
  });
});

test("upstream: header names are case-insensitively merged, first spelling kept", async () => {
  const { normalizeUpstreamOverride } = await load();
  const u = normalizeUpstreamOverride({
    headers: { "X-Test": "one", "x-test": "two", "X-Remove": "x", "x-remove": null },
  });
  assert.deepEqual(u, { headers: { "X-Test": "two", "X-Remove": null } });
});

test("upstream: rejects invalid header names and managed headers", async () => {
  const { normalizeUpstreamOverride } = await load();
  for (const headers of [{ "bad header": "x" }, { "X-Ok": "a\nb" }, { Host: "x" }, { Connection: "close" }, { "Content-Length": "1" }]) {
    assert.throws(() => normalizeUpstreamOverride({ headers }), /upstream/, JSON.stringify(headers));
  }
});

test("upstream: rejects unknown variables and malformed host", async () => {
  const { normalizeUpstreamOverride } = await load();
  assert.throws(() => normalizeUpstreamOverride({ host: "$server_name" }), /unsupported variable/);
  assert.throws(() => normalizeUpstreamOverride({ host: "bad host" }), /invalid Host/);
  assert.throws(() => normalizeUpstreamOverride({ headers: { "X-A": "$request_uri" } }), /unsupported variable/);
});

test("upstream: rejects bad prefixes and regex", async () => {
  const { normalizeUpstreamOverride } = await load();
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { stripPrefix: "foo" } }), /must start with/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { stripPrefix: "/" } }), /must not be/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { stripPrefix: "/a/../b" } }), /not allowed/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { pattern: "(" } }), /not a valid regular expression/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { replacement: "/x" } }), /requires/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { pattern: "^/a", replacement: "/$&" } }), /capture number/);
});

test("upstream: rewrite strips at segment boundaries and keeps the query", async () => {
  const { applyUpstreamRewrite } = await load();
  const rw = { stripPrefix: "/foo", addPrefix: "/bar" };
  assert.equal(applyUpstreamRewrite("/foo", rw), "/bar/");
  assert.equal(applyUpstreamRewrite("/foo/a/b?x=1", rw), "/bar/a/b?x=1");
  assert.equal(applyUpstreamRewrite("/foobar/a", rw), "/bar/foobar/a");
  assert.equal(applyUpstreamRewrite("/x", { stripPrefix: "/foo" }), "/x");
});

test("upstream: regex runs after the prefix steps", async () => {
  const { applyUpstreamRewrite } = await load();
  const rw = { stripPrefix: "/ext", addPrefix: "/v1", pattern: "^/v1/(.*)$", replacement: "/api/$1" };
  assert.equal(applyUpstreamRewrite("/ext/users/1?q=2", rw), "/api/users/1?q=2");
});

test("upstream: prefix map and response header mapping", async () => {
  const { upstreamPrefixMap, mapUpstreamLocation, mapUpstreamCookiePath } = await load();
  const m = upstreamPrefixMap({ stripPrefix: "/ext" });
  assert.deepEqual(m, { upstreamPrefix: "/", externalPrefix: "/ext/" });
  assert.equal(mapUpstreamLocation("http://127.0.0.1:5173/a/b", "http://127.0.0.1:5173", m), "/ext/a/b");
  assert.equal(mapUpstreamLocation("http://127.0.0.1:5173/", "http://127.0.0.1:5173", m), "/ext/");
  assert.equal(mapUpstreamLocation("/a", "http://127.0.0.1:5173", m), "/ext/a");
  assert.equal(mapUpstreamCookiePath("sid=1; Path=/; HttpOnly", m), "sid=1; Path=/ext; HttpOnly");
  assert.equal(mapUpstreamCookiePath("sid=1; Path=/a; HttpOnly", m), "sid=1; Path=/ext/a; HttpOnly");
});

test("upstream: add-only prefix map reverses the upstream prefix", async () => {
  const { upstreamPrefixMap, mapUpstreamLocation, mapUpstreamCookiePath } = await load();
  const m = upstreamPrefixMap({ addPrefix: "/bar" });
  assert.deepEqual(m, { upstreamPrefix: "/bar/", externalPrefix: "/" });
  assert.equal(mapUpstreamLocation("http://127.0.0.1:5173/bar/a", "http://127.0.0.1:5173", m), "/a");
  assert.equal(mapUpstreamCookiePath("sid=1; Path=/bar/a", m), "sid=1; Path=/a");
});

test("upstream: request headers apply host/header overrides and X-Forwarded-Prefix", async () => {
  const { applyUpstreamRequestHeaders } = await load();
  const out = applyUpstreamRequestHeaders(
    { host: "browser.example:3002", "x-keep": "1", "x-drop": "2", "x-set": "old" },
    {
      host: "$host:9000",
      headers: { "X-Set": "new", "X-Drop": null, "X-Origin": "$scheme://$http_host" },
      rewrite: { stripPrefix: "/ext" },
    },
    { host: "browser.example", httpHost: "browser.example:3002", remoteAddr: "10.0.0.5", scheme: "https" },
  );
  assert.equal(out.host, "browser.example:9000");
  assert.equal(out["x-set"], "new");
  assert.equal(out["x-drop"], undefined);
  assert.equal(out["x-keep"], "1");
  assert.equal(out["x-origin"], "https://browser.example:3002");
  assert.equal(out["x-forwarded-prefix"], "/ext");
});

test("upstream: explicit X-Forwarded-Prefix wins over the automatic one", async () => {
  const { applyUpstreamRequestHeaders } = await load();
  const out = applyUpstreamRequestHeaders(
    {},
    { headers: { "X-Forwarded-Prefix": "/custom" }, rewrite: { stripPrefix: "/ext" } },
    { host: "h", httpHost: "h", remoteAddr: "", scheme: "http" },
  );
  assert.equal(out["x-forwarded-prefix"], "/custom");
});

test("upstream: response fixes rewrite Location/Refresh and Set-Cookie Path", async () => {
  const { applyUpstreamResponseFixes } = await load();
  const headers = {
    location: "http://127.0.0.1:5173/a",
    refresh: "0; url=http://127.0.0.1:5173/b",
    "set-cookie": ["sid=1; Path=/; HttpOnly", "two=2; Path=/a"],
  };
  applyUpstreamResponseFixes(headers, "http://127.0.0.1:5173", { rewrite: { stripPrefix: "/ext" } });
  assert.equal(headers.location, "/ext/a");
  assert.equal(headers.refresh, "0; url=/ext/b");
  assert.deepEqual(headers["set-cookie"], ["sid=1; Path=/ext; HttpOnly", "two=2; Path=/ext/a"]);
});

test("upstream: response fixes can be disabled individually", async () => {
  const { applyUpstreamResponseFixes } = await load();
  const headers = { location: "http://127.0.0.1:5173/a", "set-cookie": "sid=1; Path=/" };
  applyUpstreamResponseFixes(headers, "http://127.0.0.1:5173", {
    rewrite: { stripPrefix: "/ext" },
    response: { redirect: false, cookiePath: false },
  });
  assert.equal(headers.location, "http://127.0.0.1:5173/a");
  assert.equal(headers["set-cookie"], "sid=1; Path=/");
});

async function hostNginx(host) {
  const { generateTunnelNginx } = await import("../src/gateway.ts");
  return generateTunnelNginx(host, { nginxPort: 18080, nginxRoot: "/tmp/st-test", instanceKey: "upstream-test" });
}

test("gateway: no upstream override keeps the historical header block", async () => {
  const conf = await hostNginx({ host: "demo.example", port: 5173, authMode: "none" });
  assert.match(conf, /proxy_pass http:\/\/127\.0\.0\.1:5173;/);
  assert.match(conf, /proxy_set_header Host \$host;/);
  assert.match(conf, /proxy_set_header X-Forwarded-Host \$host;/);
  assert.doesNotMatch(conf, /rewrite /);
  assert.doesNotMatch(conf, /proxy_redirect/);
  assert.doesNotMatch(conf, /proxy_cookie_path/);
});

test("gateway: host and header overrides replace defaults and add extras", async () => {
  const conf = await hostNginx({
    host: "demo.example",
    port: 5173,
    authMode: "none",
    upstream: {
      host: "app.internal:8080",
      headers: { "X-Tenant": "acme", "X-Forwarded-Host": null },
    },
  });
  assert.match(conf, /proxy_set_header Host "app\.internal:8080";/);
  assert.match(conf, /proxy_set_header X-Tenant "acme";/);
  assert.doesNotMatch(conf, /proxy_set_header X-Forwarded-Host/);
  assert.match(conf, /proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;/);
});

test("gateway: prefix and regex rewrites are emitted as map steps in pipeline order", async () => {
  const strip = await hostNginx({ host: "demo.example", port: 5173, authMode: "none", upstream: { rewrite: { stripPrefix: "/ext" } } });
  assert.match(strip, /map \$request_uri \$st_up_[a-f0-9]+_0 \{/);
  assert.match(strip, /~\^\/ext\(\?:\/\(\.\*\)\)\?\$ \/\$1;/);
  assert.match(strip, /proxy_pass http:\/\/127\.0\.0\.1:5173\$st_up_[a-f0-9]+_1\$is_args\$args;/);
  assert.doesNotMatch(strip, /rewrite /);
  const add = await hostNginx({ host: "demo.example", port: 5173, authMode: "none", upstream: { rewrite: { addPrefix: "/bar" } } });
  assert.match(add, /~\^\(\.\*\)\$ \/bar\$1;/);
  const both = await hostNginx({
    host: "demo.example",
    port: 5173,
    authMode: "none",
    upstream: { rewrite: { stripPrefix: "/ext", addPrefix: "/bar", pattern: "^/bar/(.*)$", replacement: "/api/$1" } },
  });
  assert.match(both, /~\^\/ext\(\?:\/\(\.\*\)\)\?\$ \/bar\/\$1;/);
  assert.match(both, /~\^\/bar\/\(\.\*\)\$ \/api\/\$1;/);
  assert.match(both, /proxy_pass http:\/\/127\.0\.0\.1:5173\$st_up_[a-f0-9]+_2\$is_args\$args;/);
});

test("gateway: response header fixes derive from the prefix map", async () => {
  const strip = await hostNginx({ host: "demo.example", port: 5173, authMode: "none", upstream: { rewrite: { stripPrefix: "/ext" } } });
  assert.match(strip, /proxy_redirect http:\/\/127\.0\.0\.1:5173\/ \/ext\/;/);
  assert.match(strip, /proxy_redirect http:\/\/127\.0\.0\.1:5173 \/ext\/;/);
  assert.match(strip, /proxy_cookie_path \/ \/ext\/;/);
  assert.match(strip, /proxy_redirect ~\^\/\(\.\*\)\$ \/ext\/\$1;/);
  assert.match(strip, /proxy_set_header X-Forwarded-Prefix "\/ext";/);
  const add = await hostNginx({ host: "demo.example", port: 5173, authMode: "none", upstream: { rewrite: { addPrefix: "/bar" } } });
  assert.match(add, /proxy_redirect http:\/\/127\.0\.0\.1:5173\/bar\/ \/;/);
  assert.match(add, /proxy_cookie_path \/bar\/ \/;/);
  assert.match(add, /proxy_redirect ~\^\/bar\/\(\.\*\)\$ \/\$1;/);
  assert.doesNotMatch(add, /X-Forwarded-Prefix/);
});

test("gateway: response fixes can be disabled", async () => {
  const conf = await hostNginx({
    host: "demo.example",
    port: 5173,
    authMode: "none",
    upstream: { rewrite: { stripPrefix: "/ext" }, response: { redirect: false, cookiePath: false, forwardedPrefix: false } },
  });
  assert.doesNotMatch(conf, /proxy_redirect/);
  assert.doesNotMatch(conf, /proxy_cookie_path/);
  assert.doesNotMatch(conf, /X-Forwarded-Prefix/);
});

test("gateway: injection keeps Accept-Encoding identity", async () => {
  const conf = await hostNginx({
    host: "demo.example",
    port: 5173,
    authMode: "none",
    inject: "<script>1</script>",
    upstream: { headers: { "Accept-Encoding": "gzip" } },
  });
  assert.doesNotMatch(conf, /Accept-Encoding "gzip"/);
  assert.match(conf, /proxy_set_header Accept-Encoding "";/);
});


test("upstream: rejects unsafe prefix characters and pattern without replacement", async () => {
  const { normalizeUpstreamOverride } = await load();
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { stripPrefix: "/a$b" } }), /URL path characters/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { addPrefix: "/a b" } }), /URL path characters/);
  assert.throws(() => normalizeUpstreamOverride({ rewrite: { pattern: "^/a" } }), /replacement is required/);
});

test("gateway: proxy_redirect regex escapes prefix metacharacters", async () => {
  const conf = await hostNginx({ host: "demo.example", port: 5173, authMode: "none", upstream: { rewrite: { addPrefix: "/v1.2" } } });
  assert.match(conf, /proxy_redirect ~\^\/v1\\\.2\/\(\.\*\)\$ \/\$1;/);
});

function httpReq({ port, path, headers }) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, headers }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

test("gateway e2e: upstream Host/header/rewrite + Location mapping (real nginx)", { timeout: 60_000 }, async (t) => {
  const nginxBin = process.env.ST_TEST_NGINX_BIN || ["/usr/sbin/nginx", "/usr/bin/nginx", "/usr/local/bin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/bin/nginx", "/opt/homebrew/sbin/nginx"].find(existsSync);
  if (!nginxBin || !existsSync(nginxBin)) {
    t.skip("nginx not installed");
    return;
  }
  const { TunnelGateway, gatewayInstanceKey } = await import("../src/gateway.ts");
  const base = mkdtempSync(join(tmpdir(), "st-upstream-nginx-"));
  const seen = {};
  const app = createServer((req, res) => {
    seen.url = req.url;
    seen.host = req.headers.host;
    seen.tenant = req.headers["x-tenant"];
    seen.xfh = req.headers["x-forwarded-host"];
    if ((req.url ?? "").startsWith("/v1/redirect")) {
      res.writeHead(302, { location: "/v1/target" });
      res.end();
      return;
    }
    res.end("ok");
  });
  const appPort = await new Promise((resolve) => app.listen(0, "127.0.0.1", () => resolve(app.address().port)));
  const gateway = new TunnelGateway({
    cacheDir: join(base, "cache"),
    nginxBin,
    instanceKey: gatewayInstanceKey("upstream-e2e"),
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    log: () => {},
  });
  t.after(async () => {
    try { await gateway.stop(); } catch { /* best effort */ }
    await new Promise((resolve) => app.close(resolve));
  });
  const gatewayPort = await gateway.start({
    port: appPort,
    authMode: "none",
    upstream: {
      host: "app.internal:8080",
      headers: { "X-Tenant": "acme", "X-Forwarded-Host": null },
      rewrite: { stripPrefix: "/ext", addPrefix: "/v1" },
    },
  });
  const page = await httpReq({ port: gatewayPort, path: "/ext/a?q=1", headers: { host: "upstream.local.test", connection: "close" } });
  assert.equal(page.status, 200);
  assert.equal(seen.url, "/v1/a?q=1");
  assert.equal(seen.host, "app.internal:8080");
  assert.equal(seen.tenant, "acme");
  assert.equal(seen.xfh, undefined);
  const redir = await httpReq({ port: gatewayPort, path: "/ext/redirect", headers: { host: "upstream.local.test", connection: "close" } });
  assert.equal(redir.status, 302);
  assert.match(String(redir.headers.location), /\/ext\/target$/);
});
