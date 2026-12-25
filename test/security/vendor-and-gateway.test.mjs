/**
 * Security regression — plugin loading and the nginx gateway config
 * (audit 802a37c regressions #12/#13):
 *   - configDir/providers/*.js is ESM-loadable (temp .mjs retry), a broken
 *     plugin never takes the registry down
 *   - the upgrade assistant's plugin ctx normalizes a logger object, the manual
 *     plugin implements (name, spec), the status page escapes quotes and only
 *     links http(s) sources, and the exit is injectable
 *   - isolated per-tunnel nginx config is catch-all (server_name _), path-relative
 *     redirects and `nginx -t` accepts it incl. a quoted setup template
 */
import assert from "node:assert/strict";
import test, { before, after } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { sandbox, makeSt, listenApp } from "./helpers.mjs";

const require = createRequire(import.meta.url);
let dir, st, app;

before(async () => {
  dir = sandbox("st-sec-vendor-");
  st = await makeSt(dir);
  app = await listenApp("app");
});

after(async () => {
  try { await Promise.race([st?.shutdown(), new Promise((r) => setTimeout(r, 2000))]); } catch {}
  await app?.close();
  rmSync(dir, { recursive: true, force: true });
});

test("configDir/providers/*.js plugins are loaded as ESM (temp-.mjs retry)", async () => {
  const { loadProviderPlugins } = await import("../../src/auth-registry.ts");
  const pdir = join(st.dirs.configDir, "providers");
  mkdirSync(pdir, { recursive: true });
  writeFileSync(join(pdir, "demo.js"), `export default (ctx, opts) => ({
  type: "demo-plugin",
  capabilities: { localGateway: true, edgeAuth: false, randomDomain: true, multiHost: true, needsSessionStore: false },
  prepare: async () => ({ running: true }), start: async () => ({ running: true }), stop: async () => {},
  status: () => ({ running: false }), registerHost: async () => {}, unregisterHost: async () => {},
});\n`);
  writeFileSync(join(pdir, "broken.js"), "this is not javascript {{{\n");
  const plugins = await loadProviderPlugins(st.dirs.configDir);
  assert.equal(plugins.length, 1, "the valid plugin loads, the broken one is skipped");
  assert.equal(plugins[0]({}, {}).type, "demo-plugin");
});

test("upgrade assistant: logger normalization + manual plugin (name, spec)", async () => {
  const { createPlugins } = require("../../src/upgrade/vendor/lib/plugins/index.js");
  const lines = [];
  const plugins = createPlugins({ log: { log: (level, msg) => lines.push(`${level}:${msg}`), phaseSet() {} }, onConsole: () => {}, ptyModule: null, assistantRoot: tmpdir() });
  assert.ok(plugins.byId.manual, "manual plugin is registered");
  const manual = plugins.byId.manual;
  assert.equal(await manual.detect(), true);
  const a = await manual.start("svc-a", { cmd: process.execPath, args: ["-e", "setTimeout(()=>{},20000)"], cwd: tmpdir() });
  const b = await manual.start({ name: "svc-b", cmd: process.execPath, args: ["-e", "setTimeout(()=>{},20000)"], cwd: tmpdir() });
  try {
    assert.ok(a.pid > 0 && b.pid > 0);
    assert.ok(lines.some((l) => l.startsWith("info:[manual] started")), "ctx.log received plugin lines");
  } finally {
    await manual.stop("svc-a", {});
    await manual.stop("svc-b", {});
  }
});

test("upgrade status page escapes quotes and only links http(s) sources", () => {
  const page = readFileSync(join(import.meta.dirname, "../../src/upgrade/vendor/lib/status-page.html"), "utf8");
  const body = /function esc\(s\)\{([^}]+)\}/.exec(page)?.[1];
  assert.ok(body, "esc() is defined");
  const escaped = new Function("s", body)('<a href="x">&\'</a>');
  assert.doesNotMatch(escaped, /[<>"']/);
  assert.match(escaped, /&amp;/);
  assert.match(page, /\^https\?:/, "source URLs are scheme-checked before becoming links");
  const orch = readFileSync(join(import.meta.dirname, "../../src/upgrade/vendor/lib/orchestrate.js"), "utf8");
  assert.match(orch, /typeof deps\.exit === "function"/, "assistant exit is injectable");
});

test("nginx: isolated catch-all config (relative redirects, quoted setup) passes nginx -t", async (t) => {
  const { generateTunnelNginx, generateTunnelNginxMain } = await import("../../src/gateway.ts");
  const root = mkdtempSync(join(tmpdir(), "st-sec-nginx-"));
  try {
    for (const d of ["", "conf.d", "logs", "proxy_temp", "client_body_temp", "fastcgi_temp", "uwsgi_temp", "scgi_temp"]) mkdirSync(join(root, d), { recursive: true });
    const { createServer: netCreateServer } = await import("node:net");
    const nginxPort = await new Promise((resolve, reject) => {
      const srv = netCreateServer();
      srv.once("error", reject);
      srv.listen(0, "127.0.0.1", () => {
        const p = srv.address().port;
        srv.close(() => resolve(p));
      });
    });
    const hostConf = generateTunnelNginx(
      {
        port: app.port, authMode: "forward-auth", authPort: 18081, basePath: "/authelia",
        scheme: "http", loginRedirect: "https://$http_host/authelia/?rd=$request_uri",
        setup: { verification: [{ path: "/.well-known/x.txt", content: "ok" }], infoPath: "/oauth2-setup",
          infoHtmlTemplate: `<div>It's "quoted" \\ back</div>` },
      },
      { nginxPort, nginxRoot: root, instanceKey: "security-test", authPort: 18081, basePath: "/authelia", authMode: "forward-auth" },
    );
    assert.match(hostConf, /server_name _;/);
    assert.match(hostConf, /return 302 \/authelia\/\?rd=\$request_uri;/);
    assert.equal(hostConf.includes("demo.example.com"), false);
    writeFileSync(join(root, "conf.d/tunnel.conf"), hostConf);
    const main = generateTunnelNginxMain(root);
    writeFileSync(join(root, "nginx.conf"), main);
    assert.match(main, /include .*conf\.d\/\*\.conf;/);
    assert.match(main, /absolute_redirect off;/);

    const bin = process.env.ST_TEST_NGINX_BIN || ["nginx", "/usr/sbin/nginx", "/usr/local/bin/nginx", "/opt/homebrew/bin/nginx"].find((p) => spawnSync(p, ["-v"], { encoding: "utf8" }).status === 0);
    if (!bin) { t.diagnostic("nginx not installed — config generation asserted, `nginx -t` skipped"); return; }
    const res = spawnSync(bin, ["-t", "-c", join(root, "nginx.conf"), "-p", root], { encoding: "utf8" });
    assert.equal(res.status, 0, `${res.stderr || res.stdout}`);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
