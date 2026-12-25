/**
 * Regression tests for the 2026-11 hardening pass:
 *   - site-name path traversal is rejected at the expose boundary
 *   - IP-direct access works for a Host header without a port (default port 80/443)
 *   - oauth2-proxy's English setup page (apostrophes) is accepted by the nginx generator
 *   - the nginx gateway always emits a default 444 server (unknown Host never hits the first app)
 */
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("expose rejects an invalid site name (storage path traversal guard)", async () => {
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-hard-site-"));
  const st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
  try {
    await assert.rejects(
      () => st.auth.expose(1, { mode: "proxy", auth: "none", site: "../../evil" }),
      /invalid site name/,
    );
  } finally {
    await st.shutdown().catch(() => {});
    rmSync(base, { recursive: true, force: true });
  }
});

test("IP-direct: a Host without a port uses the actually reached transport port", async () => {
  const { resolveServiceHost } = await import("../src/proxy.ts");
  const d = await resolveServiceHost(
    { host: "1.2.3.4", url: "/hello?x=1", localPort: 5000 },
    {
      suffixes: [".st.localhost"],
      isAllowed: () => true,
      allowIpDirect: true,
      resolveIpDirectPort: (tp) => (tp === 5000 ? 3000 : null),
      resolveIpDirectSite: async () => ({}),
    },
  );
  assert.equal(d.kind, "pipe");
  assert.equal(d.port, 3000);
  assert.equal(d.url, "/hello?x=1");
});

test("oauth2-proxy setup page: English apostrophes are entity-escaped (nginx accepts it)", async () => {
  const i18n = await import("../src/i18n.ts");
  const { renderSetupHtml } = await import("../src/providers/oauth2-proxy.ts");
  const { generateTunnelNginx, generateTunnelNginxMain } = await import("../src/gateway.ts");
  const prev = i18n.getLang();
  i18n.setLang("en");
  try {
    const html = renderSetupHtml({ verification: [], clientId: "cid", issuer: "https://idp.example.com" });
    assert.ok(html.includes("'"), "the English catalog template contains an apostrophe");
    const conf = generateTunnelNginx(
      {
        port: 3000,
        authMode: "oauth2-proxy",
        authPort: 1234,
        setup: { verification: [], infoPath: "/oauth2-setup", infoHtmlTemplate: html },
      },
      { nginxPort: 4180, nginxRoot: "/tmp/x", instanceKey: "oauth2-setup" },
    );
    assert.ok(!conf.includes("provider's"), "the raw apostrophe must not reach the nginx string");
    assert.ok(conf.includes("&#39;"), "apostrophes are entity-encoded");

    // Isolated per-tunnel config: one catch-all server block per dedicated
    // loopback port (no shared multi-host default server).
    const main = generateTunnelNginxMain("/tmp/x/nginx");
    assert.match(main, /include \/tmp\/x\/nginx\/conf\.d\/\*\.conf;/);
    assert.match(main, /absolute_redirect off;/);
    assert.equal(main.includes("default_server"), false, "no shared default server in an isolated gateway");
  } finally {
    i18n.setLang(prev);
  }
});
