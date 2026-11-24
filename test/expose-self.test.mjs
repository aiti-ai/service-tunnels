import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { parseExposeEnv } from "../src/expose-self.ts";

/** TODO-5: self-expose migration (parseExposeEnv / allowlocal gate / exposeSelf). */

test("TODO-5: parseExposeEnv — k=v, dotted nesting, repeated allowHost, invalid mode fails closed", () => {
  // basic
  const e1 = parseExposeEnv("mode=both,auth=portal,tunnel=cloudflared,policy=two_factor,allowlocal=false");
  assert.equal(e1.mode, "both");
  assert.equal(e1.auth, "portal");
  assert.equal(e1.tunnel, "cloudflared");
  assert.equal(e1.policy, "two_factor");
  assert.equal(e1.allowlocal, false);
  // dotted nesting
  const e2 = parseExposeEnv("tunnel.domain=alice.ngrok-free.app,user.name=admin,user.password=pw,provider.oidc.issuerUrl=https://x");
  assert.equal(e2.tunnelParams.domain, "alice.ngrok-free.app");
  assert.equal(e2.user.name, "admin");
  assert.equal(e2.providerParams.oidc.issuerUrl, "https://x");
  // repeated/space-separated allowHost
  const e3 = parseExposeEnv("allowHost=a.com,allowHost=b.com");
  assert.deepEqual(e3.allowHost, ["a.com", "b.com"]);
  // mode defaults to none (apply config only, do not expose)
  const e4 = parseExposeEnv("allowlocal=false,allowHost=backup.example.com");
  assert.equal(e4.mode, "none");
  assert.equal(e4.allowlocal, false);
  // invalid mode → null
  assert.equal(parseExposeEnv("mode=bogus"), null);
  // empty → null
  assert.equal(parseExposeEnv(""), null);
  assert.equal(parseExposeEnv(undefined), null);
});

test("TODO-5: allowlocal gate — temporary TTL / permanent confirmation / allowHost allowlist / isDirectAccessAllowed", { timeout: 30_000 }, async () => {
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-selfgate-"));
  const st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
  try {
    // default allowlocal=true → direct access allowed
    assert.equal(st.self.allowLocal(), true);
    assert.equal(st.self.isDirectAccessAllowed("10.203.10.5"), true);

    // temporary disable + automatic TTL restore
    st.self.setAllowLocalTemporary(false, 300);
    assert.equal(st.self.allowLocal(), false);
    assert.equal(st.self.isDirectAccessAllowed("127.0.0.1"), false, "allowlocal=false → loopback blocked too");
    assert.ok(st.self.getAllowLocalPending().pending, "pending state");
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(st.self.allowLocal(), true, "automatically restored after the TTL");
    assert.ok(!st.self.getAllowLocalPending().pending);

    // permanent disable + allowHost allowlist
    st.self.confirmAllowLocal(false);
    assert.equal(st.self.allowLocal(), false);
    assert.equal(st.self.isDirectAccessAllowed("localhost"), false, "loopback blocked");
    assert.equal(st.self.isDirectAccessAllowed("10.0.0.2"), false, "LAN blocked");
    st.self.setAllowHosts(["backup.example.com", "vpn.example.com:8443"]);
    assert.deepEqual(st.self.allowHosts(), ["backup.example.com", "vpn.example.com"]);
    assert.equal(st.self.isDirectAccessAllowed("backup.example.com"), true, "allowHost lets it through");
    assert.equal(st.self.isDirectAccessAllowed("vpn.example.com:8443"), true, "allowHost with a port is allowed");
    assert.equal(st.self.isDirectAccessAllowed("evil.example.com"), false, "not on the allowlist → rejected");
  } finally {
    await st.shutdown();
    rmSync(base, { recursive: true, force: true });
  }
});

test("TODO-5: exposeSelf — self site isolation + label + maybeExposeSelf", { timeout: 40_000 }, async () => {
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-selfexp-"));
  let st = null;
  let app = null;
  try {
    st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
    app = createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end("self"); });
    await new Promise((res) => app.listen(0, "127.0.0.1", res));
    const port = app.address().port;

    // proxy mode + auth=none (no nginx): self-site exposure
    const r = await st.self.exposeSelf({ port, mode: "proxy", auth: "none", serviceBasePath: "/dev" });
    assert.ok(r.localUrl, "self exposure has a local vhost URL");
    const rec = st.exposes().find((e) => e.port === port);
    assert.ok(rec, "the expose record exists");
    assert.equal(rec.site, "self", "self site isolation");
    assert.equal(rec.label, "self", "self label");
    assert.match(rec.name, /^proxy:\d+:self$/, "proxy-mode record key proxy:port:self (label=self)");

    // maybeExposeSelf: mode=none → apply config only, do not expose
    const cfg2 = mkdtempSync(join(tmpdir(), "st-selfnone-"));
    const st2 = createServiceTunnels({ configDir: join(cfg2, "cfg"), cacheDir: join(cfg2, "cache"), guardian: false });
    const none = await st2.self.maybeExposeSelf("allowlocal=false,allowHost=backup.example.com");
    assert.equal(none.exposed, false, "mode=none does not expose");
    assert.equal(st2.self.allowLocal(), false, "but the allowlocal config was applied");
    assert.deepEqual(st2.self.allowHosts(), ["backup.example.com"]);
    await st2.shutdown();
    rmSync(cfg2, { recursive: true, force: true });
  } finally {
    if (app) await new Promise((res) => app.close(res));
    if (st) await st.shutdown();
    rmSync(base, { recursive: true, force: true });
  }
});
