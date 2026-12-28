import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TunnelManager, TUNNEL_META, tunnelMeta, tunnelMetas, tunnelSupportsTcp, tunnelParamSchema } from "../src/tunnels.ts";
import { validateTunnelConfig } from "../src/validation.ts";
import { TUNNEL_GROUPS, groupTunnelTypes, orderTunnelTypes } from "../src/tunnel-groups.ts";
import { localizeTunnelGroups, localizeSpecs } from "../src/i18n.ts";
import { TOOLS } from "../src/tools.ts";

function fakeTailscale(dir, scenario) {
  const script = join(dir, "tailscale");
  const log = join(dir, "tailscale.log");
  const state = join(dir, "scenario.json");
  writeFileSync(state, JSON.stringify(scenario));
  writeFileSync(
    script,
    `#!/usr/bin/env node
const fs = require("node:fs");
const scenario = JSON.parse(fs.readFileSync(${JSON.stringify(state)}, "utf8"));
const log = ${JSON.stringify(log)};
const args = process.argv.slice(2);
fs.appendFileSync(log, JSON.stringify(args) + "\\n");
const json = (v) => process.stdout.write(JSON.stringify(v));
if (args[0] === "status" && args[1] === "--json") {
  if (scenario.statusError) { process.stderr.write(scenario.statusError); process.exit(1); }
  json(scenario.status ?? {});
  process.exit(0);
}
if (args[0] === "serve" && args[1] === "status") {
  json(scenario.serveStatus ?? {});
  process.exit(0);
}
if (args[0] === "serve" || args[0] === "funnel") {
  if (args.includes("off") && scenario.failStop) { process.stderr.write("stop failed"); process.exit(1); }
  if (!args.includes("off") && scenario.failStart) { process.stderr.write("start failed"); process.exit(1); }
  process.stdout.write(scenario.commandOut ?? "Success.\\n");
  process.exit(0);
}
process.stderr.write("unexpected args: " + args.join(" ") + "\\n");
process.exit(2);
`,
  );
  chmodSync(script, 0o755);
  return { script, log, state };
}

function readLog(log) {
  try {
    return readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  } catch {
    return [];
  }
}

const statusOk = { BackendState: "Running", Self: { DNSName: "Machine.Tailnet.ts.net." } };

test("tailscale: grouping metadata + ordering (VPN first, EasyTier before Tailscale)", () => {
  assert.equal(TUNNEL_GROUPS[0].id, "vpn");
  assert.equal(TUNNEL_META.easytier.group, "vpn");
  assert.equal(TUNNEL_META.easytier.order, 10);
  assert.equal(TUNNEL_META.tailscale.group, "vpn");
  assert.equal(TUNNEL_META.tailscale.order, 20);
  assert.equal(tunnelMeta("cloudflared").group, undefined);
  assert.equal(tunnelSupportsTcp("tailscale"), false);

  const types = ["ngrok", "tailscale", "cloudflared", "easytier", "frpc", "localtunnel"];
  const groups = groupTunnelTypes(types, tunnelMetas());
  assert.deepEqual(groups.map((g) => g.id), ["vpn", "tunnel"]);
  assert.deepEqual(groups[0].types, ["easytier", "tailscale"]);
  assert.deepEqual(groups[1].types.slice(0, 2), ["cloudflared", "localtunnel"]);
  assert.deepEqual(orderTunnelTypes(types, tunnelMetas())[0], "easytier");
  assert.equal(orderTunnelTypes(types, tunnelMetas())[1], "tailscale");

  const zh = localizeTunnelGroups("zh");
  assert.deepEqual(zh.map((g) => [g.id, g.label, g.order]), [["vpn", "VPN", 0], ["tunnel", "隧道", 1]]);
  const en = localizeTunnelGroups("en");
  assert.deepEqual(en.map((g) => [g.id, g.label]), [["vpn", "VPN"], ["tunnel", "Tunnel"]]);
});

test("tailscale: schema + validation + system-only tool", () => {
  const specs = tunnelParamSchema("tailscale");
  assert.deepEqual(specs.map((s) => s.key), ["access", "httpsPort"]);
  assert.deepEqual(specs[0].options.map((o) => o.value), ["serve", "funnel"]);
  assert.equal(specs[0].default, "serve");
  assert.deepEqual(specs[1].options.map((o) => o.value), ["443", "8443", "10000"]);
  const zh = localizeSpecs(specs, "zh");
  assert.equal(zh[0].label, "访问范围");
  assert.equal(zh[0].options[0].label, "仅 tailnet（Serve）");
  assert.equal(zh[1].options[1].label, "8443");

  assert.equal(TOOLS.tailscale.noDownload, true);
  assert.equal(TOOLS.tailscale.download.official, "");
  assert.ok(TOOLS.tailscale.commands.includes("tailscale"));

  assert.doesNotThrow(() => validateTunnelConfig({ name: "t", type: "tailscale", target: 3000 }));
  assert.doesNotThrow(() => validateTunnelConfig({ name: "t", type: "tailscale", target: 3000, access: "funnel", httpsPort: 8443 }));
  assert.doesNotThrow(() => validateTunnelConfig({ name: "t", type: "tailscale", target: 3000, httpsPort: "10000" }));
  assert.throws(() => validateTunnelConfig({ name: "t", type: "tailscale", target: 3000, access: "public" }), /invalid tailscale access/);
  assert.throws(() => validateTunnelConfig({ name: "t", type: "tailscale", target: 3000, httpsPort: 9999 }), /invalid tailscale httpsPort/);
  assert.throws(() => validateTunnelConfig({ name: "t", type: "tailscale", target: 3000, httpsPort: 80 }), /invalid tailscale httpsPort/);
});

test("tailscale: serve start / idempotency / URL / persistence / stop off", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-"));
  try {
    const fake = fakeTailscale(dir, { status: statusOk });
    const events = [];
    const tm = new TunnelManager({
      cacheDir: join(dir, "cache"),
      configDir: join(dir, "cfg"),
      resolveTool: async (name) => {
        assert.equal(name, "tailscale");
        return fake.script;
      },
      onEvent: (e) => events.push(e),
    });
    tm.add({ name: "phone", type: "tailscale", target: 3000, access: "serve", httpsPort: 443 });
    const info = await tm.start("phone");
    assert.equal(info.running, true);
    assert.equal(info.pid, null);
    assert.equal(info.url, "https://machine.tailnet.ts.net");
    assert.deepEqual(info.external, { provider: "tailscale", mode: "serve", httpsPort: 443, boundary: "tailnet" });
    assert.deepEqual(events.map((e) => e.type), ["start", "url"]);
    assert.equal(events[1].url, info.url);

    const args = readLog(fake.log);
    assert.deepEqual(args[0], ["status", "--json"]);
    assert.deepEqual(args[1], ["serve", "status", "--json"]);
    assert.deepEqual(args[2], ["serve", "--bg", "--yes", "--https=443", "http://127.0.0.1:3000"]);

    // idempotent start does not reconfigure
    const again = await tm.start("phone");
    assert.equal(again.running, true);
    assert.equal(readLog(fake.log).filter((a) => a[0] === "serve" && a[1] === "--bg").length, 1);

    // persisted state records external metadata with pid 0
    const persisted = tm.persisted();
    assert.deepEqual(Object.keys(persisted), ["phone"]);
    assert.equal(persisted.phone.pid, 0);
    assert.equal(persisted.phone.url, "https://machine.tailnet.ts.net");
    assert.equal(persisted.phone.external?.mode, "serve");

    await tm.stop("phone");
    const stopped = tm.get("phone");
    assert.equal(stopped.running, false);
    assert.equal(readLog(fake.log).at(-1)[0], "serve");
    assert.deepEqual(readLog(fake.log).at(-1), ["serve", "--https=443", "off"]);
    assert.ok(readLog(fake.log).every((a) => !a.includes("reset")), "never resets whole tailscaled config");
    assert.equal(events.at(-1).type, "stop");

    // second stop is a no-op
    const before = readLog(fake.log).length;
    await tm.stop("phone");
    assert.equal(readLog(fake.log).length, before);

    // hydrate restores the tailscale tunnel as running: its rule lives in tailscaled
    const tm2 = new TunnelManager({
      cacheDir: join(dir, "cache"),
      configDir: join(dir, "cfg"),
      resolveTool: async () => fake.script,
    });
    tm2.add({ name: "phone", type: "tailscale", target: 3000, access: "serve", httpsPort: 443 });
    tm2.hydrate({ phone: { pid: 0, url: "https://machine.tailnet.ts.net", external: { provider: "tailscale", mode: "serve", httpsPort: 443, boundary: "tailnet" } } });
    assert.equal(tm2.get("phone").url, "https://machine.tailnet.ts.net");
    assert.equal(tm2.get("phone").running, true);
    assert.equal(tm2.get("phone").external?.boundary, "tailnet");
    assert.equal(tm2.persisted().phone.external?.httpsPort, 443);
    // a hydrated tunnel can still be stopped: the CLI is resolved even without externalBin
    await tm2.stop("phone");
    assert.deepEqual(readLog(fake.log).at(-1), ["serve", "--https=443", "off"]);
    assert.equal(tm2.get("phone").running, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tailscale: hydrate ignores stale external state and uses httpsPort 443 for empty values", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-h-"));
  try {
    const fake = fakeTailscale(dir, { status: statusOk });
    const mk = () => new TunnelManager({
      cacheDir: join(dir, "cache"),
      configDir: join(dir, "cfg"),
      resolveTool: async () => fake.script,
    });

    // Persisted tailscale state must not resurrect a tunnel whose config now names another provider.
    const tm = mk();
    tm.add({ name: "svc", type: "cloudflared", target: 3000, token: "tok" });
    tm.hydrate({ svc: { pid: 0, url: "https://x.tailnet.ts.net", external: { provider: "tailscale", mode: "serve", httpsPort: 443, boundary: "tailnet" } } });
    assert.equal(tm.get("svc").running, false);
    assert.equal(tm.get("svc").external, undefined);

    // Mode/port mismatches are stale too (config changed across a restart).
    const tm2 = mk();
    tm2.add({ name: "pub", type: "tailscale", target: 3000, access: "serve", httpsPort: 443 });
    tm2.hydrate({ pub: { pid: 0, url: "https://x.tailnet.ts.net:8443", external: { provider: "tailscale", mode: "funnel", httpsPort: 8443, boundary: "internet" } } });
    assert.equal(tm2.get("pub").running, false);
    assert.equal(tm2.get("pub").external, undefined);

    // Editing a hydrated running tunnel to another provider clears the stale external state.
    const tm3 = mk();
    tm3.add({ name: "edge", type: "tailscale", target: 3000, access: "serve", httpsPort: 443 });
    tm3.hydrate({ edge: { pid: 0, url: "https://x.tailnet.ts.net", external: { provider: "tailscale", mode: "serve", httpsPort: 443, boundary: "tailnet" } } });
    assert.equal(tm3.get("edge").running, true);
    tm3.add({ name: "edge", type: "cloudflared", target: 3000, token: "tok" });
    assert.equal(tm3.get("edge").running, false);
    assert.equal(tm3.get("edge").external, undefined);

    // Empty httpsPort is the default 443, not port 0.
    const tm4 = mk();
    tm4.add({ name: "empty", type: "tailscale", target: 3000, access: "serve", httpsPort: "" });
    const info = await tm4.start("empty");
    assert.equal(info.running, true);
    assert.deepEqual(readLog(fake.log).at(-1), ["serve", "--bg", "--yes", "--https=443", "http://127.0.0.1:3000"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tailscale: stop of a hydrated tunnel reports an error and stays running when the CLI is missing", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-nocli-"));
  try {
    const events = [];
    const tm = new TunnelManager({
      cacheDir: join(dir, "cache"),
      configDir: join(dir, "cfg"),
      resolveTool: async () => { throw new Error("tailscale not installed"); },
      onEvent: (ev) => events.push(ev),
    });
    tm.add({ name: "phone", type: "tailscale", target: 3000, access: "serve", httpsPort: 443 });
    tm.hydrate({ phone: { pid: 0, url: "https://machine.tailnet.ts.net", external: { provider: "tailscale", mode: "serve", httpsPort: 443, boundary: "tailnet" } } });
    assert.equal(tm.get("phone").running, true);
    await tm.stop("phone");
    const info = tm.get("phone");
    // The rule still lives in tailscaled: keep reporting it running and surface the reason.
    assert.equal(info.running, true);
    assert.match(String(info.error), /tailscale CLI unavailable/);
    assert.equal(events.at(-1).type, "error");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tailscale: funnel on 8443 uses funnel command, non-default URL port, off on stop", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-f-"));
  try {
    const fake = fakeTailscale(dir, { status: statusOk });
    const tm = new TunnelManager({
      cacheDir: join(dir, "cache"),
      resolveTool: async () => fake.script,
    });
    tm.add({ name: "pub", type: "tailscale", target: 8080, access: "funnel", httpsPort: "8443" });
    const info = await tm.start("pub");
    assert.equal(info.running, true);
    assert.equal(info.url, "https://machine.tailnet.ts.net:8443");
    assert.equal(info.external.mode, "funnel");
    assert.equal(info.external.boundary, "internet");
    assert.deepEqual(readLog(fake.log).at(-1), ["funnel", "--bg", "--yes", "--https=8443", "http://127.0.0.1:8080"]);

    await tm.stop("pub");
    assert.deepEqual(readLog(fake.log).at(-1), ["funnel", "--https=8443", "off"]);
    assert.equal(tm.get("pub").running, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tailscale: needs login / missing MagicDNS / status failure are actionable and do not configure", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-err-"));
  try {
    const fake = fakeTailscale(dir, {
      status: { BackendState: "NeedsLogin", Self: {} },
    });
    const tm = new TunnelManager({
      cacheDir: join(dir, "cache"),
      resolveTool: async () => fake.script,
    });
    tm.add({ name: "t", type: "tailscale", target: 3000 });
    const info = await tm.start("t");
    assert.equal(info.running, false);
    assert.equal(info.url, null);
    assert.match(info.error, /BackendState: NeedsLogin/);
    assert.match(info.error, /tailscale up/);
    assert.ok(!readLog(fake.log).some((a) => a[0] === "serve" && a[1] === "--bg"));

    writeFileSync(fake.state, JSON.stringify({ status: { BackendState: "Running", Self: { DNSName: "" } } }));
    const noDns = await tm.start("t");
    assert.equal(noDns.running, false);
    assert.match(noDns.error, /MagicDNS/);

    writeFileSync(fake.state, JSON.stringify({ statusError: "tailscaled unreachable" }));
    const failed = await tm.start("t");
    assert.equal(failed.running, false);
    assert.match(failed.error, /tailscaled unreachable/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tailscale: existing serve config on same port fails closed; other ports allowed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-conf-"));
  try {
    const fake = fakeTailscale(dir, {
      status: statusOk,
      serveStatus: {
        TCP: { "443": { HTTPS: true } },
        Web: { "machine.tailnet.ts.net:443": { Handlers: { "/": { Proxy: "http://127.0.0.1:9999" } } } },
      },
    });
    const tm = new TunnelManager({
      cacheDir: join(dir, "cache"),
      resolveTool: async () => fake.script,
    });
    tm.add({ name: "t", type: "tailscale", target: 3000, access: "serve", httpsPort: 443 });
    const info = await tm.start("t");
    assert.equal(info.running, false);
    assert.match(info.error, /already has a serve\/funnel configuration/);
    assert.ok(!readLog(fake.log).some((a) => a[0] === "serve" && a[1] === "--bg"));

    // a different port may coexist
    tm.add({ name: "t2", type: "tailscale", target: 3000, access: "serve", httpsPort: 8443 });
    const ok = await tm.start("t2");
    assert.equal(ok.running, true);
    assert.equal(ok.url, "https://machine.tailnet.ts.net:8443");

    // own manager conflict across tunnels on the same port
    tm.add({ name: "t3", type: "tailscale", target: 3000, access: "funnel", httpsPort: 8443 });
    const dup = await tm.start("t3");
    assert.equal(dup.running, false);
    assert.match(dup.error, /already used by tunnel 't2'/);

    // stopAll removes configured rules
    await tm.stopAll();
    assert.equal(tm.get("t2").running, false);
    assert.equal(tm.get("t3").running, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("tailscale: stop failure keeps tunnel stopped and records error; raw tcp rejected", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-ts-stop-"));
  try {
    const fake = fakeTailscale(dir, { status: statusOk, failStop: true });
    const events = [];
    const tm = new TunnelManager({
      cacheDir: join(dir, "cache"),
      resolveTool: async () => fake.script,
      onEvent: (e) => events.push(e),
    });
    tm.add({ name: "t", type: "tailscale", target: 3000 });
    assert.equal((await tm.start("t")).running, true);
    await tm.stop("t");
    const info = tm.get("t");
    assert.equal(info.running, false);
    assert.match(info.error, /stop failed/);
    assert.ok(events.some((e) => e.type === "error"));
    assert.equal(events.at(-1).type, "stop");

    tm.add({ name: "tcp", type: "tailscale", target: 3000, protocol: "tcp" });
    await assert.rejects(() => tm.start("tcp"), /HTTP\/HTTPS only/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
