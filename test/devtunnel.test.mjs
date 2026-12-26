import assert from "node:assert/strict";
import test from "node:test";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

async function loadTunnels() {
  return import("../src/tunnels.ts");
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitUntil(fn, ms = 5_000, label = "condition") {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (fn()) return;
    await sleep(50);
  }
  throw new Error(`timeout waiting for ${label}`);
}

/** Fake tunnel tool that records argv, prints a hosting line, then idles. */
function makeFakeHost(base, output) {
  const dir = join(base, "bin");
  mkdirSync(dir, { recursive: true });
  const argsFile = join(dir, "args-devtunnel");
  if (process.platform === "win32") {
    const helper = join(dir, "host-helper.cjs");
    writeFileSync(
      helper,
      [
        'const fs = require("fs");',
        "const args = process.argv.slice(2);",
        `fs.writeFileSync(${JSON.stringify(argsFile)}, args.join("\\n") + "\\n");`,
        `console.log(${JSON.stringify(output)});`,
        "setInterval(() => {}, 1000);",
      ].join("\n") + "\n",
      "utf8",
    );
    const bin = join(dir, "devtunnel.cmd");
    writeFileSync(bin, `@echo off\r\nnode "${helper}" %*\r\n`, "utf8");
    return { bin, argsFile };
  }
  const bin = join(dir, "devtunnel");
  writeFileSync(
    bin,
    `#!/bin/sh\nprintf '%s\\n' "$@" > '${argsFile}'\necho '${output}'\nsleep 60\n`,
    "utf8",
  );
  chmodSync(bin, 0o755);
  return { bin, argsFile };
}

test("extractTunnelUrl: devtunnel hosting line wins over banner links and inspect URL", async () => {
  const { extractTunnelUrl } = await loadTunnels();
  const out = [
    "Welcome to dev tunnels!",
    "CLI version: 1.0.2214+1f0bfebb14",
    "Report issues on GitHub: https://aka.ms/devtunnels/issues",
    "Hosting port 4180 at https://l3rs99qw-4180.usw2.devtunnels.ms/ and inspect it at https://l3rs99qw-4180-inspect.usw2.devtunnels.ms/",
    "Ready to accept connections for tunnel: l3rs99qw",
  ].join("\n");
  assert.equal(extractTunnelUrl(out, "devtunnel"), "https://l3rs99qw-4180.usw2.devtunnels.ms/");
  // Only the inspect URL present: never report it as the tunnel address.
  assert.equal(extractTunnelUrl("inspect it at https://abc-4180-inspect.usw2.devtunnels.ms/", "devtunnel"), null);
  // Older format with a port suffix also parses.
  assert.equal(
    extractTunnelUrl("Hosting port 3000 at https://abc.usw2.devtunnels.ms:3000/", "devtunnel"),
    "https://abc.usw2.devtunnels.ms:3000/",
  );
});

test("validateTunnelConfig: devtunnel accepts valid expiration and rejects bad values", async () => {
  const { validateTunnelConfig } = await import("../src/validation.ts");
  assert.doesNotThrow(() => validateTunnelConfig({ name: "dt", type: "devtunnel", target: 4180 }));
  assert.doesNotThrow(() => validateTunnelConfig({ name: "dt", type: "devtunnel", target: 4180, expiration: "4h" }));
  assert.doesNotThrow(() => validateTunnelConfig({ name: "dt", type: "devtunnel", target: 4180, expiration: "30d" }));
  for (const bad of ["0h", "31d", "abc", "4x", "4h;rm", "../../etc/passwd", 24]) {
    assert.throws(
      () => validateTunnelConfig({ name: "dt", type: "devtunnel", target: 4180, expiration: bad }),
      /invalid devtunnel expiration/,
      `expiration=${JSON.stringify(bad)} must be rejected`,
    );
  }
});

test("devtunnel schema: expiration param, favourite metadata, HTTP-only", async () => {
  const { tunnelParamSchema, tunnelMeta, tunnelSupportsTcp, TUNNEL_LOGIN } = await loadTunnels();
  const specs = tunnelParamSchema("devtunnel");
  assert.deepEqual(specs.map((s) => s.key), ["expiration"]);
  assert.equal(specs[0].label, "Tunnel lifetime");
  // Favourites: devtunnel starred; serveo/bore unstarred (cloudflared/localtunnel keep theirs).
  assert.deepEqual(tunnelMeta("devtunnel"), { favorite: true });
  assert.deepEqual(tunnelMeta("serveo"), {});
  assert.deepEqual(tunnelMeta("bore"), {});
  assert.deepEqual(tunnelMeta("cloudflared"), { favorite: true });
  assert.deepEqual(tunnelMeta("localtunnel"), { favorite: true });
  assert.equal(tunnelSupportsTcp("devtunnel"), false);
  // Login is declared as data, not hardcoded in the generic login manager.
  assert.equal(TUNNEL_LOGIN.devtunnel?.tool, "devtunnel");
  assert.deepEqual(TUNNEL_LOGIN.devtunnel?.variants?.github, ["user", "login", "-d", "-g"]);
  assert.deepEqual(TUNNEL_LOGIN.devtunnel?.variants?.microsoft, ["user", "login", "-d", "-e"]);
  assert.deepEqual(TUNNEL_LOGIN.devtunnel?.statusArgs, ["user", "show", "-j"]);
});

test("buildCommand: devtunnel host argv preserves Host/Origin and allows anonymous", { timeout: 15_000 }, async () => {
  const { TunnelManager } = await loadTunnels();
  const base = mkdtempSync(join(tmpdir(), "st-devtunnel-"));
  try {
    const { bin, argsFile } = makeFakeHost(base, "Hosting port 4180 at https://l3rs99qw-4180.usw2.devtunnels.ms/");
    const tm = new TunnelManager({ cacheDir: join(base, "cache"), resolveTool: async () => bin, env: {} });
    tm.add({ name: "dt", type: "devtunnel", target: 4180, expiration: "4h" });
    const info = await tm.start("dt");
    assert.equal(info.running, true);
    await waitUntil(() => Boolean(tm.get("dt")?.url), 5_000, "devtunnel url");
    assert.equal(tm.get("dt")?.url, "https://l3rs99qw-4180.usw2.devtunnels.ms/");
    const args = readFileSync(argsFile, "utf8").trim().split("\n");
    assert.deepEqual(args, [
      "host",
      "-p",
      "4180",
      "--protocol",
      "http",
      "--allow-anonymous",
      "--host-header",
      "unchanged",
      "--origin-header",
      "unchanged",
      "--expiration",
      "4h",
    ]);
    await tm.stop("dt");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
