import assert from "node:assert/strict";
import test from "node:test";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

async function loadLogin() {
  return import("../src/cli-login.ts");
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitUntil(fn, ms = 5_000, label = "condition") {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (fn()) return;
    await sleep(40);
  }
  throw new Error(`timeout waiting for ${label}`);
}

/** Write a Node-backed fake executable (POSIX sh wrapper / Windows .cmd shim). */
function writeFakeBin(base, name, bodyLines) {
  const dir = join(base, "bin");
  mkdirSync(dir, { recursive: true });
  const helper = join(dir, `${name}-helper.cjs`);
  writeFileSync(helper, bodyLines.join("\n") + "\n", "utf8");
  if (process.platform === "win32") {
    const bin = join(dir, `${name}.cmd`);
    writeFileSync(bin, `@echo off\r\nnode "${helper}" %*\r\n`, "utf8");
    return bin;
  }
  const bin = join(dir, name);
  writeFileSync(bin, `#!/bin/sh\nexec "${process.execPath}" "${helper}" "$@"\n`, "utf8");
  chmodSync(bin, 0o755);
  return bin;
}

function makeFakeAcme(base, { delayMs = 60, stateFile = join(base, "acme.flag"), logFile = join(base, "acme.log") } = {}) {
  const body = [
    'const fs = require("fs");',
    "const args = process.argv.slice(2);",
    `const state = ${JSON.stringify(stateFile)};`,
    `const log = ${JSON.stringify(logFile)};`,
    `const delay = ${Number(delayMs)};`,
    'fs.appendFileSync(log, args.join(" ") + "\\n");',
    'if (args[0] === "whoami") {',
    '  if (fs.existsSync(state)) console.log(JSON.stringify({ status: "Signed in", provider: "Acme", username: "alice" }));',
    '  else console.log(JSON.stringify({ status: "Not logged in" }));',
    "  process.exit(0);",
    "}",
    'if (args[0] === "auth" && args[1] === "login") {',
    '  console.log("Visit https://login.acme.test/activate and enter code: WXYZ-1234");',
    '  console.log("Docs: https://aka.ms/acme-docs");',
    '  setTimeout(() => { fs.writeFileSync(state, "1"); process.exit(0); }, delay);',
    "  setInterval(() => {}, 1000);",
    "  return;",
    "}",
    'if (args[0] === "auth" && args[1] === "logout") {',
    "  try { fs.unlinkSync(state); } catch {}",
    '  console.log("Signed out.");',
    "  process.exit(0);",
    "}",
    "process.exit(0);",
  ];
  const bin = writeFakeBin(base, "faketool", body);
  return { bin, stateFile, logFile };
}

function makeFakeDevtunnel(base, { delayMs = 60, stateFile = join(base, "dt.flag"), logFile = join(base, "dt.log") } = {}) {
  const body = [
    'const fs = require("fs");',
    "const args = process.argv.slice(2);",
    `const state = ${JSON.stringify(stateFile)};`,
    `const log = ${JSON.stringify(logFile)};`,
    `const delay = ${Number(delayMs)};`,
    'fs.appendFileSync(log, args.join(" ") + "\\n");',
    'if (args[0] === "user" && args[1] === "show") {',
    '  if (fs.existsSync(state)) console.log(JSON.stringify({ status: "Logged in", provider: "GitHub", userName: "octocat" }));',
    '  else console.log(JSON.stringify({ status: "Not logged in" }));',
    "  process.exit(0);",
    "}",
    'if (args[0] === "user" && args[1] === "login") {',
    '  console.log("Browse to https://github.com/login/device and enter the code: ABCD-1234");',
    '  setTimeout(() => { fs.writeFileSync(state, "1"); process.exit(0); }, delay);',
    "  setInterval(() => {}, 1000);",
    "  return;",
    "}",
    'if (args[0] === "user" && args[1] === "logout") {',
    "  try { fs.unlinkSync(state); } catch {}",
    '  console.log("Logged out.");',
    "  process.exit(0);",
    "}",
    "process.exit(0);",
  ];
  const bin = writeFakeBin(base, "devtunnel", body);
  return { bin, stateFile, logFile };
}

test("parseCliLoginPrompt: generic device-code URL/code extraction + spec overrides", async () => {
  const { parseCliLoginPrompt } = await loadLogin();
  const out = [
    "Welcome to dev tunnels!",
    "Report issues: https://aka.ms/devtunnels/issues",
    "Browse to https://github.com/login/device and enter the code: C637-374E",
  ].join("\n");
  assert.deepEqual(parseCliLoginPrompt(out), {
    verificationUrl: "https://github.com/login/device",
    deviceCode: "C637-374E",
  });
  assert.deepEqual(parseCliLoginPrompt("no prompt here"), {});
  // Spec-level overrides let a provider declare its own prompt format.
  const custom = parseCliLoginPrompt("Open https://my.tool/connect — code 998877", {
    verificationUrlPattern: /(https?:\/\/[^\s]+)/,
    deviceCodePattern: /code\s+(\d{6})/,
  });
  assert.deepEqual(custom, { verificationUrl: "https://my.tool/connect", deviceCode: "998877" });
});

test("parseCliLoginStatus: JSON and plain-text probes", async () => {
  const { parseCliLoginStatus } = await loadLogin();
  const notLogged = parseCliLoginStatus('{ "status": "Not logged in" }', "", 0);
  assert.equal(notLogged.loggedIn, false);
  assert.equal(notLogged.installed, true);
  const logged = parseCliLoginStatus('{\n "status": "Logged in",\n "provider": "GitHub",\n "userName": "octocat"\n}', "", 0);
  assert.equal(logged.loggedIn, true);
  assert.match(logged.user ?? "", /GitHub/);
  assert.match(logged.user ?? "", /octocat/);
  const text = parseCliLoginStatus("Logged in as octocat (GitHub)\n", "", 0);
  assert.equal(text.loggedIn, true);
  assert.match(text.user ?? "", /octocat/);
  assert.equal(parseCliLoginStatus("Not logged in.\n", "", 0).loggedIn, false);
  const failed = parseCliLoginStatus("", "boom", 2);
  assert.equal(failed.loggedIn, false);
  assert.match(failed.error ?? "", /boom/);
});

test("CliLoginManager: targets/status/start(variant)/logout with a generic spec", { timeout: 15_000 }, async () => {
  const { CliLoginManager } = await loadLogin();
  const base = mkdtempSync(join(tmpdir(), "st-cli-login-"));
  try {
    const { bin, logFile } = makeFakeAcme(base, { delayMs: 60 });
    const manager = new CliLoginManager({
      specs: {
        acme: {
          tool: "faketool",
          loginArgs: ["auth", "login"],
          variants: { default: ["auth", "login"], sso: ["auth", "login", "--sso"] },
          defaultVariant: "default",
          statusArgs: ["whoami"],
          logoutArgs: ["auth", "logout"],
        },
      },
      resolveTool: (tool) => (tool === "faketool" ? bin : null),
      ensureTool: async () => bin,
    });

    assert.deepEqual(manager.targets(), [
      { id: "acme", tool: "faketool", loginArgs: ["auth", "login"], variants: ["default", "sso"], defaultVariant: "default" },
    ]);
    await assert.rejects(() => manager.status("nope"), /unknown login target: nope/);
    assert.deepEqual(manager.state("acme"), { status: "idle", running: false, target: "acme", output: "" });

    let st = await manager.status("acme");
    assert.equal(st.installed, true);
    assert.equal(st.loggedIn, false);

    const events = [];
    manager.subscribe((ev) => events.push(ev));
    const done = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("login flow timed out")), 8_000);
      const off = manager.subscribe((ev) => {
        if (ev.target === "acme" && ev.type === "done") {
          clearTimeout(timer);
          off();
          resolve(ev.state);
        }
      });
    });
    const initial = await manager.start("acme", { variant: "sso" });
    assert.equal(initial.running, true);
    assert.equal(initial.variant, "sso");
    assert.equal(initial.command, "faketool auth login --sso");
    const final = await done;
    assert.equal(final.status, "success");
    assert.equal(final.running, false);
    assert.equal(final.deviceCode, "WXYZ-1234");
    assert.equal(final.verificationUrl, "https://login.acme.test/activate");
    assert.match(final.user ?? "", /Acme/);
    assert.match(final.user ?? "", /alice/);
    assert.ok(events.some((e) => e.type === "output" && e.state.output.includes("WXYZ-1234")));
    assert.match(readFileSync(logFile, "utf8"), /auth login --sso/);

    st = await manager.status("acme");
    assert.equal(st.loggedIn, true);
    assert.match(st.user ?? "", /Acme · alice/);

    const out = await manager.logout("acme");
    assert.equal(out.ok, true);
    assert.match(out.output ?? "", /Signed out/);
    st = await manager.status("acme");
    assert.equal(st.loggedIn, false);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("CliLoginManager: cancel kills the login process and never flips to success", { timeout: 15_000 }, async () => {
  const { CliLoginManager } = await loadLogin();
  const base = mkdtempSync(join(tmpdir(), "st-cli-cancel-"));
  const pids = [];
  try {
    const { bin } = makeFakeAcme(base, { delayMs: 60_000 });
    const manager = new CliLoginManager({
      specs: { acme: { tool: "faketool", loginArgs: ["auth", "login"], statusArgs: ["whoami"] } },
      resolveTool: () => bin,
      ensureTool: async () => bin,
      registerPid: (role, pid) => pids.push({ role, pid }),
    });
    await manager.start("acme");
    await waitUntil(() => manager.state("acme").deviceCode === "WXYZ-1234", 5_000, "device code");
    assert.ok(pids.some((p) => p.role === "cli-login"), "pid registered for cleanup");
    const cancelled = await manager.cancel("acme");
    assert.equal(cancelled.status, "cancelled");
    assert.equal(cancelled.running, false);
    const alive = (pid) => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    await waitUntil(() => pids.every((p) => !alive(p.pid)), 4_000, "login process exit");
    assert.equal(manager.state("acme").status, "cancelled");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("CliLoginManager: ensureTool/download failure becomes an error state", { timeout: 10_000 }, async () => {
  const { CliLoginManager } = await loadLogin();
  const manager = new CliLoginManager({
    specs: { acme: { tool: "faketool", loginArgs: ["auth", "login"], statusArgs: ["whoami"] } },
    resolveTool: () => null,
    ensureTool: async () => {
      throw new Error("faketool is not installed and online tool downloads are disabled");
    },
  });
  assert.deepEqual(await manager.status("acme"), { installed: false, loggedIn: false });
  const done = new Promise((resolve) => {
    const off = manager.subscribe((ev) => {
      if (ev.type === "done") {
        off();
        resolve(ev.state);
      }
    });
  });
  await manager.start("acme");
  const final = await done;
  assert.equal(final.status, "error");
  assert.equal(final.running, false);
  assert.match(final.error ?? "", /downloads are disabled/);
});

test("createServiceTunnels: generic st.login surface driven by TUNNEL_LOGIN", { timeout: 15_000 }, async () => {
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-login-st-"));
  try {
    const { bin } = makeFakeDevtunnel(base, { delayMs: 50 });
    const st = createServiceTunnels({
      configDir: join(base, "config"),
      cacheDir: join(base, "cache"),
      toolPaths: { devtunnel: bin },
      guardian: false,
    });
    try {
      const targets = st.login.targets();
      const dt = targets.find((t) => t.id === "devtunnel");
      assert.deepEqual(dt, {
        id: "devtunnel",
        tool: "devtunnel",
        loginArgs: ["user", "login", "-d", "-g"],
        variants: ["github", "microsoft"],
        defaultVariant: "github",
      });
      assert.equal(st.login.state("devtunnel").status, "idle");

      let status = await st.login.status("devtunnel");
      assert.equal(status.installed, true);
      assert.equal(status.loggedIn, false);

      const done = new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("devtunnel login timed out")), 8_000);
        const off = st.login.subscribe((ev) => {
          if (ev.target === "devtunnel" && ev.type === "done") {
            clearTimeout(timer);
            off();
            resolve(ev.state);
          }
        });
      });
      const started = await st.login.start("devtunnel");
      assert.equal(started.command, "devtunnel user login -d -g");
      assert.equal(started.variant, "github");
      const final = await done;
      assert.equal(final.status, "success");
      assert.equal(final.user, "GitHub · octocat");
      assert.equal(final.deviceCode, "ABCD-1234");
      assert.equal(final.verificationUrl, "https://github.com/login/device");

      status = await st.login.status("devtunnel");
      assert.equal(status.loggedIn, true);
      const out = await st.login.logout("devtunnel");
      assert.equal(out.ok, true);
      status = await st.login.status("devtunnel");
      assert.equal(status.loggedIn, false);
    } finally {
      await st.shutdown();
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
