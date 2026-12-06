// run-form unit tests — fully hermetic: every external effect (fs, spawn,
// /proc reads) is injected via RunFormDeps, so these run on any platform.
// Matrix: plan docs/service-tunnels-run-form-lib-plan.md §4.4.
import assert from "node:assert/strict";
import test from "node:test";

const M = await import("../src/run-form.ts");
const {
  systemdUnitFromCgroup,
  resolveSystemCmd,
  clearSystemCmdCache,
  createGuardedRunner,
  detectSelfRunForm,
  persistServiceEnv,
  buildWinServiceProbeScript,
  extractExecutablePath,
} = M;

// ---- helpers ----------------------------------------------------------------

const LINUX_ENV = { PATH: "/usr/bin:/bin", node: "/usr/bin/node" };

/** fake ancestors: [self, ..., childOf1] — ppid of the LAST entry is 1. */
function chain(...entries) {
  // entries: [[pid, comm, cmdline], ...] nearest-first; wire ppids so the last
  // entry's ppid is 1 and each earlier entry's ppid is the next entry's pid
  const out = entries.map(([pid, comm, cmdline]) => ({ pid, comm, cmdline, ppid: 0 }));
  for (let i = 0; i < out.length; i++) {
    out[i].ppid = out[i + 1] ? out[i + 1].pid : 1;
  }
  return out;
}

const SYSTEMD_SHOW = (unit, ufs = "enabled", mainPid = 42) => `UnitFileState=${ufs}\nFragmentPath=/etc/systemd/system/${unit}\nMainPID=${mainPid}\nActiveState=active\n`;

/** linux runner fake: canned systemctl show responses keyed by unit + scope */
function linuxRunner(responses = {}) {
  return async (cmd, args) => {
    if (cmd === "systemctl") {
      const user = args.includes("--user");
      const unit = args[args.indexOf("show") + 1];
      const key = `${user ? "user:" : ""}${unit}`;
      if (responses[key] !== undefined) return { code: 0, stdout: responses[key], stderr: "" };
      return { code: 1, stdout: "", stderr: "no such unit" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };
}

async function detectLinux(overrides = {}) {
  return detectSelfRunForm({
    pid: 1000,
    platform: "linux",
    env: LINUX_ENV,
    isFile: (p) => p.startsWith("/usr/bin/") || p.startsWith("/venv/bin/") || p.startsWith("/bin/"),
    readCgroup: () => "0::/system.slice/pi-web-dev.service\n",
    ancestors: () => chain([1000, "next-server", "node /app/bin/st-demo-service.mjs"], [42, "node", "node /app/bin/st-demo-service.mjs"]),
    run: linuxRunner({ "pi-web-dev.service": SYSTEMD_SHOW("pi-web-dev.service") }),
    ...overrides,
  });
}

// ---- systemdUnitFromCgroup ---------------------------------------------------

test("systemdUnitFromCgroup: trailing-newline safe, innermost .service wins", () => {
  assert.equal(systemdUnitFromCgroup("0::/system.slice/pi-web-dev.service\n"), "pi-web-dev.service");
  assert.equal(systemdUnitFromCgroup("0::/system.slice/foo.service/app.slice\n"), "foo.service");
  assert.equal(systemdUnitFromCgroup("0::/user.slice/user-1000.slice/session-2.scope\n"), null);
  assert.equal(systemdUnitFromCgroup("0::/session-like.service\n"), null);
  assert.equal(systemdUnitFromCgroup(""), null);
  assert.equal(systemdUnitFromCgroup("0::/\n"), null);
});

// ---- resolveSystemCmd / guarded runner ---------------------------------------

test("resolveSystemCmd: allowlisted bare names resolve via fake PATH; others stay null", () => {
  clearSystemCmdCache();
  const isFile = (p) => p === "/usr/bin/systemctl" || p === "/usr/bin/bash";
  const env = { PATH: "/usr/local/bin:/usr/bin:/bin" };
  assert.equal(resolveSystemCmd("systemctl", { env, isFile }), "/usr/bin/systemctl");
  assert.equal(resolveSystemCmd("bash", { env, isFile }), "/usr/bin/bash");
  assert.equal(resolveSystemCmd("operator-config-value", { env, isFile }), null, "bare config values never resolve");
  assert.equal(resolveSystemCmd("sub/dir/tool", { env, isFile }), null);
});

test("guarded runner: absolute ok, allowlisted bare resolves, config bare rejected, missing absolute honest", async () => {
  clearSystemCmdCache();
  const seen = [];
  const exec = async (cmd, args) => { seen.push([cmd, args]); return { code: 0, stdout: "ok", stderr: "" }; };
  const isFile = (p) => p === "/usr/bin/systemctl" || p.endsWith("node");
  const env = { PATH: "/usr/bin", node: "/usr/local/bin/node" };
  const run = createGuardedRunner({ env, isFile, exec });

  const abs = await run("/usr/local/bin/node", ["-e", "x"]);
  assert.equal(abs.code, 0, "absolute executable path keeps working");
  assert.deepEqual(seen.at(-1)[0], "/usr/local/bin/node");

  const bare = await run("systemctl", ["show", "x"]);
  assert.equal(bare.code, 0, "allowlisted bare name resolves through PATH");
  assert.deepEqual(seen.at(-1)[0], "/usr/bin/systemctl");

  const cfgBare = await run("st", ["--help"]);
  assert.equal(cfgBare.code, 1, "operator-config bare value stays rejected");
  assert.ok(cfgBare.stderr.includes("not absolute"));

  const missing = await run("/nonexistent-dir-xyz/tool", []);
  assert.equal(missing.code, 1);
  assert.ok(missing.stderr.includes("not found") || missing.stderr.includes("not a regular file"));
});

// ---- linux detection ---------------------------------------------------------

test("linux: systemd direct hosting -> service + control argv (system privilege)", async () => {
  clearSystemCmdCache();
  const form = await detectLinux();
  assert.equal(form.kind, "systemd");
  assert.equal(form.managedBy, "systemd");
  assert.equal(form.serviceName, "pi-web-dev.service");
  assert.equal(form.scmFlavor, null);
  assert.ok(form.control, "control must be emitted");
  assert.equal(form.control.privilege, "system");
  assert.deepEqual(form.control.restart.args, ["restart", "pi-web-dev.service"]);
  assert.ok(form.control.restart.cmd.endsWith("systemctl"), "control cmd must be the PATH-resolved absolute path");
});

test("linux: user-level unit via --user fallback -> service + user privilege", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/user.slice/user-1000.slice/user@1000.service/app.slice/piweb.service\n",
    run: linuxRunner({ "pi-web-dev.service": SYSTEMD_SHOW("x", "", 0), "user:piweb.service": SYSTEMD_SHOW("piweb.service", "enabled", 7) }),
  });
  assert.equal(form.kind, "systemd");
  assert.equal(form.serviceName, "piweb.service");
  assert.equal(form.control.privilege, "user");
  assert.deepEqual(form.control.stop.args, ["--user", "stop", "piweb.service"]);
});

test("linux: transient unit (UFS=transient) -> not a hosting unit -> manual", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    run: linuxRunner({ "pi-web-dev.service": SYSTEMD_SHOW("x", "transient", 9) }),
  });
  assert.equal(form.kind, "manual");
  assert.equal(form.managedBy, null);
  assert.equal(form.control, null);
});

test("linux: supervisord wrapping + supervisorctl match -> supervisor + control", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/system.slice/aiti-probe-supervisord.service\n",
    run: linuxRunner({ "aiti-probe-supervisord.service": SYSTEMD_SHOW("aiti-probe-supervisord.service") }),
    ancestors: () => chain([1000, "next-server", "node /app/bin/st-demo-service.mjs"], [500, "supervisord", "python /venv/bin/supervisord -c /tmp/s.conf"]),
    supervisorStatus: () => [{ program: "st-demo", pid: 1000 }],
  });
  assert.equal(form.kind, "supervisor");
  assert.equal(form.managedBy, "supervisor", "usable supervisorctl upgrades report-only to full orchestration");
  assert.equal(form.serviceName, "st-demo");
  assert.equal(form.control.target, "st-demo");
  assert.deepEqual(form.control.restart.args, ["restart", "st-demo"]);
});

test("linux: supervisord wrapping without usable supervisorctl -> report-only (no wrapper-unit control)", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/system.slice/aiti-probe-supervisord.service\n",
    run: linuxRunner({ "aiti-probe-supervisord.service": SYSTEMD_SHOW("aiti-probe-supervisord.service") }),
    ancestors: () => chain([1000, "next-server", "node /app"], [500, "supervisord", "python /venv/bin/supervisord"]),
  });
  assert.equal(form.managedBy, "supervisord");
  assert.equal(form.control, null, "never offer the supervisord unit for control (stop = kills every supervised app)");
  assert.ok((form.hints || []).some((h) => h.includes("report-only")));
});

test("linux: pm2 God ancestor -> pm2 + control from jlist match", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/user.slice/user-1000.slice/user@1000.service/app.slice/node.service\n",
    run: linuxRunner({ "node.service": SYSTEMD_SHOW("node.service") }),
    ancestors: () => chain([1000, "node", "node /app/server.js"], [700, "PM2", "node /home/x/.pm2/PM2.js god"]),
    pm2List: () => [{ name: "demo-app", pid: 1000 }],
  });
  assert.equal(form.kind, "pm2");
  assert.equal(form.managedBy, "pm2");
  assert.equal(form.serviceName, "demo-app");
  assert.deepEqual(form.control.restart.args, ["restart", "demo-app"]);
});

test("linux: cron ancestor -> report-only manual (never the cron unit)", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/system.slice/cron.service\n",
    run: linuxRunner({ "cron.service": SYSTEMD_SHOW("cron.service") }),
    ancestors: () => chain([1000, "sh", "sh -c node /app/server.js"], [90, "cron", "cron -f"]),
  });
  assert.equal(form.kind, "manual");
  assert.equal(form.managedBy, "cron");
  assert.equal(form.control, null, "cron.service control would be a mass-stop — must be withheld");
});

test("linux: container markers -> isContainer + managedBy=container + no control", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/\n",
    readFile: (p) => (p === "/.dockerenv" ? "" : null),
    ancestors: () => chain([1000, "node", "node /app/server.js"]),
  });
  assert.equal(form.isContainer, true);
  assert.equal(form.managedBy, "container");
  assert.equal(form.control, null);
});

test("linux: no unit no wrapper -> manual", async () => {
  clearSystemCmdCache();
  const form = await detectLinux({
    readCgroup: () => "0::/user.slice/user-1000.slice/session-5.scope\n",
    ancestors: () => chain([1000, "node", "node /app/server.js"]),
  });
  assert.equal(form.kind, "manual");
  assert.equal(form.managedBy, null);
  assert.equal(form.control, null);
});

// ---- darwin detection ---------------------------------------------------------

test("darwin: LaunchDaemon plist match -> launchd + control (system privilege hint)", async () => {
  clearSystemCmdCache();
  const form = await detectSelfRunForm({
    pid: 500,
    platform: "darwin",
    env: { PATH: "/bin:/usr/bin" },
    ancestors: () => chain([500, "node", "/usr/local/bin/node /Users/wind/workspace/app/bin/st-demo-service.mjs"]),
    isFile: (p) => p === "/bin/launchctl" || p === "/usr/bin/launchctl",
    launch: { cmd: "/usr/local/bin/node", args: ["/Users/wind/workspace/app/bin/st-demo-service.mjs"], cwd: "/Users/wind/workspace/app" },
    launchdPlists: () => [{ label: "com.demo.macos", programArguments: ["/usr/local/bin/node", "/Users/wind/workspace/app/bin/st-demo-service.mjs"], domain: "daemon" }],
  });
  assert.equal(form.kind, "launchd");
  assert.equal(form.managedBy, "launchd");
  assert.equal(form.serviceName, "com.demo.macos");
  assert.equal(form.control.privilege, "system");
  assert.deepEqual(form.control.stop.args, ["stop", "com.demo.macos"]);
});

test("darwin: orphan ppid==1 without label -> manual (launchd false positive guard)", async () => {
  clearSystemCmdCache();
  const form = await detectSelfRunForm({
    pid: 500,
    platform: "darwin",
    env: { PATH: "/bin:/usr/bin" },
    ancestors: () => chain([500, "node", "node /app/server.js"]),
    launchdPlists: () => [{ label: "com.piweb.mac", programArguments: ["/usr/local/bin/node", "/other/app.mjs"], domain: "daemon" }],
  });
  assert.equal(form.kind, "manual");
  assert.equal(form.managedBy, null);
  assert.ok((form.hints || []).some((h) => h.includes("orphan") || h.includes("not launchd-managed")));
});

test("darwin: cron ancestor -> report-only cron", async () => {
  clearSystemCmdCache();
  const form = await detectSelfRunForm({
    pid: 500,
    platform: "darwin",
    env: { PATH: "/bin:/usr/bin" },
    ancestors: () => chain([500, "sh", "sh -c node /app/server.js"], [30, "cron", "/usr/sbin/cron"]),
  });
  assert.equal(form.kind, "manual");
  assert.equal(form.managedBy, "cron");
  assert.equal(form.control, null);
});

// ---- win32 detection -----------------------------------------------------------

const WIN_ENV = { PATH: "C:\\Windows\\System32;C:\\tools", container: undefined };
const isFileWin = (p) => p.toLowerCase().startsWith("c:\\");

function winRunner(serviceJson) {
  return async (cmd, args) => {
    if (cmd === "powershell.exe" && String(args.at(-1)).includes("Win32_Service")) {
      return { code: 0, stdout: serviceJson ?? "", stderr: "" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };
}

test("win32: NSSM-wrapped SCM service -> flavor=nssm + nssm control (single-command restart)", async () => {
  clearSystemCmdCache();
  const form = await detectSelfRunForm({
    pid: 900,
    platform: "win32",
    env: WIN_ENV,
    isFile: (p) => p.toLowerCase().startsWith("c:\\"),
    run: winRunner(JSON.stringify([{ Name: "st-demo-svc", State: "Running", PathName: '"C:\\tools\\nssm.exe" run st-demo-svc' }])),
  });
  assert.equal(form.kind, "windows-service");
  assert.equal(form.managedBy, "win-service");
  assert.equal(form.serviceName, "st-demo-svc");
  assert.equal(form.scmFlavor, "nssm");
  assert.equal(form.nssmPath, "C:\\tools\\nssm.exe");
  assert.equal(form.control.privilege, "system");
  assert.deepEqual(form.control.restart.args, ["restart", "st-demo-svc"]);
});

test("win32: native SCM service -> sc control", async () => {
  clearSystemCmdCache();
  const form = await detectSelfRunForm({
    pid: 900,
    platform: "win32",
    env: WIN_ENV,
    isFile: (p) => p.toLowerCase().startsWith("c:\\"),
    run: winRunner(JSON.stringify([{ Name: "mysvc", State: "Running", PathName: "C:\\apps\\node.exe C:\\apps\\server.js" }])),
  });
  assert.equal(form.scmFlavor, "native");
  assert.equal(form.nssmPath, null);
  assert.deepEqual(form.control.stop.args, ["stop", "mysvc"]);
});

test("win32: sshd ancestor excluded -> no false SCM attribution (regression)", async () => {
  clearSystemCmdCache();
  const script = buildWinServiceProbeScript(900);
  assert.ok(script.includes("sshd.exe"), "sshd.exe must sit in the exclusion list");
  assert.ok(script.includes("svchost.exe"), "svchost.exe exclusion preserved");
  assert.equal(extractExecutablePath('"C:\\tools\\nssm.exe" run x'), "C:\\tools\\nssm.exe");
  assert.equal(extractExecutablePath("C:\\apps\\node.exe server.js"), "C:\\apps\\node.exe");
});

test("win32: schtasks vbs indirect layer matched via action-file content (port + entry key)", async () => {
  clearSystemCmdCache();
  const form = await detectSelfRunForm({
    pid: 900,
    platform: "win32",
    env: WIN_ENV,
    run: winRunner(""), // no SCM service owns us
    isFile: (p) => p.toLowerCase().endsWith("schtasks.exe"),
    port: 30180,
    launch: { cmd: "D:\\apps\\nodejs\\node.exe", args: ["D:\\demo\\bin\\st-demo-service.mjs"], cwd: "D:\\demo" },
    scheduledTasks: () => [
      { task: "\\demo\\mock", action: "wscript.exe //B D:\\demo\\start.vbs", actionFile: "D:\\demo\\start.vbs" },
      { task: "\\Microsoft\\Windows\\Something\\Unrelated", action: "C:\\Windows\\notepad.exe -p 30180", actionFile: undefined },
    ],
    readFile: (p) => (p === "D:\\demo\\start.vbs"
      ? 'CreateObject("Wscript.Shell").Run "node D:\\demo\\bin\\st-demo-service.mjs -p 30180", 0'
      : null),
  });
  assert.equal(form.kind, "win-task");
  assert.equal(form.managedBy, "win-task");
  assert.equal(form.serviceName, "\\demo\\mock");
  assert.deepEqual(form.control.stop.args, ["/end", "/tn", "\\demo\\mock"]);
});

test("win32: ambiguous schtasks matches -> serviceName withheld + hint", async () => {
  clearSystemCmdCache();
  const vbs = 'Run "node st-demo-service.mjs -p 30180"';
  const form = await detectSelfRunForm({
    pid: 900,
    platform: "win32",
    env: WIN_ENV,
    run: winRunner(""),
    port: 30180,
    launch: { cmd: "node", args: ["st-demo-service.mjs"], cwd: "D:\\demo" },
    scheduledTasks: () => [
      { task: "\\demo\\mock-a", action: "wscript.exe D:\\demo\\a.vbs", actionFile: "D:\\demo\\a.vbs" },
      { task: "\\demo\\mock-b", action: "wscript.exe D:\\demo\\b.vbs", actionFile: "D:\\demo\\b.vbs" },
    ],
    readFile: () => vbs,
  });
  assert.equal(form.kind, "win-task");
  assert.equal(form.serviceName, null);
  assert.equal(form.control, null);
  assert.ok((form.hints || []).some((h) => h.includes("ambiguous")));
});

// ---- persistServiceEnv ----------------------------------------------------------

test("persistServiceEnv: systemd drop-in written + daemon-reload run", async () => {
  const calls = { reload: 0, writes: [], dirs: [] };
  const r = await persistServiceEnv(
    "linux",
    { kind: "systemd", serviceName: "pi-web-dev.service" },
    42,
    { DEMO_TAG: "blue" },
    {
      run: async () => { calls.reload++; return { code: 0, stdout: "", stderr: "" }; },
      ensureDir: (d) => calls.dirs.push(d),
      writeText: (p, data) => calls.writes.push([p, data]),
    },
  );
  assert.equal(r.ok, true);
  assert.equal(r.unit, "pi-web-dev.service");
  assert.deepEqual(calls.dirs, ["/etc/systemd/system/pi-web-dev.service.d"]);
  assert.match(calls.writes[0][0], /aiti-override\.conf$/);
  assert.ok(calls.writes[0][1].includes('Environment="DEMO_TAG=blue"'));
  assert.equal(calls.reload, 1);
});

test("persistServiceEnv: non-systemd linux form -> honest refusal with hint", async () => {
  const r = await persistServiceEnv("linux", { kind: "manual" }, 1, { A: "b" }, {
    run: async () => ({ code: 0, stdout: "", stderr: "" }),
    ensureDir: () => {},
    writeText: () => {},
  });
  assert.equal(r.ok, false);
  assert.ok(r.hint);
});

test("persistServiceEnv: NSSM read-modify-write AppEnvironmentExtra", async () => {
  const seen = [];
  const nssm = "C:\\tools\\nssm.exe";
  const r = await persistServiceEnv(
    "win32",
    { kind: "windows-service", serviceName: "st-demo-svc" },
    900,
    { DEMO_TAG: "green" },
    {
      run: async (cmd, args) => {
        seen.push([cmd, args]);
        if (args[0] === "get") return { code: 0, stdout: "EXISTING=1\r\n", stderr: "" };
        return { code: 0, stdout: "", stderr: "" };
      },
      serviceOwner: async () => ({ name: "st-demo-svc", pathName: `"${nssm}" run st-demo-svc` }),
    },
  );
  assert.equal(r.ok, true);
  assert.equal(r.serviceName, "st-demo-svc");
  const setCall = seen.find(([c, a]) => a[0] === "set");
  assert.ok(setCall, "nssm set must run");
  assert.equal(setCall[0], nssm, "the discovered nssm binary is used (manual registrations work)");
  assert.ok(setCall[1].includes("EXISTING=1"), "existing env preserved (read-modify-write)");
  assert.ok(setCall[1].includes("DEMO_TAG=green"));
});

test("persistServiceEnv: native SCM -> honest refusal (no per-service env)", async () => {
  const r = await persistServiceEnv(
    "win32",
    { kind: "windows-service", serviceName: "native-svc" },
    900,
    { A: "b" },
    {
      run: async () => ({ code: 0, stdout: "", stderr: "" }),
      serviceOwner: async () => ({ name: "native-svc", pathName: "C:\\apps\\node.exe server.js" }),
    },
  );
  assert.equal(r.ok, false);
  assert.ok(r.error.includes("native SCM"));
  assert.ok(r.hint);
});
