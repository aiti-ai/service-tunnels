/**
 * Local firewall opening (a prerequisite for portmap deployments).
 *
 * A real lesson (external connectivity testing): once router UPnP DNAT exists, if the local firewall (ufw/
 * iptables) does not allow inbound `LAN IP:transportPort`, packets from the external source (the internet)
 * never reach the transport — the mapping "looks successful but is unreachable". A portmap expose must close the loop
 * over the local firewall: check → try to open → report and roll back on failure.
 *
 * npm research conclusion (2026-08): there is no reliable firewall port-opening package — iptables@0.0.4 (last
 * updated 2012), iptables2@0.2.0 (equally stale), nftables-napi (native binding, against the
 * zero-dependency rule). A self-implemented ~150 lines matches the project's constraints.
 */
import { execFile, spawn } from "node:child_process";
import { isIpv6Host } from "../net-utils.ts";

export type FirewallBackend = "ufw" | "firewalld" | "iptables" | "pfctl" | "windows" | "none" | "unsupported";

export interface FirewallCheck {
  backend: FirewallBackend;
  /** Whether the port is already open (from the local firewall's point of view). */
  allowed: boolean;
  /** Details of the detected firewall backend (for messages). */
  detail?: string;
}

export interface FirewallOpenResult {
  backend: FirewallBackend;
  /** Whether opening has been ensured (true = already open, or opened successfully this time). */
  ensured: boolean;
  detail?: string;
}

function run(cmd: string, args: string[], timeoutMs = 8000): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    // Windows .cmd/.bat cannot be spawned directly — run them through the shell
    const shell = process.platform === "win32" && /\.(cmd|bat)$/i.test(cmd);
    execFile(cmd, args, { timeout: timeoutMs, ...(shell ? { shell: true } : {}) }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

/** sudo -n (non-interactive): never prompts for a password and never hangs; fails immediately without passwordless sudo. */
const SUDO_TIMEOUT = 10_000;
async function sudoRun(args: string[], timeoutMs = SUDO_TIMEOUT): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  return run("sudo", ["-n", ...args], timeoutMs);
}

const SYS_BINS = new Map([
  ["ufw", ["/usr/sbin/ufw", "/sbin/ufw"]],
  ["firewall-cmd", ["/usr/sbin/firewall-cmd", "/bin/firewall-cmd"]],
  ["iptables", ["/usr/sbin/iptables", "/sbin/iptables"]],
  ["ip6tables", ["/usr/sbin/ip6tables", "/sbin/ip6tables"]],
  ["pfctl", ["/sbin/pfctl"]],
]);

/** Resolve a command's full path: PATH → common system directories (ufw/iptables are usually not on a normal user's PATH). */
async function resolveCmd(name: string): Promise<string | null> {
  if (process.platform === "win32") {
    // Windows: `where` instead of `which`; look for both .cmd and .exe on PATH
    const w = await run("where", [name]);
    if (w.ok && w.stdout.trim()) return w.stdout.trim().split(/\r?\n/)[0]!;
    const w2 = await run("where", [`${name}.cmd`]);
    if (w2.ok && w2.stdout.trim()) return w2.stdout.trim().split(/\r?\n/)[0]!;
    return null;
  }
  const w = await run("which", [name]);
  if (w.ok) return name;
  for (const p of SYS_BINS.get(name) ?? []) {
    const t = await run("test", ["-x", p]);
    if (t.ok) return p;
  }
  return null;
}

/** Detect the local firewall backend (order: ufw → iptables → pfctl). */
export async function detectFirewall(): Promise<FirewallBackend> {
  // ufw/firewall-cmd/iptables usually live in /usr/sbin or /sbin (absent from a normal user's PATH) —
  // fall back to probing the common paths when which finds nothing.
  const found = async (names: string[]): Promise<boolean> => {
    for (const n of names) {
      const r = await run("which", [n]);
      if (r.ok) return true;
      for (const p of ["/usr/sbin", "/sbin", "/usr/local/sbin"]) {
        const t = await run("test", ["-x", `${p}/${n}`]);
        if (t.ok) return true;
      }
    }
    return false;
  };
  if (await found(["ufw"])) return "ufw";
  if (await found(["firewall-cmd"])) return "firewalld";
  // Family-agnostic backends (ufw/firewalld manage v4+v6 together); bare iptables needs an address-family
  // choice: iptables (v4) / ip6tables (v6) — v4 first; only v6-only hosts may have just ip6tables.
  if (await found(["iptables"]) || await found(["ip6tables"])) return "iptables";
  if (await found(["pfctl"])) return "pfctl";
  // Windows: netsh advfirewall (F13 — a Windows backend is mandatory when ufw/iptables/pfctl are absent,
  // otherwise every portmap expose fails on Windows)
  if (process.platform === "win32") {
    const ns = await run("netsh", ["advfirewall", "firewall", "show", "rule", "name=all"], 5000);
    if (ns.ok) return "windows";
    const w = await run("where", ["netsh"]);
    if (w.ok) return "windows";
  }
  return "none";
}

/**
 * Whether an interactive desktop is available (Windows: explorer.exe running = a logged-in desktop; services/headless sessions have none).
 * Used for logging/degradation decisions: with a desktop the user can act manually; without one (service) degrade quietly
 * and never attempt anything that could raise a UAC prompt (calling netsh via execFile does not prompt anyway — only
 * ShellExecute runas does, and this implementation does not take that path).
 */
export async function hasDesktop(): Promise<boolean> {
  if (process.platform === "win32") {
    // Key point: whether this process can interact with the desktop (and thus trigger a UAC prompt) — not "does the system have an explorer".
    // [Environment]::UserInteractive is the standard .NET check: whether the process's window station
    // is WinSta0. Processes started by a service (session 0)/SSH/scheduled task → False, even if somebody
    // is RDP-logged in on the same machine (explorer.exe running) — that is their session.
    const r = await run(
      "powershell",
      ["-NoProfile", "-NonInteractive", "-Command", "[Environment]::UserInteractive"],
      5000,
    );
    return r.ok && /True/i.test(r.stdout);
  }
  if (process.platform === "darwin") {
    // macOS: launchctl managername — "Aqua" = a GUI login session (interactive),
    // "System" = a launchd daemon (no desktop interaction even with a logged-in user). macOS has no DISPLAY.
    const r = await run("launchctl", ["managername"], 5000);
    return r.ok && /Aqua/i.test(r.stdout);
  }
  // Linux: services (systemd) have no DISPLAY; treat it as interactive only with an X/Wayland session
  return Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
}

/**
 * Execute a firewall command to completion (async spawn — the event loop keeps running).
 * Returns true only when it exited 0. The old fire-and-forget helper returned
 * `ensured: true` even when the command could not run at all (no passwordless sudo),
 * which made portmap/ipv6 exposes report a reachable URL while the firewall still
 * blocked the port and disabled the documented fail-closed rollback.
 */
function runFirewall(cmd: string, args: string[], sudo = false): Promise<boolean> {
  const realCmd = sudo ? "sudo" : cmd;
  const realArgs = sudo ? ["-n", ...(cmd ? [cmd, ...args] : args)] : args;
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      resolve(ok);
    };
    try {
      const child = spawn(realCmd, realArgs, { stdio: "ignore", windowsHide: true });
      const timer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          /* gone */
        }
        finish(false);
      }, SUDO_TIMEOUT + 5_000);
      timer.unref?.();
      child.once("error", () => {
        clearTimeout(timer);
        finish(false);
      });
      child.once("exit", (code) => {
        clearTimeout(timer);
        finish(code === 0);
      });
    } catch {
      finish(false);
    }
  });
}

/** Pick the iptables/ip6tables binary: v6 addresses → ip6tables (IPv6 rules live in a separate
 *  ip6tables table), otherwise iptables. Only the bare iptables backend needs the family branch (ufw/
 *  firewalld manage both families). */
async function resolveIpTablesBin(ip: string): Promise<string | null> {
  const v6 = isIpv6Host(ip);
  const p = await resolveCmd(v6 ? "ip6tables" : "iptables");
  if (p) return p;
  // v6 but only iptables on the host? The rule would go into the v4 table and have no effect on v6 — fail loudly instead of silently.
  if (v6) return null;
  return p;
}

/** Loopback needs no inbound allow rule (ufw/iptables accept `lo` before the rule
 *  chain). Adding one is a no-op that only accumulates junk rules — tests and the
 *  ::1/127.0.0.1 portmap simulation used to leave hundreds of them behind. */
function isLoopbackAddr(ip: string): boolean {
  const h = String(ip ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "127.0.0.1" || h === "::1" || h === "::ffff:127.0.0.1" || h === "localhost";
}

/** Check whether `ip:port` (inbound, any source) is already open in the local firewall. */
export async function checkFirewall(ip: string, port: number, backend?: FirewallBackend): Promise<FirewallCheck> {
  if (isLoopbackAddr(ip)) return { backend: backend ?? "none", allowed: true, detail: "loopback — no firewall rule needed" };
  const b = backend ?? (await detectFirewall());
  if (b === "ufw") {
    // ufw status needs root (a normal user gets "You need to be root") — run it directly first, then fall back to sudo -n.
    const cmd = await resolveCmd("ufw");
    if (!cmd) return { backend: "ufw", allowed: false, detail: "ufw detected but not executable" };
    let r = await run(cmd, ["status"]);
    if (!r.ok) {
      r = await sudoRun([cmd, "status"]);
      if (!r.ok) {
        return { backend: "ufw", allowed: false, detail: `cannot read ufw status (needs root): ${r.stderr.trim() || "passwordless sudo unavailable"}` };
      }
    }
    // Line-level match (ufw column alignment/on-interface/trailing spaces are unreliable): contains `<port>/tcp` and ALLOW means open.
    const allowed = r.stdout.split("\n").some((l) => l.includes(`${port}/tcp`) && l.includes("ALLOW"));
    return { backend: "ufw", allowed, detail: allowed ? "ufw allows" : "ufw blocks (or no rule)" };
  }
  if (b === "firewalld") {
    // Zone model: port dimension (not bound to an IP) — `--query-port=<port>/tcp` exiting 0 = open.
    const cmd = await resolveCmd("firewall-cmd");
    if (!cmd) return { backend: "firewalld", allowed: false, detail: "firewall-cmd detected but not executable" };
    const r = await run(cmd, [`--query-port=${port}/tcp`]);
    if (r.ok) return { backend: "firewalld", allowed: true, detail: "firewalld allows" };
    return { backend: "firewalld", allowed: false, detail: "firewalld blocks (or zone not active)" };
  }
  if (b === "iptables") {
    // iptables -C checks whether INPUT has an ACCEPT for dport=port (any source). With a DROP policy the
    // rule also has to be in the ufw chain; here "a rule with an ACCEPT for the target port exists" is the criterion.
    // v6 addresses → ip6tables (v4 table rules have no effect on v6 traffic).
    const cmd = await resolveIpTablesBin(ip);
    if (!cmd) return { backend: "iptables", allowed: false, detail: "iptables/ip6tables detected but not executable for this address family" };
    const r = await run(cmd, ["-C", "INPUT", "-p", "tcp", "--dport", String(port), "-j", "ACCEPT"]);
    if (r.ok) return { backend: "iptables", allowed: true, detail: `${cmd} ACCEPT rule exists` };
    // Also query the ufw-managed chains (when ufw is present, iptables rules hide in ufw-user-input and friends)
    const ufwChain = await run(cmd, ["-C", "ufw-user-input", "-p", "tcp", "--dport", String(port), "-j", "ACCEPT"]);
    return { backend: "iptables", allowed: ufwChain.ok, detail: ufwChain.ok ? "ufw-user-input allows" : "no ACCEPT rule" };
  }
  if (b === "pfctl") {
    // macOS: pf is **disabled by default** (Disabled) — no firewall interception, inbound ports are naturally reachable,
    // so treat it as open. Only a pf that is Enabled needs rule parsing (and matching rules is too brittle — best effort).
    const cmd = await resolveCmd("pfctl");
    if (!cmd) return { backend: "pfctl", allowed: false, detail: "pfctl detected but not executable" };
    const info = await run(cmd, ["-s", "info"]);
    const enabled = /Status:\s+Enabled/i.test(info.stdout);
    if (!enabled) return { backend: "pfctl", allowed: true, detail: "pf disabled — no firewall filtering (macOS default)" };
    const r = await run(cmd, ["-sr"]);
    const allowed = r.ok && new RegExp(`dport\\s*=\\s*${port}`).test(r.stdout);
    return { backend: "pfctl", allowed, detail: allowed ? "pf anchor rule allows" : "pf enabled but no explicit allow for this port" };
  }
  if (b === "windows") {
    // netsh advfirewall: the rule named service-tunnels:<port> exists → open (we created it,
    // the name is the identity). Note (F15): (1) netsh show exits 0 even with no matching rule — the output must be parsed,
    // not the exit code; (2) the output is localized (zh-CN: "已启用: 是") — matching only the English
    // Enabled/Yes is not enough, so a rule that exists with an enabled field other than "no" counts as open.
    const r = await run("netsh", ["advfirewall", "firewall", "show", "rule", `name=service-tunnels:${port}`], 8000);
    const hasRule = r.ok && r.stdout.includes(`service-tunnels:${port}`);
    const disabled =
      /(?:已启用|Enabled)\s*[:：]\s*(?:否|No)/i.test(r.stdout);
    const allowed = hasRule && !disabled;
    return {
      backend: "windows",
      allowed,
      detail: allowed ? "netsh rule allows" : "netsh: no service-tunnels rule (or disabled)",
    };
  }
  return { backend: "none", allowed: false, detail: "no firewall backend detected" };
}

/** Open `ip:port` for inbound traffic. Returns ensured=false + detail explaining the failure (permissions, etc.). */
export async function openFirewall(ip: string, port: number, backend?: FirewallBackend): Promise<FirewallOpenResult> {
  if (isLoopbackAddr(ip)) return { backend: backend ?? "none", ensured: true, detail: "loopback — no firewall rule needed" };
  const b = backend ?? (await detectFirewall());
  // Idempotent: check first; return immediately when already open.
  const check = await checkFirewall(ip, port, b);
  if (check.allowed) return { backend: b, ensured: true, detail: "already allowed" };

  // Resolve the command once (ufw/iptables may be in /usr/sbin, absent from a normal user's PATH)
  const bin = await resolveCmd(b === "ufw" ? "ufw" : b === "firewalld" ? "firewall-cmd" : b === "iptables" ? "iptables" : "pfctl");
  // Probe passwordless sudo once (-n true); when unavailable, give the manual command instead.
  const sudoAvailable = (await sudoRun(["true"])).ok;

  // Every backend is uniformly async fire-and-forget: spawn returns immediately (never blocking the expose flow),
  // and checkFirewall confirms the rule eventually takes effect. Without admin/sudo the command fails —
  // no UAC prompt is raised (spawn does not go through ShellExecute runas), so service scenarios (no desktop) are safe too.
  const desktop = await hasDesktop();
  const desktopNote = desktop ? "desktop: yes" : "desktop: no — service mode, no interactive prompt";

  if (b === "windows") {
    const addArgs = ["advfirewall", "firewall", "add", "rule", `name=service-tunnels:${port}`, "dir=in", "action=allow", "protocol=TCP", `localport=${port}`];
    const ok = await runFirewall("netsh", addArgs);
    return {
      backend: "windows",
      ensured: ok,
      detail: ok
        ? `netsh add rule applied (${desktopNote})`
        : `netsh add rule FAILED (needs administrator) — manual: netsh advfirewall firewall add rule name="service-tunnels:${port}" dir=in action=allow protocol=TCP localport=${port}`,
    };
  }
  // root (uid 0) needs no sudo; only non-root with passwordless sudo gets -n
  const needSudo = process.platform !== "win32" && process.getuid?.() !== 0 && sudoAvailable;
  if (b === "ufw") {
    const args = ["allow", "in", "to", ip, "port", String(port), "proto", "tcp"];
    const ok = await runFirewall(bin ?? "ufw", args, needSudo);
    return {
      backend: "ufw",
      ensured: ok,
      detail: ok
        ? `ufw allow applied (${desktopNote})`
        : `ufw allow FAILED (needs root or passwordless sudo) — manual: sudo ufw allow in to ${ip} port ${port} proto tcp`,
    };
  }
  if (b === "firewalld") {
    const addArgs = ["--permanent", `--add-port=${port}/tcp`];
    const addOk = await runFirewall(bin ?? "firewall-cmd", addArgs, needSudo);
    const reloadOk = addOk ? await runFirewall(bin ?? "firewall-cmd", ["--reload"], needSudo) : false;
    const ok = addOk && reloadOk;
    return {
      backend: "firewalld",
      ensured: ok,
      detail: ok
        ? `firewall-cmd --permanent --add-port=${port}/tcp + reload applied (${desktopNote})`
        : `firewall-cmd add/reload FAILED (needs root or passwordless sudo) — manual: sudo firewall-cmd --permanent --add-port=${port}/tcp && sudo firewall-cmd --reload`,
    };
  }
  if (b === "iptables") {
    const ipt = await resolveIpTablesBin(ip);
    if (!ipt) {
      return {
        backend: "iptables",
        ensured: false,
        detail: `no ${isIpv6Host(ip) ? "ip6tables" : "iptables"} binary for this address family — manual: sudo ${isIpv6Host(ip) ? "ip6tables" : "iptables"} -I INPUT 1 -p tcp --dport ${port} -j ACCEPT`,
      };
    }
    const args = ["-I", "INPUT", "1", "-p", "tcp", "--dport", String(port), "-j", "ACCEPT", "-m", "comment", "--comment", `service-tunnels:${port}`];
    const ok = await runFirewall(ipt, args, needSudo);
    return {
      backend: "iptables",
      ensured: ok,
      detail: ok
        ? `${ipt} ACCEPT ${port} applied (${desktopNote})`
        : `${ipt} insert FAILED (needs root or passwordless sudo) — manual: sudo ${ipt} -I INPUT 1 -p tcp --dport ${port} -j ACCEPT`,
    };
  }
  if (b === "pfctl") {
    // pf Disabled (the macOS default) → no interception, nothing to open. Enabled → manual anchor rules required
    // (editing pf.conf needs root and has complex syntax, so it is not automated — a manual hint is given).
    const info = await run("pfctl", ["-s", "info"], 5000);
    if (!/Status:\s+Enabled/i.test(info.stdout)) {
      return { backend: "pfctl", ensured: true, detail: "pf disabled — no firewall filtering (macOS default)" };
    }
    return {
      backend: "pfctl",
      ensured: false,
      detail: `macOS pf enabled — manual anchor rule required (sudo pfctl -a service-tunnels -f <(echo "pass in proto tcp from any to any port ${port}") && sudo pfctl -e)`,
    };
  }
  return { backend: "none", ensured: false, detail: "no firewall backend detected — cannot verify/open" };
}

/** Delete an open rule (cleanup of rules added by this mapping when stopping; delete-only, never throws — best effort). */
export async function removeFirewall(ip: string, port: number, backend?: FirewallBackend): Promise<void> {
  if (isLoopbackAddr(ip)) return; // no rule was ever added
  const b = backend ?? (await detectFirewall());
  const bin =
    b === "ufw" ? await resolveCmd("ufw")
    : b === "firewalld" ? await resolveCmd("firewall-cmd")
    : b === "iptables" ? await resolveIpTablesBin(ip)
    : b === "windows" ? await resolveCmd("netsh")
    : await resolveCmd("pfctl");
  if (!bin) return;
  // Note: sudo resets PATH (secure_path) — the sudo branch must use the command name rather than the resolved
  // absolute path; otherwise a test's PATH-injected fake is ignored, and non-standard paths on a real machine are not found.
  // The iptables backend picks the command name by address family (v6 → ip6tables).
  const iptName = b === "iptables" ? await resolveIpTablesBin(ip) : null;
  // The sudo branch must use bare command names (sudo resets PATH); v6 → ip6tables, v4 → iptables.
  const name = b === "ufw" ? "ufw" : b === "firewalld" ? "firewall-cmd" : b === "iptables" ? (isIpv6Host(ip) ? "ip6tables" : "iptables") : iptName ?? "iptables";
  const sudoOk = (await sudoRun(["true"])).ok;
  const tryRun = async (args: string[], sudo = false): Promise<void> => {
    try {
      if (sudo) await sudoRun([name, ...args]);
      else await run(bin, args);
    } catch { /* best effort */ }
  };
  if (b === "ufw") {
    const args = ["delete", "allow", "in", "to", ip, "port", String(port), "proto", "tcp"];
    if (sudoOk) await tryRun(args, true);
    else await tryRun(args);
  } else if (b === "firewalld") {
    if (sudoOk) {
      await tryRun(["--permanent", `--remove-port=${port}/tcp`], true);
      await tryRun(["--reload"], true);
    }
  } else if (b === "iptables") {
    const ipt = await resolveIpTablesBin(ip);
    if (!ipt) return;
    const args = ["-D", "INPUT", "-p", "tcp", "--dport", String(port), "-j", "ACCEPT", "-m", "comment", "--comment", `service-tunnels:${port}`];
    if (sudoOk) await tryRun(args, true);
    else await tryRun(args);
  } else if (b === "windows") {
    // Retry deletion twice: an async add (fire-and-forget) may land after the delete — deleting and then having it
    // added back. Retrying with a delay removes the race (the stop path does not need to be instant; it can wait a moment).
    for (let i = 0; i < 2; i++) {
      try {
        await run("netsh", ["advfirewall", "firewall", "delete", "rule", `name=service-tunnels:${port}`], 10_000);
      } catch { /* best effort */ }
      if (i === 0) await new Promise((r) => setTimeout(r, 500));
    }
  }
}
