import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync, existsSync, readdirSync, rmSync } from "fs";
import { execFileSync } from "child_process";
import { createServer } from "net";
import { homedir, platform } from "os";
import { dirname, join } from "path";
import { validateSiteName } from "./sites.ts";

/**
 * auth-only mode setup and artifact generation.
 *
 * `authsetup` fixes the admin port / auth port / basePath / site (storage location) once,
 * writes the config to `configDir/auth/<base>.json`, and generates:
 *   - `~/.local/bin/auth-admin-<base>.sh/.bat`   web admin UI (calls user/site)
 *   - `~/.local/bin/auth-server-<base>.sh/.bat`  auth-only service (can be put under systemd)
 *   - `configDir/auth/nginx-auth-<base>.conf`    nginx auth_request integration fragment
 *   - `configDir/auth/auth-server-<base>.service` systemd unit (--with-systemd)
 *
 * `<base>` = basePath without the leading slash (e.g. /nhgf → "nhgf") — scripts and configs carry the basePath,
 * so multiple configurations are isolated by construction (each basePath gets its own ports + site storage).
 */

export interface AuthSetupConfig {
  /** basePath without the leading slash (e.g. "nhgf") — prefix for file/script names. */
  base: string;
  /** Auth service basePath (e.g. "/nhgf"), the path prefix for nginx login pages/probes. */
  basePath: string;
  /** Auth realm / storage location (e.g. "rfgu") — the isolated portal user-store directory. */
  site: string;
  /** Web admin UI port (`st ui`). */
  adminPort: number;
  /** Auth-only service port (the nginx auth_request upstream). */
  authPort: number;
  /** Auth service listen address (default 127.0.0.1). */
  listen: string;
  policy: "one_factor" | "two_factor" | "deny";
  configDir: string;
  cacheDir: string;
}

const LETTERS = "abcdefghijklmnopqrstuvwxyz";

/** Random lowercase letter string (for basePath/site; no digits, so it cannot be confused with a port). */
export function randomLabel(len = 4): string {
  let out = "";
  for (let i = 0; i < len; i++) out += LETTERS[Math.floor(Math.random() * LETTERS.length)];
  return out;
}

/** Random basePath: "/" + 4-5 lowercase letters (e.g. /nhgf). */
export function randomBasePath(): string {
  return "/" + randomLabel(4 + Math.floor(Math.random() * 2));
}

/** Random site name (storage location, e.g. rfgu). */
export function randomSite(): string {
  return randomLabel(4 + Math.floor(Math.random() * 2));
}

/** Probe for a free local port (bind 0 → close → return the actual port). */
export async function pickFreePort(avoid = 0): Promise<number> {
  for (;;) {
    const p = await new Promise<number>((resolve, reject) => {
      const srv = createServer();
      srv.once("error", reject);
      srv.listen(0, "127.0.0.1", () => {
        const addr = srv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        srv.close(() => resolve(port));
      });
    });
    if (p !== avoid) return p;
  }
}

export function authDir(configDir: string): string {
  return join(configDir, "auth");
}

export function authConfigPath(configDir: string, base: string): string {
  return join(authDir(configDir), `${base}.json`);
}

/** Read `configDir/auth/<base>.json` (lenient: missing/broken → null). */
export function readAuthConfig(configDir: string, base: string): AuthSetupConfig | null {
  try {
    const raw = JSON.parse(readFileSync(authConfigPath(configDir, base), "utf8")) as Partial<AuthSetupConfig>;
    if (!raw || typeof raw !== "object" || !raw.basePath || !raw.site || !raw.authPort) return null;
    return {
      base: raw.base ?? raw.basePath.replace(/^\//, ""),
      basePath: raw.basePath,
      site: raw.site,
      adminPort: Number(raw.adminPort) || 0,
      authPort: Number(raw.authPort) || 0,
      listen: raw.listen ?? "127.0.0.1",
      policy: (raw.policy as AuthSetupConfig["policy"]) ?? "one_factor",
      configDir: raw.configDir ?? configDir,
      cacheDir: raw.cacheDir ?? "",
    };
  } catch {
    return null;
  }
}

/** List every configuration under configDir/auth/ (by base). */
export function listAuthConfigs(configDir: string): AuthSetupConfig[] {
  const dir = authDir(configDir);
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f: string) => f.endsWith(".json"))
    .map((f: string) => readAuthConfig(configDir, f.replace(/\.json$/, "")))
    .filter((c): c is AuthSetupConfig => c !== null);
}

/** Atomically write the config (tmp + rename, 0600). */
export function writeAuthConfig(configDir: string, cfg: AuthSetupConfig): void {
  const file = authConfigPath(configDir, cfg.base);
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(cfg, null, 2) + "\n", "utf8");
  try {
    chmodSync(tmp, 0o600);
  } catch {
    /* best-effort */
  }
  renameSync(tmp, file);
}

/** Remove `configDir/auth/<base>.json`. */
export function removeAuthConfig(configDir: string, base: string): void {
  rmSync(authConfigPath(configDir, base), { force: true });
}

/** Default executable script directory: Linux `~/.local/bin` (already on PATH); the user directory on Windows. */
export function defaultBinDir(): string {
  return platform() === "win32" ? homedir() : join(homedir(), ".local", "bin");
}

// ── script / nginx / systemd rendering ────────────────────────────

/** Resolve the CLI command the scripts call: prefer sts/service-tunnels from PATH (the bin names);
 *  otherwise the current process's node + cli entry (reliable for source checkouts and installed deployments). Returns a string the
 *  shell can exec directly (with quoting). */
export function resolveCliInvocation(cliPath = process.argv[1] ?? ""): string {
  const names = ["sts", "service-tunnels"];
  for (const n of names) {
    try {
      execFileSync("which", [n], { stdio: "ignore" });
      return n;
    } catch {
      // next
    }
  }
  if (cliPath && /[\/\\]cli\.(js|mjs|ts)$/.test(cliPath)) {
    return `node "${cliPath}"`;
  }
  return "sts";
}


/** bash admin UI script (`st ui`). */
export function renderAdminBash(cfg: AuthSetupConfig, cli = "st"): string {
  return `#!/usr/bin/env bash
# service-tunnels auth-only mode · web admin UI (base=${cfg.base}, site=${cfg.site})
# Adjust users / sites. Once done, start auth-server-${cfg.base} (the auth service).
# This UI does not stay resident while the auth service runs — close it with Ctrl-C when finished.
set -euo pipefail
exec ${cli} ui --port ${cfg.adminPort} --config-dir "${cfg.configDir}" --cache-dir "${cfg.cacheDir}"
`;
}

/** bash auth service script (`st authonly start`; foreground, so systemd Type=simple can use it directly). */
export function renderServerBash(cfg: AuthSetupConfig, cli = "st"): string {
  return `#!/usr/bin/env bash
# service-tunnels auth-only mode · auth service (base=${cfg.base}, site=${cfg.site})
# Runs in the foreground: nginx auth_request upstream + login pages. No admin UI (safer).
# systemd: ExecStart=$(basename "$0")   (Type=simple)
set -euo pipefail
exec ${cli} authonly start --port ${cfg.authPort} --base-path ${cfg.basePath} --site ${cfg.site} \\
  --listen ${cfg.listen} --policy ${cfg.policy} \\
  --config-dir "${cfg.configDir}" --cache-dir "${cfg.cacheDir}"
`;
}

/** Windows bat admin UI script. */
export function renderAdminBat(cfg: AuthSetupConfig, cli = "st"): string {
  return `@echo off
REM service-tunnels auth-only mode - web admin UI (base=${cfg.base}, site=${cfg.site})
REM Adjust users / sites. Once done, run auth-server-${cfg.base}.bat (the auth service).
${cli} ui --port ${cfg.adminPort} --config-dir "${cfg.configDir}" --cache-dir "${cfg.cacheDir}"
`;
}

/** Windows bat auth service script. */
export function renderServerBat(cfg: AuthSetupConfig, cli = "st"): string {
  return `@echo off
REM service-tunnels auth-only mode - auth service (base=${cfg.base}, site=${cfg.site})
REM Runs in the foreground: nginx auth_request upstream + login pages. No admin UI.
${cli} authonly start --port ${cfg.authPort} --base-path ${cfg.basePath} --site ${cfg.site} --listen ${cfg.listen} --policy ${cfg.policy} --config-dir "${cfg.configDir}" --cache-dir "${cfg.cacheDir}"
`;
}

/** nginx auth_request integration fragment (replaces authelia's auth_request config).
 *  Drop it into the protected app's server{} block. */
export function renderNginxFragment(cfg: AuthSetupConfig): string {
  const probe = `${cfg.basePath}/api/authz/auth-request`.replace(/^\//, "");
  return `# ── service-tunnels auth-only mode: replacement fragment for authelia ──
# base=${cfg.base}  site=${cfg.site}  auth upstream: ${cfg.listen}:${cfg.authPort}
# Put this into the protected app's server{} block.

# 1) auth_request probe (internal subrequest)
location = /${probe} {
    internal;
    proxy_pass http://${cfg.listen}:${cfg.authPort}/${probe};
    proxy_set_header Host $host;
    proxy_set_header Cookie $http_cookie;               # session checks need the cookie
    proxy_set_header X-Original-URL https://$host$request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
}

# 2) login page / 2FA / logout (direct, bypassing the probe)
location ${cfg.basePath} {
    proxy_pass http://${cfg.listen}:${cfg.authPort}${cfg.basePath};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}

# 3) protected app: unauthenticated 401 → 302 to the login page
location / {
    auth_request /${probe};
    error_page 401 = @st_auth_login;
    # …… your app's proxy_pass and other existing configuration …… 
}

location @st_auth_login {
    internal;
    return 302 https://$host${cfg.basePath}/login?next=$request_uri;
}
`;
}

/** systemd unit template (written to the out directory with --with-systemd). */
export function renderSystemdUnit(cfg: AuthSetupConfig, scriptPath: string): string {
  return `# install: sudo cp "$(basename $0)" /etc/systemd/system/  → point ExecStart at the real script path
[Unit]
Description=service-tunnels auth-only (base=${cfg.base}, site=${cfg.site})
After=network.target

[Service]
Type=simple
ExecStart=${scriptPath}
Restart=on-failure
RestartSec=2
# The auth-only service has no admin UI — to adjust users/sites, stop it and run auth-admin-${cfg.base}.

[Install]
WantedBy=multi-user.target
`;
}

/** fail2ban filter (reads 401/429 from the nginx access.log and counts by real client IP):
 *  complements portal's own per-IP banning — portal bans in-app sessions while fail2ban drops attacker IPs
 *  at the nginx layer (earlier interception, without letting requests reach the auth service).
 *  Install:
 *    sudo cp fail2ban-auth-<base>.conf  /etc/fail2ban/filter.d/st-auth-<base>.conf
 *    sudo cp jail.d line → /etc/fail2ban/jail.d/st-auth-<base>.conf
 *    sudo systemctl restart fail2ban
 *  Note: the access log must be at a layer where the real IP is visible (nginx edge or real_ip configured). */
export function renderFail2banFilter(cfg: AuthSetupConfig): string {
  return `# fail2ban filter: service-tunnels auth-only (base=${cfg.base}, site=${cfg.site})
# Matches login failures (401) and portal rate-limited (429) lines in the nginx access.log.
# The log format relies on nginx's default combined ($remote_addr - ... "POST ..." 401).
[Definition]
failregex = ^<HOST> -.*"(?:POST|GET) ${cfg.basePath}/login.*" (?:401|429)
            ^<HOST> -.*"(?:POST|GET) ${cfg.basePath}/login/2fa.*" (?:401|429)
datepattern = %%d/%%b/%%Y:%%H:%%M:%%S %%z
ignoreregex =
`;
}

/** fail2ban jail (5 attempts/10 minutes → 1 hour ban; aligned with portal MAX_RETRIES=5). */
export function renderFail2banJail(cfg: AuthSetupConfig): string {
  return `# fail2ban jail: service-tunnels auth-only (base=${cfg.base}, site=${cfg.site})
# Install: cp this file to /etc/fail2ban/jail.d/st-auth-${cfg.base}.conf  +  systemctl restart fail2ban
# Point the log path at your nginx access_log (this file assumes /var/log/nginx/access.log).
[st-auth-${cfg.base}]
enabled = true
port = http,https
filter = st-auth-${cfg.base}
logpath = /var/log/nginx/access.log
maxretry = 5
findtime = 600
bantime = 3600
# Ban action (iptables-multiport by default; firewallcmd-ipset is an option on cloud hosts)
action = %(action_mwl)s
`;
}

/** Windows service install script (install-service-<base>.bat): prefers nssm (auto-restart/logs),
 *  falls back to `sc.exe create` when nssm is missing (runs cli.js with node). Run as administrator.
 *  The matching uninstall-service-<base>.bat removes it. cliPath = absolute cli.js path (node runs it directly). */
export function renderWindowsServiceInstall(cfg: AuthSetupConfig, cliPath = ""): string {
  const svc = `st-authonly-${cfg.base}`;
  const args = `authonly start --port ${cfg.authPort} --base-path ${cfg.basePath} --site ${cfg.site} --listen ${cfg.listen} --policy ${cfg.policy} --config-dir \"${cfg.configDir}\" --cache-dir \"${cfg.cacheDir}\"`;
  return `@echo off
REM service-tunnels auth-only mode - Windows service install (base=${cfg.base}, site=${cfg.site})
REM Run this script as administrator. Uninstall: uninstall-service-${cfg.base}.bat
setlocal
set SVC=${svc}
set NODE=node
where node >nul 2>nul || (echo [ERR] node is not on PATH && exit /b 1)
set CLI=${cliPath.replace(/\\/g, "\\\\")}

REM prefer nssm (auto-restart + log redirection)
where nssm >nul 2>nul
if %errorlevel%==0 (
  echo [nssm] installing service %SVC% ...
  nssm install %SVC% "%NODE%" "%CLI%" ${args}
  nssm set %SVC% AppStdout "%ProgramData%\\service-tunnels\\authonly-${cfg.base}.out.log"
  nssm set %SVC% AppStderr "%ProgramData%\\service-tunnels\\authonly-${cfg.base}.err.log"
  nssm set %SVC% Start SERVICE_AUTO_START
  nssm start %SVC%
  goto :done
)

REM fall back to sc.exe (node runs directly, no auto-restart/log redirection)
set SVCBIN="%NODE%" "%CLI%"
sc create %SVC% binPath= "%SVCBIN%" start= auto DisplayName= "service-tunnels auth-only ${cfg.base}"
sc description %SVC% "service-tunnels auth-only (base=${cfg.base}, site=${cfg.site})"
sc start %SVC%

:done
sc query %SVC% | findstr STATE
echo Service %SVC% installed. For nginx auth_request integration see out/nginx-auth-${cfg.base}.conf
exit /b 0
`;
}

/** Windows service uninstall script (uninstall-service-<base>.bat). */
export function renderWindowsServiceUninstall(cfg: AuthSetupConfig): string {
  const svc = `st-authonly-${cfg.base}`;
  return `@echo off
REM service-tunnels auth-only mode - Windows service uninstall (base=${cfg.base})
REM Run this script as administrator.
setlocal
set SVC=${svc}
sc stop %SVC% >nul 2>nul
where nssm >nul 2>nul && (nssm remove %SVC% confirm) || (sc delete %SVC%)
sc query %SVC% >nul 2>nul
if %errorlevel%==0 (echo [ERR] service still exists, check manually) else (echo Service %SVC% uninstalled)
exit /b 0
`;
}

/** Default artifact directory: non-executable artifacts (nginx/systemd/config) default to configDir/auth. */
export function defaultOutDir(configDir: string): string {
  return authDir(configDir);
}
