import { spawn, type ChildProcess, execFileSync } from "child_process";
import { waitForChildExit } from "./process-wait.ts";
import { promises as dns } from "node:dns";
import { mkdirSync, writeFileSync, appendFileSync, chmodSync, existsSync } from "fs";
import { randomBytes } from "node:crypto";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { parseNodes } from "./phone-access/network.ts";
import {
  assertTailscalePortFree,
  buildTailscaleStartArgs,
  buildTailscaleStopArgs,
  readTailscaleStatus,
  runTailscale,
  tailscaleUrl,
  type TailscaleExternalInfo,
  type TailscaleMode,
} from "./tailscale.ts";
import { roleEnv } from "./marker.ts";
import { withSchemaI18nKeys } from "./i18n.ts";
import { validateTunnelConfig } from "./validation.ts";
import type { CliLoginSpec } from "./cli-login.ts";
import { bracketHost, formatHostPort, parseHostPort, unbracketHost } from "./net-utils.ts";
import {
  customTunnelTemplates,
  customTunnelParamSchemas,
  customTunnelParamSchema,
  isCustomTunnelType,
  resolveCustomCommand,
} from "./tunnels-custom.ts";

/**
 * Tunnel management — type-aware, state-persisted, tool-resolved.
 *
 * Every tunnel is a separate process (one per domain, started/stopped on
 * demand). Lifecycle: resolve tool (PATH > cache > download) → build command →
 * spawn with the tunnel role marker → buffer output → parse public URL →
 * report state. State (pid/url) mirrors to state.json so CLI restarts keep
 * showing URLs.
 *
 * Auth is NOT the tunnel's business: tunnels are pure transports to the local
 * nginx gateway port (design.md §5). `--auth` is applied at the gateway.
 */

export type TunnelType =
  | "ngrok"
  | "frpc"
  | "ssh"
  | "serveo"
  | "cloudflared"
  | "localtunnel"
  | "bore"
  | "natapp"
  | "devtunnel"
  | "easytier"
  | "tailscale"
  | "command";

export interface PhoneAccessInfo {
  /** Loopback setup page URL (short-lived random token; never a public URL). */
  setupUrl: string;
  /** Address the phone opens in its browser after EasyTier forwards it. */
  phoneUrl: string;
  phonePort: number;
  gatePort: number;
  user: string | null;
  pairing: boolean;
  nodes: string[];
  networkId?: string;
}

/** Which tunnel types can carry raw TCP (non-HTTP) traffic.
 *  - ngrok: `ngrok tcp <port>` ✓
 *  - ssh / serveo: `-R` raw forward ✓ (serveo is HTTP-oriented but the ssh
 *    transport is raw TCP)
 *  - frpc: `type = tcp` ✓
 *  - cloudflared free / localtunnel / bore: HTTP-only ✗
 *  - command: depends on the user's command (assume tcp-capable). */
export function tunnelSupportsTcp(type: string): boolean {
  // ngrok tcp, ssh -R, frpc tcp are raw-TCP capable. serveo is HTTP-only
  // (fixed `-R 80:` + https subdomain), localtunnel/cloudflared-free/bore are
  // HTTP. `command` depends on the user's command (assume capable), and so do
  // user-registered custom command tunnels (env SERVICE_TUNNELS_TUNNEL_COMMAND_*).
  return type === "ngrok" || type === "ssh" || type === "frpc" || type === "command" || isCustomTunnelType(type);
}

/**
 * cloudflared discovers its edge via SRV lookups
 * (_v2-origintunneld._tcp.argotunnel.com). CN networks and some router DNS
 * fail those lookups, which makes cloudflared exit before any tunnel is
 * established (the A records of the edge host still resolve there). When SRV
 * fails we pin the edge by domain — cloudflared resolves it itself, so no IP
 * list to maintain. Cache the probe (per process); override with
 * SERVICE_TUNNELS_CLOUDFLARED_EDGE=1 (always pin) / =0 (never pin).
 * Node 24 dropped the sync dns resolvers, so this is async (2s cap so a
 * hanging resolver can't stall tunnel startup).
 *
 * `SERVICE_TUNNELS_CLOUDFLARED_EDGE_IPVERSION` overrides the pinned-edge IP
 * family (default "4" for CN/dual-stack networks; "6" for IPv6-only hosts,
 * "auto" to let cloudflared decide).
 */
let cloudflaredEdgeCache: boolean | null = null;
export async function cloudflaredNeedsEdge(): Promise<boolean> {
  const force = process.env.SERVICE_TUNNELS_CLOUDFLARED_EDGE;
  if (force === "1") return true;
  if (force === "0") return false;
  if (cloudflaredEdgeCache === null) {
    cloudflaredEdgeCache = await Promise.race([
      dns.resolveSrv("_v2-origintunneld._tcp.argotunnel.com").then(() => false, () => true),
      new Promise<boolean>((r) => setTimeout(() => r(true), 2_000)),
    ]);
  }
  return cloudflaredEdgeCache;
}

/** `--edge` args for the cloudflared command when SRV discovery is broken. */
export async function cloudflaredEdgeArgs(): Promise<string[]> {
  if (!(await cloudflaredNeedsEdge())) return [];
  const v = (process.env.SERVICE_TUNNELS_CLOUDFLARED_EDGE_IPVERSION ?? "4").trim() || "4";
  const args = ["--edge", "region1.v2.argotunnel.com:7844"];
  if (v !== "auto") args.push("--edge-ip-version", v === "6" ? "6" : "4");
  return args;
}

/** Reset the SRV probe cache (tests). */
export function _resetCloudflaredEdgeCache(): void {
  cloudflaredEdgeCache = null;
}

export interface TunnelConfig {
  name: string;
  type: TunnelType;
  /** Local port the tunnel exposes (nginx gateway port in auth mode). */
  target?: number;
  /** SSH gateway domain (auth layer): when set, target is the gateway's SSH
   *  port and only key-authorized users can reach the service. */
  sshGateway?: string;
  /** Fixed public host (--domain / --subdomain / custom_domains). */
  domain?: string;
  /** Extra CLI args (passed through). */
  args?: string[];
  /** Forwarding protocol: "http"/"https" go through the nginx gateway
   *  (auth/logs); "tcp" is a raw direct tunnel (no gateway — only TCP-
   *  capable tunnel types: ngrok tcp, ssh, frpc tcp). */
  protocol?: "http" | "https" | "tcp";
  /** Tunnel server address. frpc: `host:port` (default 127.0.0.1:7000).
   *  bore: `--to` target (default bore.pub; control port 7835). */
  server?: string;
  /** frpc token / bore shared secret (`-s`, env SERVICE_TUNNELS_BORE_SECRET). */
  token?: string;
  /** frpc `server_port` — lets the operator keep host and port apart
   *  (`--set server=host --set serverPort=9999`) instead of `host:port`. */
  serverPort?: number;
  /** The address the operator actually publishes (their own reverse proxy in front
   *  of the tunnel). When set it is reported verbatim instead of guessing from the
   *  provider output — the honest answer for "my vhost does something else". */
  publicUrl?: string;
  /** frpc `subdomain` — the name frps expands with its own subDomainHost
   *  (frps: `subDomainHost = a.example.com` + `subdomain = app` →
   *  app.a.example.com). Preferred over custom_domains when the frps
   *  manages the zone. */
  subdomain?: string;
  /** command type: raw shell command. */
  cmd?: string;
  /** SSH server for type "ssh" (required) or "serveo" (default serveo.net). */
  host?: string;
  /** SSH username; prepended as `user@host` when set (ssh + serveo). */
  user?: string;
  /** SSH server port (`-p`, default 22 when unset → flag omitted). */
  port?: number;
  /** Local host the tunnel process dials for the app port — 127.0.0.1 by
   *  default; "::1" (or any reachable address) for apps bound to IPv6
   *  loopback only. Frpc `local_ip`, cloudflared `--url` host, ssh `-R`
   *  local side, and the synthesized ssh URL all honor this. */
  targetHost?: string;
  /** Remote port forwarded on the SSH server (`-R <remotePort>:127.0.0.1:<target>`);
   *  ssh only — serveo always uses 80. Defaults to `target`.
   *  bore: requested public port (`-p`, default 0 = server-assigned). */
  remotePort?: number;
  /** frps vhostHTTPPort — needed to build the public URL for an http proxy. */
  vhostPort?: number;
  /** devtunnel only: optional tunnel lifetime (e.g. "4h" / "2d"; 1h–30d).
   *  Empty = provider default; the tunnel also ends with the host process. */
  expiration?: string;
  /** tailscale only: access scope — "serve" (tailnet, default) or "funnel" (internet). */
  access?: "serve" | "funnel";
  /** tailscale only: HTTPS port (443 default, 8443 or 10000 for funnel). */
  httpsPort?: number;
  /** Extra env vars for the tunnel process, merged over process.env at spawn
   *  (e.g. `{ NGROK_AUTHTOKEN: "..." }` so ngrok authenticates). */
  env?: Record<string, string>;
  /** Explicit opt-in required by the daemon RPC boundary for dangerous types
   *  (`command` runs a raw shell command). Set by callers that surfaced the
   *  shell-command semantics to the user; enforced in daemon-server.ts. */
  dangerous?: boolean;
}

export interface TunnelInfo {
  name: string;
  type: TunnelType;
  running: boolean;
  pid: number | null;
  /** Public URL parsed from the tunnel's output. */
  url: string | null;
  lastOutput: string;
  error?: string;
  /** Local port the PROVIDER itself asks for — natapp keeps it in the tunnel
   *  settings on natapp.cn and forwards there, ignoring any local target. */
  declaredLocalPort?: number;
  /** easytier only: phone-access setup metadata (no network secret; served by
   *  the local setup page behind a random path token). */
  phoneAccess?: PhoneAccessInfo;
  /** tailscale only: external (tailscaled-managed) configuration details. */
  external?: TailscaleExternalInfo;
}

export interface TunnelPersistedState {
  pid: number;
  url: string | null;
  external?: TailscaleExternalInfo;
}

export interface TunnelManagerOptions {
  cacheDir: string;
  /** Persistent config directory (phone-access network key state). Defaults to cacheDir. */
  configDir?: string;
  /** Node executable used for node-based tunnel helpers (default process.execPath). */
  nodePath?: string;
  /** Resolve a tool binary (PATH > cache > download). */
  /** vars carries per-tunnel download values (natapp's authtoken is part of its URL). */
  resolveTool: (name: string, vars?: Record<string, string>) => Promise<string>;
  /** Extra env for tunnel processes (e.g. NGROK_AUTHTOKEN). */
  env?: Record<string, string>;
  log?: (line: string) => void;
  /** Emitted events: { type: "start"|"url"|"stop"|"error", name, url? }. */
  onEvent?: (evt: { type: "start" | "url" | "stop" | "error"; name: string; url?: string | null; error?: string }) => void;
  /** Called after a tunnel process spawns (pid registration for cleanup). */
  registerPid?: (role: string, pid: number) => void;
  /** ssh -R URL synthesis delay (ms). Default 11s = ConnectTimeout 10s + margin (an unreachable host that
   *  exits within that window never reports a URL, preventing false success). Reachable hosts need not wait the full time — tests/LANs
   *  can inject a small value so the URL appears within seconds. */
  sshUrlSynthDelayMs?: number;
}

/* Output patterns that invalidate an already-announced tunnel URL. */
const FATAL_TUNNEL_RE =
  /already_registered|已有相同隧道正在运行|status=error[^\n]*fatal=true|ERR_NGROK_4018|ERR_NGROK_105|Error unmarshaling QuickTunnel response|authtoken[^\n]{0,12}(?:错误|invalid|不正确)|Unauthorized tunnel creation access/i;

const OUTPUT_LIMIT = 8192;

/** Public URL inside tunnel output.
 *
 * Known tunnel domains always win. For built-in tools (cloudflared, ngrok,
 * localtunnel, frpc, ssh) output may contain doc/ToS links that are NOT the
 * tunnel (cloudflared prints "Terms of Use (https://www.cloudflare.com/...)"
 * and "by following: https://developers.cloudflare.com/..."), so the generic
 * any-URL fallback applies ONLY to user-supplied command tunnels where the
 * URL domain cannot be predicted.
 */
/** Probe a LOCAL port to decide http vs https (for ssh -R synth URLs). */
async function detectLocalScheme(port: number, host = "127.0.0.1", timeoutMs = 1500): Promise<"http" | "https"> {
  if (!port || port <= 0) return "http";
  const probe = (mod: "http" | "https") =>
    new Promise<boolean>((resolve) => {
      void import(mod).then(({ request }) => {
        const req = request({ host, port, path: "/", method: "GET", rejectUnauthorized: false, timeout: timeoutMs }, (r: { destroy(): void }) => {
          r.destroy();
          resolve(true);
        });
        req.on("error", () => resolve(false));
        req.on("timeout", () => { req.destroy(); resolve(false); });
        req.end();
      });
    });
  if (await probe("http")) return "http";
  if (await probe("https")) return "https";
  return "http";
}

/** Reserve a free loopback port (frpc admin API). The socket is closed immediately;
 *  frpc binds it a moment later — the window is tiny and a clash only costs one retry. */
async function freePortNumber(): Promise<number> {
  const { createServer } = await import("node:net");
  return await new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => (port ? resolve(port) : reject(new Error("no free port"))));
    });
  });
}

/** Ask frpc which address frps actually assigned. This is the only trustworthy
 *  answer when the zone lives on the frps (subdomain + subDomainHost) or the vhost
 *  port is not 80 — no guessing from the config. */
async function queryFrpcRemoteAddr(admin: { port: number; user: string; pass: string }, name: string): Promise<string | null> {
  try {
    const auth = Buffer.from(`${admin.user}:${admin.pass}`).toString("base64");
    const res = await fetch(`http://127.0.0.1:${admin.port}/api/status`, {
      headers: { authorization: `Basic ${auth}` },
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as Record<string, Array<{ name?: string; remote_addr?: string }>>;
    const proxyKey = name.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 40) || "tunnel";
    for (const [kind, list] of Object.entries(json)) {
      for (const item of list ?? []) {
        if (!item?.remote_addr) continue;
        if (item.name && item.name !== proxyKey) continue;
        return kind === "https" ? `https://${item.remote_addr}` : `http://${item.remote_addr}`;
      }
    }
    return null;
  } catch {
    return null;
  }
}

/** frpc prints no public URL — the address is determined by the frps config
 *  (vhostHTTPPort + custom_domains) or by the requested remote_port. Derive it from
 *  our own config once the client reports the proxy is up, instead of waiting 30s
 *  for a URL regex that can never match. */
function frpcUrl(cfg: TunnelConfig): string | null {
  const { host } = parseHostPort(cfg.server ?? process.env.SERVICE_TUNNELS_FRPC_SERVER ?? "");
  const vhostPort = cfg.vhostPort ?? 80;
  const withPort = !vhostPort || Number(vhostPort) === 80 ? "" : `:${vhostPort}`;
  if (cfg.protocol === "tcp") {
    const rp = cfg.remotePort ?? cfg.target;
    if (!host || !rp) return null;
    return `http://${host}:${rp}`;
  }
  const domain = cfg.domain;
  if (!domain || domain === "localhost") return null;
  return `http://${domain}${withPort}`;
}

export function extractTunnelUrl(output: string, type?: string): string | null {
  if (!output) return null;
  // Explicit URL declaration for shell-based tunnels (env-registered custom
  // types + the built-in "command" type): the template echoes
  // `ST_TUNNEL_URL:<url>` (also `=`/space separator; quotes + Windows CRLF
  // tolerated; case-insensitive) and the OPERATOR declares the URL instead of
  // relying on regex sniffing — this wins over everything below. Windows
  // friendly: `echo ST_TUNNEL_URL:http://127.0.0.1:8080` (cmd) or
  // `Write-Output "ST_TUNNEL_URL:http://x"` (PowerShell). A scheme-less
  // host[:port] gets http:// prepended.
  if (type === "command" || isCustomTunnelType(type ?? "")) {
    const m = /ST_TUNNEL_URL[\s:=]+["']?([^\s"'<>]+)["']?/i.exec(output);
    if (m && m[1]) {
      const raw = m[1].replace(/[.,;]+$/, ""); // trailing punctuation/CRLF residue from echo
      if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) return raw;
      if (/^[^\s/]+(:\d+)?(\/.*)?$/.test(raw)) return `http://${raw}`;
      return raw;
    }
  }
  // devtunnel prints the canonical public URL on one line (followed by an
  // inspect URL on the same line) — prefer it over the generic domain match.
  if (type === "devtunnel" || /devtunnels\.ms/i.test(output)) {
    const m = /Hosting port \d+ at\s+(https:\/\/[a-z0-9][a-z0-9.-]*\.devtunnels\.ms[^\s"',<>)\]]*)/i.exec(output);
    if (m?.[1]) return m[1];
  }
  const known =
    /(https?:\/\/[a-z0-9][a-z0-9.-]*\.(?:ngrok(?:\.app|\.io|\-free\.app|\-free\.dev)|trycloudflare\.com|loca\.lt|serveo\.net|serveousercontent\.com|wormhole\.app|localhost\.run|hop\.to|natappfree\.cc|natapp\.cc|natapp\.shop|natapp\.top|devtunnels\.ms)[^\s"'<>)\]]*)/i.exec(
      output,
    );
  if (known && known[1]) {
    // Never report the tunnel-inspection UI URL as the tunnel address.
    if (/-inspect\./i.test(known[1])) return null;
    return known[1];
  }
  // bore prints no URL scheme — synthesize http:// from "listening at host:port".
  if (type === "bore") {
    const m = /listening at\s+(\S+:\d+)/i.exec(output);
    if (m && m[1]) return `http://${m[1]}`;
    return null;
  }
  if (type !== "command" && type !== "ssh" && !isCustomTunnelType(type ?? "")) return null;
  // command/ssh: any http(s) URL not preceded by "(" and not localhost
  const any = /(?<![(\w])(https?:\/\/[a-z0-9][a-z0-9.-]*(?::\d+)?[^\s"'<>)\]]*)/i.exec(output);
  if (any && any[1] && !/localhost|127\.0\.0\.1|0\.0\.0\.0|::1?|cloudflare\.com/.test(any[1])) return any[1];
  return null;
}

interface TunnelState {
  cfg: TunnelConfig;
  child: ChildProcess | null;
  output: string;
  url: string | null;
  error?: string;
  /** Port the provider itself binds locally (natapp: set on natapp.cn). */
  declaredLocalPort?: number;
  /** frpc admin endpoint (set on spawn) — queried once the proxy comes up. */
  frpcAdmin?: { port: number; user: string; pass: string };
  /** Guard so the admin query runs once per start. */
  frpcAdminQueried?: boolean;
  /** easytier only: setup metadata emitted by the helper. */
  phoneAccess?: PhoneAccessInfo;
  /** tailscale only: configuration lives in tailscaled (no child process). */
  external?: TailscaleExternalInfo;
  externalRunning?: boolean;
  externalBin?: string;
}

interface SpawnSpec {
  bin: string;
  args: string[];
  /** shell form (command type): bin is the raw command line. */
  shell?: boolean;
  /** Extra env for this specific tunnel (merged over the manager env, under
   *  cfg.env). E.g. NGROK_AUTHTOKEN wired from cfg.token for ngrok. */
  env?: Record<string, string>;
  /** frpc only: its local admin API, used to ask frps which address it actually
   *  assigned (`remote_addr`) instead of guessing domain/vhost port. */
  frpcAdmin?: { port: number; user: string; pass: string };
  /** tailscale: external provider configured through tailscaled. */
  external?: {
    provider: "tailscale";
    bin: string;
    mode: TailscaleMode;
    httpsPort: number;
    targetUrl: string;
  };
}

/** Build an `ssh` forward spec. SSH tunnels need more than host+target:
 *  a username (`user@host`), an optional server port (`-p`), and a remote
 *  forward port (`-R <remote>:127.0.0.1:<local>`). serveo hard-codes remote
 *  port 80 (that's its URL-assignment protocol); the generic `ssh` type lets
 *  the caller pick the remote port. */
function sshSpec(opts: {
  /** Full `-R` value, e.g. "80:127.0.0.1:3000" or "8080:127.0.0.1:3000". */
  forward: string;
  /** Destination: "host" or "user@host". */
  dest: string;
  /** SSH server port (added as `-p <port>` only when set). */
  port?: number;
  /** Extra CLI args, appended verbatim. */
  extra?: string[];
  /** When true (default) add `-N` (no remote command — pure forwarding).
   *  serveo.net must OMIT it: the public URL is printed by serveo's forced
   *  session command, which `-N` suppresses (no session → no URL). */
  forwardOnly?: boolean;
  /** BatchMode=yes (default). serveo.net anonymous auth uses
   *  keyboard-interactive — BatchMode disables it → Permission denied; pass
   *  batch:false for serveo (its sshd accepts anonymous, URL via forced
   *  session; non-tty stdin is fine, serveo answers immediately). */
  batch?: boolean;
}): SpawnSpec {
  const args = [];
  if (opts.forwardOnly !== false) args.push("-N");
  args.push("-R", opts.forward);
  if (opts.batch !== false) args.push(
    // Non-interactive tunnel: exit immediately on key-auth failure (instead of hanging on a password prompt), preventing a hang without a tty
    "-o", "BatchMode=yes",
    // Host keys: auto-accept on first use (tunnel targets are usually self-hosted/test servers)
    "-o", "StrictHostKeyChecking=accept-new",
    "-o", "ConnectTimeout=10",
    // Keepalive: a 30s probe with 3 unanswered attempts declares the link dead (~90s), so long tunnels are not dropped while idle
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=3",
    "-o", "TCPKeepAlive=yes",
    // Exit immediately when binding the forwarded port fails (instead of silently continuing)
    "-o", "ExitOnForwardFailure=yes",
    // When stderr is not a console (daemon/test redirection), Windows OpenSSH hangs forever on banner failure
    // paths (Connection refused etc.) — even inheriting a similarly redirected parent stderr does not help.
    // LogLevel=QUIET suppresses stderr output so failure paths exit normally
    // (measured: refused went from hanging to exiting in 2s), restoring the correctness of the URL synthesis window logic.
    ...(process.platform === "win32" ? ["-o", "LogLevel=QUIET"] : []),
  );
  if (opts.port) args.push("-p", String(opts.port));
  args.push(opts.dest, ...(opts.extra ?? []));
  return { bin: "ssh", args };
}

/** Effective Tailscale HTTPS port: unset/empty means the default 443 (Number("") would yield 0). */
function tailscaleHttpsPort(cfg: TunnelConfig): number {
  const raw = cfg.httpsPort as unknown;
  if (raw === undefined || raw === null || raw === "") return 443;
  return Number(raw);
}

export class TunnelManager {
  #states = new Map<string, TunnelState>();
  #opts: TunnelManagerOptions;

  constructor(opts: TunnelManagerOptions) {
    this.#opts = opts;
  }

  get configs(): TunnelConfig[] {
    return [...this.#states.values()].map((s) => s.cfg);
  }

  /** Register (or update) a tunnel config. Not started until start(). */
  add(cfg: TunnelConfig): void {
    const existing = this.#states.get(cfg.name);
    if (existing) {
      // Same default name is reused for every provider on a port (expose-<port>).
      // Keeping the old output meant a failure message from the PREVIOUS provider
      // was reported for the new one (bore showed serveo's "Untrusted API request").
      const changed = existing.cfg.type !== cfg.type
        || JSON.stringify(existing.cfg.args ?? []) !== JSON.stringify(cfg.args ?? [])
        || existing.cfg.server !== cfg.server
        || existing.cfg.host !== cfg.host
        || existing.cfg.domain !== cfg.domain
        || existing.cfg.access !== cfg.access
        || existing.cfg.httpsPort !== cfg.httpsPort
        || existing.cfg.token !== cfg.token;
      existing.cfg = cfg;
      if (changed) {
        existing.output = "";
        existing.url = null;
        existing.phoneAccess = undefined;
        existing.error = undefined;
        // A changed config invalidates stale external-provider state; start() reconfigures.
        existing.external = undefined;
        existing.externalRunning = false;
        existing.externalBin = undefined;
      }
    } else {
      this.#states.set(cfg.name, { cfg, child: null, output: "", url: null });
    }
  }

  remove(name: string): void {
    void this.stop(name);
    this.#states.delete(name);
  }

  list(): TunnelInfo[] {
    return [...this.#states.values()].map((s) => this.#info(s));
  }

  get(name: string): TunnelInfo | undefined {
    const s = this.#states.get(name);
    return s ? this.#info(s) : undefined;
  }

  #info(s: TunnelState): TunnelInfo {
    const child = s.child;
    return {
      name: s.cfg.name,
      type: s.cfg.type,
      running: Boolean(child && child.exitCode === null && !child.killed) || s.externalRunning === true,
      pid: child?.pid ?? null,
      url: s.url,
      lastOutput: s.output,
      ...(s.declaredLocalPort ? { declaredLocalPort: s.declaredLocalPort } : {}),
      ...(s.phoneAccess ? { phoneAccess: s.phoneAccess } : {}),
      ...(s.external ? { external: s.external } : {}),
      error: s.error,
    };
  }

  /** Persisted state (mirrors state.json: pid + url per tunnel). */
  persisted(): Record<string, TunnelPersistedState> {
    const out: Record<string, TunnelPersistedState> = {};
    for (const [name, s] of this.#states) {
      if (s.child || s.externalRunning) {
        out[name] = {
          pid: s.child?.pid ?? 0,
          url: s.url,
          ...(s.external ? { external: s.external } : {}),
        };
      }
    }
    return out;
  }

  /** Rehydrate URLs after a restart (processes are gone — show last URL;
   *  tailscale rules live in tailscaled, so they stay active across restarts). */
  hydrate(persisted: Record<string, TunnelPersistedState>): void {
    for (const [name, p] of Object.entries(persisted)) {
      const s = this.#states.get(name);
      if (!s) continue;
      s.url = p.url;
      if (p.external) {
        // Restore external state only when it still matches the current config: a
        // tunnel edited to another provider/mode/port must not come back as a stale running rule.
        const port = tailscaleHttpsPort(s.cfg);
        const mode = s.cfg.access === "funnel" ? "funnel" : "serve";
        if (s.cfg.type === "tailscale" && p.external.provider === "tailscale" && p.external.httpsPort === port && p.external.mode === mode) {
          s.external = p.external;
          s.externalRunning = true;
        }
      }
    }
  }

  /** Start a tunnel. Idempotent; resolves to the running info. `runtimeEnv`
   *  is merged into the child env only (e.g. phone-access portal pairing
   *  token) and never persisted in the tunnel config. */
  async start(name: string, runtime?: { env?: Record<string, string> }): Promise<TunnelInfo> {
    const s = this.#states.get(name);
    if (!s) throw new Error(`unknown tunnel: ${name}`);
    if ((s.child && s.child.exitCode === null && !s.child.killed) || s.externalRunning === true) {
      return this.#info(s);
    }

    const cfg = s.cfg;
    // Fail-closed input validation before ANY spawn: rejects ssh option
    // injection (host/user starting with "-"), frpc INI injection (control
    // chars), path traversal (name), and garbage ports/types (see
    // docs/input-validation-security.md).
    validateTunnelConfig(cfg, name);
    const spec = await this.#build(cfg);
    s.output = "";
    s.error = undefined;
    s.url = null;
    s.phoneAccess = undefined;
    s.external = undefined;
    s.externalRunning = false;
    s.externalBin = undefined;
    s.frpcAdmin = spec.frpcAdmin;
    s.frpcAdminQueried = false;

    // External providers (tailscale) configure tailscaled and return immediately
    // instead of spawning a foreground child process.
    if (spec.external) {
      const ext = spec.external;
      s.external = {
        provider: "tailscale",
        mode: ext.mode,
        httpsPort: ext.httpsPort,
        boundary: ext.mode === "funnel" ? "internet" : "tailnet",
      };
      s.externalBin = ext.bin;
      try {
        for (const [otherName, other] of this.#states) {
          if (otherName === name) continue;
          if (other.externalRunning && other.external?.provider === "tailscale" && other.external.httpsPort === ext.httpsPort) {
            throw new Error(`tunnel '${name}': Tailscale HTTPS port ${ext.httpsPort} is already used by tunnel '${otherName}'`);
          }
        }
        const status = await readTailscaleStatus(ext.bin);
        await assertTailscalePortFree(ext.bin, ext.httpsPort);
        const res = await runTailscale(ext.bin, buildTailscaleStartArgs(ext.mode, ext.httpsPort, ext.targetUrl));
        s.output = `${res.stdout}\n${res.stderr}`.trim().slice(-OUTPUT_LIMIT);
        s.url = tailscaleUrl(status.dnsName, ext.httpsPort);
        s.externalRunning = true;
        this.#opts.onEvent?.({ type: "start", name });
        this.#opts.onEvent?.({ type: "url", name, url: s.url });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        s.error = msg;
        s.url = null;
        s.externalRunning = false;
        this.#opts.onEvent?.({ type: "error", name, error: msg });
      }
      return this.#info(s);
    }

    // Windows: a .cmd/.bat shim (or a bare name that only exists with a
    // PATHEXT suffix) must go through cmd.exe — a plain spawn can't exec it
    // (EINVAL) and Node's `shell: true` fails to pipe stdio for .cmd files.
    // Real tools resolve to .exe and keep the direct (non-shell) spawn.
    let bin = spec.bin;
    let winCmd = false;
    if (process.platform === "win32") {
      if (!existsSync(bin)) {
        for (const ext of [".cmd", ".bat"]) {
          if (existsSync(bin + ext)) {
            bin = bin + ext;
            winCmd = true;
            break;
          }
        }
      } else if (/\.(cmd|bat)$/i.test(bin)) {
        winCmd = true;
      }
      // Bare PATH command names (e.g. "ssh"): CreateProcess can't exec a
      // .cmd/.bat shim — resolve it via `where` so it lands in the cmd.exe
      // branch instead of an opaque ENOENT/EINVAL. .exe hits keep the direct
      // spawn (their output pipes fine).
      if (!winCmd) {
        try {
          const hit = execFileSync("where.exe", [bin], { encoding: "utf8" })
            .split(/\r?\n/)
            .find((l) => l.trim());
          if (hit && /\.(cmd|bat)$/i.test(hit.trim())) {
            bin = hit.trim();
            winCmd = true;
          } else if (hit) {
            bin = hit.trim();
          }
        } catch {
          // not on PATH — leave as-is, spawn will surface the real error
        }
      }
    }

    const baseEnv = { ...process.env, ...roleEnv("tunnel"), ...this.#opts.env, ...spec.env, ...cfg.env, ...(runtime?.env ?? {}) };
    let child: ChildProcess;
    if (spec.shell) {
      // user-supplied command string (custom command tunnels)
      child = spawn(bin, {
        shell: true,
        // Windows: detached + shell breaks stdio pipes (see winCmd branch);
        // taskkill /T in stop() reaps the tree there.
        ...(process.platform === "win32" ? {} : { detached: true }),
        stdio: ["ignore", "pipe", "pipe"],
      });
    } else if (winCmd) {
      // .cmd tool shim: cmd.exe /c with verbatim quoting (Node would
      // otherwise re-escape the command line and break the quotes).
      const quoted = (s: string): string => (/[\s"]/.test(s) ? `"${s.replace(/"/g, '\\"')}"` : s);
      const cmdLine = `"${bin}" ${spec.args.map(quoted).join(" ")}`;
      child = spawn("cmd.exe", ["/d", "/s", "/c", cmdLine], {
        windowsVerbatimArguments: true,
        env: baseEnv,
        // Windows detached would hand the cmd a new console and DETACH the
        // stdio pipes (URL never reaches us). Tree reaping is done by
        // taskkill /T in stop(); POSIX keeps the process group via detached.
        ...(process.platform === "win32" ? {} : { detached: true }), // own process group → group kill
        stdio: ["ignore", "pipe", "pipe"],
      });
    } else {
      // Windows OpenSSH hangs forever when its stderr is a pipe (the banner-
      // exchange failure path never terminates the process). Inherit stderr
      // for ssh-family tunnels there; URL parsing uses stdout only and errors
      // surface via the non-zero exit code anyway.
      const winSshStderr = process.platform === "win32" && (cfg.type === "ssh" || cfg.type === "serveo") ? ("inherit" as const) : ("pipe" as const);
      child = spawn(bin, spec.args, {
        env: baseEnv,
        detached: true, // own process group → group kill
        stdio: ["ignore", "pipe", winSshStderr],
      });
    }
    s.child = child;
    this.#opts.onEvent?.({ type: "start", name });
    this.#opts.registerPid?.("tunnel", child.pid ?? 0);

    // Generic ssh -R to the operator's own server prints no URL (unlike
    // serveo, which echoes one). The endpoint is deterministic from config,
    // so synthesize it — but ONLY once the ssh process survives startup:
    // an unreachable host makes ssh exit fast, and reporting a URL then is a
    // false "success".
    let sshUrlTimer: ReturnType<typeof setTimeout> | null = null;
    if (cfg.type === "ssh" && cfg.host) {
      const rp = cfg.remotePort ?? cfg.target;
      if (rp) {
        // scheme depends on the LOCAL target's protocol (ssh -R forwards the
        // remote port to <targetHost>:<target>) — probe it, default http. TCP
        // forwards get a `tcp://` URL (raw transport, no scheme).
        // cfg.host may be an IPv6 literal (2001:db8::1) — brackets are required in a URL.
        const targetHost = cfg.targetHost ?? "127.0.0.1";
        const remoteHost = cfg.host;
        const synthUrl = () =>
          cfg.protocol === "tcp"
            ? Promise.resolve(`tcp://${formatHostPort(remoteHost, rp)}`)
            : detectLocalScheme(cfg.target ?? 0, targetHost).then((scheme) => `${scheme}://${formatHostPort(remoteHost, rp)}`);
        // Window must exceed ssh's ConnectTimeout (10s): an unreachable host
        // keeps ssh alive for the connect attempt then exits. Only synthesize
        // the URL after ssh has survived that window (real forward established).
        sshUrlTimer = setTimeout(async () => {
          if (child.exitCode === null && s.child === child) {
            s.url = await synthUrl();
            this.#opts.onEvent?.({ type: "url", name, url: s.url });
          }
        }, this.#opts.sshUrlSynthDelayMs ?? 11_000);
      }
    }

    const append = (chunk: Buffer) => {
      s.output = (s.output + chunk.toString()).slice(-OUTPUT_LIMIT);
      if (cfg.type === "easytier") {
        const marker = /ST_PHONE_ACCESS (\{[^\n]*\})/.exec(s.output);
        if (marker) {
          try {
            const info = JSON.parse(marker[1]!) as PhoneAccessInfo;
            if (info && typeof info.setupUrl === "string" && typeof info.phoneUrl === "string") {
              s.phoneAccess = info;
            }
          } catch { /* malformed marker */ }
          // The setup URL path token is a local credential: keep it out of lastOutput.
          s.output = s.output.replace(/ST_PHONE_ACCESS \{[^\n]*\}/g, "[phone-access ready]");
        }
      }
      let url = extractTunnelUrl(s.output, cfg.type);
      if (!url && cfg.type === "frpc" && /start proxy success/i.test(s.output)) {
        // Ask frpc/frps for the real address first; only fall back to deriving it
        // from the config when the admin API is unavailable.
        if (s.frpcAdmin && !s.frpcAdminQueried) {
          s.frpcAdminQueried = true;
          const adminRef = s.frpcAdmin;
          setImmediate(() => {
            void queryFrpcRemoteAddr(adminRef, name).then((remote) => {
              if (!remote) return;
              if (s.url === remote) return;
              s.url = remote;
              this.#opts.onEvent?.({ type: "url", name, url: remote });
            });
          });
        }
        url = frpcUrl(cfg);
      }
      // An operator-declared public address is the final word (their reverse proxy may
      // map the tunnel to something neither frps nor the provider knows about).
      if (cfg.publicUrl) url = cfg.publicUrl;
      if (url && url !== s.url) {
        s.url = url;
        this.#opts.onEvent?.({ type: "url", name, url });
      }
      // A URL printed early is not a promise: natapp says "already_registered" (the same
      // tunnel is held elsewhere) and cloudflared aborts on a rate limit AFTER logging a
      // hostname. Keeping the URL then reports a dead address as success.
      const declared = s.output.match(/local=(?:[\w.]+):(\d+)/);
      if (declared) s.declaredLocalPort = Number(declared[1]);
      const recent = s.output.slice(-1200);
      const fatal = recent.match(FATAL_TUNNEL_RE);
      if (fatal && (s.url || !s.error)) {
        s.url = null;
        s.error = `provider aborted: ${fatal[0].trim().slice(0, 160)}`;
        this.#opts.onEvent?.({ type: "url", name, url: null });
        this.#opts.onEvent?.({ type: "error", name, error: s.error });
        // The provider declared itself dead (already_registered / auth failure); keeping
        // the process alive only blocks the next attempt and leaves a stray tunnel.
        setImmediate(() => { void this.stop(name).catch(() => {}); });
      }
    };
    child.stdout?.on("data", append);
    child.stderr?.on("data", append);
    child.once("error", (err) => {
      s.error = String(err);
      this.#opts.onEvent?.({ type: "error", name, error: s.error });
    });
    child.once("exit", (code, signal) => {
      if (sshUrlTimer) clearTimeout(sshUrlTimer);
      if (s.child === child) s.child = null;
      // ssh synth URL is PROVISIONAL: if ssh exits with an error (e.g. an
      // unreachable host hit its ConnectTimeout AFTER the 1.5s synth window),
      // revoke the URL so we don't report a false success. Custom command
      // tunnels behave the same: a declared ST_TUNNEL_URL is only valid while
      // the process is alive — non-zero exit revokes it.
      if (code !== 0 && (cfg.type === "ssh" || isCustomTunnelType(cfg.type))) {
        s.url = null;
        s.error = `exited (${signal ?? code})`;
      } else if (code !== 0 && !s.url) {
        s.error = `exited (${signal ?? code})`;
      }
      this.#opts.onEvent?.({ type: "stop", name, url: s.url });
    });
    return this.#info(s);
  }

  /** Stop a tunnel (kills its process group, waits, SIGKILL fallback). */
  async stop(name: string): Promise<void> {
    const s = this.#states.get(name);
    if (!s) return;
    // Tailscale: remove only this tunnel's HTTPS port rule; never reset the
    // whole tailscaled config (other user rules must survive).
    if (s.external) {
      if (!s.externalRunning) return;
      const ext = s.external;
      let bin = s.externalBin;
      s.phoneAccess = undefined;
      if (!bin) {
        // Hydrated after a restart: resolve the CLI again so the rule can be removed.
        try {
          bin = await this.#opts.resolveTool("tailscale");
        } catch (err) {
          // Keep externalRunning: the rule lives in tailscaled until the CLI can remove it.
          const msg = `tailscale CLI unavailable: ${err instanceof Error ? err.message : String(err)}`;
          s.error = msg;
          this.#opts.onEvent?.({ type: "error", name, error: msg });
          return;
        }
      }
      s.externalRunning = false;
      if (bin) {
        try {
          await runTailscale(bin, buildTailscaleStopArgs(ext.mode, ext.httpsPort));
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          s.error = msg;
          this.#opts.onEvent?.({ type: "error", name, error: msg });
        }
      }
      this.#opts.onEvent?.({ type: "stop", name, url: s.url });
      return;
    }
    const child = s.child;
    if (!child) return;
    const pid = child.pid;
    const groupKill = (sig: NodeJS.Signals) => {
      if (process.platform === "win32") {
        // Windows has no negative-PID kill; process.kill(-pid) throws and
        // child.kill() only terminates the shell, leaving grandchildren
        // (e.g. a node helper under a .cmd shim) orphaned — which keeps the
        // stdio pipes open and the event loop alive. taskkill /T reaps the
        // whole tree.
        try {
          execFileSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
        } catch {
          // already gone
        }
        return;
      }
      try {
        if (pid) process.kill(-pid, sig);
      } catch {
        try {
          child.kill(sig);
        } catch {
          // already gone
        }
      }
    };
    groupKill("SIGTERM");
    s.child = null;
    s.phoneAccess = undefined;
    this.#opts.onEvent?.({ type: "stop", name, url: s.url });

    // Wait for the process group to die (grace window) via the child's exit event —
    // no pid-liveness polling — then SIGKILL on timeout.
    if (pid) {
      const exited = await waitForChildExit(child, 1_500);
      if (!exited) groupKill("SIGKILL");
    }
  }

  /** Stop all running tunnels. */
  async stopAll(): Promise<void> {
    for (const name of [...this.#states.keys()]) {
      await this.stop(name);
    }
  }

  async #build(cfg: TunnelConfig): Promise<SpawnSpec> {
    const tool = async (name: string, vars?: Record<string, string>) => {
      const p = await this.#opts.resolveTool(name, vars);
      if (!p) throw new Error(`tunnel '${cfg.name}': tool ${name} not found`);
      return p;
    };
    const target = cfg.target ?? 0;
    const domain = cfg.domain;

    switch (cfg.type) {
      case "ngrok": {
        const bin = await tool("ngrok");
        const args = [cfg.protocol === "tcp" ? "tcp" : "http", String(target), "--log", "stdout"];
        if (cfg.protocol !== "tcp" && domain) args.push("--domain", domain);
        args.push(...(cfg.args ?? []));
        // Authtoken from the config/schema (tunnel add --token / expose) →
        // NGROK_AUTHTOKEN env so ngrok authenticates instead of exiting
        // ERR_NGROK_4018. env goes in as a single environment entry — no argv,
        // no shell — so the token can never break out into a command.
        const env: Record<string, string> = {};
        if (cfg.token && !cfg.env?.NGROK_AUTHTOKEN) env.NGROK_AUTHTOKEN = cfg.token;
        return { bin, args, env };
      }
      case "frpc": {
        const bin = await tool("frpc");
        const { ini, admin } = await this.#writeFrpcIni(cfg, target, domain);
        const adminPort = await freePortNumber();
        admin.port = adminPort;
        // webServer.* is a common-section option; append it (the ini above stays readable)
        appendFileSync(
          ini,
          `webServer.addr = 127.0.0.1\nwebServer.port = ${adminPort}\n` +
            `webServer.user = ${admin.user}\nwebServer.password = ${admin.pass}\n`,
          { encoding: "utf8" },
        );
        return { bin, args: ["-c", ini], frpcAdmin: admin };
      }
      case "ssh": {
        // Generic SSH transport to the user's OWN server. host (and optional
        // user/port/remotePort) configure it; remote forward defaults to the
        // local target port. (For the serveo.net hosted service use "serveo".)
        if (!cfg.host) throw new Error(`tunnel '${cfg.name}': type "ssh" requires host`);
        // IPv6 literal hosts must be bracketed in user@host (OpenSSH syntax).
        const dest = cfg.user ? `${cfg.user}@${bracketHost(cfg.host)}` : bracketHost(cfg.host);
        const remotePort = cfg.remotePort ?? target;
        // The local side of -R (host:hostport) also follows targetHost: when the app binds only ::1,
        // the local side must point at [::1], otherwise ssh connecting to 127.0.0.1 finds nothing.
        const localTarget = formatHostPort(cfg.targetHost ?? "127.0.0.1", target);
        return sshSpec({ forward: `${remotePort}:${localTarget}`, dest, port: cfg.port, extra: cfg.args });
      }
      case "serveo": {
        // The serveo.net hosted service: forward remote port 80 and serveo
        // hands back a public URL. user/port are honored for serveo mirrors
        // or authenticated variants; host defaults to the public serveo.net.
        // forwardOnly:false — serveo prints the URL via its forced session
        // command, which `-N` would suppress.
        const host = cfg.host ?? "serveo.net";
        // serveo's anonymous service: ssh defaults to the local username (wind@serveo.net), which is rejected —
        // serveo accepts the fixed username "user" (any value works); an explicitly configured user wins
        const dest = cfg.user ? `${cfg.user}@${bracketHost(host)}` : `user@${bracketHost(host)}`;
        const localTarget = formatHostPort(cfg.targetHost ?? "127.0.0.1", target);
        return sshSpec({ forward: `80:${localTarget}`, dest, port: cfg.port, extra: cfg.args, forwardOnly: false, batch: false });
      }
      case "cloudflared": {
        const bin = await tool("cloudflared");
        const args = ["tunnel", "--url", `http://${formatHostPort(cfg.targetHost ?? "127.0.0.1", target)}`];
        if (domain) args.push("--hostname", domain);
        // SRV edge discovery may be broken (CN/router DNS); pin the edge by
        // domain in that case so the tunnel still establishes.
        args.push(...(await cloudflaredEdgeArgs()));
        args.push(...(cfg.args ?? []));
        return { bin, args };
      }
      case "localtunnel": {
        const bin = await tool("localtunnel");
        const args = ["--port", String(target)];
        if (domain) args.push("--subdomain", domain);
        args.push(...(cfg.args ?? []));
        return { bin, args };
      }
      case "devtunnel": {
        // Microsoft Dev Tunnels. `host -p` creates a temporary tunnel deleted when
        // the process exits; --allow-anonymous lets our own local gateway auth handle
        // visitors (the tunnel is a pure transport). The CLI rewrites Host/Origin to
        // localhost by default — keep them unchanged so the per-expose gateway (and
        // portal callbacks / WebSocket checks) still see the public host.
        const bin = await tool("devtunnel");
        const args = [
          "host",
          "-p",
          String(target),
          "--protocol",
          "http",
          "--allow-anonymous",
          "--host-header",
          "unchanged",
          "--origin-header",
          "unchanged",
        ];
        if (cfg.expiration) args.push("--expiration", String(cfg.expiration));
        args.push(...(cfg.args ?? []));
        return { bin, args };
      }
      case "natapp": {
        // natapp (natapp.cn): the client accepts ONLY -authtoken/-config/-log/-loglevel.
        // The local port and the domain are configured on natapp.cn for that tunnel —
        // there is no local flag for either (verified against natapp 3.0.6 -h). Passing
        // the invented -weburl/-server made it print its usage and exit 2.
        const natappToken = cfg.token ?? process.env.SERVICE_TUNNELS_NATAPP_TOKEN;
        let bin: string;
        try {
          // The CDN url carries the authtoken, so the download needs it too.
          bin = await tool("natapp", natappToken ? { token: natappToken } : undefined);
        } catch (err) {
          // A real download failure must not be reported as "not installed".
          const msg = err instanceof Error ? err.message : String(err);
          if (/requires an authtoken|all download sources failed|failed verification|quarantined/i.test(msg)) throw err;
          throw new Error(
            `tunnel '${cfg.name}': natapp client is not installed. Provide an authtoken so it can be downloaded ` +
              `(the CDN link is token-gated), or run ` +
              `curl -fsSL 'https://natapp.cn/get.sh?authtoken=<token>' | sh (Linux/macOS) / get.ps1 (Windows); ` +
              `or point toolPaths.natapp at a path`,
          );
        }
        const token = natappToken;
        if (!token) {
          throw new Error(`tunnel '${cfg.name}': natapp requires token (authtoken, get one at https://natapp.cn)`);
        }
        const args = [`-authtoken=${token}`, "-log=stdout"];
        args.push(...(cfg.args ?? []));
        return { bin, args };
      }
      case "bore": {
        // bore: minimal TCP tunnel (Rust, single static binary). `bore local`
        // connects to a `bore server`. Default server = bore.pub (community
        // public server, no account); self-hosted / offline use passes the
        // server explicitly or via SERVICE_TUNNELS_BORE_SERVER=localhost.
        const bin = await tool("bore");
        const server = cfg.server ?? process.env.SERVICE_TUNNELS_BORE_SERVER ?? "bore.pub";
        const args = ["local", String(target), "--to", server];
        if (cfg.remotePort) args.push("-p", String(cfg.remotePort));
        const secret = cfg.token ?? process.env.SERVICE_TUNNELS_BORE_SECRET;
        if (secret) args.push("-s", secret);
        args.push(...(cfg.args ?? []));
        return { bin, args };
      }
      case "tailscale": {
        // Tailscale Serve/Funnel: tailscaled owns the forwarding rule. We only
        // configure the selected HTTPS port (--bg) and report the node's
        // MagicDNS HTTPS URL.
        const bin = await tool("tailscale");
        if (!target) throw new Error(`tunnel '${cfg.name}': tailscale requires a target port`);
        if (cfg.protocol === "tcp") {
          throw new Error(`tunnel '${cfg.name}': tailscale supports HTTP/HTTPS only, not raw TCP`);
        }
        const mode: TailscaleMode = cfg.access === "funnel" ? "funnel" : "serve";
        const httpsPort = tailscaleHttpsPort(cfg);
        const targetUrl = `http://${formatHostPort(cfg.targetHost ?? "127.0.0.1", target)}`;
        return {
          bin,
          args: [],
          external: { provider: "tailscale", bin, mode, httpsPort, targetUrl },
        };
      }
      case "easytier": {
        // Phone access over EasyTier: a node helper runs easytier-core, the
        // TLS gate, the one-time login code and the local setup page.
        if (!target) throw new Error(`tunnel '${cfg.name}': easytier requires a target port`);
        const bin = await tool("easytier");
        const here = fileURLToPath(import.meta.url);
        const ext = here.endsWith(".js") ? ".js" : ".ts";
        const helper = join(dirname(here), "phone-access", `helper${ext}`);
        if (!existsSync(helper)) throw new Error(`tunnel '${cfg.name}': phone-access helper missing (${helper})`);
        const safeName = cfg.name.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 64) || "phone";
        const stateDir = this.#opts.configDir ?? this.#opts.cacheDir;
        const env: Record<string, string> = {
          ST_PHONE_TARGET: String(target),
          ST_PHONE_CORE: bin,
          ST_PHONE_NETWORK_FILE: join(stateDir, "phone-access", `${safeName}.json`),
          ST_PHONE_LOG: join(this.#opts.cacheDir, "phone-access", `${safeName}.log`),
        };
        if (cfg.server) env.ST_PHONE_NODES = cfg.server;
        if (cfg.user) env.ST_PHONE_USER = cfg.user;
        return { bin: this.#opts.nodePath ?? process.execPath, args: [helper], env };
      }
      case "command": {
        const cmd = cfg.cmd ?? "";
        if (!cmd) throw new Error(`tunnel '${cfg.name}': command type requires cmd`);
        return { bin: cmd, args: [], shell: true };
      }
      default: {
        // User-registered custom command tunnel (SERVICE_TUNNELS_TUNNEL_COMMAND_*):
        // assemble the shell command from its template + config values.
        if (isCustomTunnelType(cfg.type)) {
          return { bin: resolveCustomCommand(cfg.type, cfg), args: [], shell: true };
        }
        throw new Error(`tunnel '${cfg.name}': unsupported type ${cfg.type}`);
      }
    }
  }

  async #writeFrpcIni(
    cfg: TunnelConfig,
    target: number,
    domain: string | undefined,
  ): Promise<{ ini: string; admin: { port: number; user: string; pass: string } }> {
    // The frpc server may be host[:port] or [ipv6][:port] — split with parseHostPort
    // (split(":") breaks [2001:db8::1]:7000). local_ip follows targetHost the same way
    // (point at ::1 when the app binds only ::1).
    const { host: serverHost, port: serverPortRaw } = parseHostPort(
      cfg.server ?? process.env.SERVICE_TUNNELS_FRPC_SERVER ?? "127.0.0.1:7000",
    );
    const port = String(cfg.serverPort ?? serverPortRaw ?? "7000");
    const localIp = unbracketHost(cfg.targetHost ?? "127.0.0.1");
    const token = cfg.token ?? process.env.SERVICE_TUNNELS_FRPC_TOKEN ?? "";
    // The proxy NAME is global on a frps: a hardcoded "[web]" made the second tunnel
    // (or a stale session) collide with "proxy [web] already exists".
    const proxyName = cfg.name.replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 40) || "tunnel";
    const iniPath = join(this.#opts.cacheDir, "tmp", `frpc-${cfg.name}.ini`);

    // frpc's own admin API answers "which address did frps give me?" — the only
    // reliable answer when the zone lives on the frps (subdomain + subDomainHost)
    // or the vhost port is not 80. Loopback + a per-tunnel random password.
    const admin = {
      port: 0,
      user: "st",
      pass: randomBytes(12).toString("hex"),
    };

    mkdirSync(join(this.#opts.cacheDir, "tmp"), { recursive: true });
    const lines = [
      "[common]",
      `server_addr = ${serverHost}`,
      `server_port = ${port}`,
    ];
    if (token) lines.push(`token = ${token}`);
    if (cfg.protocol === "tcp") {
      lines.push("", `[${proxyName}]`, "type = tcp", `local_ip = ${localIp}`, `local_port = ${target}`, `remote_port = ${cfg.remotePort ?? target}`);
    } else {
      lines.push("", `[${proxyName}]`, "type = http", `local_ip = ${localIp}`, `local_port = ${target}`);
      // subdomain (frps owns the zone) wins over an explicit custom_domains entry:
      // a subdomain index is exactly what frps expands with its subDomainHost.
      if (cfg.subdomain) lines.push(`subdomain = ${cfg.subdomain}`);
      else lines.push(`custom_domains = ${domain ?? "localhost"}`);
    }
    // The ini carries the frpc token: owner-only, like every other credential file.
    const iniBody = lines.join("\n") + "\n";
    writeFileSync(iniPath, iniBody, { encoding: "utf8", mode: 0o600 });
    try { chmodSync(iniPath, 0o600); } catch { /* best-effort (mode already applied) */ }
    return { ini: iniPath, admin };
  }
}

/**
 * Declarative parameter schema — drives client (host) form rendering so a
 * new tunnel type or auth provider needs NO client code changes: the client
 * renders inputs from these specs (label / description / link / default /
 * type) and spreads the collected values back as TunnelConfig fields (or
 * provider options). Keys are TunnelConfig field names (domain/server/token/
 * host/user/port/remotePort/cmd/...).
 */
export interface ParamSpec {
  /** Key into TunnelConfig (or provider options). Nested with "." (e.g.
   *  "oidc.issuerUrl" → { oidc: { issuerUrl } }). */
  key: string;
  /** Display label (default: key). */
  label?: string;
  type?: "string" | "number" | "boolean" | "password";
  description?: string;
  /** Docs / setup link (e.g. ngrok dashboard token page). */
  link?: string;
  linkTitle?: string;
  default?: string | number | boolean;
  placeholder?: string;
  required?: boolean;
  options?: Array<{ value: string; label?: string; labelKey?: string }>;
  // i18n (0.3.27+): stable translation ids injected by withSchemaI18nKeys() —
  // callers translate by id, falling back to the built-in English default. Shapes
  //   tunnel.<type>.<key>.label / auth.<type>.<key>.description / ...
  labelKey?: string;
  descriptionKey?: string;
  placeholderKey?: string;
  linkTitleKey?: string;
  /** Predefined/fixed parameters (provider name, endpoints etc.): read-only in forms, not editable. */
  fixed?: boolean;
  /** Current value of a fixed parameter (displayed when fixed; normal parameters still prefill from default). */
  value?: string;
}

/** Tunnel-type parameter schemas (data-driven forms; the only place a tunnel
 *  type's user-facing parameters are declared). */
/**
 * Schema contract version — bump only on BREAKING shape changes (removal or
 * repurpose of ParamSpec fields). Additive changes keep the version: clients
 * must tolerate unknown fields (freeze policy: only-add). See
 * docs/adaptation-kit.md §5. */
export const TUNNEL_SCHEMAS_VERSION = 1;

export const TUNNEL_PARAM_SCHEMAS: Record<TunnelType, ParamSpec[]> = {
  ngrok: [
    {
      key: "domain",
      label: "Fixed domain",
      description: "Bind a fixed domain (requires an ngrok account); leave empty for a random domain",
      placeholder: "myapp.ngrok-free.app",
    },
    {
      key: "token",
      type: "password",
      label: "Authtoken",
      description: "Unauthenticated ngrok exits immediately (ERR_NGROK_4018); the token is injected via NGROK_AUTHTOKEN",
      link: "https://dashboard.ngrok.com/get-started/your-authtoken",
      linkTitle: "Get token",
    },
  ],
  frpc: [
    {
      key: "server",
      label: "frps address",
      default: "127.0.0.1:7000",
      description: "frps server host:port",
      placeholder: "frp.example.com:7000",
    },
    { key: "token", type: "password", label: "Token", description: "frps shared token (optional)" },
    { key: "serverPort", type: "number", label: "Server port", description: "frps bindPort when it is not part of the address (default 7000)", placeholder: "7000" },
    { key: "subdomain", label: "Subdomain", description: "frpc `subdomain`: frps expands it with its own subDomainHost (subdomain=app + subDomainHost=a.example.com → app.a.example.com)", placeholder: "app" },
    { key: "domain", label: "Custom domain", description: "custom_domains, used when the frps does not manage the zone; leave empty for localhost", placeholder: "app.example.com" },
    {
      key: "vhostPort",
      type: "number",
      label: "frps vhost port",
      description: "vhostHTTPPort on your frps (default 80) — used to build the public URL when no publicUrl is given",
      placeholder: "80",
    },
    { key: "remotePort", type: "number", label: "Remote port (tcp)", description: "tcp mode: frps exposes this port; leave empty for http/vhost mode", placeholder: "6000" },
    { key: "publicUrl", label: "Public URL", description: "Your own reverse-proxied address; when set it is reported as-is instead of asking frpc/frps", placeholder: "https://app.example.com" },
  ],
  ssh: [
    { key: "host", label: "SSH server", required: true, placeholder: "target server", description: "ssh -R target server (required; forwards to the server's public port; self-hosted or cloud)" },
    { key: "user", label: "Username", placeholder: "wind", description: "user@host; leave empty for the current user" },
    { key: "port", type: "number", label: "SSH port", default: 22, description: "ssh -p" },
    { key: "remotePort", type: "number", label: "Remote port", description: "-R <remotePort>:127.0.0.1:<target>; empty = target" },
  ],
  serveo: [
    { key: "host", label: "serveo mirror", default: "serveo.net" },
    { key: "user", label: "Username" },
    { key: "port", type: "number", label: "SSH port", default: 22 },
  ],
  cloudflared: [
    { key: "domain", label: "Hostname", description: "Named-tunnel hostname; leave empty for a random trycloudflare", placeholder: "app.example.com" },
  ],
  natapp: [
    {
      key: "token",
      type: "password",
      label: "Authtoken",
      description: "natapp auth token (copy from your tunnel list after registering); the client must be installed via the official script",
      link: "https://natapp.cn/download",
      linkTitle: "Download client + get token",
    },
    {
      key: "domain",
      label: "Custom domain",
      description: "Bind a fixed domain (requires VIP); leave empty for a random domain",
      placeholder: "xxx.natappfree.cc",
    },
    {
      key: "server",
      label: "Server",
      description: "Assigned server for VIP custom domains (optional)",
      placeholder: "server.natapp.cc",
    },
  ],
  localtunnel: [
    { key: "domain", label: "Subdomain", description: "Fixed subdomain; leave empty for a random one" },
  ],
  devtunnel: [
    {
      key: "expiration",
      label: "Tunnel lifetime",
      description: "Optional; e.g. 4h or 2d (1h–30d). Empty = provider default; the tunnel also ends with the process. Requires a devtunnel account sign-in.",
      placeholder: "2d",
    },
  ],
  bore: [
    {
      key: "server",
      label: "bore server",
      default: "bore.pub",
      description: "bore server address (host or host:port); default bore.pub:7835 (public, no account); self-hosted: use your server IP:port",
    },
    { key: "remotePort", type: "number", label: "Remote port", description: "-p requests a fixed port; empty = server-assigned" },
    { key: "token", type: "password", label: "Secret", description: "-s shared secret; leave empty if the server has none" },
  ],
  easytier: [
    {
      key: "server",
      label: "EasyTier nodes",
      description: "Optional comma/space-separated node URIs (e.g. tcp://node.example.com:11010); leave empty for the default nodes",
      placeholder: "tcp://node.example.com:11010",
    },
    {
      key: "user",
      label: "Portal account",
      description: "Optional portal username for one-scan sign-in; leave empty to pick the first one_factor user without 2FA",
      placeholder: "alice",
    },
  ],
  tailscale: [
    {
      key: "access",
      label: "Access scope",
      default: "serve",
      options: [
        { value: "serve", label: "Tailnet only (Serve)" },
        { value: "funnel", label: "Internet (Funnel)" },
      ],
      description: "Serve keeps access inside your tailnet; Funnel publishes a public HTTPS URL (requires Funnel enabled on the tailnet)",
    },
    {
      key: "httpsPort",
      type: "number",
      label: "HTTPS port",
      default: 443,
      options: [
        { value: "443", label: "443 (standard HTTPS)" },
        { value: "8443", label: "8443" },
        { value: "10000", label: "10000" },
      ],
      description: "Tailscale HTTPS port; Funnel only allows 443, 8443 or 10000",
    },
  ],
  command: [
    { key: "cmd", label: "Command", required: true, description: "Any shell command; the public URL is parsed from output", placeholder: "ssh -R 80:127.0.0.1:<port> serveo.net" },
  ],
};

/** Tunnel types that support random/assigned domains (not fixed-only). */
export function tunnelSupportsRandomDomain(type: TunnelType): boolean {
  return ["natapp", "localtunnel", "serveo", "cloudflared", "devtunnel"].includes(type);
}

/** Param schema for one tunnel type ([] when unknown). Custom command tunnel
 *  types (env-registered) generate their schema from the template. */
export function tunnelParamSchema(type: string): ParamSpec[] {
  const specs = type in TUNNEL_PARAM_SCHEMAS
    ? TUNNEL_PARAM_SCHEMAS[type as TunnelType]
    : customTunnelParamSchema(customTunnelTemplates()[type] ?? "");
  return withSchemaI18nKeys("tunnel", type, specs);
}

/** All tunnel-type param schemas (keyed by type): built-ins + user-registered
 *  custom command tunnels (SERVICE_TUNNELS_TUNNEL_COMMAND_*). */
export function tunnelParamSchemas(): Record<string, ParamSpec[]> {
  const all = { ...TUNNEL_PARAM_SCHEMAS, ...customTunnelParamSchemas() };
  return Object.fromEntries(
    Object.entries(all).map(([type, specs]) => [type, withSchemaI18nKeys("tunnel", type, specs)]),
  );
}

/** Per-type UI metadata. `favorite` marks recommended types
 *  (cloudflared/localtunnel/devtunnel) — clients sort them first and surface
 *  a badge. `dangerous` marks types that execute arbitrary user-supplied
 *  shell commands (e.g. `command`) — clients should hide or gate them behind
 *  explicit confirmation. */
export interface TunnelMeta {
  favorite?: boolean;
  /** Type executes arbitrary shell / external tooling — clients must not
   *  offer it as a one-click option without explicit opt-in. */
  dangerous?: boolean;
  /** Display group; missing means "tunnel". VPN providers (easytier,
   *  tailscale) live in "vpn" and are listed first in pickers. */
  group?: "vpn" | "tunnel";
  /** Sort order within the group (lower first); default 100. */
  order?: number;
}

export const TUNNEL_META: Record<TunnelType, TunnelMeta> = {
  ngrok: {},
  frpc: {},
  ssh: {},
  serveo: {},
  cloudflared: { favorite: true },
  localtunnel: { favorite: true },
  bore: {},
  // natapp needs a paid natapp.cn authtoken (not zero-account/instant) — never starred
  natapp: {},
  // devtunnel is the recommended Microsoft-relay option (one-time CLI sign-in)
  devtunnel: { favorite: true },
  // VPN group: private-network access providers, EasyTier first then Tailscale.
  // easytier: phone access over a private EasyTier network (no public URL)
  easytier: { group: "vpn", order: 10 },
  // tailscale: Serve (tailnet) / Funnel (public HTTPS) via tailscaled
  tailscale: { group: "vpn", order: 20 },
  // `command` runs a raw shell command as the tunnel — dangerous by design;
  // consumers that expose a one-click tunnel picker must hide it (meta flag).
  command: { dangerous: true },
};

/** Declarative CLI sign-in specs keyed by tunnel type. A tunnel type listed
 *  here needs a one-time command-line login before it can host tunnels; the
 *  generic CliLoginManager in cli-login.ts runs `loginArgs` (or a named
 *  variant), checks `statusArgs`, and clears with `logoutArgs`. */
export const TUNNEL_LOGIN: Partial<Record<TunnelType, CliLoginSpec>> = {
  devtunnel: {
    tool: "devtunnel",
    loginArgs: ["user", "login", "-d", "-g"],
    variants: {
      github: ["user", "login", "-d", "-g"],
      microsoft: ["user", "login", "-d", "-e"],
    },
    defaultVariant: "github",
    statusArgs: ["user", "show", "-j"],
    logoutArgs: ["user", "logout", "-j"],
  },
};

export function tunnelMeta(type: string): TunnelMeta {
  return TUNNEL_META[type as TunnelType] ?? {};
}

/** Built-in metadata + user-registered custom command tunnels (explicit env
 *  opt-in → never marked dangerous). */
export function tunnelMetas(): Record<string, TunnelMeta> {
  const custom: Record<string, TunnelMeta> = {};
  for (const type of Object.keys(customTunnelTemplates())) custom[type] = {};
  return { ...TUNNEL_META, ...custom };
}

/** Coerce a form/CLI string against a param spec (number/boolean/string). */
export function coerceParam(raw: string, spec: ParamSpec): string | number | boolean {
  if (spec.type === "number") {
    const n = Number(raw);
    if (!Number.isFinite(n)) throw new Error(`param "${spec.key}" expects a number, got "${raw}"`);
    return n;
  }
  if (spec.type === "boolean") return raw === "true" || raw === "1" || raw === "yes";
  return raw;
}

/** Validate + coerce --set/form values against a ParamSpec list. Throws on
 *  unknown keys (listing the valid ones) so typos surface immediately — the
 *  same schema drives host forms and the CLI. */
export function applyParamSets(
  specs: ParamSpec[],
  sets: Record<string, string>,
  label: string,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, raw] of Object.entries(sets)) {
    const spec = specs.find((s) => s.key === key);
    if (!spec) {
      throw new Error(`${label}: unknown param "${key}" (valid: ${specs.map((s) => s.key).join(", ") || "(none)"})`);
    }
    out[key] = coerceParam(raw, spec);
  }
  return out;
}
