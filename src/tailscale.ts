import { execFile } from "node:child_process";

/**
 * Tailscale provider helpers.
 *
 * Tailscale "tunnels" are not a foreground process: `tailscale serve/funnel
 * --bg` writes the forwarding rule into tailscaled and exits immediately.
 * The tunnel manager therefore treats tailscale as an external provider
 * (start = configure, stop = remove only our port's rule).
 */

export type TailscaleMode = "serve" | "funnel";

export const TAILSCALE_HTTPS_PORTS = [443, 8443, 10000] as const;

export interface TailscaleExternalInfo {
  provider: "tailscale";
  mode: TailscaleMode;
  httpsPort: number;
  /** "tailnet" for serve, "internet" for funnel. */
  boundary: "tailnet" | "internet";
}

export interface TailscaleRunResult {
  stdout: string;
  stderr: string;
}

export class TailscaleError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TailscaleError";
  }
}

/** Run the tailscale CLI without a shell. Fails with the CLI output tail. */
export function runTailscale(bin: string, args: string[], timeoutMs = 15_000): Promise<TailscaleRunResult> {
  return new Promise((resolve, reject) => {
    execFile(
      bin,
      args,
      { timeout: timeoutMs, maxBuffer: 1024 * 1024, windowsHide: true },
      (err, stdout, stderr) => {
        if (err) {
          const out = String(stderr ?? "").trim() || String(stdout ?? "").trim();
          const detail = out ? `: ${out.slice(-600)}` : "";
          reject(new TailscaleError(`tailscale ${args[0] ?? ""} failed (${err.message})${detail}`));
          return;
        }
        resolve({ stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
      },
    );
  });
}

export interface TailscaleStatus {
  backendState: string;
  dnsName: string;
}

/** Parse `tailscale status --json`; requires a connected tailnet + MagicDNS name. */
export async function readTailscaleStatus(bin: string): Promise<TailscaleStatus> {
  const res = await runTailscale(bin, ["status", "--json"]);
  let data: unknown;
  try {
    data = JSON.parse(res.stdout || "{}");
  } catch {
    throw new TailscaleError("tailscale status --json returned invalid JSON");
  }
  const obj = (data && typeof data === "object" ? data : {}) as {
    BackendState?: unknown;
    Self?: { DNSName?: unknown };
  };
  const backendState = typeof obj.BackendState === "string" ? obj.BackendState : "Unknown";
  if (backendState !== "Running") {
    let hint = "Run `tailscale up` to connect this machine, then retry.";
    if (backendState === "NeedsLogin") hint = "Run `tailscale up` (or `sudo tailscale up`) to sign in, then retry.";
    else if (backendState === "Stopped") hint = "Run `tailscale up` to start Tailscale, then retry.";
    throw new TailscaleError(`tailscale is not connected (BackendState: ${backendState}). ${hint}`);
  }
  const dnsName = String(obj.Self?.DNSName ?? "").trim().replace(/\.+$/, "").toLowerCase();
  if (!dnsName) {
    throw new TailscaleError(
      "tailscale is connected but has no MagicDNS name (Self.DNSName); enable MagicDNS/HTTPS in the tailnet admin console and retry",
    );
  }
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(dnsName)) {
    throw new TailscaleError(`tailscale returned an invalid DNS name: ${JSON.stringify(dnsName)}`);
  }
  return { backendState, dnsName };
}

/** True when a JSON key references the given HTTPS port (serve status shapes:
 *  TCP."443", Web."host.ts.net:443", AllowFunnel."host.ts.net:443", ...). */
function jsonKeyReferencesPort(value: unknown, port: number): boolean {
  const p = String(port);
  if (Array.isArray(value)) return value.some((v) => jsonKeyReferencesPort(v, port));
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === p || k.endsWith(`:${p}`)) return true;
      if (jsonKeyReferencesPort(v, port)) return true;
    }
  }
  return false;
}

/** Fail closed when tailscaled already has a serve/funnel rule on this port. */
export async function assertTailscalePortFree(bin: string, httpsPort: number, timeoutMs = 15_000): Promise<void> {
  const res = await runTailscale(bin, ["serve", "status", "--json"], timeoutMs);
  const raw = res.stdout.trim();
  if (!raw) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new TailscaleError("tailscale serve status --json returned invalid JSON");
  }
  if (!parsed || typeof parsed !== "object") return;
  if (Object.keys(parsed as Record<string, unknown>).length === 0) return;
  if (jsonKeyReferencesPort(parsed, httpsPort)) {
    throw new TailscaleError(
      `tailscale HTTPS port ${httpsPort} already has a serve/funnel configuration; remove it first ` +
        `(tailscale serve/funnel --https=${httpsPort} off) or choose another httpsPort`,
    );
  }
}

export function tailscaleTargetUrl(port: number, host = "127.0.0.1"): string {
  const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return `http://${h}:${port}`;
}

export function buildTailscaleStartArgs(mode: TailscaleMode, httpsPort: number, targetUrl: string): string[] {
  return [mode, "--bg", "--yes", `--https=${httpsPort}`, targetUrl];
}

export function buildTailscaleStopArgs(mode: TailscaleMode, httpsPort: number): string[] {
  return [mode, `--https=${httpsPort}`, "off"];
}

export function tailscaleUrl(dnsName: string, httpsPort: number): string {
  return httpsPort === 443 ? `https://${dnsName}` : `https://${dnsName}:${httpsPort}`;
}
