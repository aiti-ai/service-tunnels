/**
 * ui-helpers — backend helpers split out of src/ui.ts (TODO-6 modularization refactor).
 */
import type { IncomingMessage, ServerResponse } from "http";
import type { ServiceTunnels } from "./index.ts";

export interface UiContext {
  st: ServiceTunnels;
  port: number;
  csrfToken: string;
  /** Host allowlist for remote access (no port; empty = loopback-only). */
  allowedHosts?: string[];
  /**
   * Forward-auth gate in front of the whole UI (default: portal on the "default"
   * site). `undefined` = no gate (only when the caller passed `--auth none`).
   * The provider runs as the auth-only forward-auth service; the UI probes it per
   * request and pipes `{basePath}/*` (login page, POST /login, 2FA, logout) there.
   */
  auth?: UiAuthGate;
}

/** Resolved forward-auth gate: where the provider listens and which paths it owns. */
export interface UiAuthGate {
  /** Provider listen port (127.0.0.1). */
  port: number;
  /** Provider base path, e.g. "/portal-misty-otter" (login page + authz live under it). */
  basePath: string;
  /** Provider type, for logging/state only. */
  type: string;
  /** Auth realm the gate authenticates against. */
  site: string;
  /** Best-effort stop (only needed when the UI started the provider itself). */
  stop?: () => void | Promise<void>;
}

export function isLoopbackHost(host: string | undefined): boolean {
  if (!host) return false;
  const h = host.replace(/:\d+$/, "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

export function parseBody(req: IncomingMessage): Promise<Record<string, string>> {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const out: Record<string, string> = {};
      for (const pair of body.split("&")) {
        const [k, v] = pair.split("=").map(decodeURIComponent);
        if (k) out[k] = v ?? "";
      }
      resolve(out);
    });
  });
}

/** Upper bound for JSON request bodies (the API is admin-facing; 1MB is plenty and stops
 *  a remote client from making the UI process buffer an unbounded body). */
const MAX_JSON_BYTES = 1024 * 1024;

export function readJson<T = Record<string, unknown>>(req: IncomingMessage): Promise<T> {
  return new Promise((resolve) => {
    let b = "";
    let tooBig = false;
    req.on("data", (chunk) => {
      if (tooBig) return;
      b += chunk;
      if (b.length > MAX_JSON_BYTES) {
        tooBig = true;
        b = "";
      }
    });
    req.on("end", () => {
      try {
        resolve((tooBig ? {} : JSON.parse(b || "{}")) as T);
      } catch {
        resolve({} as T);
      }
    });
    req.on("error", () => resolve({} as T));
  });
}

export function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

export function daemonOrLocal<T>(ctx: UiContext, method: string, params?: unknown, local?: () => T | Promise<T>, timeoutMs = 60_000): Promise<T | null> {
  return ctx.st.daemon.request<T>(method, params, timeoutMs).then((r) => {
    if (r !== null) return r;
    return (local ? local() : Promise.resolve(null) as unknown) as T | null;
  }).catch(() => (local ? local() : null));
}

export function maskParams(params: Record<string, unknown> | null | undefined): Record<string, string> | null {
  if (!params) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(params)) {
    const s = String(v ?? "");
    out[k] = /token|secret|password|key/i.test(k) && s.length > 4 ? `••••${s.slice(-4)}` : s;
  }
  return out;
}

export function sshDomainFor(site: string): string {
  return site === "default" ? "default" : site;
}

export async function findExpose(ctx: UiContext, name: string): Promise<{ accessLog?: string | null; errorLog?: string | null } | null> {
  if (!name) return null;
  const fromDaemon = await ctx.st.daemon.request<any[]>("expose.list", undefined, 5_000).catch(() => null);
  const found = (fromDaemon ?? []).find((e) => e.name === name) ?? ctx.st.exposes().find((e) => e.name === name);
  return found ?? null;
}