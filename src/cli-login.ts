import { spawn, execFileSync, type ChildProcess } from "child_process";

/**
 * Generic command-line login manager.
 *
 * Some tunnel providers need a one-time account sign-in through their own CLI
 * before they can create tunnels (e.g. `devtunnel user login -d -g`). Instead
 * of special-casing providers, a tunnel type declares a CliLoginSpec (TUNNEL_LOGIN
 * in tunnels.ts): the login command args (+ optional variants), a status probe,
 * and a logout command. This manager owns those child processes, streams their
 * output, extracts verification URL + device code prompts, verifies the result
 * via the status probe and emits state events for CLI / web UIs.
 */

export interface CliLoginSpec {
  /** Tool name resolved through the tools registry (auto-downloaded on login when missing). */
  tool: string;
  /** Default login command args (`<tool> <loginArgs>`). */
  loginArgs: string[];
  /** Named command-arg variants (e.g. account providers); value = args passed to the tool. */
  variants?: Record<string, string[]>;
  /** Default variant id (falls back to the first key of `variants`). */
  defaultVariant?: string;
  /** Status probe args (`<tool> <statusArgs>`); output is parsed as JSON or plain text. */
  statusArgs?: string[];
  /** Logout args (`<tool> <logoutArgs>`). */
  logoutArgs?: string[];
  /** Optional override for the verification URL extracted from login output. */
  verificationUrlPattern?: RegExp;
  /** Optional override for the device/pairing code extracted from login output. */
  deviceCodePattern?: RegExp;
  /** Optional status parser override for tools with unusual output shapes. */
  parseStatus?: (stdout: string, stderr: string, code: number) => CliLoginStatus;
  /** Status/logout probe timeout (ms). */
  statusTimeoutMs?: number;
}

export interface CliLoginStatus {
  installed: boolean;
  loggedIn: boolean;
  /** Account label parsed from the status probe (e.g. "GitHub · octocat"). */
  user?: string;
  /** Human-readable status detail. */
  detail?: string;
  error?: string;
}

export interface CliLoginState {
  status: "idle" | "preparing" | "waiting" | "success" | "error" | "cancelled";
  running: boolean;
  target?: string;
  variant?: string;
  /** Command line that is/was launched (display only, no resolved binary path). */
  command?: string;
  /** Captured stdout/stderr of the current/last login process (bounded tail). */
  output: string;
  verificationUrl?: string;
  deviceCode?: string;
  user?: string;
  detail?: string;
  error?: string;
  exitCode?: number | null;
  startedAt?: number;
  endedAt?: number;
}

export interface CliLoginEvent {
  type: "state" | "output" | "done";
  target: string;
  state: CliLoginState;
}

export interface CliLoginTargetInfo {
  id: string;
  tool: string;
  loginArgs: string[];
  variants: string[];
  defaultVariant?: string;
}

export interface CliLoginManagerOptions {
  /** Target id → login spec (e.g. TUNNEL_LOGIN: tunnel type → spec). */
  specs: Record<string, CliLoginSpec | undefined>;
  /** Resolve a tool binary without downloading; null when absent. */
  resolveTool: (tool: string) => string | null;
  /** Ensure a tool exists; may download it. */
  ensureTool: (tool: string) => Promise<string>;
  registerPid?: (role: string, pid: number) => void;
  env?: Record<string, string>;
  statusTimeoutMs?: number;
}

const OUTPUT_LIMIT = 16_000;
const URL_RE = /https?:\/\/[^\s"'<>]+/gi;
const CODE_RE = /(?:enter (?:the )?code|device code|pairing code|one[- ]time code|code)[:\s]+([A-Za-z0-9][A-Za-z0-9-]{3,})/i;

/** Extract the verification URL + device/pairing code from login output (generic, with spec overrides). */
export function parseCliLoginPrompt(
  output: string,
  spec?: Pick<CliLoginSpec, "verificationUrlPattern" | "deviceCodePattern">,
): { verificationUrl?: string; deviceCode?: string } {
  const raw = output || "";
  let verificationUrl: string | undefined;
  if (spec?.verificationUrlPattern) {
    const re = new RegExp(spec.verificationUrlPattern.source, spec.verificationUrlPattern.flags.replace("g", ""));
    const m = re.exec(raw);
    const hit = m ? (m[1] ?? m[0]).trim() : "";
    if (hit) verificationUrl = hit.replace(/[.,;)]+$/, "");
  } else {
    const urls = [...raw.matchAll(URL_RE)].map((m) => m[0].replace(/[.,;)]+$/, ""));
    const codeLine = raw.split(/\r?\n/).find((l) => /enter (?:the )?code|device code|pairing code|one[- ]time code/i.test(l));
    verificationUrl =
      (codeLine && urls.find((u) => codeLine.includes(u))) ||
      urls.find((u) => /login|device|auth|verify|activate|authorize|consent|connect/i.test(u)) ||
      urls[urls.length - 1];
  }
  let deviceCode: string | undefined;
  const codeSource = spec?.deviceCodePattern ?? CODE_RE;
  const codeRe = new RegExp(codeSource.source, codeSource.flags.replace("g", ""));
  const codeMatch = codeRe.exec(raw);
  if (codeMatch?.[1]) deviceCode = codeMatch[1].toUpperCase();
  return {
    ...(verificationUrl ? { verificationUrl } : {}),
    ...(deviceCode ? { deviceCode } : {}),
  };
}

function pickString(obj: unknown, keys: string[]): string | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  const rec = obj as Record<string, unknown>;
  for (const k of keys) {
    const v = rec[k];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return undefined;
}

/** Parse a status probe (`<tool> <statusArgs>`) result: JSON object (status/user fields) or plain text. */
export function parseCliLoginStatus(stdout: string, stderr: string, code: number): CliLoginStatus {
  const out = (stdout || "").trim();
  const err = (stderr || "").trim();
  const raw = out || err;
  let parsed: Record<string, unknown> | null = null;
  const start = out.indexOf("{");
  const end = out.lastIndexOf("}");
  if (start >= 0 && end > start) {
    try {
      parsed = JSON.parse(out.slice(start, end + 1)) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }
  if (parsed) {
    const statusText = pickString(parsed, ["status", "Status"]) ?? "";
    const userObj = (parsed.user ?? parsed.User ?? parsed.account ?? parsed.Account ?? parsed.auth ?? parsed.Auth) as unknown;
    const provider =
      pickString(parsed, ["provider", "Provider", "providerName", "ProviderName", "authProvider"]) ??
      pickString(userObj, ["provider", "Provider", "providerName"]);
    const account =
      pickString(parsed, ["username", "userName", "UserName", "email", "Email", "displayName", "DisplayName", "name", "Name", "login"]) ??
      pickString(userObj, ["username", "userName", "UserName", "email", "Email", "displayName", "DisplayName", "name", "Name", "login"]);
    const notLogged = /not logged in|not signed in|logged out|no user/i.test(statusText) || /not logged in|not signed in/i.test(raw);
    const saidLogged = /logged in|signed in|authenticated/i.test(statusText);
    const loggedIn = code === 0 && !notLogged && (Boolean(account || provider) || saidLogged || (!statusText && Boolean(raw)));
    const parts = [provider, account].filter((x): x is string => Boolean(x));
    const user = parts.length ? parts.join(" · ") : undefined;
    const detail = statusText && statusText !== user ? (user ? `${statusText} — ${user}` : statusText) : (user ?? (raw ? raw.slice(0, 300) : undefined));
    return {
      installed: true,
      loggedIn,
      ...(user ? { user } : {}),
      ...(detail ? { detail } : {}),
    };
  }
  const text = raw.replace(/\r\n/g, "\n").trim();
  if (/not logged in|not signed in|logged out|no user/i.test(text)) {
    return { installed: true, loggedIn: false, ...(text ? { detail: text.slice(0, 300) } : {}) };
  }
  if (code !== 0) {
    const msg = text ? text.slice(0, 300) : `status probe exited ${code}`;
    return { installed: true, loggedIn: false, ...(text ? { detail: text } : {}), error: msg };
  }
  if (!text) return { installed: true, loggedIn: false };
  const asMatch = /(?:logged in|signed in)(?:\s+as|\s*[:\-])?\s+(.+)/i.exec(text);
  const user = asMatch?.[1]?.trim().slice(0, 120);
  return { installed: true, loggedIn: true, ...(user ? { user } : {}), detail: text.slice(0, 300) };
}

interface CaptureResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  error?: string;
}

/** Spawn a tool, handling Windows .cmd/.bat shims the same way tunnel tools do. */
function spawnCli(
  bin: string,
  args: string[],
  opts: { env?: NodeJS.ProcessEnv; detached?: boolean } = {},
): ChildProcess {
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(bin)) {
    const quoted = (s: string): string => (/[\s"]/.test(s) ? `"${s.replace(/"/g, '\\"')}"` : s);
    const cmdLine = `"${bin}" ${args.map(quoted).join(" ")}`;
    return spawn("cmd.exe", ["/d", "/s", "/c", cmdLine], {
      env: opts.env ?? process.env,
      windowsVerbatimArguments: true,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
  }
  return spawn(bin, args, {
    env: opts.env ?? process.env,
    stdio: ["ignore", "pipe", "pipe"],
    ...(opts.detached ? { detached: true } : {}),
    windowsHide: true,
  });
}

function runCapture(
  bin: string,
  args: string[],
  opts: { env?: NodeJS.ProcessEnv; timeoutMs?: number } = {},
): Promise<CaptureResult> {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let done = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const finish = (r: CaptureResult) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      resolve(r);
    };
    let child: ChildProcess;
    try {
      child = spawnCli(bin, args, { env: opts.env ?? process.env });
    } catch (err) {
      resolve({ code: null, signal: null, stdout: "", stderr: "", error: err instanceof Error ? err.message : String(err) });
      return;
    }
    child.stdout?.on("data", (c: Buffer) => {
      stdout += c.toString();
    });
    child.stderr?.on("data", (c: Buffer) => {
      stderr += c.toString();
    });
    child.once("error", (err) => finish({ code: null, signal: null, stdout, stderr, error: err.message }));
    child.once("close", (code, signal) => finish({ code, signal, stdout, stderr }));
    const timeoutMs = opts.timeoutMs ?? 0;
    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        try {
          child.kill();
        } catch {
          /* already gone */
        }
        finish({ code: null, signal: null, stdout, stderr, error: "timeout" });
      }, timeoutMs);
      timer.unref?.();
    }
  });
}

function idleState(target: string): CliLoginState {
  return { status: "idle", running: false, target, output: "" };
}

/** Generic command-line login manager (per-target child process + state + events). */
export class CliLoginManager {
  #specs: Record<string, CliLoginSpec | undefined>;
  #opts: CliLoginManagerOptions;
  #states = new Map<string, CliLoginState>();
  #children = new Map<string, ChildProcess>();
  #sessions = new Map<string, number>();
  #listeners = new Set<(ev: CliLoginEvent) => void>();

  constructor(opts: CliLoginManagerOptions) {
    this.#opts = opts;
    this.#specs = opts.specs;
  }

  /** Declared login targets (tunnel types that need a CLI sign-in). */
  targets(): CliLoginTargetInfo[] {
    return Object.entries(this.#specs)
      .filter((entry): entry is [string, CliLoginSpec] => Boolean(entry[1]))
      .map(([id, spec]) => {
        const variants = Object.keys(spec.variants ?? {});
        const defaultVariant = variants.length
          ? spec.defaultVariant && variants.includes(spec.defaultVariant)
            ? spec.defaultVariant
            : variants[0]
          : undefined;
        return {
          id,
          tool: spec.tool,
          loginArgs: spec.loginArgs,
          variants,
          ...(defaultVariant ? { defaultVariant } : {}),
        };
      });
  }

  #specFor(target: string): CliLoginSpec {
    const spec = this.#specs[target];
    if (!spec) throw new Error(`unknown login target: ${target}`);
    return spec;
  }

  state(target: string): CliLoginState {
    return { ...(this.#states.get(target) ?? idleState(target)) };
  }

  subscribe(cb: (ev: CliLoginEvent) => void): () => void {
    this.#listeners.add(cb);
    return () => {
      this.#listeners.delete(cb);
    };
  }

  #emit(target: string, type: CliLoginEvent["type"]): void {
    const ev: CliLoginEvent = { type, target, state: this.state(target) };
    for (const cb of [...this.#listeners]) {
      try {
        cb(ev);
      } catch {
        /* a broken subscriber must not break the flow */
      }
    }
  }

  #update(target: string, patch: Partial<CliLoginState>, type: CliLoginEvent["type"] = "state"): void {
    const prev = this.#states.get(target) ?? idleState(target);
    this.#states.set(target, { ...prev, ...patch, target });
    this.#emit(target, type);
  }

  #isCurrent(target: string, sessionId: number): boolean {
    return this.#sessions.get(target) === sessionId && (this.#states.get(target)?.running ?? false);
  }

  /** Run the target's status probe (`<tool> <statusArgs>`); never downloads. */
  async status(target: string): Promise<CliLoginStatus> {
    const spec = this.#specFor(target);
    const bin = this.#opts.resolveTool(spec.tool);
    if (!bin) return { installed: false, loggedIn: false };
    if (!spec.statusArgs?.length) return { installed: true, loggedIn: false };
    const r = await runCapture(bin, spec.statusArgs, {
      env: { ...process.env, ...this.#opts.env },
      timeoutMs: spec.statusTimeoutMs ?? this.#opts.statusTimeoutMs ?? 10_000,
    });
    if (r.error && !r.stdout && !r.stderr) {
      const missing = /ENOENT|not found/i.test(r.error);
      return { installed: !missing, loggedIn: false, error: r.error };
    }
    if (r.error === "timeout") {
      return { installed: true, loggedIn: false, error: `${spec.tool} status probe timed out` };
    }
    const parse = spec.parseStatus ?? parseCliLoginStatus;
    return parse(r.stdout, r.stderr, r.code ?? 0);
  }

  /** Start the login flow in the background; progress arrives via subscribe(). */
  async start(target: string, opts: { variant?: string } = {}): Promise<CliLoginState> {
    const spec = this.#specFor(target);
    if (this.#states.get(target)?.running) return this.state(target);
    const variants = spec.variants ?? {};
    const variantIds = Object.keys(variants);
    let variant: string | undefined;
    let args: string[];
    if (variantIds.length) {
      variant =
        opts.variant && variants[opts.variant]
          ? opts.variant
          : spec.defaultVariant && variants[spec.defaultVariant]
            ? spec.defaultVariant
            : variantIds[0];
      args = variants[variant!]!;
    } else {
      args = spec.loginArgs;
    }
    const sessionId = (this.#sessions.get(target) ?? 0) + 1;
    this.#sessions.set(target, sessionId);
    const command = `${spec.tool} ${args.join(" ")}`;
    this.#states.set(target, {
      status: "preparing",
      running: true,
      target,
      ...(variant ? { variant } : {}),
      command,
      output: "",
      startedAt: Date.now(),
    });
    this.#emit(target, "state");
    void this.#runLogin(target, sessionId, spec, args);
    return this.state(target);
  }

  async #runLogin(target: string, sessionId: number, spec: CliLoginSpec, args: string[]): Promise<void> {
    let bin: string;
    try {
      bin = await this.#opts.ensureTool(spec.tool);
    } catch (err) {
      if (!this.#isCurrent(target, sessionId)) return;
      this.#finishError(target, err instanceof Error ? err.message : String(err), null);
      return;
    }
    if (!this.#isCurrent(target, sessionId)) return; // cancelled while the tool was downloading
    let child: ChildProcess;
    try {
      child = spawnCli(bin, args, {
        env: { ...process.env, ...this.#opts.env },
        detached: process.platform !== "win32",
      });
    } catch (err) {
      this.#finishError(target, err instanceof Error ? err.message : String(err), null);
      return;
    }
    this.#children.set(target, child);
    try {
      if (child.pid) this.#opts.registerPid?.("cli-login", child.pid);
    } catch {
      /* pid registration is best effort */
    }
    this.#update(target, { status: "waiting" }, "state");

    const append = (chunk: Buffer | string) => {
      if (!this.#isCurrent(target, sessionId)) return;
      const prev = this.#states.get(target);
      if (!prev) return;
      const output = (prev.output + chunk.toString()).slice(-OUTPUT_LIMIT);
      const prompt = parseCliLoginPrompt(output, spec);
      this.#update(
        target,
        {
          output,
          ...(prompt.verificationUrl ? { verificationUrl: prompt.verificationUrl } : {}),
          ...(prompt.deviceCode ? { deviceCode: prompt.deviceCode } : {}),
        },
        "output",
      );
    };
    child.stdout?.on("data", append);
    child.stderr?.on("data", append);
    child.once("error", (err) => {
      if (this.#children.get(target) === child) this.#children.delete(target);
      if (!this.#isCurrent(target, sessionId)) return;
      this.#finishError(target, err.message, null);
    });
    child.once("close", (code, signal) => {
      if (this.#children.get(target) === child) this.#children.delete(target);
      if (!this.#isCurrent(target, sessionId)) return;
      void this.#finishExit(target, sessionId, spec, code, signal);
    });
  }

  async #finishExit(
    target: string,
    sessionId: number,
    spec: CliLoginSpec,
    code: number | null,
    signal: NodeJS.Signals | null,
  ): Promise<void> {
    if (code === 0) {
      let st: CliLoginStatus;
      try {
        st = await this.status(target);
      } catch (err) {
        st = { installed: true, loggedIn: false, error: err instanceof Error ? err.message : String(err) };
      }
      if (!this.#isCurrent(target, sessionId)) return;
      if (st.loggedIn) {
        this.#update(
          target,
          {
            status: "success",
            running: false,
            exitCode: 0,
            ...(st.user ? { user: st.user } : {}),
            ...(st.detail ? { detail: st.detail } : {}),
            error: undefined,
            endedAt: Date.now(),
          },
          "done",
        );
        return;
      }
      this.#finishError(target, st.error || `${spec.tool} login exited but status still reports signed out`, 0);
      return;
    }
    const state = this.#states.get(target);
    const tail = (state?.output ?? "").trim().slice(-500);
    const codeText = code ?? signal ?? "?";
    this.#finishError(target, `${spec.tool} login failed (exit ${codeText})${tail ? `: ${tail}` : ""}`, code);
  }

  #finishError(target: string, message: string, exitCode: number | null): void {
    this.#update(
      target,
      {
        status: "error",
        running: false,
        error: message,
        exitCode,
        endedAt: Date.now(),
      },
      "done",
    );
  }

  /** Cancel an in-flight login (kills the CLI process group). */
  async cancel(target: string): Promise<CliLoginState> {
    this.#specFor(target);
    if (!this.#states.get(target)?.running) return this.state(target);
    this.#cancelInternal(target, true);
    return this.state(target);
  }

  #cancelInternal(target: string, emit: boolean): void {
    // Invalidate the session first: close handlers for the killed process must not
    // overwrite the cancelled state with an error.
    this.#sessions.set(target, (this.#sessions.get(target) ?? 0) + 1);
    this.#killChild(target);
    const prev = this.#states.get(target);
    if (!prev) return;
    this.#states.set(target, { ...prev, status: "cancelled", running: false, endedAt: Date.now(), target });
    if (emit) this.#emit(target, "done");
  }

  /** Clear the cached CLI login (`<tool> <logoutArgs>`). */
  async logout(target: string): Promise<{ ok: boolean; output?: string; error?: string }> {
    const spec = this.#specFor(target);
    if (this.#states.get(target)?.running) await this.cancel(target);
    if (!spec.logoutArgs?.length) return { ok: false, error: `logout is not configured for login target "${target}"` };
    const bin = this.#opts.resolveTool(spec.tool);
    if (!bin) return { ok: false, error: `${spec.tool} is not installed` };
    const r = await runCapture(bin, spec.logoutArgs, {
      env: { ...process.env, ...this.#opts.env },
      timeoutMs: spec.statusTimeoutMs ?? this.#opts.statusTimeoutMs ?? 10_000,
    });
    const out = `${r.stdout}\n${r.stderr}`.trim();
    if (r.code === 0) return { ok: true, ...(out ? { output: out } : {}) };
    return { ok: false, ...(out ? { output: out } : {}), error: out || r.error || `${spec.tool} logout exited ${r.code ?? "?"}` };
  }

  #killChild(target: string): void {
    const child = this.#children.get(target);
    this.#children.delete(target);
    if (!child || !child.pid) return;
    const pid = child.pid;
    if (process.platform === "win32") {
      try {
        execFileSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
      } catch {
        try {
          child.kill();
        } catch {
          /* already gone */
        }
      }
      return;
    }
    const signalGroup = (sig: NodeJS.Signals) => {
      try {
        process.kill(-pid, sig);
      } catch {
        try {
          child.kill(sig);
        } catch {
          /* already gone */
        }
      }
    };
    signalGroup("SIGTERM");
    const t = setTimeout(() => {
      try {
        process.kill(-pid, "SIGKILL");
      } catch {
        /* already gone */
      }
    }, 1_500);
    t.unref?.();
    child.once("close", () => clearTimeout(t));
  }

  /** Stop any in-flight login (host shutdown). */
  stop(): void {
    for (const [target, state] of this.#states) {
      if (state.running) this.#cancelInternal(target, false);
    }
  }
}
