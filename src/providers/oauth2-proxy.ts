import { spawn, execFileSync, type ChildProcess } from "child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "fs";
import { join } from "path";
import { roleEnv } from "../marker.ts";
import { getLang, translate } from "../i18n.ts";
import { validateSetupEntry } from "../auth-provider.ts";
import { validateOidcOptions, validateOidcUrl, validateOidcSecret, tomlEscape } from "../validation.ts";
import type { AuthProvider, AuthPolicy, ProviderContext, AuthProviderStatus } from "../auth-provider.ts";
import {
  oauth2Variant,
  resolveOAuth2VariantParams,
  missingVariantParams,
  substituteVariantTemplate,
  isListConfigKey,
  type OAuth2VariantDef,
} from "./oauth2-variants.ts";

/**
 * oauth2-proxy provider — local gateway + OIDC (design.md §5.3).
 *
 * nginx auth_request → oauth2-proxy sidecar (/oauth2/auth); the proxy handles
 * the OIDC dance (redirects to the IdP, sets its own cookie). Requires a
 * fixed public host (OIDC redirect_uri must be pre-registered) — random hosts
 * are NOT supported. No Redis needed (session cookie is self-contained).
 *
 * Config: OIDC issuer/clientId/clientSecret (from provider options or
 * config.json auth.oidc). Binary auto-downloaded (tools.ts "oauth2-proxy").
 *
 * Variant path (oauth2-variants.ts): the `variant` option registers this class as oauth2-<name>
 * types (oauth2-github/google/keycloak/…) — endpoints/scope/flags come from the variant definition
 * and credentials are merged from the form/CLI/config profile auth.oauth2 (docs/oauth2-variants.md).
 */

export interface OAuth2ProxyProviderOptions {
  port?: number;
  /** Variant id (oauth2-github/google/…, see oauth2-variants.ts). When absent, the raw
   *  oidc manual configuration path (the form supplies issuerUrl/clientId/clientSecret). */
  variant?: string;
  oidc?: {
    issuerUrl: string;
    clientId: string;
    clientSecret: string;
    cookieSecret?: string;
    /** Pre-login setup page + domain verification files (IdP integration: callback allowlist / domain ownership check). */
    setup?: {
      /** Show the setup hint page before login (default true). */
      infoPage?: boolean;
      /** List of domain ownership verification files: the IdP fetches http://<host>/<path> and checks the content. */
      verification?: Array<{ path: string; content: string }>;
    };
  };
  /** Flattened variant parameters (injected by the form/CLI/site providerParams; issuerUrl/cookieSecret
   *  are included too, see resolveOAuth2VariantParams). */
  [formKey: string]: unknown;
  /** Per-site storage dir (P1); default = cacheDir/tmp/oauth2-proxy. */
  storageDir?: string;
  /** Site (auth realm) this instance belongs to. */
  site?: string;
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    if (process.platform === "linux") {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const end = stat.lastIndexOf(")");
      if (end >= 0 && stat[end + 2] === "Z") return false;
    }
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

export class OAuth2ProxyProvider implements AuthProvider {
  /** Variant id (oauth2-github/…); the raw path uses "oauth2-proxy". */
  readonly type: string;
  /** Variant definition (null on the raw path). */
  readonly variant: OAuth2VariantDef | null;
  /** Site (auth realm) this instance belongs to ("default" when absent). */
  readonly site: string;
  /** /oauth2/ protocol: probes /oauth2/auth, and login/callback go straight to the sidecar. */
  readonly gatewayMode = "oauth2-proxy" as const;
  readonly authzPath = "/oauth2/auth";
  readonly providerPaths = ["/oauth2"];
  readonly capabilities = {
    localGateway: true,
    edgeAuth: false,
    randomDomain: false, // OIDC redirect_uri must be pre-registered
    multiHost: true,
    needsSessionStore: false,
  };

  #ctx: ProviderContext;
  #opts: OAuth2ProxyProviderOptions;
  #child: ChildProcess | null = null;
  #port: number;
  #bin: string | null = null;
  #dir: string;

  constructor(ctx: ProviderContext, opts: OAuth2ProxyProviderOptions = {}) {
    this.#ctx = ctx;
    this.#opts = opts;
    this.#port = opts.port ?? 0;
    this.#dir = opts.storageDir ?? join(ctx.cacheDir, "tmp", "oauth2-proxy");
    this.site = opts.site ?? "default";
    // Variant instance: type = the variant id (the registry caches by type#site → each variant gets its own
    // sidecar instance and config); the raw path stays "oauth2-proxy" (backward compatible).
    this.variant = opts.variant ? (oauth2Variant(opts.variant) ?? null) : null;
    this.type = this.variant ? this.variant.id : "oauth2-proxy";
  }

  get port(): number {
    return this.#port;
  }

  status(): AuthProviderStatus {
    return { running: Boolean(this.#child && alive(this.#child.pid ?? 0)), port: this.#port };
  }

  async validate(): Promise<string[]> {
    const problems: string[] = [];
    if (this.variant) {
      // Variant path: required parameters (form required) must already be carried by the form/CLI/config profile —
      // the error says which one is missing and where to supply it (config.json auth.oauth2 or --provider-set/the form).
      const { values } = resolveOAuth2VariantParams(
        this.variant,
        this.#ctx.configDir,
        this.#opts as unknown as Record<string, unknown>,
      );
      for (const key of missingVariantParams(this.variant, values)) {
        const cfgKey = this.variant.creds[key] ?? key;
        problems.push(
          `${this.variant.id}: missing ${key} — carry it in config.json auth.oauth2` +
            ` (auth.oauth2.variants.${this.variant.id}.${cfgKey}) or pass ${key} in the form / --provider-set ${key}=...`,
        );
      }
    } else {
      const oidc = this.#opts.oidc;
      if (!oidc?.issuerUrl || !oidc?.clientId || !oidc?.clientSecret) {
        problems.push("oauth2-proxy requires auth.oidc { issuerUrl, clientId, clientSecret } in config.json");
      }
    }
    try {
      await this.#ctx.resolveTool("oauth2-proxy");
    } catch (err) {
      problems.push(`oauth2-proxy binary unavailable: ${(err as Error).message}`);
    }
    return problems;
  }

  /** Resolved parameters for the current path (variant = profile/form merge; raw path = opts.oidc).
   *  Custom variants (environment-registered): look up client_id / oidc_issuer_url in the declaration lines
   *  and substitute placeholders (for the setup page). */
  #params(): { clientId: string; issuerUrl: string } {
    if (this.variant) {
      const { values } = resolveOAuth2VariantParams(
        this.variant,
        this.#ctx.configDir,
        this.#opts as unknown as Record<string, unknown>,
      );
      if (this.variant.lines) {
        const lines = this.variant.lines;
        const lineVal = (key: string): string => {
          const line = lines.find((l) => l.key === key);
          return line ? substituteVariantTemplate(line.template, values) : "";
        };
        return { clientId: lineVal("client_id"), issuerUrl: lineVal("oidc_issuer_url") };
      }
      return {
        clientId: values.clientId ?? "",
        issuerUrl: values.issuerUrl ?? this.variant.issuerUrl ?? "",
      };
    }
    const oidc = this.#opts.oidc;
    return { clientId: oidc?.clientId ?? "", issuerUrl: oidc?.issuerUrl ?? "" };
  }

  renderNginxAuth(): string {
    // gateway wires auth_request to ${basePath}/oauth2/auth via its own config;
    // the portal path is /oauth2/ (oauth2-proxy serves its own callback there).
    return "";
  }

  /** Default basePath: the fixed /oauth2-proxy (oauth2-proxy itself uses the fixed /oauth2/). */
  defaultBasePath(): string {
    return "/oauth2-proxy";
  }

  /** Login page display address: oauth2-proxy's own /oauth2/start. */
  loginUrl(url: string): string {
    return `${url}/oauth2/start`;
  }

  /** Unauthenticated redirect: the pre-login setup page (when infoPage is on), otherwise oauth2-proxy's /oauth2/start. */
  loginRedirect(_basePath: string, scheme: "http" | "https"): string {
    const infoPath = this.setupConfig()?.infoPath;
    return infoPath
      ? `${scheme}://$http_host${infoPath}?rd=$request_uri`
      : `${scheme}://$http_host/oauth2/start?rd=$request_uri`;
  }

  async prepare(): Promise<AuthProviderStatus> {
    this.#bin = await this.#ctx.resolveTool("oauth2-proxy");
    if (!this.#port) this.#port = await this.#ctx.pickPort();
    const dir = this.#dir;
    mkdirSync(dir, { recursive: true });
    const t = (s: string) => tomlEscape(s);
    if (this.variant) {
      // Variant path: endpoints/scope/flags come from the variant definition (built-in constants) and credentials from
      // the form/CLI/config profile (resolveOAuth2VariantParams). Fail-closed validation happens before
      // the config is written: every value going into TOML must be free of control characters (a newline would inject a TOML
      // directive, the same class as frpc INI injection) and is TOML-escaped.
      const { values } = resolveOAuth2VariantParams(
        this.variant,
        this.#ctx.configDir,
        this.#opts as unknown as Record<string, unknown>,
      );
      if (this.variant.lines) {
        // Environment-registered custom variant: substitute placeholders line by line from the declaration and write the conf.
        // A missing required token → throw (fail-fast); values pass control-character validation + TOML escaping;
        // empty lines are skipped (optional fields left blank); list keys (github_org etc.) are written as TOML arrays.
        const missing = missingVariantParams(this.variant, values);
        if (missing.length) {
          throw new Error(
            `${this.variant.id}: missing required parameter(s): ${missing.join(", ")}` +
              ` — pass them in the form / --provider-set, or carry them in config.json auth.oauth2`,
          );
        }
        const lines = [
          `http_address = "127.0.0.1:${this.#port}"`,
          `upstreams = ["static://200"]`,
          `provider = "${t(this.variant.provider)}"`,
        ];
        for (const line of this.variant.lines) {
          const text = substituteVariantTemplate(line.template, values);
          if (!text) continue; // an optional field left empty → do not write the line
          validateOidcSecret(text, `${this.variant.id} ${line.key}`);
          lines.push(
            isListConfigKey(line.key)
              ? `${line.key} = [${text.split(",").map((v) => `"${t(v.trim())}"`).join(", ")}]`
              : `${line.key} = "${t(text)}"`,
          );
        }
        if (!this.variant.lines.some((l) => l.key === "cookie_secret")) {
          const cookie = values.cookieSecret ?? randomSecret(32);
          validateOidcSecret(cookie, `${this.variant.id} cookieSecret`);
          lines.push(`cookie_secret = "${t(cookie)}"`);
        }
        if (!this.variant.lines.some((l) => l.key === "email_domains")) lines.push(`email_domains = ["*"]`);
        if (!this.variant.lines.some((l) => l.key === "set_xauthrequest")) lines.push(`set_xauthrequest = true`);
        // Local-side gateway (nginx/node proxy talk to us over 127.0.0.1 http).
        // cookie_secure=true (default) would force https redirect URIs and the
        // Secure cookie attribute — breaking plain-http local testing.
        // A custom declaration may set cookie_secure explicitly to override this default.
        if (!this.variant.lines.some((l) => l.key === "cookie_secure")) lines.push(`cookie_secure = false`);
        writeFileSync(join(dir, "oauth2-proxy.conf"), lines.join("\n") + "\n", "utf8");
        return this.status();
      }
      const issuer = values.issuerUrl ?? "";
      if (issuer) validateOidcUrl(issuer, `${this.variant.id} issuerUrl`);
      validateOidcSecret(values.clientId ?? "", `${this.variant.id} clientId`);
      validateOidcSecret(values.clientSecret ?? "", `${this.variant.id} clientSecret`);
      const cookieSecret = values.cookieSecret ?? randomSecret(32);
      validateOidcSecret(cookieSecret, `${this.variant.id} cookieSecret`);
      const scope = values.scope ?? this.variant.scope ?? "";
      const lines = [
        `http_address = "127.0.0.1:${this.#port}"`,
        `upstreams = ["static://200"]`,
        `provider = "${t(this.variant.provider)}"`,
      ];
      if (issuer) lines.push(`oidc_issuer_url = "${t(issuer)}"`);
      lines.push(
        `client_id = "${t(values.clientId ?? "")}"`,
        `client_secret = "${t(values.clientSecret ?? "")}"`,
        `cookie_secret = "${t(cookieSecret)}"`,
      );
      if (scope) lines.push(`scope = "${t(scope)}"`);
      lines.push(`email_domains = ["*"]`, `set_xauthrequest = true`,
        // Local-side gateway (nginx/node proxy talk to us over 127.0.0.1 http).
        // cookie_secure=true (default) would force https redirect URIs and the
        // Secure cookie attribute — breaking plain-http local testing.
        `cookie_secure = false`);
      // Fixed extra config (variant definition, overridable) + form flag fields (org → github_org etc.;
      // keys with list:true become TOML arrays, values comma-separated). Flags that have a form field
      // (gitlabUrl→gitlab_url, azureTenant→azure_tenant) are written here uniformly:
      // an empty field falls back to the variant constant; a filled value wins. Flags without a form field
      // also support explicit opts overrides.
      for (const [k, v] of Object.entries(this.variant.flags ?? {})) {
        const spec = this.variant.form.find((s) => s.flag === k);
        const val = (spec ? values[spec.key] : values[k]) || v;
        lines.push(`${k} = "${t(val)}"`);
      }
      for (const spec of this.variant.form) {
        if (!spec.flag) continue; // issuerUrl/clientId/clientSecret are handled separately
        if (this.variant.flags && Object.keys(this.variant.flags).includes(spec.flag)) continue; // already written by the flags loop (incl.
        const v = values[spec.key];
        if (!v) continue;
        lines.push(
          spec.list
            ? `${spec.flag} = [${v.split(",").map((x) => `"${t(x.trim())}"`).join(", ")}]`
            : `${spec.flag} = "${t(v)}"`,
        );
      }
      writeFileSync(join(dir, "oauth2-proxy.conf"), lines.join("\n") + "\n", "utf8");
      return this.status();
    }
    const oidc = this.#opts.oidc!;
    // Fail-closed validation BEFORE the config is written: issuerUrl must be
    // a real http(s) URL and every value must be free of control characters
    // (a newline in clientSecret would inject TOML directives — same class as
    // the frpc INI injection). Values are additionally TOML-escaped below.
    validateOidcOptions(oidc);
    // The provider name is user-writable (generic OIDC by default) — only letters/digits/hyphens
    // (the valid character set for oauth2-proxy provider names), preventing TOML injection + failing fast on invalid values.
    const provider = (this.#opts.provider as string | undefined) ?? "oidc";
    if (!/^[a-zA-Z0-9][a-zA-Z0-9-]*$/.test(provider)) {
      throw new Error(
        `oauth2-proxy: invalid provider name ${JSON.stringify(provider)} (letters/digits/hyphens only)`,
      );
    }
    const cookieSecret = oidc.cookieSecret ?? randomSecret(32);
    writeFileSync(
      join(dir, "oauth2-proxy.conf"),
      [
        `http_address = "127.0.0.1:${this.#port}"`,
        `upstreams = ["static://200"]`,
        `provider = "${t(provider)}"`,
        `oidc_issuer_url = "${t(oidc.issuerUrl)}"`,
        `client_id = "${t(oidc.clientId)}"`,
        `client_secret = "${t(oidc.clientSecret)}"`,
        `cookie_secret = "${t(cookieSecret)}"`,
        `email_domains = ["*"]`,
        `set_xauthrequest = true`,
        // Local-side gateway (nginx/node proxy talk to us over 127.0.0.1 http).
        // cookie_secure=true (default) would force https redirect URIs and the
        // Secure cookie attribute — breaking plain-http local testing.
        `cookie_secure = false`,
      ].join("\n") + "\n",
      "utf8",
    );
    return this.status();
  }

  async start(): Promise<AuthProviderStatus> {
    if (this.#child && alive(this.#child.pid ?? 0)) return this.status();
    await this.prepare();
    const bin = this.#bin!;
    const child = spawn(
      bin,
      ["--config", join(this.#dir, "oauth2-proxy.conf")],
      { env: { ...process.env, ...roleEnv("oauth2-proxy") }, stdio: ["ignore", "pipe", "pipe"] },
    );
    child.stderr?.on("data", (c) => this.#ctx.log(`oauth2-proxy: ${c.toString().trim()}`));
    this.#child = child;
    // A variant instance uses its own type as the role (oauth2-github/…) — with several variants on one site
    // each port is registered independently, so they never overwrite or deregister each other; the raw path stays "oauth2-proxy".
    this.#ctx.registerInternal(this.type, this.#port);
    this.#ctx.registerPid(this.type, child.pid ?? 0);
    // wait for readiness (TCP probe)
    const deadline = Date.now() + 8_000;
    while (Date.now() < deadline && alive(child.pid ?? 0)) {
      if (await tcpOpen(this.#port)) return this.status();
      await new Promise((r) => setTimeout(r, 150));
      if (child.exitCode !== null) throw new Error(`oauth2-proxy exited during startup (${child.exitCode})`);
    }
    throw new Error("oauth2-proxy did not become ready in time");
  }

  async stop(): Promise<void> {
    if (this.#child) {
      try {
        this.#child.kill("SIGTERM");
      } catch {
        // gone
      }
      this.#child = null;
    }
    this.#ctx.unregisterInternal(this.type);
  }

  async registerHost(_host: string, _policy?: AuthPolicy): Promise<void> {
    // oauth2-proxy accepts all hosts reaching it; nothing per-host to register
  }

  /** Auth-free direct content (wired by proxy/gateway): domain verification files + the pre-login setup page.
   *  Raw path: setup off by default; variant path: always on (IdP integration setup hint). */
  setupConfig(): import("../auth-provider.ts").ProviderSetup | undefined {
    const setup = this.variant ? undefined : this.#opts.oidc?.setup;
    if (!this.variant && !setup) return undefined;
    const verification = normalizeVerification(setup?.verification);
    const out: import("../proxy.ts").ProxySetup = { verification };
    const wantInfo = this.variant ? true : setup?.infoPage !== false;
    if (!wantInfo) return out;
    const p = this.#params();
    out.infoPath = "/oauth2-setup";
    out.infoHtmlTemplate = renderSetupHtml({
      verification,
      clientId: p.clientId,
      issuer: p.issuerUrl,
      label: this.variant?.label,
    });
    out.infoHtml = (host, next) =>
      (out.infoHtmlTemplate ?? "").replaceAll("$host", host).replaceAll("$arg_rd", next);
    return out;
  }

  async unregisterHost(_host: string): Promise<void> {
    // nothing to unregister
  }

  async listHosts(): Promise<string[]> {
    return [];
  }
}

async function tcpOpen(port: number): Promise<boolean> {
  const { connect } = await import("net");
  return new Promise((resolve) => {
    const s = connect(port, "127.0.0.1");
    s.once("connect", () => {
      s.destroy();
      resolve(true);
    });
    s.once("error", () => {
      s.destroy();
      resolve(false);
    });
    s.setTimeout(500, () => {
      s.destroy();
      resolve(false);
    });
  });
}

function randomSecret(len: number): string {
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  // oauth2-proxy cookie_secret encrypts the session cookie — CSPRNG only.
  const buf = randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += chars[buf[i]! % chars.length];
  return out;
}

/** HTML escaping (prevents XSS when config content is injected into the page). */
function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

/** Normalize the verification list: the library API takes an array, the CLI dotted keys pass {0:{},1:{}} — both work. */
function normalizeVerification(v: unknown): Array<{ path: string; content: string }> {
  if (Array.isArray(v)) {
    return v.filter((x): x is { path: string; content: string } => Boolean(x && typeof x === "object" && (x as { path?: string }).path && (x as { content?: string }).content));
  }
  if (v && typeof v === "object") {
    return Object.values(v).filter((x): x is { path: string; content: string } => Boolean(x && typeof x === "object" && (x as { path?: string }).path && (x as { content?: string }).content));
  }
  return [];
}

/** Pre-login setup page template (nginx $host/$arg_rd variables; the node
 *  proxy substitutes them itself). Text comes from the i18n catalog so the
 *  page follows the instance language. */
export function renderSetupHtml(o: {
  verification: Array<{ path: string; content: string }>;
  clientId: string;
  issuer: string;
  /** Variant label (oauth2-github → "GitHub OAuth"); absent on the raw path. */
  label?: string;
}): string {
  const lang = getLang();
  const tr = (key: string, params?: Record<string, string>) => translate(lang, key, params);
  const title = o.label
    ? tr("auth.oauth2-proxy.setup.title", { label: o.label })
    : tr("auth.oauth2-proxy.setup.titleGeneric");
  const providerLine = o.label
    ? `<p>${tr("auth.oauth2-proxy.setup.method")}: <code>${esc(o.label)}</code></p>`
    : `<p>${tr("auth.oauth2-proxy.setup.provider")}: <code>${esc(o.issuer)}</code>, Client ID: <code>${esc(o.clientId)}</code></p>`;
  const vfItems = o.verification.length
    ? o.verification
        .map((v) =>
          `  <li>${tr("auth.oauth2-proxy.setup.stepVerify", {
            url: `http://$host${esc(v.path)}`,
            content: esc(v.content),
          })}</li>`,
        )
        .join("\n")
    : `  <li>${tr("auth.oauth2-proxy.setup.noVerification")}</li>`;
  return `<!doctype html>
<html lang="${lang === "zh" ? "zh-CN" : "en"}"><head><meta charset="utf-8"><title>${title}</title></head>
<body style="font-family:system-ui,sans-serif;max-width:660px;margin:48px auto;padding:0 16px;line-height:1.7">
<h2>${title}</h2>
<p>${tr("auth.oauth2-proxy.setup.currentHost")}: <code>$host</code></p>
<p>${tr("auth.oauth2-proxy.setup.callback")}: <code>http://$host/oauth2/callback</code></p>
${providerLine}
<ol>
  <li>${tr("auth.oauth2-proxy.setup.stepRegister")}</li>
${vfItems}
</ol>
<p><a href="/oauth2/start?rd=$arg_rd">${tr("auth.oauth2-proxy.setup.done")}</a></p>
</body></html>`;
}
