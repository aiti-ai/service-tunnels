import { readConfigFile } from "../config.ts";
import type { ParamSpec } from "../tunnels.ts";

/**
 * OAuth2 provider variants — declarative, like the `command` tunnel variant
 * (tunnels-custom.ts): one small definition registers a first-class auth
 * provider type whose fixed parameters (oauth2-proxy `-provider`, endpoints,
 * scopes) are CARRIED by the definition + config file — the expose page
 * prefills them (zero-input expose), the user can edit in place.
 *
 * Two registration paths:
 *   1. the built-in variant table OAUTH2_VARIANTS (shipped with the package, docs/oauth2-variants.md);
 *   2. custom variants registered through environment variables (zero code, like command tunnels):
 *
 *        SERVICE_TUNNELS_OAUTH2_VARIANT_<NAME>="provider=oidc;issuerUrl={{issuerUrl}};clientId={{clientId}};clientSecret={{clientSecret}}"
 *
 *      → a new provider type `oauth2-<name>`; `key=value` pairs are separated by `;`, key names are
 *      normalized to oauth2-proxy TOML keys (issuerUrl → oidc_issuer_url, kebab →
 *      snake); `{{token}}` in a value becomes a required form field, `{{token:default}}`
 *      an optional one with a default (reusing the ParamSpec default prefill). Fixed values (no placeholder)
 *      are carried as-is. Keys may be any oauth2-proxy config option (provider/scope/…).
 *      gitlab_url/github_org/command/...).
 *
 * Credential source priority (high → low):
 *   1. form / CLI --provider-set / site providerParams (runtime override)
 *   2. config profile auth.oauth2.variants.<id> (carried per variant)
 *   3. config profile auth.oauth2 (shared credentials)
 *   4. config profile auth.oidc (legacy fields, backward compatible)
 *   5. variant definition's built-in fixed parameters (endpoints/scope/{{token:default}} defaults)
 *   6. missing → validate() fails with a hint on how to supply it
 */

/** Variant form parameter: reuses the ParamSpec shape (the page renders the same way), plus
 *  `flag` — the oauth2-proxy config key it maps to (default = the key itself); `list` —
 *  a list-type config key (github_org etc.) written as a TOML array. */
export interface VariantParamSpec extends ParamSpec {
  flag?: string;
  /** List-type config key: comma-separated value → TOML array (github_org/github_team...). */
  list?: boolean;
}

/** A config line of a custom variant (environment-registered): `key = template`, where the template may contain
 *  `{{token}}` / `{{token:default}}` placeholders (replaced with resolved values at runtime). */
export interface OAuth2VariantLine {
  /** oauth2-proxy TOML config key (snake_case). */
  key: string;
  /** Value template (fixed text + placeholders). */
  template: string;
}

export interface OAuth2VariantDef {
  /** Registration name = auth provider type ("oauth2-github"). */
  id: string;
  /** Display name on the page. */
  label: string;
  description?: string;
  /** The oauth2-proxy `-provider` value. */
  provider: string;
  /** Fixed OIDC issuer (SaaS variants); when absent it comes from the form/config profile. */
  issuerUrl?: string;
  /** Fixed -scope (comma-separated). */
  scope?: string;
  /** Fixed extra oauth2-proxy config keys. */
  flags?: Record<string, string>;
  /** Parameters to fill in (carried by the config profile/default prefill → zero input and expose directly; only missing fields need typing). */
  form: VariantParamSpec[];
  /** Form key → config-profile key mapping: once the profile carries that key, the form field is **prefilled**
   *  (default = the carried value; the field is kept and editable; clearing it falls back to the profile). */
  creds: Record<string, string>;
  /** Custom variants registered through env vars: the raw config lines (provider/issuer/scope/other keys
   *  live there; placeholders are replaced and the lines written into the conf at runtime). Built-in variants have no such field. */
  lines?: OAuth2VariantLine[];
  /** Registration source ("builtin" | "env:<VAR>"), for metadata display. */
  source?: "builtin" | string;
}

/** Config-profile auth.oauth2 shape (configDir/service-tunnels.json). */
export interface OAuth2VariantCredsFile {
  clientId?: string;
  clientSecret?: string;
  cookieSecret?: string;
  /** Per-variant credential overrides (e.g. { "oauth2-github": { clientId, clientSecret } }). */
  variants?: Record<string, Record<string, string>>;
}

/** Environment-variable prefix for custom variants (similar to SERVICE_TUNNELS_TUNNEL_COMMAND_*).
 *  Example: SERVICE_TUNNELS_OAUTH2_VARIANT_MYIDP="provider=oidc;..." → type
 *  oauth2-myyidp. */
export const OAUTH2_VARIANT_ENV_PREFIX = "SERVICE_TUNNELS_OAUTH2_VARIANT_";

/** Charset for custom variant type names (letters/digits/_/-, lowercase, not starting with -). */
const TYPE_NAME_RE = /^[a-z0-9][a-z0-9_-]*$/;

/** `{{token}}` / `{{token:default}}` placeholder parsing (same as tunnels-custom). */
const TOKEN_RE = /\{\{([a-zA-Z0-9_.-]+)(?::([^}]*))?\}\}/g;

/** List-type config keys in custom declarations → written as a TOML array (value comma-separated). */
const LIST_KEYS = new Set(["github_org", "github_team", "allowed_groups", "email_domains"]);

/**
 * Built-in variant table. Field values (provider names, scope, endpoints) are aligned with
 * oauth2-proxy 7.6.0's provider definitions; config keys are always snake_case (oauth2-proxy TOML convention:
 * config key = the CLI flag with `-` replaced by `_`). SaaS variants have fixed endpoints (only credentials
 * are fillable on the page); self-hosted variants (keycloak/okta/generic) must provide issuerUrl (also zero-input
 * once the config profile carries it).
 */
export const OAUTH2_VARIANTS: OAuth2VariantDef[] = [
  {
    id: "oauth2-github",
    label: "GitHub OAuth",
    description: "Sign in with GitHub (fixed endpoints; only Client ID and secret required)",
    provider: "github",
    scope: "user:email",
    form: [
      { key: "clientId", label: "Client ID", required: true, placeholder: "Ov23li..." },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
      {
        key: "org",
        label: "GitHub organization (optional)",
        flag: "github_org",
        list: true,
        placeholder: "my-org",
        description: "Only members of this organization may sign in (empty = any GitHub user; comma-separated for several)",
      },
    ],
    creds: { clientId: "clientId", clientSecret: "clientSecret" },
  },
  {
    id: "oauth2-google",
    label: "Google OAuth",
    description: "Sign in with Google (fixed endpoints; only Client ID and secret required)",
    provider: "google",
    scope: "openid,email,profile",
    form: [
      { key: "clientId", label: "Client ID", required: true, placeholder: "xxxx.apps.googleusercontent.com" },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
    ],
    creds: { clientId: "clientId", clientSecret: "clientSecret" },
  },
  {
    id: "oauth2-gitlab",
    label: "GitLab OAuth",
    description: "Sign in with GitLab (SaaS default: https://gitlab.com)",
    provider: "gitlab",
    scope: "openid,email",
    flags: { gitlab_url: "https://gitlab.com" },
    form: [
      { key: "clientId", label: "Client ID", required: true },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
      {
        key: "gitlabUrl",
        label: "GitLab URL (optional)",
        flag: "gitlab_url",
        placeholder: "https://gitlab.example.com",
        description: "Site URL for self-hosted GitLab; leave empty to use gitlab.com",
      },
    ],
    creds: { clientId: "clientId", clientSecret: "clientSecret" },
  },
  {
    id: "oauth2-microsoft",
    label: "Microsoft Entra ID",
    description: "Sign in with Microsoft Entra (Azure AD)",
    provider: "azure",
    scope: "openid,email,profile",
    flags: { azure_tenant: "common" },
    form: [
      { key: "clientId", label: "Client ID (Application ID)", required: true },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
      {
        key: "azureTenant",
        label: "Tenant (optional)",
        flag: "azure_tenant",
        placeholder: "common",
        description: "Leave empty for common (multi-tenant)",
      },
    ],
    creds: { clientId: "clientId", clientSecret: "clientSecret" },
  },
  {
    id: "oauth2-keycloak",
    label: "Keycloak",
    description: "Keycloak (keycloak-oidc; requires the realm OIDC issuer URL)",
    provider: "keycloak-oidc",
    scope: "openid,email,profile",
    form: [
      {
        key: "issuerUrl",
        label: "OIDC Issuer URL",
        required: true,
        placeholder: "https://auth.example.com/realms/myrealm",
      },
      { key: "clientId", label: "Client ID", required: true },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
    ],
    creds: { issuerUrl: "issuerUrl", clientId: "clientId", clientSecret: "clientSecret" },
  },
  {
    id: "oauth2-okta",
    label: "Okta",
    description: "Okta (OIDC; requires the Okta issuer URL)",
    provider: "oidc",
    scope: "openid,email,profile",
    form: [
      {
        key: "issuerUrl",
        label: "OIDC Issuer URL",
        required: true,
        placeholder: "https://my-org.okta.com/oauth2/default",
      },
      { key: "clientId", label: "Client ID", required: true },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
    ],
    creds: { issuerUrl: "issuerUrl", clientId: "clientId", clientSecret: "clientSecret" },
  },
  {
    id: "oauth2-generic",
    label: "Generic OIDC",
    description: "Any standard OIDC IdP (provider = oidc)",
    provider: "oidc",
    scope: "openid,email,profile",
    form: [
      {
        key: "issuerUrl",
        label: "OIDC Issuer URL",
        required: true,
        placeholder: "https://accounts.example.com",
      },
      { key: "clientId", label: "Client ID", required: true },
      { key: "clientSecret", label: "Client Secret", type: "password", required: true },
    ],
    creds: { issuerUrl: "issuerUrl", clientId: "clientId", clientSecret: "clientSecret" },
  },
];

// ——————————————————————————————————————————————————————————————————————————
// Custom variants registered through environment variables (like the command tunnels in tunnels-custom.ts)
// ——————————————————————————————————————————————————————————————————————————

/** Reserved ids: built-in variants + oauth2-proxy family names (env registration must not shadow them). */
const RESERVED_IDS = new Set([...OAUTH2_VARIANTS.map((v) => v.id), "oauth2", "oauth2-proxy"]);

/** Declaration key normalization → oauth2-proxy TOML key (snake_case). Friendly aliases are mapped:
 *  issuerUrl/issuer-url/issuer_url → oidc_issuer_url; clientId/client-id →
 *  client_id etc. (case/hyphen/underscore all accepted). */
function normalizeLineKey(raw: string): string {
  const snake = raw.toLowerCase().replace(/-/g, "_");
  const ALIASES: Record<string, string> = {
    provider: "provider",
    issuerurl: "oidc_issuer_url",
    clientid: "client_id",
    clientsecret: "client_secret",
    cookiesecret: "cookie_secret",
    scope: "scope",
    setxauthrequest: "set_xauthrequest",
  };
  return ALIASES[snake.replace(/_/g, "")] ?? snake;
}

/** Framework-managed keys: http_address/upstreams are always generated by the provider and ignored in declarations
 *  (avoiding duplicate TOML keys with the built-in defaults). */
const MANAGED_KEYS = new Set(["http_address", "upstreams"]);

/** Parse one `key=value;...` declaration → variant definition (invalid declarations → null + warning reason).
 *  - must contain a fixed `provider` (no placeholders in the value) and at least one config line;
 *  - `{{token}}` → a required form field; `{{token:default}}` → optional with a default;
 *  - fixed values (no placeholder) are carried as-is; all keys are normalized to snake_case TOML keys. */
export function parseOAuth2VariantDeclaration(id: string, declaration: string): OAuth2VariantDef | null {
  const lines: OAuth2VariantLine[] = [];
  let provider = "";
  let providerTemplated = false;
  const tokens = new Map<string, string | undefined>(); // token → default (undefined = required)
  for (const seg of declaration.split(";")) {
    const s = seg.trim();
    if (!s) continue;
    const eq = s.indexOf("=");
    if (eq <= 0) {
      console.warn(`[service-tunnels] oauth2 variant ${id}: skipping segment "${s}" (expected key=value)`);
      continue;
    }
    const key = normalizeLineKey(s.slice(0, eq).trim());
    const template = s.slice(eq + 1).trim();
    if (!key || !template) continue;
    if (key === "provider") {
      if (TOKEN_RE.test(template)) providerTemplated = true;
      else provider = template;
      continue;
    }
    if (MANAGED_KEYS.has(key)) {
      console.warn(`[service-tunnels] oauth2 variant ${id}: "${key}" is managed by the provider — skipping`);
      continue;
    }
    TOKEN_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = TOKEN_RE.exec(template))) {
      const token = m[1] ?? "";
      if (!tokens.has(token)) tokens.set(token, m[2] ?? undefined);
    }
    lines.push({ key, template });
  }
  if (!provider || providerTemplated) {
    console.warn(`[service-tunnels] oauth2 variant ${id}: requires a fixed provider (e.g. provider=oidc)`);
    return null;
  }
  if (!lines.length) {
    console.warn(`[service-tunnels] oauth2 variant ${id}: no config lines declared`);
    return null;
  }
  const form: VariantParamSpec[] = [...tokens.entries()].map(([token, def]) => ({
    key: token,
    label: token,
    ...(def !== undefined ? { default: def, required: false } : { required: true }),
    // a token name containing secret/password → secret field (the page never echoes plaintext, see secretSet)
    ...(/secret|password/i.test(token) ? { type: "password" as const } : {}),
    description: def !== undefined
      ? `Fixed parameter (default ${def}); replaces {{${token}}}`
      : `Required; replaces {{${token}}}`,
  }));
  const creds: Record<string, string> = {};
  for (const [token] of tokens) creds[token] = token;
  return {
    id,
    label: id.startsWith("oauth2-") ? id.slice("oauth2-".length) : id,
    description: "OAuth2 variants registered through environment variables (SERVICE_TUNNELS_OAUTH2_VARIANT_*)",
    provider,
    form,
    creds,
    lines,
    source: "env",
  };
}

/** Read all SERVICE_TUNNELS_OAUTH2_VARIANT_* registrations (invalid names/shadowing built-ins → warn and skip). */
export function customOAuth2Variants(): OAuth2VariantDef[] {
  const out: OAuth2VariantDef[] = [];
  for (const [key, value] of Object.entries(process.env)) {
    if (!key.startsWith(OAUTH2_VARIANT_ENV_PREFIX)) continue;
    const name = key.slice(OAUTH2_VARIANT_ENV_PREFIX.length).toLowerCase();
    const id = `oauth2-${name}`;
    if (!TYPE_NAME_RE.test(name) || RESERVED_IDS.has(id)) {
      console.warn(
        `[service-tunnels] skipping ${key}: invalid or conflicting variant name "${name}"` +
          ` (expected letters/digits/_- lowercase, not a built-in oauth2 variant)`,
      );
      continue;
    }
    const def = parseOAuth2VariantDeclaration(id, (value ?? "").trim());
    if (def) {
      def.source = `env:${key}`;
      out.push(def);
    }
  }
  return out;
}

/** All variants: built-in + environment-registered (order: built-ins first, env in variable order). */
export function allOAuth2Variants(): OAuth2VariantDef[] {
  return [...OAUTH2_VARIANTS, ...customOAuth2Variants()];
}

/** Variant id → definition (unknown id → undefined). */
export function oauth2Variant(id: string): OAuth2VariantDef | undefined {
  return allOAuth2Variants().find((v) => v.id === id);
}

/** All variant ids (registration order). */
export function oauth2VariantIds(): string[] {
  return allOAuth2Variants().map((v) => v.id);
}

/** Set of all variant ids. */
export function oauth2VariantIdSet(): Set<string> {
  return new Set(oauth2VariantIds());
}

/** Substitute placeholders in a template: `{{token}}` → values[token] (falling back to the `{{token:default}}`
 *  default; empty string when neither exists). Lookup is case-insensitive ({{clientId}} == {{CLIENTID}}).
 *  Used when assembling custom variant config lines. */
export function substituteVariantTemplate(template: string, values: Record<string, string>): string {
  TOKEN_RE.lastIndex = 0;
  return template.replace(TOKEN_RE, (_all, raw: string, def: string | undefined) => {
    const v = values[raw] ?? values[raw.toLowerCase()];
    if (v !== undefined && v !== "") return v;
    return def ?? "";
  });
}

/** Merge config-profile credentials (priority 2/3/4): per variant > shared > legacy auth.oidc. */
export interface OAuth2VariantCreds {
  /** Form key → value (from the config profile; form/CLI overrides are not included here). */
  values: Record<string, string>;
  /** Form key → source description ("config variants.oauth2-github" etc., for validate/the page). */
  sources: Record<string, string>;
}

export function readOAuth2VariantCreds(configDir: string): OAuth2VariantCreds {
  const cfg = readConfigFile(configDir);
  const oauth2 = cfg.auth?.oauth2 ?? {};
  const legacy = cfg.auth?.oidc ?? {};
  const out: Record<string, string> = {};
  const sources: Record<string, string> = {};
  const pick = (key: string, target: Record<string, string>, source: string): void => {
    if (target[key] !== undefined && target[key] !== null && target[key] !== "" && out[key] === undefined) {
      out[key] = String(target[key]);
      sources[key] = source;
    }
  };
  for (const [vid, creds] of Object.entries(oauth2.variants ?? {})) {
    if (!creds || typeof creds !== "object") continue;
    for (const [k, v] of Object.entries(creds)) {
      if (typeof v !== "string" || v === "") continue;
      if (out[k] === undefined) {
        out[k] = v;
        sources[k] = `config auth.oauth2.variants.${vid}.${k}`;
      }
    }
  }
  for (const k of ["clientId", "clientSecret", "cookieSecret", "issuerUrl"] as const) {
    pick(k, oauth2 as Record<string, string>, `config auth.oauth2.${k}`);
    pick(k, legacy as Record<string, string>, `config auth.oidc.${k}`);
  }
  return { values: out, sources };
}

/**
 * Resolve a variant's full parameter set (all priorities):
 *  - `values`: form key → final value (explicit opts override > config profile > built-in fixed/default);
 *  - `sources`: key → source description (used by validate() for missing-parameter hints).
 *  opts are provider constructor parameters (the flattened object after expose-injected providerParams /
 *  site providerParams are unflattened).
 */
export function resolveOAuth2VariantParams(
  def: OAuth2VariantDef,
  configDir: string,
  opts: Record<string, unknown>,
): { values: Record<string, string>; sources: Record<string, string> } {
  const config = readOAuth2VariantCreds(configDir);
  const values: Record<string, string> = {};
  const sources: Record<string, string> = {};
  // Built-in fixed parameters (priority 5, lowest)
  if (def.issuerUrl) {
    values.issuerUrl = def.issuerUrl;
    sources.issuerUrl = `variant ${def.id} (fixed)`;
  }
  // Config profile (priority 2/3/4)
  for (const [k, v] of Object.entries(config.values)) {
    if (values[k] === undefined) {
      values[k] = v;
      sources[k] = config.sources[k] ?? "config";
    }
  }
  // Explicit opts (priority 1, highest) — form/CLI/site providerParams (case-insensitive)
  const optsLower: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(opts)) optsLower[k.toLowerCase()] = v;
  for (const spec of def.form) {
    const v = optsLower[spec.key.toLowerCase()];
    if (v !== undefined && v !== null && v !== "") {
      values[spec.key] = String(v);
      sources[spec.key] = "explicit";
    }
  }
  // Overridable predefined parameters (scope / flags endpoints without a form field): explicit opts override
  // the variant defaults (form/CLI passing scope=…, gitlab_url=…, etc.).
  if (def.scope) {
    const v = optsLower.scope;
    if (v !== undefined && v !== null && v !== "") {
      values.scope = String(v);
      sources.scope = "explicit";
    }
  }
  for (const [flagKey] of Object.entries(def.flags ?? {})) {
    const v = optsLower[flagKey.toLowerCase()];
    if (v !== undefined && v !== null && v !== "") {
      values[flagKey] = String(v);
      sources[flagKey] = "explicit";
    }
  }
  // cookieSecret is not in the form; resolved separately from opts/config profile (prepare auto-generates a default)
  const cookie = opts.cookieSecret;
  if (typeof cookie === "string" && cookie !== "") {
    values.cookieSecret = cookie;
    sources.cookieSecret = "explicit";
  } else if (config.values.cookieSecret !== undefined) {
    values.cookieSecret = config.values.cookieSecret;
    sources.cookieSecret = config.sources.cookieSecret ?? "config";
  }
  // Form defaults ({{token:default}} / ParamSpec.default) as the final fallback (priority 5)
  for (const spec of def.form) {
    if (spec.default !== undefined && values[spec.key] === undefined) {
      values[spec.key] = String(spec.default);
      sources[spec.key] = `variant ${def.id} (default)`;
    }
  }
  return { values, sources };
}

/** Required variant keys still unsatisfied (form required but no final value). */
export function missingVariantParams(
  def: OAuth2VariantDef,
  values: Record<string, string>,
): string[] {
  return def.form.filter((s) => s.required && (values[s.key] ?? "") === "").map((s) => s.key);
}

/** Variant form schema (generated for the page): ParamSpec plus `secretSet` — when a secret field
 *  (password) is already carried by the config profile the page never echoes plaintext, only "already set". */
export interface OAuth2VariantSchema extends ParamSpec {
  /** The secret field is carried by the config profile: the page does not prefill plaintext; empty = fall back to the profile value. */
  secretSet?: boolean;
  /** Predefined fixed parameter (provider/scope/endpoints etc.): display-only, not editable. */
  fixed?: boolean;
  /** Current value of a fixed parameter (display for fixed ones; normal parameters still prefill from default). */
  value?: string;
}

/**
 * Each variant's page form: non-secret fields carried by the profile → **prefilled** (default = carried value, editable
 * override); **secret fields (clientSecret and other password types) never echo plaintext** — only marked as
 * secretSet (the page shows "already set"; submitting empty falls back to the profile value), so secret plaintext never
 * appears in the page HTML/JS. Predefined parameters (scope/flags endpoints, fixed issuerUrl) are no longer
 * hidden — defaults are prefilled and **editable** (a user's self-hosted IdP can override them; after submit the library
 * writes the explicit values). Only provider stays read-only (it determines oauth2-proxy's IdP protocol).
 */
export function oauth2VariantParamSchemas(configDir: string): Record<string, OAuth2VariantSchema[]> {
  const config = readOAuth2VariantCreds(configDir);
  const out: Record<string, OAuth2VariantSchema[]> = {};
  for (const def of allOAuth2Variants()) {
    const specs: OAuth2VariantSchema[] = [];
    // provider determines oauth2-proxy's IdP protocol — read-only; the other predefined parameters
    // (scope/flags endpoints) are editable, defaulting to the variant preset and overridable.
    if (def.provider) {
      specs.push({
        key: "provider",
        label: "Provider",
        value: def.provider,
        fixed: true,
        description: "oauth2-proxy provider name (fixed by the variant; read-only)",
      });
    }
    if (def.scope) {
      specs.push({
        key: "scope",
        label: "Scope",
        default: def.scope,
        description: `OAuth scope (default: ${def.scope}; overridable)`,
      });
    }
    // flags (endpoints etc.): ones with a matching form field (gitlabUrl→gitlab_url,
    // azureTenant→azure_tenant) are edited through that field and do not repeat; the rest
    // get an editable entry (default = the variant constant).
    for (const [flagKey, flagValue] of Object.entries(def.flags ?? {})) {
      if (def.form.some((s) => s.flag === flagKey)) continue;
      specs.push({
        key: flagKey,
        label: flagKey,
        default: String(flagValue),
        description: "Fixed configuration (endpoint; overridable)",
      });
    }
    // Remaining oauth2-proxy parameters: clientId/clientSecret are already in def.form;
    // cookieSecret (the session encryption key) is added to every variant — optional, auto-generated when empty.
    // When the profile carries it, only secretSet is marked and no plaintext is echoed. issuerUrl appears only in
    // variants (keycloak/okta/generic, whose def.form contains issuerUrl); endpoint
    // variants (github/google/gitlab/microsoft) get their endpoints from oauth2-proxy,
    // so issuerUrl does not apply.
    const carriedCookie = config.values.cookieSecret;
    specs.push(
      carriedCookie
        ? {
            key: "cookieSecret",
            label: "Cookie Secret",
            type: "password",
            secretSet: true,
            placeholder: "Provided by the config profile; leave empty to use it, or fill in to override",
          }
        : {
            key: "cookieSecret",
            label: "Cookie Secret",
            type: "password",
            description: "Session encryption key; auto-generated when empty (pin it if sessions break across instances)",
          },
    );
    specs.push(...def.form.map((spec): OAuth2VariantSchema => {
      const cfgKey = def.creds[spec.key];
      const carried = cfgKey ? config.values[cfgKey] : undefined;
      // A fixed issuerUrl is no longer removed — it becomes a read-only display (default prefilled, not editable)
      if (spec.key === "issuerUrl" && def.issuerUrl) {
        return { ...spec, fixed: true, value: def.issuerUrl, required: false };
      }
      if (!carried) return spec;
      // Secret field: plaintext never reaches the page; the placeholder explains how to replace it
      if (spec.type === "password") {
        return {
          ...spec,
          secretSet: true,
          placeholder: "Provided by the config profile; leave empty to use it, or fill in to override",
        };
      }
      // Non-secret field: carried value → prefilled default (editable override)
      return { ...spec, default: carried };
    }));
    out[def.id] = specs;
  }
  return out;
}

/** Provider type → page metadata (picker ordering/badges/description). */
export interface AuthProviderMeta {
  label: string;
  description?: string;
  /** Variant: declaratively registered oauth2-* types (built-in + environment-registered). */
  kind: "builtin" | "oauth2-variant";
  /** All required parameters satisfied (the page can expose with zero input). */
  configured: boolean;
  /** Required parameters still missing (when configured=false). */
  needsInput: string[];
}

export function authProviderMetas(configDir: string): Record<string, AuthProviderMeta> {
  const out: Record<string, AuthProviderMeta> = {};
  const config = readOAuth2VariantCreds(configDir);
  for (const def of allOAuth2Variants()) {
    const values: Record<string, string> = {};
    for (const spec of def.form) {
      const cfgKey = def.creds[spec.key];
      const carried = cfgKey && (config.values[cfgKey] ?? "") !== "";
      if (carried || (spec.key === "issuerUrl" && def.issuerUrl) || spec.default !== undefined) {
        values[spec.key] = "1";
      }
    }
    const needsInput = def.form
      .filter((s) => s.required && values[s.key] === undefined)
      .map((s) => s.key);
    out[def.id] = {
      label: def.label,
      description: def.description,
      kind: "oauth2-variant",
      configured: needsInput.length === 0,
      needsInput,
    };
  }
  // Built-in type metadata (label = type; non-variants are not considered "configured")
  for (const t of ["authelia", "portal", "basic", "token", "oauth2-proxy"]) {
    out[t] = { label: t, kind: "builtin", configured: true, needsInput: [] };
  }
  return out;
}

/** List-type config key check (custom variants write TOML arrays). */
export function isListConfigKey(key: string): boolean {
  return LIST_KEYS.has(key);
}
