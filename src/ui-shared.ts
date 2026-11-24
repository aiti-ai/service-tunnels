/**
 * ui-shared — display semantics shared by both consumers (the library's `st ui` and the pi-web extension).
 *
 * Dependency-free pure functions + types: modeOf / fmtAddr / fmtBytes / identityView /
 * ddnsBadge / netcheckEventView / adviceView. No DOM / Node API / network access
 * — both sides (browser and Node) must be able to import it unchanged.
 *
 * Consumption:
 *   - library UI: the build artifact dist/ui-shared.js is loaded via `<script type="module"
 *     src="/ui/shared.js">`; the module top level attaches every export to
 *     `window.__stShared` (the "browser mount" section below); core.js prefers
 *     `window.__stShared` at runtime and falls back to its local implementation when
 *     missing (equivalence pinned by test/ui-shared.test.mjs, drift turns the test red).
 *   - pi-web extension: `import { modeOf, identityView, … } from
 *     "service-tunnels/src/ui-shared.ts"` (package.json exports `./src/*.ts`).
 *
 * i18n convention: this module never looks up any language table — human-readable copy always returns an i18n key
 * (ui.doctor.* etc., authoritative table in src/i18n.ts CATALOG) and renderers translate it with their own tr()/translate().
 */

// ─────────────────────────────────────────────────────────────────────────────
// Expose entries
// ─────────────────────────────────────────────────────────────────────────────

export type ExposeMode = "tunnel" | "proxy" | "both" | "portmap" | "ipv6";

/** Mode display rule: the record's own mode wins; old records are inferred from the name prefix (ipv6:/proxy:). */
export function modeOf(e: { mode?: string; name?: string; tunnelType?: string } | null | undefined): string {
  if (e && e.mode) return e.mode;
  if (!e || !e.name) return "";
  if (e.name.indexOf("ipv6:") === 0) return "ipv6";
  if (e.name.indexOf("proxy:") === 0) return "proxy";
  return e.tunnelType || "";
}

// ─────────────────────────────────────────────────────────────────────────────
// Address / byte formatting
// ─────────────────────────────────────────────────────────────────────────────

/** Bracket an IPv6 literal (the address part, before any port is appended); IPv4/domains are unchanged. */
export function fmtAddr(a: string): string {
  return a.includes(":") ? "[" + a + "]" : a;
}

/** Human-readable byte count (B/KB/MB/GB, one decimal; negative/non-finite returned as "—"). */
export function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "—";
  if (n >= 1073741824) return (n / 1073741824).toFixed(1) + " GB";
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
  return String(n) + " B";
}

// ─────────────────────────────────────────────────────────────────────────────
// Port identification (display view of port-identity probe results)
// ─────────────────────────────────────────────────────────────────────────────

export interface IdentityView {
  /** favicon URL (safe for <img src>; the caller is responsible for escaping). */
  icon?: string;
  /** Main-line text: user label > probed title (may equal the label). */
  title?: string;
  /** Secondary line/tooltip metadata string: protocol + status code + Server header ("http 200 · nginx"). */
  tooltip?: string;
  /** Whether a user-defined label exists (when true the main line is a human fact and clients may style it). */
  hasLabel?: boolean;
  /** Raw probed title (returned only when a label exists and differs) — clients can prepend
   *  a "probed: {detected}" prefix into the tooltip. */
  detected?: string;
}

/**
 * port-identity probe result → display view (main-line label>title rule, tooltip assembly).
 * Passing undefined (no probe data) returns the empty view {} and callers fall back to the process name.
 */
export function identityView(
  id: { label?: string; title?: string; favicon?: string; protocol?: string; status?: number; server?: string } | null | undefined,
): IdentityView {
  if (!id) return {};
  const isHttp = !!id.protocol && id.protocol !== "tcp";
  const meta = isHttp
    ? [id.protocol + (id.status ? " " + id.status : ""), id.server].filter(Boolean).join(" · ")
    : "";
  const hasLabel = !!id.label;
  const title = id.label || id.title;
  const detected = id.label && id.title && id.label !== id.title ? id.title : undefined;
  const tooltip = [detected, meta].filter(Boolean).join(" · ");
  const out: IdentityView = {};
  if (id.favicon) out.icon = id.favicon;
  if (title) out.title = title;
  if (tooltip) out.tooltip = tooltip;
  if (hasLabel) out.hasLabel = true;
  if (detected) out.detected = detected;
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// DDNS badge (the ddns registration result column of exposes records)
// ─────────────────────────────────────────────────────────────────────────────

export interface DdnsBadge {
  profile?: string;
  items: Array<{ type: string; ok: boolean }>;
}

/** expose.ddns → badge data (null when there is no ddns or no actions; the caller renders "-"). */
export function ddnsBadge(
  ddns?: { profile?: string; actions?: Array<{ type: string; ok: boolean }> } | null,
): DdnsBadge | null {
  if (!ddns || !Array.isArray(ddns.actions) || !ddns.actions.length) return null;
  const out: DdnsBadge = { items: ddns.actions.map((a) => ({ type: String(a.type), ok: !!a.ok })) };
  if (ddns.profile) out.profile = ddns.profile;
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// portmap probe result → form hint (single source for the same if-else on both sides)
// ─────────────────────────────────────────────────────────────────────────────

export interface PortmapProbeView {
  /** Hint copy key (ui.portmap.probe*, authoritative table in CATALOG). */
  key: string;
  /** true = the verdict is unfavourable for portmap (CGNAT/router unsupported) → renderers highlight it. */
  bad: boolean;
}

/** probePortmap report → hint key and tone (CGNAT > public direct > UPnP > PCP > unsupported). */
export function portmapProbeView(
  report: { ipClass?: string; upnp?: { ok?: boolean }; pcp?: { ok?: boolean } } | null | undefined,
): PortmapProbeView {
  const cls = report?.ipClass;
  if (cls === "cgnat") return { key: "ui.portmap.probeCgnat", bad: true };
  if (cls === "public") return { key: "ui.portmap.probePublic", bad: false };
  if (report?.upnp?.ok) return { key: "ui.portmap.probeOkUpnp", bad: false };
  if (report?.pcp?.ok) return { key: "ui.portmap.probeOkPcp", bad: false };
  return { key: "ui.portmap.probeNone", bad: true };
}

// ─────────────────────────────────────────────────────────────────────────────
// doctor (netcheck) event rendering — identical on both sides (frozen contract: key names ui.doctor.ev.<type>)
// ─────────────────────────────────────────────────────────────────────────────

export type NetcheckTone = "ok" | "bad" | "dim" | "warn";

export interface NetcheckEventView {
  icon: string;
  /** i18n key (ui.doctor.ev.<type>); renderers look it up in their own language table. */
  textKey: string;
  /** Interpolation parameters (the renderer substitutes {k}). */
  params?: Record<string, string>;
  tone: NetcheckTone;
}

/**
 * NetcheckEvent (the netcheck event contract, §5.1) → render view.
 * Unknown event types fall back to ui.doctor.ev.unknown (dim); both sides behave identically.
 */
export function netcheckEventView(ev: { type: string } & Record<string, unknown>): NetcheckEventView {
  switch (ev.type) {
    case "phase-start":
      return { icon: "▶", textKey: "ui.doctor.ev.phase-start", params: { label: String(ev.label ?? ""), total: ev.total != null ? String(ev.total) : "" }, tone: "dim" };
    case "probe-done":
      return { icon: ev.ok ? "✓" : "✗", textKey: "ui.doctor.ev.probe-done", params: { item: String(ev.item ?? ""), verdict: String(ev.verdict ?? ""), ms: String(ev.ms ?? "") }, tone: ev.ok ? "ok" : "bad" };
    case "tunnel-est":
      return { icon: "✓", textKey: "ui.doctor.ev.tunnel-est", params: { provider: String(ev.provider ?? ""), url: String(ev.url ?? ""), ms: String(ev.ms ?? "") }, tone: "ok" };
    case "tunnel-fail":
      return { icon: "✗", textKey: "ui.doctor.ev.tunnel-fail", params: { provider: String(ev.provider ?? ""), error: String(ev.error ?? ""), ms: String(ev.ms ?? "") }, tone: "bad" };
    case "channel-result":
      return { icon: ev.ok ? "✓" : "✗", textKey: "ui.doctor.ev.channel-result", params: { provider: String(ev.provider ?? ""), channel: String(ev.channel ?? ""), level: String(ev.level ?? ""), ms: String(ev.ms ?? "") }, tone: ev.ok ? "ok" : "bad" };
    case "verdict-confirmed":
      return { icon: ev.confirmed ? "★" : "○", textKey: "ui.doctor.ev.verdict-confirmed", params: { provider: String(ev.provider ?? ""), verdict: String(ev.verdict ?? ""), sourcesOk: String(ev.sourcesOk ?? "") }, tone: ev.confirmed ? "ok" : "warn" };
    case "advice-update":
      return { icon: "💡", textKey: "ui.doctor.ev.advice-update", params: { note: String(ev.note ?? "") }, tone: "warn" };
    case "phase-end":
      return { icon: "■", textKey: "ui.doctor.ev.phase-end", params: { phase: String(ev.phase ?? ""), summary: String(ev.summary ?? "") }, tone: "dim" };
    case "summary":
      return { icon: "📋", textKey: "ui.doctor.ev.summary", tone: "ok" };
    case "done":
      return { icon: "✔", textKey: "ui.doctor.ev.done", tone: "ok" };
    case "error":
      return { icon: "⚠", textKey: "ui.doctor.ev.error", params: { message: String(ev.message ?? "") }, tone: "bad" };
    case "cancelled":
      return { icon: "⏹", textKey: "ui.doctor.ev.cancelled", tone: "warn" };
    default:
      return { icon: "·", textKey: "ui.doctor.ev.unknown", params: { type: String(ev.type ?? "") }, tone: "dim" };
  }
}

export interface AdviceCardView {
  /** Sort score (callers order by this descending). */
  rank: number;
  /** Badge i18n key: verified ✓ / single-source unconfirmed / untested. */
  badgeKey: string;
  /** Badge tone (mapped to each side's ok/warn/dim styling). */
  tone: NetcheckTone;
  /** Advice entry id (passed through, used by clients for anchoring). */
  key: string;
}

/** Advice (design doc §5.7) → card badge and sort data (single source for the confirmed/untested rules). */
export function adviceView(a: { id?: string; score?: number; confidence?: string; confirmed?: boolean }): AdviceCardView {
  const score = typeof a.score === "number" && Number.isFinite(a.score) ? a.score : 0;
  const confirmed = !!a.confirmed;
  const untested = !a.confidence || a.confidence === "none";
  const badgeKey = untested ? "ui.doctor.advice.untested" : confirmed ? "ui.doctor.advice.confirmed" : "ui.doctor.advice.unconfirmed";
  const tone: NetcheckTone = confirmed ? "ok" : untested ? "dim" : "warn";
  return { rank: score, badgeKey, tone, key: String(a.id ?? "") };
}

// ─────────────────────────────────────────────────────────────────────────────
// browser mount — when dist/ui-shared.js is loaded via <script type="module"> it attaches every export
// to globalThis (core.js reads window.__stShared; the Node side has no window and skips this).
// ─────────────────────────────────────────────────────────────────────────────

const exportsTable = {
  modeOf,
  fmtAddr,
  fmtBytes,
  identityView,
  ddnsBadge,
  netcheckEventView,
  adviceView,
  portmapProbeView,
};
type ExportsTable = typeof exportsTable;

declare global {
  // eslint-disable-next-line no-var
  var __stShared: ExportsTable | undefined;
}

if (typeof globalThis !== "undefined" && typeof (globalThis as { window?: unknown }).window !== "undefined") {
  globalThis.__stShared = exportsTable;
}
