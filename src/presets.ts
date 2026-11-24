/**
 * Provider/tunnel parameter presets (Presets — "save as favorite").
 *
 * After filling tunnel/auth parameters in the expose form, users can save the whole group as a named
 * preset (e.g. "my ngrok") and pick it from the dropdown later; presets can be edited/deleted.
 *
 * Storage: `tunnelPresets` / `authPresets` in configDir/service-tunnels.json
 * (persisted by writeConfigFile, the same path as allowToolDownload).
 *
 * Encryption: sensitive fields (keys matching token/secret/password/key) use AES-256-GCM;
 * the ciphertext format is `enc:v1:<iv>:<tag>:<data>` (all base64). The key is generated on first use and stored in
 * cacheDir/presets.key (0600). A decryption failure is treated as corruption and skipped (it does not block other presets).
 *
 * Echo policy: `list()` returns masked sensitive fields (for UI display); `get()` returns plaintext (for
 * merging into tunnelParams/providerParams at expose time); `save()` stores sensitive inputs encrypted.
 * Leaving a sensitive field empty in the UI form means "use the stored value" (handled during merging).
 */

import { mkdirSync, readFileSync, writeFileSync, existsSync } from "fs";
import { createCipheriv, createDecipheriv, randomBytes } from "crypto";
import { join } from "path";

export type PresetKind = "tunnel" | "auth";

export interface Preset {
  name: string;
  kind: PresetKind;
  /** Tunnel type (ngrok/cloudflared/…) or auth provider (portal/oauth2-github/…). */
  type: string;
  params: Record<string, string>;
  createdAt: number;
  updatedAt: number;
}

/** Sensitive-field test (password type or a key matching token/secret/password/key). */
export function isSensitiveKey(key: string): boolean {
  return /token|secret|password|key/i.test(key);
}

const ALGO = "aes-256-gcm";
const ENC_PREFIX = "enc:v1:";

// ── AES-256-GCM encryption ────────────────────────────

function encrypt(secret: Buffer, plain: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv(ALGO, secret, iv);
  const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString("base64")}:${tag.toString("base64")}:${ct.toString("base64")}`;
}

function decrypt(secret: Buffer, blob: string): string {
  if (!blob.startsWith(ENC_PREFIX)) throw new Error("not an encrypted blob");
  const parts = blob.slice(ENC_PREFIX.length).split(":");
  if (parts.length !== 3) throw new Error("malformed encrypted blob");
  const [ivB64, tagB64, ctB64] = parts as [string, string, string];
  const decipher = createDecipheriv(ALGO, secret, Buffer.from(ivB64, "base64"));
  decipher.setAuthTag(Buffer.from(tagB64, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(ctB64, "base64")), decipher.final()]).toString("utf8");
}

/** Read/generate the presets key (cacheDir/presets.key, 0600). */
export function loadPresetsKey(cacheDir: string): Buffer {
  const p = join(cacheDir, "presets.key");
  if (existsSync(p)) {
    const k = readFileSync(p);
    if (k.length === 32) return k;
  }
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const key = randomBytes(32);
  writeFileSync(p, key, { mode: 0o600 });
  return key;
}

// ── config read/write (tunnelPresets / authPresets) ───────────────────

export interface PresetFileRow {
  name: string;
  type: string;
  /** Sensitive fields are already ciphertext (enc:v1:…); non-sensitive fields are plaintext. */
  params: Record<string, string>;
  createdAt: number;
  updatedAt: number;
}

export function readPresetRows(
  file: { tunnelPresets?: PresetFileRow[]; authPresets?: PresetFileRow[] },
  kind: PresetKind,
): PresetFileRow[] {
  const rows = kind === "tunnel" ? (file.tunnelPresets ?? []) : (file.authPresets ?? []);
  return Array.isArray(rows) ? rows : [];
}

/** List: sensitive fields masked (for UI display); corrupted ciphertext is skipped. */
export function listPresets(
  file: { tunnelPresets?: PresetFileRow[]; authPresets?: PresetFileRow[] },
  kind: PresetKind,
  type: string | undefined,
  secret: Buffer,
): Preset[] {
  const out: Preset[] = [];
  for (const row of readPresetRows(file, kind)) {
    if (type && row.type !== type) continue;
    const params: Record<string, string> = {};
    let ok = true;
    for (const [k, v] of Object.entries(row.params ?? {})) {
      if (!isSensitiveKey(k)) { params[k] = v; continue; }
      try { params[k] = decrypt(secret, v); } catch { ok = false; break; }
    }
    if (!ok) continue; // skip corrupted entries
    // Mask sensitive fields (decrypt first even for plaintext — the UI only ever gets the masked form)
    for (const k of Object.keys(params)) {
      if (isSensitiveKey(k)) params[k] = maskSecret(params[k] ?? "");
    }
    out.push({ name: row.name, kind, type: row.type, params, createdAt: row.createdAt, updatedAt: row.updatedAt });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

/** Get one preset (plaintext, for expose merging). Missing/corrupt → undefined. */
export function getPreset(
  file: { tunnelPresets?: PresetFileRow[]; authPresets?: PresetFileRow[] },
  kind: PresetKind,
  type: string,
  name: string,
  secret: Buffer,
): Preset | undefined {
  const row = readPresetRows(file, kind).find((r) => r.type === type && r.name === name);
  if (!row) return undefined;
  const params: Record<string, string> = {};
  for (const [k, v] of Object.entries(row.params ?? {})) {
    if (!isSensitiveKey(k)) { params[k] = v; continue; }
    try { params[k] = decrypt(secret, v); } catch { return undefined; }
  }
  return { name: row.name, kind, type: row.type, params, createdAt: row.createdAt, updatedAt: row.updatedAt };
}

/** Save (sensitive fields encrypted at rest). Same (type,name) overwrites. */
export function savePreset(
  file: { tunnelPresets?: PresetFileRow[]; authPresets?: PresetFileRow[] },
  kind: PresetKind,
  type: string,
  name: string,
  params: Record<string, string | number | boolean | undefined>,
  secret: Buffer,
): PresetFileRow {
  const now = Date.now();
  const encrypted: Record<string, string> = {};
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue; // empty values are not stored
    const s = String(v);
    encrypted[k] = isSensitiveKey(k) ? encrypt(secret, s) : s;
  }
  const rows = readPresetRows(file, kind);
  const idx = rows.findIndex((r) => r.type === type && r.name === name);
  const row: PresetFileRow = { name, type, params: encrypted, createdAt: idx >= 0 ? rows[idx]!.createdAt : now, updatedAt: now };
  if (idx >= 0) rows[idx] = row;
  else rows.push(row);
  if (kind === "tunnel") file.tunnelPresets = rows;
  else file.authPresets = rows;
  return row;
}

/** Delete. Returns whether it was removed. */
export function removePreset(
  file: { tunnelPresets?: PresetFileRow[]; authPresets?: PresetFileRow[] },
  kind: PresetKind,
  type: string,
  name: string,
): boolean {
  const rows = readPresetRows(file, kind);
  const next = rows.filter((r) => !(r.type === type && r.name === name));
  if (next.length === rows.length) return false;
  if (kind === "tunnel") file.tunnelPresets = next;
  else file.authPresets = next;
  return true;
}

/** Mask: keep only the last 4 characters. */
export function maskSecret(v: string): string {
  if (v.length <= 4) return "••••";
  return `••••${v.slice(-4)}`;
}

/** Parameter summary (shown next to the UI dropdown): non-sensitive fields + a count of sensitive ones. */
export function presetSummary(params: Record<string, string>): string {
  const plain = Object.entries(params).filter(([k]) => !isSensitiveKey(k)).map(([k, v]) => `${k}=${v}`).join(", ");
  const secrets = Object.keys(params).filter((k) => isSensitiveKey(k)).length;
  return plain + (secrets ? `${plain ? " · " : ""}${secrets} sensitive field(s)` : "");
}
