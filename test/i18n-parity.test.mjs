/**
 * i18n parity: every schema field that carries an English data default must have
 * a zh catalog entry (en is authoritative; zh overrides by translation id), and
 * placeholder interpolation must agree across languages.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CATALOG, withSchemaI18nKeys } from "../src/i18n.ts";
import { tunnelParamSchemas } from "../src/tunnels.ts";
import { authProviderSchemas } from "../src/auth-registry.ts";

test("ui.* keys have identical zh/en sets (en authoritative)", () => {
  const en = new Set(Object.keys(CATALOG.en).filter((k) => k.startsWith("ui.")));
  const zh = new Set(Object.keys(CATALOG.zh).filter((k) => k.startsWith("ui.")));
  assert.deepEqual([...en].filter((k) => !zh.has(k)), [], "ui.* keys missing in zh");
  assert.deepEqual([...zh].filter((k) => !en.has(k)), [], "ui.* keys missing in en");
});

test("every schema field key resolves to a zh entry", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-i18n-parity-"));
  try {
    const missing = [];
    const collect = (ns, type, specs) => {
      for (const spec of withSchemaI18nKeys(ns, type, specs)) {
        const keys = [spec.labelKey, spec.descriptionKey, spec.placeholderKey, spec.linkTitleKey]
          .concat((spec.options ?? []).map((o) => o.labelKey))
          .filter(Boolean);
        for (const key of keys) if (!(key in CATALOG.zh)) missing.push(key);
      }
    };
    for (const [type, specs] of Object.entries(tunnelParamSchemas())) collect("tunnel", type, specs);
    for (const [type, specs] of Object.entries(await authProviderSchemas(dir))) collect("auth", type, specs);
    assert.deepEqual(missing, [], "schema translation ids without a zh entry");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("no entry carries an empty placeholder", () => {
  for (const [lang, table] of Object.entries(CATALOG)) {
    for (const [k, v] of Object.entries(table)) {
      if (typeof v !== "string") continue;
      // Placeholders must look like {word} (letters/digits/underscore): no empty or nested placeholders.
      assert.ok(!/\{\s*\}/.test(v), `${lang} ${k}: empty placeholder`);
    }
  }
});

test("both languages use the same placeholder set per shared key", () => {
  const names = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");
  for (const k of Object.keys(CATALOG.en)) {
    if (!(k in CATALOG.zh)) continue;
    assert.equal(names(CATALOG.zh[k]), names(CATALOG.en[k]), `${k}: placeholder mismatch between en and zh`);
  }
});
