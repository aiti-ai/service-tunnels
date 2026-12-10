import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LOCALE, LOCALES, LOCALE_STORAGE_KEY, getLocalePlugin, resolveBrowserLocale,
} from "../src/i18n/registry.js";
import { interpolateMessage, translateMessage } from "../src/i18n/format.js";

const messageFile = (id) => new URL(`../src/i18n/messages/${id}.js`, import.meta.url);
const sourceRoot = fileURLToPath(new URL("../src/", import.meta.url));

/** Every UI source file, message packs excluded. */
function uiSources(dir = sourceRoot, out = []) {
  for (const entry of readdirSync(dir)) {
    if (entry === "messages") continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) uiSources(path, out);
    else if (/\.(js|vue)$/.test(entry)) out.push(path);
  }
  return out;
}

/** Sorted `{placeholder}` names in one message. */
function placeholders(text) {
  return [...text.matchAll(/\{([\w.-]+)\}/g)].map((m) => m[1]).sort().join(",");
}

test("locale packs: every pack carries exactly the English key set", () => {
  const enKeys = Object.keys(getLocalePlugin("en").messages).sort();
  assert.ok(enKeys.length > 0);
  for (const plugin of LOCALES) {
    assert.deepEqual(Object.keys(plugin.messages).sort(), enKeys, `${plugin.id}: key set`);
    for (const key of enKeys) {
      assert.equal(typeof plugin.messages[key], "string", `${plugin.id}: ${key} must be a string`);
      assert.ok(plugin.messages[key].trim().length > 0, `${plugin.id}: ${key} must not be empty`);
    }
  }
});

test("locale packs: interpolation placeholders match across locales", () => {
  const en = getLocalePlugin("en").messages;
  for (const plugin of LOCALES) {
    for (const [key, text] of Object.entries(plugin.messages)) {
      assert.equal(placeholders(text), placeholders(en[key]), `${plugin.id}: placeholders of ${key}`);
    }
  }
});

test("locale packs: a pack source declares every key at most once", () => {
  for (const plugin of LOCALES) {
    const source = readFileSync(messageFile(plugin.id), "utf8");
    const seen = new Set();
    for (const match of source.matchAll(/^\s*"([\w.-]+)":/gm)) {
      assert.equal(seen.has(match[1]), false, `${plugin.id}: duplicate key ${match[1]}`);
      seen.add(match[1]);
    }
  }
});

test("ui copy: every key-shaped string in src exists in the English pack", () => {
  const keys = new Set(Object.keys(getLocalePlugin("en").messages));
  const namespaces = "app|board|brief|color|common|legend|notice|rules|status|steps|stone|tools";
  const pattern = new RegExp(`["\x27]((?:${namespaces})\\.[\\w.-]+)["\x27]`, "g");
  let referenced = 0;
  for (const file of uiSources()) {
    const text = readFileSync(file, "utf8");
    for (const match of text.matchAll(pattern)) {
      referenced += 1;
      assert.ok(keys.has(match[1]), `${file.replace(String(sourceRoot), "")} references unknown key ${match[1]}`);
    }
  }
  assert.ok(referenced > 40, `expected the UI to reference its keys, saw ${referenced}`);
});

test("registry: ids, labels, default and storage key follow the host app", () => {
  assert.deepEqual(LOCALES.map((plugin) => plugin.id), ["en", "zh-CN", "zh-TW", "ko"]);
  assert.equal(DEFAULT_LOCALE, "en");
  assert.equal(LOCALE_STORAGE_KEY, "pi-locale");
  for (const plugin of LOCALES) assert.ok(plugin.label.length > 0, plugin.id);
  assert.equal(getLocalePlugin("fr"), undefined);
});

test("resolveBrowserLocale: mirrors the host app's detection rules", () => {
  const cases = [
    [["en"], "en"],
    [["en-US", "zh-CN"], "en"],
    [["zh"], "zh-CN"],
    [["zh-SG"], "zh-CN"],
    [["zh-Hans", "en-US"], "zh-CN"],
    [["zh-CN", "en-US"], "zh-CN"],
    [["zh-TW", "en-US"], "zh-TW"],
    [["ZH-tW"], "zh-TW"],
    [["zh-Hant", "en-US"], "zh-TW"],
    [["zh-Hant-HK"], "zh-TW"],
    [["zh-HK"], "zh-TW"],
    [["zh-MO"], "zh-TW"],
    [["zh-XX"], "zh-CN"],
    [["ko", "en"], "ko"],
    [["ko-KR"], "ko"],
    [["fr-FR"], "en"],
    [["fr-FR", "zh-TW"], "zh-TW"],
    [[], "en"],
  ];
  for (const [languages, expected] of cases) {
    assert.equal(resolveBrowserLocale(languages), expected, languages.join(","));
  }
});

test("translateMessage: current locale, English fallback, then the key itself", () => {
  assert.equal(translateMessage("en", "tools.undo"), "Undo");
  assert.equal(translateMessage("zh-CN", "tools.undo"), "悔棋");
  assert.equal(translateMessage("zh-TW", "tools.undo"), "悔棋");
  assert.equal(translateMessage("ko", "tools.undo"), "무르기");
  assert.equal(translateMessage("fr", "tools.undo"), "Undo", "unsupported locale falls back to English");
  assert.equal(translateMessage("en", "nope.missing"), "nope.missing");
});

test("interpolateMessage: fills known params and keeps unknown placeholders", () => {
  assert.equal(interpolateMessage("level {level}", { level: 6 }), "level 6");
  assert.equal(interpolateMessage("{a}/{b}", { a: 1 }), "1/{b}");
  assert.equal(interpolateMessage("no placeholders", { a: 1 }), "no placeholders");
});
