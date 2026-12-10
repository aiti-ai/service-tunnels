import { enMessages } from "./messages/en.js";
import { koMessages } from "./messages/ko.js";
import { zhCNMessages } from "./messages/zh-CN.js";
import { zhTWMessages } from "./messages/zh-TW.js";

/**
 * Built-in UI locales. The id set, the browser-detection rules and the storage
 * key mirror the host app's lib/i18n/registry.ts, so this page and the workbench
 * it is embedded next to pick the same language.
 */
export const LOCALES = [
  { id: "en", label: "English", messages: enMessages },
  { id: "zh-CN", label: "简体中文", messages: zhCNMessages },
  { id: "zh-TW", label: "繁體中文", messages: zhTWMessages },
  { id: "ko", label: "한국어", messages: koMessages },
];

export const DEFAULT_LOCALE = "en";
export const LOCALE_STORAGE_KEY = "pi-locale";

/**
 * Find a registered locale pack by id.
 * @param {string} id locale id
 * @returns {{ id: string, label: string, messages: Record<string, string> } | undefined}
 */
export function getLocalePlugin(id) {
  return LOCALES.find((plugin) => plugin.id === id);
}

/**
 * Map browser languages to a built-in locale, first match wins.
 * @param {readonly string[]} languages navigator.languages, highest priority first
 * @returns {string} matched locale id, English when nothing matches
 */
export function resolveBrowserLocale(languages) {
  for (const language of languages) {
    const normalized = String(language).toLowerCase();
    if (normalized === "en" || normalized.startsWith("en-")) return "en";
    if (normalized === "zh" || normalized === "zh-cn" || normalized.startsWith("zh-cn-")
      || normalized === "zh-sg" || normalized.startsWith("zh-sg-")
      || normalized === "zh-hans" || normalized.startsWith("zh-hans-")) return "zh-CN";
    if (normalized === "zh-tw" || normalized.startsWith("zh-tw-")
      || normalized === "zh-hk" || normalized.startsWith("zh-hk-")
      || normalized === "zh-mo" || normalized.startsWith("zh-mo-")
      || normalized === "zh-hant" || normalized.startsWith("zh-hant-")) return "zh-TW";
    if (normalized.startsWith("zh-")) return "zh-CN";
    if (normalized === "ko" || normalized.startsWith("ko-")) return "ko";
  }
  return "en";
}
