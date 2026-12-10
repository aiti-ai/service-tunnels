import { ref } from "vue";
import { translateMessage } from "./format.js";
import {
  DEFAULT_LOCALE, LOCALE_STORAGE_KEY, LOCALES, getLocalePlugin, resolveBrowserLocale,
} from "./registry.js";

/** Read the saved preference, ignoring values this build does not know. */
function readStoredLocale() {
  try {
    const stored = globalThis.localStorage?.getItem(LOCALE_STORAGE_KEY);
    return stored && getLocalePlugin(stored) ? stored : null;
  } catch {
    return null;
  }
}

/** Stored preference first, then the browser language, then English. */
function detectInitialLocale() {
  const stored = readStoredLocale();
  if (stored) return stored;
  const languages = globalThis.navigator?.languages?.length
    ? globalThis.navigator.languages
    : [globalThis.navigator?.language].filter(Boolean);
  return languages.length ? resolveBrowserLocale(languages) : DEFAULT_LOCALE;
}

/** Reactive UI locale: `t()` reads it, so components re-render when it changes. */
export const locale = ref(detectInitialLocale());

/**
 * Translate a key in the current locale.
 * @param {string} key flat message key
 * @param {Record<string, string | number>} [params] interpolation params
 * @returns {string}
 */
export function t(key, params) {
  return translateMessage(locale.value, key, params);
}

/**
 * Switch the UI locale, persist it and keep <html lang> in sync.
 * @param {string} next locale id
 * @returns {string} the applied locale id
 */
export function setLocale(next) {
  const plugin = getLocalePlugin(next);
  if (!plugin) return locale.value;
  locale.value = plugin.id;
  try {
    globalThis.localStorage?.setItem(LOCALE_STORAGE_KEY, plugin.id);
  } catch {
    // Storage can be unavailable (private mode); the switch still applies here.
  }
  if (typeof document !== "undefined") document.documentElement.lang = plugin.id;
  return plugin.id;
}

if (typeof document !== "undefined") document.documentElement.lang = locale.value;

export { DEFAULT_LOCALE, LOCALE_STORAGE_KEY, LOCALES, getLocalePlugin, resolveBrowserLocale };
