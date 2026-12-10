import { DEFAULT_LOCALE, getLocalePlugin } from "./registry.js";

/**
 * Replace `{name}` placeholders in a translated message.
 * Unknown placeholders are left verbatim so a typo shows up in the page instead
 * of rendering an empty string.
 * @param {string} message raw message
 * @param {Record<string, string | number>} [params] interpolation params
 * @returns {string}
 */
export function interpolateMessage(message, params = {}) {
  return message.replace(/\{([\w.-]+)\}/g, (token, name) => {
    const value = params[name];
    return value === undefined ? token : String(value);
  });
}

/**
 * Resolve a key in one locale, falling back to English and finally to the key.
 * @param {string} localeId locale id
 * @param {string} key flat message key (`namespace.name`)
 * @param {Record<string, string | number>} [params] interpolation params
 * @returns {string}
 */
export function translateMessage(localeId, key, params = {}) {
  const message = getLocalePlugin(localeId)?.messages[key]
    ?? getLocalePlugin(DEFAULT_LOCALE)?.messages[key];
  if (message === undefined) {
    if (import.meta.env?.DEV) console.warn(`[i18n] missing translation: ${key}`);
    return key;
  }
  return interpolateMessage(message, params);
}
