import { translateMessage } from "./i18n/format.js";
import { DEFAULT_LOCALE } from "./i18n/registry.js";

/**
 * The brief handed to the AI through the element picker.
 *
 * Keep it short: the Inspect payload caps the selected text at AI_BRIEF_LIMIT.
 * The body is assembled from the active UI locale so the AI reads the page in
 * the same language the page is displayed in.
 */
export const AI_BRIEF_LIMIT = 512;

/**
 * Build the brief for one side.
 * @param {string} humanColor "X" (black, moves first) or "O" (white, moves second)
 * @param {string} [locale] locale id used to render the brief
 * @returns {string} human-readable brief, never wider than the payload cap
 */
export function buildBrief(humanColor, locale = DEFAULT_LOCALE) {
  const youAreBlack = humanColor === "X";
  const t = (key, params) => translateMessage(locale, key, params);
  return [
    t("brief.textTitle"),
    t("brief.textRules"),
    t("brief.textLayout"),
    t(youAreBlack ? "brief.textOrderBlack" : "brief.textOrderWhite"),
    t("brief.textLevel"),
    t("brief.textStart"),
  ].join("\n");
}
