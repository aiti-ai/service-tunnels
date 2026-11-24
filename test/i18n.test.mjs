/**
 * i18n mechanism tests: English defaults (spec data), zh overrides, language detection, translation-id injection.
 * Zero dependencies (a self-implemented catalog lookup).
 */
import assert from "node:assert/strict";
import test from "node:test";

// Hermetic: language detection/the default instance depend on process.env.LANG — clear the env vars before dynamically
// loading the modules (a static import would evaluate before this code, making two cases fail spuriously on LANG=zh* machines).
delete process.env.LANG;
delete process.env.LC_ALL;
const { translate, resolveLang, localizeSpecs, withSchemaI18nKeys, createI18n, setLang, getLang, t } = await import("../src/i18n.ts");
const { tunnelParamSchema } = await import("../src/tunnels.ts");

test("English defaults: spec data is English (internationalized npm package)", async () => {
  const ngrok = tunnelParamSchema("ngrok");
  assert.equal(ngrok.find((p) => p.key === "domain")?.label, "Fixed domain");
  assert.equal(ngrok.find((p) => p.key === "token")?.description.includes("Unauthenticated ngrok"), true);
  const ssh = tunnelParamSchema("ssh");
  assert.equal(ssh.find((p) => p.key === "host")?.label, "SSH server");
});

test("the zh language pack overrides schema fields", async () => {
  const zh = localizeSpecs(tunnelParamSchema("ngrok"), "zh");
  assert.equal(zh.find((p) => p.key === "domain")?.label, "固定域名");
  assert.equal(zh.find((p) => p.key === "token")?.description.includes("未认证的 ngrok"), true);
  // en is returned as-is (the data default)
  const en = localizeSpecs(tunnelParamSchema("ngrok"), "en");
  assert.equal(en.find((p) => p.key === "domain")?.label, "Fixed domain");
});

test("translation-id injection: labelKey/descriptionKey are decoupled from copy", () => {
  const specs = withSchemaI18nKeys("tunnel", "ngrok", tunnelParamSchema("ngrok"));
  const domain = specs.find((p) => p.key === "domain");
  assert.ok(domain);
  assert.equal(domain.labelKey, "tunnel.ngrok.domain.label");
  assert.equal(domain.descriptionKey, "tunnel.ngrok.domain.description");
  assert.equal(specs.find((p) => p.key === "token")?.linkTitleKey, "tunnel.ngrok.token.linkTitle");
});

test("language detection: en by default, LANG/LC_ALL zh → zh, explicit argument wins", () => {
  assert.equal(resolveLang(), "en");
  assert.equal(resolveLang(undefined, { LANG: "en_US.UTF-8" }), "en");
  assert.equal(resolveLang(undefined, { LANG: "zh_CN.UTF-8" }), "zh");
  assert.equal(resolveLang(undefined, { LC_ALL: "zh_TW.UTF-8" }), "zh");
  assert.equal(resolveLang("zh"), "zh");
  assert.equal(resolveLang("en", { LANG: "zh_CN.UTF-8" }), "en"); // explicit wins
});

test("t() interpolation + missing fallback + i18next-style instance", () => {
  // explicit-language form
  assert.equal(translate("en", "cli.unknownArg", { arg: "x" }), "Unknown argument: x");
  assert.equal(translate("zh", "cli.unknownArg", { arg: "x" }), "未知参数: x");
  assert.equal(translate("en", "no.such.key"), "no.such.key"); // missing → falls back to the key

  // i18next style: createI18n + changeLanguage + addResources + getFixedT
  const i = createI18n("zh");
  assert.equal(i.t("tunnel.ssh.host.label"), "SSH 服务器");
  i.changeLanguage("en");
  assert.equal(i.t("tunnel.ssh.host.label"), "SSH server");
  assert.equal(i.language, "en");
  // caller-provided translations (effective after changeLanguage to that language)
  i.addResources("ja", { "tunnel.ssh.host.label": "SSHサーバー" });
  i.changeLanguage("ja");
  assert.equal(i.t("tunnel.ssh.host.label"), "SSHサーバー");
  assert.equal(i.exists("tunnel.ssh.host.label"), true);
  assert.equal(i.exists("no.such.key"), false);
  // getFixedT fixes the language
  assert.equal(i.getFixedT("zh")("tunnel.ssh.host.label"), "SSH 服务器");
  // interpolation
  assert.equal(i.getFixedT("en")("cli.unknownArg", { arg: "y" }), "Unknown argument: y");
});

test("default instance + setLang affects the top-level t()", () => {
  const before = t("cli.schemasHint");
  setLang("zh");
  assert.equal(t("cli.schemasHint"), "数据驱动参数 schema(客户端据此渲染表单)");
  assert.equal(getLang(), "zh");
  setLang("en");
  assert.equal(t("cli.schemasHint"), before);
});
