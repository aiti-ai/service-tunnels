import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("TODO-2 presets: save/list/get/remove + sensitive fields encrypted at rest", { timeout: 30_000 }, async () => {
  const { createServiceTunnels } = await import("../src/index.ts");
  const base = mkdtempSync(join(tmpdir(), "st-preset-"));
  const st = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
  try {
    // save: ngrok tunnel parameters (domain non-sensitive + authtoken sensitive)
    const saved = st.presets.save("tunnel", "ngrok", "我的ngrok", { domain: "alice.ngrok-free.app", authtoken: "tok_12345678" });
    assert.equal(saved.name, "我的ngrok");
    assert.ok(saved.updatedAt > 0);

    // list: sensitive fields masked
    const list = st.presets.list("tunnel");
    assert.equal(list.length, 1);
    assert.equal(list[0].type, "ngrok");
    assert.equal(list[0].params.domain, "alice.ngrok-free.app", "non-sensitive field plaintext");
    assert.ok(list[0].params.authtoken.includes("••••"), "sensitive field masked");
    assert.ok(!list[0].params.authtoken.includes("tok_12345678"), "list does not echo plaintext");

    // get: plaintext (for expose merging)
    const got = st.presets.get("tunnel", "ngrok", "我的ngrok");
    assert.ok(got, "get found the preset");
    assert.equal(got.params.authtoken, "tok_12345678", "get returns plaintext");

    // persisted config: authtoken is ciphertext (enc:v1:…), no plaintext
    const raw = readFileSync(join(base, "cfg", "service-tunnels.json"), "utf8");
    assert.ok(!raw.includes("tok_12345678"), "the config file contains no plaintext sensitive value");
    assert.match(raw, /enc:v1:/, "sensitive fields are stored as enc:v1: ciphertext");
    assert.match(raw, /"domain": "alice\.ngrok-free\.app"/, "non-sensitive fields are plaintext at rest");

    // key file is 0600 (POSIX mode bits; Windows has no such semantics, skipped)
    if (process.platform !== "win32") {
      const keyStat = statSync(join(base, "cache", "presets.key"));
      assert.equal(keyStat.mode & 0o777, 0o600, "presets.key 0600");
    } else {
      assert.ok(readFileSync(join(base, "cache", "presets.key"), "utf8").length > 0, "presets.key exists and is readable");
    }

    // overwrite update (same type+name)
    st.presets.save("tunnel", "ngrok", "我的ngrok", { domain: "bob.ngrok-free.app", authtoken: "tok_new" });
    const got2 = st.presets.get("tunnel", "ngrok", "我的ngrok");
    assert.equal(got2.params.domain, "bob.ngrok-free.app", "overwrite applied");
    assert.equal(got2.params.authtoken, "tok_new");

    // empty values are not stored
    st.presets.save("tunnel", "ngrok", "空值", { domain: "", authtoken: undefined });
    const got3 = st.presets.get("tunnel", "ngrok", "空值");
    assert.deepEqual(got3.params, {}, "empty/undefined values never enter params");

    // auth preset
    st.presets.save("auth", "portal", "门户", { basePath: "/login" });
    const authList = st.presets.list("auth");
    assert.equal(authList.length, 1);
    assert.equal(authList[0].type, "portal");

    // remove
    assert.equal(st.presets.remove("tunnel", "ngrok", "我的ngrok"), true);
    assert.equal(st.presets.remove("tunnel", "ngrok", "不存在"), false);
    assert.equal(st.presets.list("tunnel").length, 1, "only the empty-value preset remains");

    // key persistence: a new instance (same cache) can decrypt
    const st2 = createServiceTunnels({ configDir: join(base, "cfg"), cacheDir: join(base, "cache"), guardian: false });
    const got4 = st2.presets.get("auth", "portal", "门户");
    assert.ok(got4, "a new instance can read the preset back");
    assert.equal(got4.params.basePath, "/login");
  } finally {
    await st.shutdown();
    rmSync(base, { recursive: true, force: true });
  }
});
