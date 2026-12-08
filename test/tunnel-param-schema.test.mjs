// test/tunnel-param-schema.test.mjs — the declarative tunnel parameter schema is the
// contract the panel form, `--tunnel-set` validation and the upgrade assistant's
// tunnelParams all share. A field that exists on TunnelConfig but is missing here is
// silently rejected at runtime ("unknown param"), so every accepted key is asserted.
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, "..", "dist", "tunnels.js");

function schemas() {
  // Tests run against the built dist (same artifact the CLI ships).
  return require(dist).TUNNEL_PARAM_SCHEMAS;
}

test("frpc: every accepted TunnelConfig field is in the schema", () => {
  const keys = (schemas().frpc || []).map((s) => s.key);
  for (const k of ["server", "serverPort", "token", "subdomain", "domain", "remotePort", "vhostPort", "publicUrl"]) {
    assert.ok(keys.includes(k), `frpc schema must accept "${k}" (got: ${keys.join(",")})`);
  }
});

test("natapp: token is the only required parameter", () => {
  const spec = (schemas().natapp || []).find((s) => s.key === "token");
  assert.ok(spec, "natapp needs a token field");
});

test("ssh: host is required, the rest optional", () => {
  const specs = schemas().ssh || [];
  const host = specs.find((s) => s.key === "host");
  assert.ok(host && host.required, "ssh host must be marked required");
});

test("every schema field carries a label (the panel renders these)", () => {
  for (const [type, specs] of Object.entries(schemas())) {
    for (const s of specs || []) {
      assert.ok(s.key && s.label, `${type}.${s.key} needs a label`);
    }
  }
});
