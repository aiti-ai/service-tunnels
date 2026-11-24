/**
 * Browser-verification harness: mock IdP + oauth2-proxy expose (proxy mode), kept running.
 * Run: node --experimental-strip-types scripts/browser-serve.mjs
 * After printing localUrl it keeps the process alive; exit with Ctrl+C.
 */
import { startMockIdp } from "./mock-idp.mjs";
import { createServiceTunnels } from "../src/index.ts";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const TMP = join(tmpdir(), `st-browser-${process.pid}`);

const idp = await startMockIdp();
console.log(`IDP=${idp.issuer}`);

const st = createServiceTunnels({
  cacheDir: join(TMP, "cache"),
  configDir: join(TMP, "config"),
  log: (m) => process.stderr.write(`[st] ${m}\n`),
});

const app = createServer((req, res) => {
  res.setHeader("content-type", "text/plain; charset=utf-8");
  res.end(`app-ok (pid ${process.pid})`);
});
await new Promise((r) => app.listen(0, "127.0.0.1", r));
const appPort = app.address().port;
console.log(`APP=${appPort}`);

const res = await st.auth.expose(appPort, {
  mode: "proxy",
  auth: "oauth2-proxy",
  providerParams: {
    "oidc.issuerUrl": idp.issuer,
    "oidc.clientId": "test-client",
    "oidc.clientSecret": "test-secret",
    "oidc.cookieSecret": "0123456789abcdef0123456789abcdef",
    "oidc.setup.infoPage": true,
    "oidc.setup.verification.0.path": idp.verificationPath,
    "oidc.setup.verification.0.content": idp.verificationContent,
  },
});
console.log(`URL=${res.localUrl}`);
console.log(`VERIFY_PATH=${idp.verificationPath}`);
console.log(`VERIFY_CONTENT=${idp.verificationContent}`);

// Simulate the user having registered the callback in the IdP (dynamic domain) → later authorizations also pass domain verification
const cbUrl = `${new URL(res.localUrl).origin}/oauth2/callback`;
idp.registerCallback(cbUrl);
console.log(`CALLBACK_REGISTERED=${cbUrl}`);

// keep alive
process.on("SIGINT", async () => {
  await st.shutdown().catch(() => {});
  app.close();
  idp.close();
  process.exit(0);
});
await new Promise(() => {}); // stay resident
