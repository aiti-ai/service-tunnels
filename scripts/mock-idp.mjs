/**
 * Minimal OIDC IdP (RS256) — enough for oauth2-proxy: discovery + jwks + authorize + token + userinfo.
 *
 * Also simulates a real IdP's integration checks (Google site-verification style):
 *  - generates a random "domain ownership verification" file: { verificationPath, verificationContent }
 *  - callback allowlist: redirect_uri must be registered before /authorize (via /api/register-callback)
 *  - before authorizing it actively fetches http://<host><verificationPath> and compares the content; on mismatch it returns a setup hint page
 *    (the page shows which path the proxy must serve which random string on)
 */
import { createServer } from "node:http";
import { request as httpRequest } from "node:http";
import crypto from "node:crypto";

export async function startMockIdp(opts = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "mock-key-1";
  const jwk = publicKey.export({ format: "jwk" });
  const codes = new Map();   // code -> sub
  const tokens = new Map();  // access_token -> sub

  // Domain ownership verification: random string + path (simulating a real IdP's verification-file mechanism)
  const verificationPath = opts.verification?.path ?? "/.well-known/service-tunnels-verify.txt";
  const verificationContent = opts.verification?.content ?? crypto.randomBytes(12).toString("hex");
  const allowedCallbacks = new Set(opts.callbacks ?? []);

  /** .localhost → 127.0.0.1 (*.st.localhost does not resolve on test machines). */
  const resolveHost = (host) => {
    const [h, port] = host.split(":");
    const ip = /(^|\.)localhost$/.test(h ?? "") ? "127.0.0.1" : h;
    return { host: ip, port: Number(port || 80) };
  };

  /** Fetch the verification file from the vhost and compare its content. */
  const fetchVerification = (host) =>
    new Promise((resolve) => {
      const { host: ip, port } = resolveHost(host);
      const r = httpRequest({ host: ip, port, path: verificationPath, headers: { host } }, (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve(res.statusCode === 200 ? b : null));
      });
      r.on("error", () => resolve(null));
      r.setTimeout(3000, () => {
        r.destroy();
        resolve(null);
      });
      r.end();
    });

  const server = createServer(async (req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    const issuer = `http://127.0.0.1:${server.address().port}`;
    const json = (o) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(o));
    };
    const html = (o) => {
      res.writeHead(o.status ?? 200, { "content-type": "text/html; charset=utf-8" });
      res.end(o.body);
    };
    if (u.pathname === "/.well-known/openid-configuration") {
      return json({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        userinfo_endpoint: `${issuer}/userinfo`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
      });
    }
    if (u.pathname === "/jwks") return json({ keys: [{ kty: "RSA", kid, use: "sig", alg: "RS256", n: jwk.n, e: jwk.e }] });
    if (u.pathname === "/api/setup") {
      return json({ verificationPath, verificationContent, callbacks: [...allowedCallbacks], issuer });
    }
    if (u.pathname === "/api/register-callback") {
      const cb = u.searchParams.get("cb");
      if (cb) allowedCallbacks.add(cb);
      return json({ ok: true, callbacks: [...allowedCallbacks] });
    }
    if (u.pathname === "/api/verify-check") {
      const host = u.searchParams.get("host") ?? "";
      const got = await fetchVerification(host);
      return json({ host, verificationPath, expected: verificationContent, got, ok: got === verificationContent });
    }
    if (u.pathname === "/authorize") {
      const cb = u.searchParams.get("redirect_uri") ?? "";
      // 1. Callback allowlist (simulates the user configuring the callback URL in the IdP app)
      if (!allowedCallbacks.has(cb)) {
        return html({
          body: `<h2>Callback URL not registered</h2><p>Add this callback URL to your OAuth2 app:</p>
<code>${cb}</code>
<p><a href="/api/register-callback?cb=${encodeURIComponent(cb)}">Register it for me (simulated) →</a></p>
<p>Currently registered: ${[...allowedCallbacks].map((c) => `<br><code>${c}</code>`).join("")}</p>`,
        });
      }
      // 2. Domain ownership verification (simulates a real IdP actively fetching it)
      const host = new URL(cb).host;
      const got = await fetchVerification(host);
      if (got !== verificationContent) {
        return html({
          body: `<h2>Domain ownership verification failed</h2><p>Make the reverse proxy return this random string at <code>http://${host}${verificationPath}</code>:</p>
<code>${verificationContent}</code>
<p>Currently returned: <code>${got === null ? "(unreachable)" : got}</code></p>`,
        });
      }
      // 3. Passed → skip the real login and issue a code directly
      const code = crypto.randomBytes(8).toString("hex");
      codes.set(code, "u-1001");
      const loc = `${cb}?code=${code}&state=${u.searchParams.get("state") ?? ""}`;
      res.writeHead(302, { location: loc });
      return res.end();
    }
    if (u.pathname === "/token" && req.method === "POST") {
      let body = "";
      for await (const c of req) body += c;
      const p = new URLSearchParams(body);
      // oauth2-proxy may send client credentials via Basic Auth or the request body
      const basic = Buffer.from((req.headers.authorization ?? "").replace(/^Basic /, ""), "base64").toString();
      const clientId = p.get("client_id") ?? basic.split(":")[0] ?? "test-client";
      const sub = codes.get(p.get("code") ?? "") ?? "u-1001";
      codes.delete(p.get("code") ?? "");
      const now = Math.floor(Date.now() / 1000);
      const at = crypto.randomBytes(16).toString("hex");
      tokens.set(at, sub);
      const idToken = signJwt(privateKey, kid, {
        iss: issuer, sub, aud: clientId, exp: now + 3600, iat: now,
        email: "alice@example.com", preferred_username: "alice", name: "Alice",
      });
      return json({ access_token: at, id_token: idToken, token_type: "Bearer", expires_in: 3600 });
    }
    if (u.pathname === "/userinfo") {
      const at = (req.headers.authorization ?? "").replace(/^Bearer /, "");
      const sub = tokens.get(at);
      if (!sub) { res.writeHead(401); return res.end("no"); }
      return json({ sub, email: "alice@example.com", preferred_username: "alice" });
    }
    res.writeHead(404); res.end("not found");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: server.address().port,
    issuer: `http://127.0.0.1:${server.address().port}`,
    verificationPath,
    verificationContent,
    registerCallback: (cb) => allowedCallbacks.add(cb),
    callbacks: () => [...allowedCallbacks],
    close: () => server.close(),
  };
}

function signJwt(privateKey, kid, claims) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const header = b64({ alg: "RS256", typ: "JWT", kid });
  const payload = b64(claims);
  const sig = crypto.sign("RSA-SHA256", Buffer.from(`${header}.${payload}`), privateKey).toString("base64url");
  return `${header}.${payload}.${sig}`;
}
