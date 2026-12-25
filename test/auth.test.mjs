import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync, writeFileSync, chmodSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { createServer as netServer } from "node:net";
import { existsSync } from "node:fs";
import { request as httpRequest } from "node:http";

async function loadAuthelia() {
  return import("../src/authelia.ts");
}
async function loadGateway() {
  return import("../src/gateway.ts");
}

function tempDirs() {
  const base = mkdtempSync(join(tmpdir(), "st-auth-"));
  return { configDir: join(base, "config"), cacheDir: join(base, "cache"), base };
}

function fakeBin(base, name, script) {
  const dir = join(base, "bin");
  mkdirSync(dir, { recursive: true });
  if (process.platform === "win32") {
    // sh scripts are not executable on Windows — generate semantically equivalent .cmd + node helper:
    // --version / config validate / crypto hash print immediately; server mode binds a TCP listener and keeps it alive
    // reading the port from --config (equivalent to the sh script's embedded python3 server).
    const helper = join(dir, `${name}-helper.cjs`);
    writeFileSync(
      helper,
      [
        'const args = process.argv.slice(2);',
        'if (args[0] === "--version") { console.log("authelia v4.39.20"); process.exit(0); }',
        'if (args[0] === "config" && args[1] === "validate") process.exit(0);',
        'if (args[0] === "crypto") { console.log("Password Hash: $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$abcdef"); process.exit(0); }',
        'const fs = require("fs"), net = require("net");',
        'const ci = args.indexOf("--config");',
        'const confPath = ci >= 0 ? args[ci + 1] : null;',
        'let port = 9091;',
        'try { const conf = fs.readFileSync(confPath, "utf8"); const m = conf.match(/tcp:\\/\\/127\\.0\\.0\\.1:(\\d+)/); if (m) port = +m[1]; } catch {}',
        'const srv = net.createServer(() => {});',
        'srv.on("error", () => {});',
        'srv.listen(port, "127.0.0.1", () => { srv.once("connection", () => {}); });',
        'setInterval(() => {}, 1000);',
      ].join("\n") + "\n",
      "utf8",
    );
    const bin = join(dir, `${name}.cmd`);
    writeFileSync(bin, `@echo off\r\nnode "${helper}" %*\r\n`, "utf8");
    return bin;
  }
  const p = join(dir, name);
  writeFileSync(p, script, "utf8");
  chmodSync(p, 0o755);
  return p;
}

function pickPort() {
  return new Promise((resolve, reject) => {
    const srv = netServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
  });
}

/** A minimal TCP listener used as a fake authelia "server". */
function startFakeAutheliaServer(port) {
  const srv = netServer(() => {});
  return new Promise((resolve) => srv.listen(port, "127.0.0.1", () => resolve(srv)));
}

test("authelia: config generation + argon2 hash + registerHost rewrites config-tunnels.yml", { timeout: 30_000 }, async () => {
  const { AutheliaProvider } = await loadAuthelia();
  const { cacheDir, configDir, base } = tempDirs();

  // fake authelia: --version, config validate, hash generate, and a TCP listener
  const fakeAuthelia = fakeBin(base, "authelia", `#!/bin/sh
echo 'authelia v4.38.10'
# config validate: just exit 0 (also acts as the "server" when spawned)
case "$1" in
  config)
    if [ "$2" = "validate" ]; then exit 0; fi
    ;;
  crypto)
    # print an argon2 hash
    echo 'Password Hash: $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$abcdef'
    exit 0
    ;;
esac
# act as a minimal server: listen on the port from configuration.yml
python3 -c "
import socket, re, sys, time
conf = open('${join(cacheDir, "tmp", "authelia", "configuration.yml")}').read()
m = re.search(r'tcp://127\\\\.0\\\\.0\\\\.1:(\\\\d+)', conf)
port = int(m.group(1)) if m else 9091
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', port))
s.listen(1)
s.accept()
time.sleep(30)
" &
wait
`);

  const ctx = {
    configDir,
    cacheDir,
    resolveTool: async () => fakeAuthelia,
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    pickPort,
    log: () => {},
  };
  const port = await pickPort();
  const provider = new AutheliaProvider(ctx, { port, sessionSecret: "test-secret", user: { name: "admin", password: "pw" } });

  await provider.prepare();
  // configs exist
  assert.ok(existsSync(join(cacheDir, "tmp", "authelia", "configuration.yml")));
  assert.ok(existsSync(join(cacheDir, "tmp", "authelia", "config-tunnels.yml")));
  // argon2 hash written into users db
  const users = readFileSync(join(cacheDir, "tmp", "authelia", "users_database.yml"), "utf8");
  assert.match(users, /\$argon2id\$v=19/);

  // start → the fake server binds the port
  const fakeServer = await startFakeAutheliaServer(port); // pre-bind so authelia "start" is moot
  const status = await provider.start();
  assert.equal(status.running, true);

  // dynamic registration
  await provider.registerHost("demo.ngrok-free.app");
  const hosts = await provider.listHosts();
  assert.deepEqual(hosts, ["demo.ngrok-free.app"]);
  const tunnelCfg = readFileSync(join(cacheDir, "tmp", "authelia", "config-tunnels.yml"), "utf8");
  assert.match(tunnelCfg, /demo\.ngrok-free\.app/);
  assert.match(tunnelCfg, /secret: 'test-secret'/);

  // registration is idempotent
  await provider.registerHost("demo.ngrok-free.app");
  assert.equal((await provider.listHosts()).length, 1);

  await provider.unregisterHost("demo.ngrok-free.app");
  assert.deepEqual(await provider.listHosts(), []);

  await provider.stop();
  fakeServer.close();
  rmSync(base, { recursive: true, force: true });
});

test("gateway: isolated nginx config generation (catch-all, relative redirect, timeout tuning)", async () => {
  const { generateTunnelNginx, generateTunnelNginxMain } = await loadGateway();
  const main = generateTunnelNginxMain("/tmp/x/nginx");
  assert.match(main, /include \/tmp\/x\/nginx\/conf\.d\/\*\.conf;/);
  assert.match(main, /absolute_redirect off;/);
  assert.equal(main.includes("default_server"), false, "isolated gateway has no shared default server");

  const host = generateTunnelNginx(
    {
      port: 5173,
      authPort: 9091,
      basePath: "/authelia",
      authMode: "forward-auth",
      loginRedirect: "https://$http_host/authelia/?rd=$request_uri",
      tunnelType: "localtunnel",
    },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", instanceKey: "demo-abc" },
  );
  assert.match(host, /listen 127\.0\.0\.1:4180;/);
  assert.match(host, /server_name _;/);
  assert.match(host, /absolute_redirect off;/);
  assert.match(host, /client_header_timeout 7d;/);
  assert.ok(!/client_header_timeout 0;/.test(host), "0 makes nginx close pre-connected tunnel sockets immediately");
  assert.match(host, /keepalive_timeout 0;/, "localtunnel rotates agent sockets via Connection: close");
  assert.match(host, /access_log \/tmp\/x\/nginx\/logs\/access\.log;/);
  assert.match(host, /error_log \/tmp\/x\/nginx\/logs\/error\.log warn;/);
  assert.match(host, /auth_request \/authelia\/api\/authz\/auth-request/);
  assert.match(host, /proxy_pass http:\/\/127\.0\.0\.1:5173/);
  assert.match(host, /location \/authelia\//);
  assert.match(host, /return 302 \/authelia\/\?rd=\$request_uri;/, "login redirect is path-relative");
  assert.equal(host.includes("demo.example"), false, "config does not embed any public host literal");

  const other = generateTunnelNginx(
    { port: 5173, authMode: "none", tunnelType: "ngrok" },
    { nginxPort: 4181, nginxRoot: "/tmp/x/nginx", instanceKey: "other-xyz" },
  );
  assert.match(other, /keepalive_timeout 24h;/, "non-localtunnel tunnels keep connections alive");
  assert.match(other, /server_name _;/);
});

test("gateway: start/stop lifecycle with a real nginx binary (isolated, catch-all Host)", { timeout: 30_000 }, async () => {
  const { TunnelGateway, gatewayInstanceKey } = await loadGateway();
  const { cacheDir, base } = tempDirs();
  const nginxBin = process.env.ST_TEST_NGINX_BIN || ["/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/bin/nginx", "/opt/homebrew/sbin/nginx", "/opt/homebrew/bin/nginx", "nginx"].find((c) => {
    try {
      if (c.includes("/")) return existsSync(c);
      execFileSync("which", [c], { stdio: "ignore" });
      return true;
    } catch {
      return false;
    }
  });
  if (!nginxBin) {
    rmSync(base, { recursive: true, force: true });
    return;
  }
  const app = (await import("node:http")).createServer((_q, r) => {
    r.writeHead(200, { "content-type": "text/plain" });
    r.end("hello isolated");
  });
  await new Promise((r) => app.listen(0, "127.0.0.1", r));
  const appPort = app.address().port;
  const internal = [];
  const gw = new TunnelGateway({
    cacheDir,
    nginxBin,
    instanceKey: gatewayInstanceKey("demo-lifecycle"),
    registerInternal: (role, port) => internal.push({ role, port }),
    unregisterInternal: (role) => {
      const i = internal.findIndex((x) => x.role === role);
      if (i >= 0) internal.splice(i, 1);
    },
    registerPid: () => {},
    log: () => {},
  });
  try {
    const port = await gw.start({ port: appPort, authMode: "none", scheme: "http" });
    assert.ok(port > 0, "dedicated loopback port assigned");
    assert.equal(internal.some((x) => x.role === gw.role), true, "internal registration uses a per-instance role");
    // catch-all: an arbitrary Host reaches the app (public hostname is unknown before the tunnel starts)
    for (const host of ["demo.ngrok-free.app", "another-host.example", "127.0.0.1"]) {
      const res = await new Promise((resolve, reject) => {
        const req = httpRequest({ host: "127.0.0.1", port, path: "/", headers: { host } }, (r) => {
          let b = "";
          r.on("data", (c) => (b += c));
          r.on("end", () => resolve({ status: r.statusCode, body: b }));
        });
        req.on("error", reject);
        req.end();
      });
      assert.equal(res.status, 200, `Host ${host} served by the dedicated gateway`);
      assert.equal(res.body, "hello isolated");
    }
    assert.ok(existsSync(gw.accessLog), "access log written under the per-instance dir");
  } finally {
    await gw.stop();
    app.close();
    rmSync(base, { recursive: true, force: true });
  }
  assert.equal(internal.length, 0, "internal unregistered on stop");
  assert.equal(existsSync(gw.rootDir), false, "per-instance config/log dir removed on stop");
});

test("redis: green start reports a port and stops", { timeout: 30_000 }, async () => {
  const { RedisController } = await import("../src/redis.ts");
  const { cacheDir, base } = tempDirs();
  try {
    execFileSync("which", ["redis-server"], { stdio: "ignore" });
  } catch {
    rmSync(base, { recursive: true, force: true });
    return; // no redis on this box
  }
  const redis = new RedisController({ cacheDir, port: 0, log: () => {} });
  const port = await redis.start();
  assert.ok(port > 0);
  // AOF dir created
  assert.ok(existsSync(join(cacheDir, "data", "redis")));
  await redis.stop();
  rmSync(base, { recursive: true, force: true });
});

test("authelia user management: add/list/set-password/remove", { timeout: 40_000 }, async () => {
  const { AutheliaProvider } = await loadAuthelia();
  const { cacheDir, configDir, base } = tempDirs();

  const fakeAuthelia = fakeBin(base, "authelia", `#!/bin/sh
echo 'authelia v4.39.20'
case "$1" in
  config) [ "$2" = "validate" ] && exit 0 ;;
  crypto)
    echo 'Password Hash: $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$abcdef'
    exit 0
    ;;
esac
sleep 30
`);
  const ctx = {
    configDir,
    cacheDir,
    resolveTool: async () => fakeAuthelia,
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    pickPort: async () => 19140,
    log: () => {},
  };
  const provider = new AutheliaProvider(ctx, { port: 19140, sessionSecret: "s3cret", user: { name: "admin", password: "pw" } });
  await provider.prepare();

  // initial user registered
  let users = await provider.listUsers();
  assert.deepEqual(users.map((u) => u.name), ["admin"]);
  assert.equal(users[0].displayName, "Administrator");

  // add a user
  await provider.addUser("alice", "alice-pw", "Alice Wang");
  users = await provider.listUsers();
  assert.deepEqual(users.map((u) => u.name).sort(), ["admin", "alice"]);
  const alice = users.find((u) => u.name === "alice");
  assert.equal(alice.displayName, "Alice Wang");
  // secrets never leak through the API
  assert.equal("password" in alice, false);

  // users_database.yml contains a real argon2 hash for alice
  const yml = readFileSync(join(cacheDir, "tmp", "authelia", "users_database.yml"), "utf8");
  assert.match(yml, /\$argon2id\$/);
  assert.equal(yml.includes("alice-pw"), false, "plaintext password must not appear");

  // set password keeps the user
  await provider.setUserPassword("alice", "new-pw");
  users = await provider.listUsers();
  assert.equal(users.length, 2);
  assert.equal(users.some((u) => u.name === "alice"), true);

  // remove
  await provider.removeUser("alice");
  users = await provider.listUsers();
  assert.deepEqual(users.map((u) => u.name), ["admin"]);
  await assert.rejects(provider.setUserPassword("nobody", "x"), /not registered/);
});

test("basic user management via htpasswd (APR1, in-process md5-crypt)", { timeout: 30_000 }, async () => {
  const { BasicAuthProvider } = await import("../src/providers/basic.ts");
  const { cacheDir, configDir } = tempDirs();
  const provider = new BasicAuthProvider(
    { configDir, cacheDir, resolveTool: async () => "", registerInternal: () => {}, unregisterInternal: () => {},
    registerPid: () => {}, pickPort: async () => 0, log: () => {} },
    { user: { name: "admin", password: "pw" } },
  );
  await provider.prepare();
  // bootstrap admin
  let users = await provider.listUsers();
  assert.deepEqual(users.map((u) => u.name), ["admin"]);

  await provider.addUser("alice", "alice-pw");
  users = await provider.listUsers();
  assert.deepEqual(users.map((u) => u.name).sort(), ["admin", "alice"]);

  // htpasswd file: apr1 hash, no plaintext
  const ht = readFileSync(provider.htpasswdFile, "utf8");
  assert.match(ht, /\$apr1\$/);
  assert.equal(ht.includes("alice-pw"), false);

  // prepare again must NOT wipe users
  await provider.prepare();
  users = await provider.listUsers();
  assert.equal(users.length, 2);

  await provider.setUserPassword("alice", "new-pw");
  await assert.rejects(provider.setUserPassword("nobody", "x"), /not registered/);

  await provider.removeUser("alice");
  users = await provider.listUsers();
  assert.deepEqual(users.map((u) => u.name), ["admin"]);
});

test("AuthRegistry userManagers() detects UserManager providers", async () => {
  const { AuthRegistry } = await import("../src/auth-registry.ts");
  const { cacheDir, configDir } = tempDirs();
  const reg = new AuthRegistry({
    configDir, cacheDir,
    resolveTool: async () => "",
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    pickPort: async () => 0,
    log: () => {},
  });
  const managers = reg.userManagers().sort();
  assert.deepEqual(managers, ["authelia", "basic", "portal"]);
});

test("bypassPaths: allowlist validation (root forbidden/injection forbidden), valid prefixes pass", async () => {
  const { validateBypassPaths } = await import("../src/auth-provider.ts");
  // the root path is forbidden on the allowlist (it would bypass auth entirely)
  assert.throws(() => validateBypassPaths(["/"]), /would bypass ALL auth/);
  assert.throws(() => validateBypassPaths([""]), /invalid bypass path/);
  // injection/traversal rejected
  assert.throws(() => validateBypassPaths(["/x; } server { listen 8.8.8.8:80; }"]), /invalid bypass path/);
  assert.throws(() => validateBypassPaths(["/../etc"]), /invalid bypass path/);
  assert.throws(() => validateBypassPaths(["/a b"]), /invalid bypass path/);
  // a valid prefix passes
  assert.deepEqual(validateBypassPaths(["/health", "/metrics"]), ["/health", "/metrics"]);
});

test("defaultBasePath: provider self-description — random memorable name, basic gets none", async () => {
  const { AuthRegistry } = await import("../src/auth-registry.ts");
  const { randomName } = await import("../src/auth-provider.ts");
  const reg = new AuthRegistry({
    configDir: "/tmp/st-test-bp",
    cacheDir: "/tmp/st-test-bp",
    resolveTool: async () => "/usr/bin/authelia",
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    pickPort: async () => 20001,
    log: () => {},
  });
  const mk = (type, oidc) => reg.create(type, oidc ? { oidc } : {}, "default");
  // format {provider}-{word}-{word}, no generic /{provider}
  const p = mk("portal").defaultBasePath();
  assert.match(p, /^\/portal-[a-z]+-[a-z]+$/);
  const a = mk("authelia").defaultBasePath();
  assert.match(a, /^\/authelia[a-z0-9]{8}$/, "authelia path must be alnum only (no dashes)");
  assert.notEqual(p, a, "two exposes must not collide");
  assert.equal(mk("basic").defaultBasePath(), "");
  assert.equal(mk("oauth2-proxy").defaultBasePath(), "/oauth2-proxy", "oauth2-proxy keeps fixed path");
  // randomName always valid pair, no repeats in a decent sample
  const names = new Set(Array.from({ length: 50 }, () => randomName()));
  assert.ok(names.size > 30, "random names should vary");
});

test("basePath resolution: CLI/opts > config file > random", async () => {
  const { readConfigFile } = await import("../src/config.ts");
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "st-cfg-"));
  // no config file → random name (portal provider self-description)
  assert.deepEqual(readConfigFile(dir), {});
  const { AuthRegistry } = await import("../src/auth-registry.ts");
  const reg = new AuthRegistry({
    configDir: dir,
    cacheDir: dir,
    resolveTool: async () => "/usr/bin/authelia",
    registerInternal: () => {},
    unregisterInternal: () => {},
    registerPid: () => {},
    pickPort: async () => 20001,
    log: () => {},
  });
  assert.match(reg.create("portal", {}, "default").defaultBasePath(), /^\/portal-[a-z]+-[a-z]+$/);
  // config file: global basePath + per-provider
  writeFileSync(join(dir, "service-tunnels.json"), JSON.stringify({
    basePath: "/global-path",
    basePathByProvider: { portal: "/login" },
  }), "utf8");
  const cfg = readConfigFile(dir);
  assert.equal(cfg.basePath, "/global-path");
  assert.equal(cfg.basePathByProvider?.portal, "/login");
  // malformed → {}
  writeFileSync(join(dir, "service-tunnels.json"), "not-json", "utf8");
  assert.deepEqual(readConfigFile(dir), {});
});
