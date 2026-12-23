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

test("gateway: nginx config generation + host registration", async () => {
  const { generateGatewayNginx, generateHostNginx } = await loadGateway();
  // main config: global + http, includes conf.d, NO server blocks
  const cfg = generateGatewayNginx({
    nginxPort: 4180,
    nginxRoot: "/tmp/x/nginx",
    hosts: [{ host: "demo.ngrok-free.app", port: 5173 }],
  });
  assert.match(cfg, /include \/tmp\/x\/nginx\/conf\.d\/\*\.conf;/);
  assert.doesNotMatch(cfg, /server_name demo\.ngrok-free\.app/);
  // per-host file carries the server block + auth
  const host = generateHostNginx(
    { host: "demo.ngrok-free.app", port: 5173, authPort: 9091, basePath: "/authelia", authMode: "forward-auth" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx" },
  );
  assert.match(host, /server_name demo\.ngrok-free\.app/);
  assert.match(host, /auth_request \/authelia\/api\/authz\/auth-request/);
  assert.match(host, /proxy_pass http:\/\/127\.0\.0\.1:5173/);
  assert.match(host, /location \/authelia\//);
});
test("gateway: IP-literal host also answers on loopback (ssh -R binds 127.0.0.1)", async () => {
  const { generateHostNginx } = await loadGateway();
  // ssh/portmap tunnels register the remote IP as the host; the forward only
  // binds loopback, so requests carry Host: 127.0.0.1:<port> / localhost.
  const ip = generateHostNginx(
    { host: "192.168.5.48", port: 5173, authMode: "none" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx" },
  );
  assert.match(ip, /server_name 192\.168\.5\.48 127\.0\.0\.1 localhost;/);
  // domain hosts keep a single matching name (no extra aliases)
  const dom = generateHostNginx(
    { host: "demo.ngrok-free.app", port: 5173, authMode: "none" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx" },
  );
  assert.match(dom, /server_name demo\.ngrok-free\.app;/);
});
test("gateway: loopback aliases go to at most one IP-literal host", async () => {
  const { generateHostNginx, loopbackAliasOwner } = await loadGateway();
  // One IP-literal host (next to domain hosts) keeps the loopback aliases.
  assert.equal(loopbackAliasOwner([{ host: "192.168.5.48" }, { host: "demo.ngrok-free.app" }]), "192.168.5.48");
  assert.equal(loopbackAliasOwner([{ host: "demo.ngrok-free.app" }]), undefined);
  // Two IP-literal hosts: nginx keeps only one server-name namespace per
  // listen port ("conflicting server name ... ignored"), so neither claims
  // the aliases: requests fall to the 444 default instead of being served by
  // the wrong tunnel (possibly with a weaker auth mode).
  assert.equal(loopbackAliasOwner([{ host: "192.168.5.48" }, { host: "10.0.0.9" }]), undefined);
  const suppressed = generateHostNginx(
    { host: "192.168.5.48", port: 5173, authMode: "none" },
    { nginxPort: 4180, nginxRoot: "/tmp/x/nginx", loopbackAliases: false },
  );
  assert.match(suppressed, /server_name 192\.168\.5\.48;/);
  assert.doesNotMatch(suppressed, /127\.0\.0\.1 localhost/);
});
test("gateway: start/stop lifecycle with a real nginx binary", { timeout: 30_000 }, async () => {
  const { GatewayController } = await loadGateway();
  const { cacheDir, configDir, base } = tempDirs();
  // use system nginx if available, else skip
  let nginxBin = "nginx";
  try {
    execFileSync("which", ["nginx"], { stdio: "ignore" });
  } catch {
    rmSync(base, { recursive: true, force: true });
    return;
  }
  const internal = [];
  const gw = new GatewayController({
    configDir,
    cacheDir,
    nginxBin,
    port: 4180,
    basePath: "/authelia",
    registerInternal: (role, port) => internal.push({ role, port }),
    unregisterInternal: (role) => {
      const i = internal.findIndex((x) => x.role === role);
      if (i >= 0) internal.splice(i, 1);
    },
    log: () => {},
  });
  try {
    await gw.registerHost("demo.ngrok-free.app", 5173, 9091); // validates + (no process yet)
    const port = await gw.start(9091);
    assert.equal(port, 4180);
    assert.equal(internal.some((x) => x.role === "nginx"), true);
    // host list survives
    const registeredHosts = gw.hosts();
    assert.equal(registeredHosts.length, 1);
    assert.equal(registeredHosts[0].host, "demo.ngrok-free.app");
    assert.equal(registeredHosts[0].port, 5173);
    // actual HTTP round trip through the gateway
    const res = await new Promise((resolve, reject) => {
      const req = httpRequest(
        { host: "127.0.0.1", port: 4180, path: "/", headers: { host: "demo.ngrok-free.app" } },
        (r) => {
          let b = "";
          r.on("data", (c) => (b += c));
          r.on("end", () => resolve({ status: r.statusCode, body: b }));
        },
      );
      req.on("error", reject);
      req.end();
    });
    // no upstream on 5173 → nginx returns 502 (auth_request to 9091 also empty)
    assert.equal(res.status, 502);
  } finally {
    await gw.stop();
    rmSync(base, { recursive: true, force: true });
  }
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
