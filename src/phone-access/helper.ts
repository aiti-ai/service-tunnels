// Child process spawned by the easytier tunnel provider: runs easytier-core,
// the TLS gate (pin-verified path for the Pi Web Android app), the one-time
// login code, and the local setup page. Ported from upstream
// packaging/phone-access/main.mjs and adapted to service-tunnels.

import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync, writeSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { hostname } from "node:os";
import { dirname } from "node:path";
import { createInterface } from "node:readline";

import { startGate } from "./gate.ts";
import { phonePageStrings, detectPhoneLang } from "./i18n.ts";
import { LoginCode, loginServer } from "./login.ts";
import {
  Connections,
  DEFAULT_NODES,
  computerConfig,
  coreArguments,
  loadNetwork,
  newKey,
  nodesOf,
  parseNodes,
  phoneCode,
  phoneConfig,
  saveNetwork,
  type PhoneNetwork,
} from "./network.ts";
import { contentSecurityPolicy, renderPage } from "./page.ts";

const targetPort = Number(process.env.ST_PHONE_TARGET ?? "");
const core = process.env.ST_PHONE_CORE ?? "";
const networkFile = process.env.ST_PHONE_NETWORK_FILE ?? "";
const logFile = process.env.ST_PHONE_LOG ?? "";
const pairingUrl = process.env.ST_PHONE_PAIRING_URL ?? "";
const pairingToken = process.env.ST_PHONE_PAIRING_TOKEN ?? "";
const pairingHost = process.env.ST_PHONE_PAIRING_HOST || "127.0.0.1";
const requestedUser = process.env.ST_PHONE_USER || "";
if (!Number.isInteger(targetPort) || targetPort <= 0 || targetPort > 65535 || !core || !networkFile) {
  console.error("phone-access: missing ST_PHONE_TARGET / ST_PHONE_CORE / ST_PHONE_NETWORK_FILE");
  process.exit(2);
}

const LOG_LIMIT = 1024 * 1024;
const RETRY_MS = [1_000, 5_000, 30_000];
const NODE_GRACE_MS = 15_000;

try {
  if (logFile) {
    mkdirSync(dirname(logFile), { recursive: true, mode: 0o700 });
    rmSync(logFile, { force: true });
    writeFileSync(logFile, "", { mode: 0o600 });
  }
} catch {
  /* log is best-effort */
}
function log(line: string): void {
  try {
    if (!logFile) return;
    if ((statSync(logFile, { throwIfNoEntry: false })?.size ?? 0) > LOG_LIMIT) writeFileSync(logFile, "");
    appendFileSync(logFile, `${line}\n`, { mode: 0o600 });
  } catch {
    /* a full disk costs the log, not the connection */
  }
}

process.on("uncaughtException", (error: Error) => {
  log(error?.stack ?? String(error));
  try {
    writeSync(2, `${error?.message ?? error}\n`);
  } catch {
    /* ignore */
  }
  process.exit(1);
});

const network: PhoneNetwork = loadNetwork(networkFile);
const configuredNodes = process.env.ST_PHONE_NODES;
if (configuredNodes) {
  const parsed = parseNodes(configuredNodes);
  if (parsed && JSON.stringify(parsed) !== JSON.stringify(network.nodes)) {
    network.nodes = parsed;
    saveNetwork(networkFile, network);
  }
}
const strings = phonePageStrings(detectPhoneLang());
const lang = detectPhoneLang();
const computer = computerName();
const loginCode = new LoginCode();

function computerName(): string {
  try {
    return hostname() || "computer";
  } catch {
    return "computer";
  }
}

// MARK: portal pairing (one-scan sign-in for the Android app)

let selectedUser: string | null = null;
let pairingEnabled = false;

async function pairingCall(
  action: string,
  extra: Record<string, unknown> = {},
): Promise<Record<string, unknown> | null> {
  if (!pairingUrl || !pairingToken) return null;
  try {
    const response = await fetch(pairingUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-st-pairing-token": pairingToken },
      body: JSON.stringify({ action, host: pairingHost, ...extra }),
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) return null;
    return (await response.json()) as Record<string, unknown>;
  } catch (error) {
    log(`pairing ${action}: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  }
}

async function choosePasswordlessUser(): Promise<void> {
  const result = await pairingCall("eligible");
  if (!result || result.pairing !== true || !Array.isArray(result.users)) {
    selectedUser = null;
    pairingEnabled = false;
    return;
  }
  const users = result.users.filter((u): u is string => typeof u === "string");
  if (requestedUser) {
    selectedUser = users.includes(requestedUser) ? requestedUser : null;
  } else {
    selectedUser = users[0] ?? null;
  }
  pairingEnabled = Boolean(selectedUser);
}

async function mintPortalSession(): Promise<string[] | null> {
  if (!selectedUser) return null;
  const result = await pairingCall("mint", { user: selectedUser });
  if (!result || result.ok !== true || !Array.isArray(result.cookies)) {
    log(`phone sign-in: portal refused pairing for ${selectedUser}`);
    return null;
  }
  return result.cookies.filter((c): c is string => typeof c === "string");
}

// MARK: easytier-core

let child: ChildProcess | null = null;
let connections = new Connections(nodesOf(network));
let since = Date.now();
let failures = 0;
let retry: ReturnType<typeof setTimeout> | undefined;
let stopping = false;
let starting = false;

function status(): { state: string; phones: number } {
  const phones = connections.phones;
  if (phones) return { state: "connected", phones };
  if (starting) return { state: "starting", phones };
  if (!child) return { state: "failed", phones };
  if (connections.node) return { state: "waiting", phones };
  return { state: Date.now() - since > NODE_GRACE_MS ? "offline" : "starting", phones };
}

async function startCore(): Promise<void> {
  starting = true;
  const args = await coreArguments();
  if (stopping) process.exit(0);
  starting = false;
  since = Date.now();
  connections = new Connections(nodesOf(network));
  // easytier-core reads ET_* variables over its configuration; never pass
  // service-tunnels / phone-access secrets through.
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !/^(ET_|PI_WEB_|ST_PHONE_)/i.test(name)),
  );
  const started = spawn(core, args, { env, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
  const current = connections;
  child = started;
  if (started.stdout) {
    createInterface({ input: started.stdout }).on("line", (line) => {
      log(line);
      if (current.read(line)) failures = 0;
    });
  }
  if (started.stderr) {
    createInterface({ input: started.stderr }).on("line", (line) => {
      log(line);
      if (current.read(line)) failures = 0;
    });
  }
  let ended = false;
  const end = (why: string) => {
    if (ended) return;
    ended = true;
    log(`easytier-core ended: ${why}`);
    if (child !== started) return;
    child = null;
    connections = new Connections(nodesOf(network));
    if (stopping) process.exit(0);
    retry = setTimeout(() => void startCore(), RETRY_MS[Math.min(failures++, RETRY_MS.length - 1)]);
  };
  started.on("error", (error) => end(error.message));
  started.on("exit", (code, signal) => end(signal ?? `exit code ${code}`));
  started.stdin?.on("error", () => {});
  started.stdin?.end(computerConfig(network, targetPort));
}

function killCore(running: ChildProcess): void {
  running.kill();
  setTimeout(() => running.kill("SIGKILL"), 3_000).unref();
}

function restartCore(): void {
  failures = 0;
  if (starting) return;
  clearTimeout(retry);
  const old = child;
  if (!old) {
    void startCore();
    return;
  }
  child = null;
  connections = new Connections(nodesOf(network));
  starting = true;
  old.once("exit", () => void startCore());
  killCore(old);
}

process.on("exit", () => child?.kill("SIGKILL"));
for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"] as const) {
  process.on(signal, () => {
    if (stopping) return;
    stopping = true;
    clearTimeout(retry);
    if (child) killCore(child);
    else process.exit(0);
  });
}

// MARK: gate + setup page

await choosePasswordlessUser();
const gatePort = await startGate({
  key: network.gateKey,
  port: network.gatePort,
  webPort: targetPort,
  login: loginServer({ code: loginCode, redeem: mintPortalSession, log }),
});
if (gatePort !== network.gatePort) {
  if (network.gatePort) log(`port ${network.gatePort} is taken: phones have to scan the code again`);
  network.gatePort = gatePort;
  saveNetwork(networkFile, network);
}

const token = randomBytes(24).toString("base64url");
let origin = "";

async function readJson(request: IncomingMessage): Promise<Record<string, unknown>> {
  let text = "";
  for await (const chunk of request) {
    text += chunk;
    if (text.length > 4_096) throw new Error("too long");
  }
  return JSON.parse(text) as Record<string, unknown>;
}

async function answer(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const send = (
    code: number,
    type: string,
    body: string,
    headers: Record<string, string> = {},
  ): void => {
    response
      .writeHead(code, {
        "Content-Type": `${type}; charset=utf-8`,
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        ...headers,
      })
      .end(body);
  };
  const [, given, action = "", ...rest] = new URL(request.url ?? "/", origin).pathname.split("/");
  if (`http://${request.headers.host}` !== origin || given !== token || rest.length) {
    return send(404, "text/plain", "Not found");
  }
  if (request.method === "GET") {
    if (action === "") {
      const nonce = randomBytes(16).toString("base64");
      const pairing = pairingEnabled && Boolean(selectedUser);
      const code = pairing
        ? phoneCode(network, { port: targetPort, computer, login: loginCode.current })
        : null;
      const page = renderPage({
        strings,
        lang,
        nonce,
        port: targetPort,
        code,
        config: phoneConfig(network, targetPort),
        nodes: nodesOf(network),
        defaultNodes: DEFAULT_NODES,
        user: selectedUser,
        pairing,
      });
      return send(200, "text/html", page, { "Content-Security-Policy": contentSecurityPolicy(nonce) });
    }
    if (action === "status") {
      return send(
        200,
        "application/json",
        JSON.stringify({
          ...status(),
          login: loginCode.current,
          user: selectedUser,
          pairing: pairingEnabled && Boolean(selectedUser),
        }),
      );
    }
    if (action === "pi-web-phone.toml") {
      return send(200, "application/toml", phoneConfig(network, targetPort), {
        "Content-Disposition": 'attachment; filename="pi-web-phone.toml"',
      });
    }
  }
  if (request.method === "POST" && request.headers.origin === origin) {
    const change: Partial<PhoneNetwork> = {};
    if (action === "key") {
      Object.assign(change, newKey());
    } else if (action === "nodes") {
      const nodes = parseNodes(String((await readJson(request)).nodes ?? ""));
      if (!nodes) return send(400, "application/json", "{}");
      change.nodes = nodes.join() === DEFAULT_NODES.join() ? null : nodes;
    } else {
      return send(404, "text/plain", "Not found");
    }
    saveNetwork(networkFile, { ...network, ...change });
    Object.assign(network, change);
    restartCore();
    return send(200, "application/json", "{}");
  }
  return send(404, "text/plain", "Not found");
}

const server = createServer((request, response) => {
  answer(request, response).catch((error: Error) => {
    log(`setup page: ${error.message}`);
    if (!response.headersSent) response.writeHead(500);
    response.end();
  });
});
server.listen(0, "127.0.0.1", () => {
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  origin = `http://127.0.0.1:${port}`;
  const setupUrl = `${origin}/${token}/`;
  log(`setup page: ${setupUrl}`);
  const info = {
    setupUrl,
    phoneUrl: `http://127.0.0.1:${targetPort}`,
    phonePort: targetPort,
    gatePort,
    user: selectedUser,
    pairing: pairingEnabled && Boolean(selectedUser),
    nodes: nodesOf(network),
    networkId: network.id,
  };
  process.stdout.write(`ST_PHONE_ACCESS ${JSON.stringify(info)}\n`);
  void startCore();
});
