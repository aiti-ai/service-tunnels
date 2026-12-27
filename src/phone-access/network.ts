// The private EasyTier network that phone access runs on: its key, the
// configuration of each side, and what easytier-core says about connections.
// Ported from the upstream desktop phone-access network module.

import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createServer, isIPv4, isIPv6, type AddressInfo } from "node:net";
import { dirname } from "node:path";

import { gatePin, newGateKey } from "./gate.ts";

export interface PhoneNetwork {
  id: string;
  networkName: string;
  networkSecret: string;
  nodes: string[] | null;
  gatePort: number | null;
  gateKey: string;
}

/** Where the computer and the phone find each other. Both connect to every
 *  node, so one is enough and another may be down. They introduce the two and
 *  relay no traffic. */
export const DEFAULT_NODES = ["tcp://etpub01.665000.xyz:11010", "tcp://etpub02.665000.xyz:11010"];

/** The computer's address inside the network; no interface on either side carries it. */
export const COMPUTER_ADDRESS = "10.177.170.1";

const NODE_SCHEMES = ["tcp:", "udp:", "ws:", "wss:", "quic:"];

function isHost(host: string): boolean {
  if (host.startsWith("[")) return isIPv6(host.slice(1, -1));
  if (/^[\d.]+$/.test(host)) return isIPv4(host);
  return host.length <= 253 && host.split(".").every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

/** A node address as EasyTier takes it, or null: scheme, host and port, nothing else. */
export function parseNode(text: string): string | null {
  const trimmed = String(text).trim();
  const match = /^([a-z]+:)\/\/([a-z0-9.-]+|\[[0-9a-f:.]+\]):(\d{1,5})\/?$/i.exec(trimmed);
  if (!match) return null;
  const scheme = match[1]!;
  const host = match[2]!;
  const port = match[3]!;
  if (!isHost(host)) return null;
  if (!NODE_SCHEMES.includes(scheme.toLowerCase()) || Number(port) < 1 || Number(port) > 65535) return null;
  return `${scheme.toLowerCase()}//${host.toLowerCase()}:${Number(port)}`;
}

/** The nodes in a text, separated by spaces or commas, or null when one is not a node. */
export function parseNodes(text: string): string[] | null {
  const nodes = String(text).split(/[\s,]+/).filter(Boolean).map(parseNode);
  return nodes.length > 0 && nodes.length <= 5 && !nodes.includes(null) ? [...new Set(nodes as string[])] : null;
}

/** The nodes in use: the user's, or the default ones. */
export const nodesOf = (network: Pick<PhoneNetwork, "nodes">): string[] => network.nodes ?? DEFAULT_NODES;

const comparable = (url: string): string | null => (URL.canParse(url) ? new URL(url).href.replace(/\/$/, "") : null);

/** The name tells one network from another at the node; the secret lets a device in. */
export function newKey(): { networkName: string; networkSecret: string } {
  return { networkName: `pi-web-${randomBytes(8).toString("hex")}`, networkSecret: randomBytes(24).toString("base64url") };
}

/**
 * The stored network, or a new one. The id tells a phone with several computers
 * which one this is, and stays when the key changes.
 */
export function loadNetwork(file: string): PhoneNetwork {
  let kept: Partial<PhoneNetwork> & { nodes?: unknown } = {};
  try {
    kept = JSON.parse(readFileSync(file, "utf8")) ?? {};
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && !(error instanceof SyntaxError)) throw error;
  }
  const { id, networkName, networkSecret, nodes, gatePort, gateKey } = kept;
  const network: PhoneNetwork = {
    id: id ?? randomBytes(6).toString("hex"),
    ...(networkName && networkSecret ? { networkName, networkSecret } : newKey()),
    nodes: Array.isArray(nodes) ? parseNodes(nodes.join(" ")) : null,
    gatePort: typeof gatePort === "number" ? gatePort : null,
    gateKey: gateKey ?? newGateKey(),
  };
  if (JSON.stringify(network) !== JSON.stringify(kept)) saveNetwork(file, network);
  return network;
}

export function saveNetwork(file: string, network: PhoneNetwork): void {
  mkdirSync(dirname(file), { recursive: true });
  const temp = `${file}.tmp`;
  writeFileSync(temp, "", { mode: 0o600 });
  chmodSync(temp, 0o600);
  writeFileSync(temp, `${JSON.stringify(network, null, 2)}\n`, { flush: true });
  renameSync(temp, file);
}

// A JSON string is a TOML basic string.
const quote = (text: string): string => JSON.stringify(text);

const common = (network: PhoneNetwork): string => `[network_identity]
network_name = ${quote(network.networkName)}
network_secret = ${quote(network.networkSecret)}
${nodesOf(network).map((node) => `
[[peer]]
uri = ${quote(node)}
`).join("")}`;

/**
 * No network interface (no_tun), so no administrator rights: EasyTier hands
 * connections to COMPUTER_ADDRESS to this computer's 127.0.0.1. Of those,
 * only the exposed target port and the gate port pass.
 */
export function computerConfig(network: PhoneNetwork, port: number): string {
  const gatePort = network.gatePort ?? 0;
  const whitelist = [...new Set([port, gatePort])].filter((p) => p > 0).map((p) => `"${p}"`).join(", ");
  return `instance_name = "pi-web"
hostname = "pi-web"
ipv4 = "${COMPUTER_ADDRESS}/24"
dhcp = false
listeners = ["tcp://0.0.0.0:0", "udp://0.0.0.0:0"]
tcp_whitelist = [${whitelist}]
udp_whitelist = ["0"]

${common(network)}
[flags]
no_tun = true
private_mode = true
relay_network_whitelist = ""
`;
}

/**
 * The Pi Web Android app scans this pair: `pin` names the gate key (so the
 * app knows this computer from another device holding the network key), and
 * `login` is the one-time code redeemed at the gate for a portal session.
 */
export function phoneCode(
  network: PhoneNetwork,
  { port, computer, login }: { port: number; computer: string; login: string },
): string {
  const name = [...computer.trim()].slice(0, 40).join("");
  return JSON.stringify({
    piweb: 2,
    id: network.id,
    name,
    network: network.networkName,
    key: network.networkSecret,
    port: Number(port),
    gate: network.gatePort,
    pin: gatePin(network.gateKey),
    nodes: nodesOf(network),
    login,
  });
}

/**
 * The EasyTier app on the phone imports this: it forwards the phone's
 * 127.0.0.1:<port> to the computer's gateway port over the private network.
 * Nothing comes in the other way.
 */
export function phoneConfig(network: PhoneNetwork, port: number): string {
  return `instance_name = "pi-web"
hostname = "phone"
dhcp = true
listeners = []
tcp_whitelist = ["0"]
udp_whitelist = ["0"]

${common(network)}
[[port_forward]]
proto = "tcp"
bind_addr = "127.0.0.1:${port}"
dst_addr = "${COMPUTER_ADDRESS}:${port}"

[flags]
no_tun = true
`;
}

/** How to start easytier-core: configuration through stdin, management RPC on loopback. */
export async function coreArguments(): Promise<string[]> {
  const probe = createServer();
  await new Promise<void>((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", resolve);
  });
  const address = probe.address() as AddressInfo | null;
  const port = address ? address.port : 0;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return ["-c", "-", "--rpc-portal", `127.0.0.1:${port}`];
}

/** Follows easytier-core's event lines to count directly connected phones. */
export class Connections {
  #nodes: Array<string | null>;
  #peers = new Map<string, "node" | "phone">();

  constructor(nodes: string[]) {
    this.#nodes = nodes.map(comparable);
  }

  /** Whether the line changed anything. */
  read(line: string): boolean {
    const added = /new peer connection added .*?\bdst_peer_id: (\d+)\b.*?\bremote_addr: Some\(Url \{ url: "([^"]*)"/.exec(line);
    if (added) {
      const id = added[1]!;
      const remote = added[2]!;
      const isNode = this.#peers.get(id) === "node" || this.#nodes.includes(comparable(remote));
      this.#peers.set(id, isNode ? "node" : "phone");
      return true;
    }
    const removed = /\bpeer removed peer_id=(\d+)/.exec(line);
    return removed ? this.#peers.delete(removed[1]!) : false;
  }

  get node(): boolean {
    return [...this.#peers.values()].includes("node");
  }

  get phones(): number {
    return [...this.#peers.values()].filter((kind) => kind === "phone").length;
  }
}
