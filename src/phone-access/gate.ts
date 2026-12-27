// The Pi Web app's way in: Pi Web behind TLS, with a key only this computer
// has. EasyTier lets any device that holds the network's key take this
// computer's address in the network, and with it a phone's connection. The
// code on the setup page therefore names this key too (gatePin), and the app
// talks to nobody else. Ported from upstream packaging/phone-access/gate.mjs.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomInt, sign } from "node:crypto";
import { connect } from "node:net";
import { createServer, type Server as HttpServer } from "node:http";
import { createServer as createTlsServer } from "node:tls";

/** What the app asks for (ALPN) to talk to Pi Web. Anything else is a sign-in. */
export const WEB_PROTOCOL = "pi-web";

export const newGateKey = (): string =>
  generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();

const publicKey = (key: string): Buffer => createPublicKey(key).export({ type: "spki", format: "der" }) as Buffer;

/** The key as the code carries it: half of its SHA-256, which nobody can make another key for. */
export const gatePin = (key: string): string =>
  createHash("sha256").update(publicKey(key)).digest().subarray(0, 16).toString("base64url");

function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const { length } = body;
  const size = length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
}

/** TLS wants a certificate around the key. Node.js makes none, so here is the least one; the app looks only at the key. */
export function gateCertificate(key: string): string {
  const algorithm = der(0x30, der(0x06, Buffer.from("2a8648ce3d040302", "hex")));
  const name = der(0x30, der(0x31, der(0x30, der(0x06, Buffer.from("550403", "hex")), der(0x0c, Buffer.from("pi-web")))));
  const validity = der(0x30, der(0x17, Buffer.from("260101000000Z")), der(0x18, Buffer.from("99991231235959Z")));
  const version = der(0xa0, der(0x02, Buffer.from([2])));
  const content = der(
    0x30,
    version,
    der(0x02, Buffer.from([1])),
    algorithm,
    name,
    validity,
    name,
    publicKey(key),
  );
  const signature = sign("sha256", content, createPrivateKey(key));
  const certificate = der(0x30, content, algorithm, der(0x03, Buffer.concat([Buffer.from([0]), signature])));
  return `-----BEGIN CERTIFICATE-----\n${certificate.toString("base64").replace(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n`;
}

/**
 * Listens on 127.0.0.1, where the tunnel's connections arrive; resolves to its
 * port. ALPN pi-web pipes to the local service-tunnels gateway; any other ALPN
 * goes to the sign-in handler.
 */
export async function startGate({
  key,
  port,
  webPort,
  login,
}: {
  key: string;
  port: number | null;
  webPort: number;
  login: HttpServer;
}): Promise<number> {
  const server = createTlsServer(
    {
      key,
      cert: gateCertificate(key),
      ALPNProtocols: [WEB_PROTOCOL, "http/1.1"],
      handshakeTimeout: 20_000,
      noDelay: true,
    },
    (phone) => {
      phone.on("error", () => phone.destroy());
      if (phone.alpnProtocol !== WEB_PROTOCOL) {
        login.emit("connection", phone);
        return;
      }
      const web = connect({ port: webPort, host: "127.0.0.1", noDelay: true });
      web.on("error", () => web.destroy());
      web.on("close", () => phone.destroy());
      phone.on("close", () => web.destroy());
      phone.pipe(web).pipe(phone);
    },
  );
  const candidates = [port, ...Array.from({ length: 9 }, () => randomInt(20_000, 30_000))].filter(
    (candidate): candidate is number => typeof candidate === "number" && candidate > 0,
  );
  for (const candidate of candidates) {
    const error = await new Promise<unknown>((resolve) => {
      const onError = (err: unknown) => {
        server.off("listening", onListening);
        resolve(err);
      };
      const onListening = () => {
        server.off("error", onError);
        resolve(null);
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(candidate, "127.0.0.1");
    });
    if (!error) {
      server.unref();
      return candidate;
    }
  }
  throw new Error("no free port for phones");
}
