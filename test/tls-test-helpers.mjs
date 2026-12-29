/**
 * Test-only TLS helpers: a self-signed localhost certificate plus a "TLS port
 * that answers plaintext with an nginx-style 400 page" listener — this mimics
 * real HTTPS servers (nginx/Apache/Go) so detectProtocol/port-identity tests
 * can cover the plaintext-on-TLS 400 response.
 */
import net from "node:net";
import tls from "node:tls";
import http from "node:http";
import { createServer as createHttpsServer } from "node:https";

export const key = `-----BEGIN PRIVATE KEY-----
MIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQDZlX3lbaDrXPde
fOwlDvW3veWfG+Bt8lnB7CrK5MxPeBAmiHZUx9DurGYnMLDN4A7LNLxxpEIG9ZZC
tu2DtXcY6OmXXVAaAdFzdQopZLIvf+SkWmIfV2WR5fggez9C61oWKl0QU18Hrizd
d9iA3APKpJE55Ga1+uWwoS2FanE+Wf3EooaGf3opVQymyRA8zK+gbpKsucpF4Uwy
hqfHSTOHLlnJ+6OyRCzQ0EkiTDS9R6h/762j4S3wPFlpNd6YNZd7GwtQgN1zZ0zC
Wtx+pmqEwNXNdUawjiU8xO6NapA7AYdHvAqr66ipxCF8GWWfGpljotHpO1kjZoH0
5LPxKh0TAgMBAAECggEAEo8Tu/wL28eEOgUBx29tOgzyhw3DqN0hFs9kHwZA/w5I
omDFZxncEl+WHwWiLw1Ldb27zR2rnBhahro/rBpQXEmRkx2cdXtuOCDliv5RzIdm
IzaqY+36deVdsreQf86/UmCuq3PRCUCsBv/v8Z3SnPhIgt2efSs3aEd3MIgRvLWc
Eoq974okYxQaaAPOsv0Scstwd/euYmRsWfUORKCvMrOD1Mk/2ia1quKOZ9zyoopH
grNzD99+ml9yAg1fvWXaI1sxg3skLIxpdyKr5pTpVQtPDs+nfhloAuZBjBIIi/qn
vsPRrwgItNvLtzXKJO5C3ea0X0vBnHIWx8rcd/shEQKBgQDssDYNKkXU/NjgR7qI
G/qpaq+VzpSbqjt0KPZ6WgqpEwH/WFjf1DbdYj27GNBwKNwLka7kpt0wc74MYTes
Yctiawou340Smgs0tHB4JH9tcvCDMoZgfGvatagVQjat+9NyHB2m/kNYGE2ib/Sm
ELl3ZAoBeLQTaZRDo8GmoqAPlwKBgQDrVj29fe1xpKGoeSaWeMJjRg35UqTA+Ab9
NNJjY5Vgzrmn01CrWSBHNQrZCCOiKiGyIpmMehrdzS8OZ7wq8QG4zvl3HAQ0AtL6
23ErDLhB8ur4p/+OGnJt3kvQq01RcGbKdS/ooZSK9o697Nd5XRWUHWJN67bEY3av
zhXCWIqN5QJ/alK99SwIMqVix11xbbMj5vcF6UXjfAn8qzG7hzrrjwf63bnSMroh
61E2adW7zKaOMqQ+7HgI5LsZpHYHjGhh9NQgvu2tca3BWuuzmkTK+V+oq0cHFlDO
InF4EBSue3mkgp4es+WEWw6P0Wh5fiAFMJy/4elW+2FyOPBXDYQAYwKBgD03uefJ
EjM1uDezDC6oSyi32Hq63NC1tFu5meDwzrLYE8NsXNe134embKP4UgylGQ7VoUvB
l6uK7Gq64V/qQaBpdstdJlrBQVCwNMgWDvhY0HbOfNPiXVHnOaGWbg55RsPzp/rD
zXg4mvkc2xBe/nYBDslmP6zmksE4wsBDeAdhAoGBAMmW24PMYCw7WtBtM/PJjfK/
na9YrcSpaJ3zJrbhLLsMOIgZHDHZEsPCJ9K2GPNpIritn88X2xtL84jhMjZce8gv
T2P+EQXDwZY8cfH+/GpQlEDr0L0KYKt2WOW8i9XjC+e2clBJMeKAfJmeeB/pJik2
HE9EJ9ym2OK6DjNNwiaC
-----END PRIVATE KEY-----
`;
export const cert = `-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUHnKJhxB64Z19hh0VGuoLMpbiytcwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyOTA5MjIxNFoXDTM2MTIy
NjA5MjIxNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA2ZV95W2g61z3XnzsJQ71t73lnxvgbfJZwewqyuTMT3gQ
Joh2VMfQ7qxmJzCwzeAOyzS8caRCBvWWQrbtg7V3GOjpl11QGgHRc3UKKWSyL3/k
pFpiH1dlkeX4IHs/QutaFipdEFNfB64s3XfYgNwDyqSROeRmtfrlsKEthWpxPln9
xKKGhn96KVUMpskQPMyvoG6SrLnKReFMMoanx0kzhy5ZyfujskQs0NBJIkw0vUeo
f++to+Et8DxZaTXemDWXexsLUIDdc2dMwlrcfqZqhMDVzXVGsI4lPMTujWqQOwGH
R7wKq+uoqcQhfBllnxqZY6LR6TtZI2aB9OSz8SodEwIDAQABo28wbTAdBgNVHQ4E
FgQUjsLaLiDErkfI/wy1v76LyaM1TBowHwYDVR0jBBgwFoAUjsLaLiDErkfI/wy1
v76LyaM1TBowDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAGwZspHJx+YYkYYu5qv7ABtH4kbkNIY8
Mo9+SlfHQkCxSUz8bU4iGW+bafo3anT1hwnQmcd6VgwylcZGoTuTyLCJSQf+WZ57
QJBHN4L2uR44YodBDSKbcke/LAyoy993+3mUSY/srSNQkMJ4zJ/mH+cI9qB5NP4a
bDdyaSggfhH27ENvfF3mFiU583PEus+Tfwa1DGK4h+X601gkORMJeX2uPVIdXm25
a2gLSOXAXD6iF1YZBW4i6LZ4/LjsQigI/+cPm6aR9cgntqNz4GeYTk6wQhq6QvEd
8tPRjvgW/FnG6xQdsZkui3kzouiNuahzHba8ktT13INucNMpHqYMrS8=
-----END CERTIFICATE-----
`;

const PLAIN_HTTP_ON_TLS_BODY =
  "<html><head><title>400 The plain HTTP request was sent to HTTPS port</title></head>" +
  "<body><center><h1>400 Bad Request</h1></center><center>The plain HTTP request was sent to HTTPS port</center>" +
  "<hr><center>nginx</center></body></html>";

/** https server on 127.0.0.1:0 → { port, close }. */
export function listenHttps(handler) {
  const server = createHttpsServer({ key, cert }, handler);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        port: server.address().port,
        close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }),
      });
    });
  });
}

/** A port that speaks TLS (handler receives HTTP requests) but answers
 *  plaintext requests with the nginx "plain HTTP request was sent to HTTPS
 *  port" 400 page — the real nginx/Apache/Go behaviour on an HTTPS port. */
export function listenTlsWithPlainHttp400(handler) {
  const httpServer = http.createServer(handler);
  const secureContext = tls.createSecureContext({ key, cert });
  /** Track raw sockets so close() can tear down keep-alive/half-open probes. */
  const sockets = new Set();
  const netServer = net.createServer({ pauseOnConnect: true }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    socket.once("readable", () => {
      const head = socket.read(1);
      if (!head) return;
      socket.unshift(head);
      if (head[0] === 0x16) {
        const tlsSocket = new tls.TLSSocket(socket, { isServer: true, secureContext });
        tlsSocket.on("error", () => {});
        httpServer.emit("connection", tlsSocket);
        socket.resume();
      } else {
        const body = Buffer.from(PLAIN_HTTP_ON_TLS_BODY, "utf8");
        socket.end(
          "HTTP/1.1 400 Bad Request\r\n" +
            "Server: nginx/1.26.3 (Ubuntu)\r\n" +
            "Content-Type: text/html\r\n" +
            `Content-Length: ${body.length}\r\n` +
            "Connection: close\r\n\r\n" + body.toString("utf8"),
        );
      }
    });
  });
  return new Promise((resolve) => {
    netServer.listen(0, "127.0.0.1", () => {
      resolve({
        port: netServer.address().port,
        close: () => new Promise((r) => {
          for (const s of sockets) { try { s.destroy(); } catch { /* already gone */ } }
          netServer.close(() => r());
        }),
      });
    });
  });
}
