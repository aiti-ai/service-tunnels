import assert from "node:assert/strict";
import test from "node:test";
import net from "node:net";
import { createServer as createHttpServer } from "node:http";
import { detectProtocol, looksLikePlainHttpOnTls } from "../src/gateway.ts";
import { listenHttps, listenTlsWithPlainHttp400 } from "./tls-test-helpers.mjs";

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

test("detectProtocol: plain HTTP server → http", async () => {
  const server = createHttpServer((_req, res) => { res.writeHead(200); res.end("ok"); });
  const port = await listen(server);
  try {
    assert.equal(await detectProtocol(port, 800), "http");
  } finally {
    server.close();
  }
});

test("detectProtocol: HTTPS port answering plaintext with nginx 400 page → https", async () => {
  const srv = await listenTlsWithPlainHttp400((_req, res) => { res.writeHead(200); res.end("ok"); });
  try {
    assert.equal(await detectProtocol(srv.port, 800), "https");
  } finally {
    await srv.close();
  }
});

test("detectProtocol: plain self-signed HTTPS server → https", async () => {
  const srv = await listenHttps((_req, res) => { res.writeHead(200); res.end("ok"); });
  try {
    assert.equal(await detectProtocol(srv.port, 800), "https");
  } finally {
    await srv.close();
  }
});

test("detectProtocol: raw TCP banner service → tcp (not http)", async () => {
  const server = net.createServer((socket) => { socket.write("SSH-2.0-OpenSSH_test\r\n"); });
  const port = await listen(server);
  try {
    assert.equal(await detectProtocol(port, 400), "tcp");
  } finally {
    server.close();
  }
});

test("detectProtocol: silent TCP listener → tcp", async () => {
  const server = net.createServer(() => {});
  const port = await listen(server);
  try {
    assert.equal(await detectProtocol(port, 200), "tcp");
  } finally {
    server.close();
  }
});

test("looksLikePlainHttpOnTls: matches nginx/Apache/Go 400 pages only", () => {
  assert.equal(
    looksLikePlainHttpOnTls("HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port"),
    true,
  );
  assert.equal(
    looksLikePlainHttpOnTls("HTTP/1.1 400 Bad Request\r\nClient sent an HTTP request to an HTTPS server."),
    true,
  );
  assert.equal(looksLikePlainHttpOnTls("HTTP/1.1 200 OK\r\n\r\nplain ok"), false);
  assert.equal(looksLikePlainHttpOnTls("HTTP/1.1 400 Bad Request\r\n\r\ninvalid query"), false);
});
