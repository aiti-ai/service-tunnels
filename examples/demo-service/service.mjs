// service.mjs - minimal HTTP service used by the service-tunnels lifecycle demos.
//
// Endpoints:
//   GET /healthz -> 200 "ok"                (liveness probe)
//   GET /version -> {"name","version"}      (upgrade assertions)
//   GET /info    -> {"name","version","pid","uptimeMs","port","env"}  (cross-process
//                   detail assertions; env is a whitelist subset, never raw env)
//
// Configuration: PORT (default 30180). DEMO_TAG / NODE_ENV are echoed back via
// /info so updateenv legs can verify that env persistence took effect.
import http from "node:http";
import { readFileSync } from "node:fs";

const ENV_KEYS = ["PORT", "DEMO_TAG", "NODE_ENV"];

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));
const startedAt = Date.now();
const port = Number(process.env.PORT || 30180);

const server = http.createServer((req, res) => {
  const url = (req.url || "/").split("?")[0];
  if (url === "/healthz") {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok");
    return;
  }
  if (url === "/version") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ name: pkg.name, version: pkg.version }));
    return;
  }
  if (url === "/info") {
    const env = Object.fromEntries(ENV_KEYS.filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]]));
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      name: pkg.name,
      version: pkg.version,
      pid: process.pid,
      uptimeMs: Date.now() - startedAt,
      port,
      env,
    }));
    return;
  }
  res.writeHead(404, { "content-type": "text/plain" });
  res.end("not found");
});

export function startDemoService({ host = "127.0.0.1", onReady } = {}) {
  server.listen(port, host, () => {
    const msg = `st-demo-service ${pkg.version} listening on http://${host}:${port} (pid ${process.pid})`;
    console.log(msg);
    if (onReady) onReady(msg);
  });
  return server;
}

const shutdown = (signal) => {
  console.log(`st-demo-service: ${signal} received, closing`);
  server.close(() => process.exit(0));
  // hard exit fallback if a keep-alive connection refuses to drain
  setTimeout(() => process.exit(0), 3000).unref();
};
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

// direct execution (`node service.mjs`) starts the service; imports only bind handlers
if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`, "file://").href) {
  startDemoService();
}
