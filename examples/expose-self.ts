/**
 * Minimal example 1/2 — expose yourself (default options)
 *
 * Scenario: this process IS the HTTP service; one call exposes it to the public internet.
 *
 * Run (inside the repo, Node ≥20.19)
 *   node --experimental-strip-types examples/expose-self.ts
 * After installing from npm, use instead:
 *   import { createServiceTunnels } from "service-tunnels";
 */
import { createServiceTunnels } from "../src/index.ts";
import { createServer } from "node:http";

// Start an HTTP service in this process first (the "self" in the example)
const server = createServer((req, res) => res.end(`hello from pid ${process.pid}`));
server.listen(0, "127.0.0.1", async () => {
  const port = (server.address() as { port: number }).port;

  const st = createServiceTunnels();                   // all default directories
  const res = await st.auth.expose(port, { auth: "portal" });  // portal auth (keeps casual visitors out)
  console.log("Public URL:", res.url ?? "(no URL)");
  // keep the process alive; exit with Ctrl+C
});
