/**
 * Minimal example 1/2 — expose yourself (default options) · JS version
 *
 * Run (inside the repo, build first):
 *   node examples/expose-self.js
 * After installing from npm, use instead:
 *   import { createServiceTunnels } from "service-tunnels";
 */
import { createServiceTunnels } from "../dist/index.js";
import { createServer } from "node:http";

// Start an HTTP service in this process first (the "self" in the example)
const server = createServer((req, res) => res.end(`hello from pid ${process.pid}`));
server.listen(0, "127.0.0.1", async () => {
  const port = server.address().port;

  const st = createServiceTunnels();                   // all default directories
  const res = await st.auth.expose(port, { auth: "portal" });  // portal auth (keeps casual visitors out)
  console.log("Public URL:", res.url ?? "(no URL)");
  // keep the process alive; exit with Ctrl+C
});
