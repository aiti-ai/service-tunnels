/**
 * Minimal example 2/2 — start a child service port, then expose it
 *
 * Scenario: the app spawns a child service (dev server / tool) and exposes its port to the public internet.
 * (The child port could also be auto-discovered with st.discovery.getPorts(); reading stdout is more direct here.)
 *
 * Run (inside the repo, Node ≥20.19)
 *   node --experimental-strip-types examples/expose-child.ts
 */
import { createServiceTunnels } from "../src/index.ts";
import { spawn } from "node:child_process";

// 1. Start the child service (listens on a random port and prints the port to stdout)
const child = spawn(process.execPath, ["-e", `
  const http = require("http");
  http.createServer((q, s) => s.end("hello from child")).listen(0, "127.0.0.1", function () {
    process.stdout.write("PORT=" + this.address().port);
  });
`], { stdio: ["ignore", "pipe", "inherit"] });

// 2. Read the child service port
const port = await new Promise<number>((resolve, reject) => {
  child.stdout.once("data", (d) => {
    const m = d.toString().match(/PORT=(\d+)/);
    if (m) resolve(Number(m[1]));
    else reject(new Error("Child process did not print a port"));
  });
  child.on("error", reject);
});
console.log("Child service port:", port);

// 3. expose it (public tunnel with portal auth)
const st = createServiceTunnels();
const res = await st.auth.expose(port, { auth: "portal" });
console.log("Public URL:", res.url ?? "(no URL)");
// Keep running; Ctrl+C exits (the child is in the same process group and exits with it)
