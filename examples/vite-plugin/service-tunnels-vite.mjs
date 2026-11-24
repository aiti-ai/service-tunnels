/**
 * @service-tunnels/vite — Vite plugin reference implementation (L2, in-process library)
 *
 * Scenario: after `npm run dev` starts Vite, expose the dev server port to the public internet in one option.
 *
 * Usage (vite.config.ts):
 *   import { serviceTunnels } from "./service-tunnels-vite.mjs";
 *   export default defineConfig({ plugins: [serviceTunnels({ auth: "auto" })] });
 *
 * Or enable it from the command line (no code changes): SERVICE_TUNNELS_EXPOSE=1 npm run dev
 *
 * Behavior:
 *  - exposes the real httpServer port received in configureServer;
 *  - `auth: "auto"` by default (Windows → portal with zero binaries, Linux/macOS → authelia),
 *    so the public URL is never unauthenticated;
 *  - cloudflared by default (no account); tunnelType is configurable (ngrok/natapp/bore…);
 *  - prints the URL / loginUrl; shutdown on dev-server close cleans everything up.
 *
 * Security:
 *  - port ownership is verified by the library (same OS user); auth none requires an explicit opts.auth === "none"
 *    and a host that allows auth-none;
 *  - no telemetry; config/cache live in the user directory (0600).
 */
import { createServiceTunnels } from "service-tunnels";

export function serviceTunnels(opts = {}) {
  const {
    enabled = true,
    tunnelType = "cloudflared",
    auth = "auto",
    tunnelName = "vite",
    configDir = "~/.config/service-tunnels",
    cacheDir = "~/.cache/service-tunnels",
    log = (line) => console.log(`[service-tunnels] ${line}`),
  } = opts;

  let st = null;
  let port = 0;

  return {
    name: "service-tunnels",
    async configureServer(server) {
      const want = typeof enabled === "function" ? enabled() : enabled;
      if (!want && process.env.SERVICE_TUNNELS_EXPOSE !== "1") return;
      const httpServer = server.httpServer;
      if (!httpServer) {
        log("no http server (middleware mode) — skipping expose");
        return;
      }
      st = createServiceTunnels({ configDir, cacheDir });
      await new Promise((resolve) => {
        httpServer.once("listening", async () => {
          const addr = httpServer.address();
          if (addr && typeof addr === "object") {
            port = addr.port;
            await expose();
          } else {
            log("http server not on a TCP port — skipping expose");
          }
          resolve();
        });
      });
      // cleanup: dev server stopped / process exited / hot reload
      server.httpServer?.on("close", () => void shutdown());
      process.once("exit", () => void shutdown());
    },
  };

  async function expose() {
    try {
      const res = await st.auth.expose(port, { auth, tunnelType, tunnelName });
      if (res.url) {
        log(`Public URL: ${res.url}`);
        if (res.loginUrl) log(`Login page: ${res.loginUrl}`);
      } else {
        log(`Expose failed: ${res.error ?? "unknown"}`);
      }
    } catch (err) {
      log(`expose failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function shutdown() {
    try { await st.shutdown(); } catch { /* ignore */ }
    st = null;
  }
}
