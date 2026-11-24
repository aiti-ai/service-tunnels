/**
 * Portmap manager — mode "portmap" orchestration.
 *
 * Picks a backend (upnp → pcp), establishes the router mapping toward the
 * local proxy transport (auth still applies — see docs/portmap-analysis.md
 * §3), and keeps it alive with a half-life renewal loop. Finite leases are
 * mandatory: a crashed process leaves a rule that self-expires instead of a
 * permanent hole.
 */
import { classifyExternalIp, localIpFor, probePortmap, type PortmapProbe } from "./probe.ts";
import { NatPmpBackend } from "./natpmp.ts";
import { PortmapError, UpnpBackend, type PortmapAddRequest, type PortmapMapping } from "./upnp.ts";
import { SshRouterBackend, type RouterPreset, type SshRouterOptions } from "./ssh-router.ts";

export type PortmapMethod = "auto" | "upnp" | "pcp" | "ssh-router";

export interface EnsureMappingOptions extends Omit<PortmapAddRequest, "internalPort"> {
  method?: PortmapMethod;
  gateway?: string;
  /** Manual UPnP control-URL override (skips SSDP discovery; test/dev). */
  controlUrl?: string;
  serviceType?: string;
  probe?: PortmapProbe;
  /** SSDP wait budget for the capability probe (tests: keep small). */
  ssdpTimeoutMs?: number;
  /** ssh-router backend options (method "ssh-router"). */
  sshRouter?: SshRouterOptions;
  /** Extra cleanup run by stop() (e.g. deleting firewall rules opened by this mapping). */
  onStopCleanup?: () => Promise<void>;
}

export interface MapHandle {
  mapping: PortmapMapping;
  externalIp: string;
  probe: PortmapProbe;
  /** Most recent renewal failure (null when there was none) — M5: renewal errors are observable instead of silent. */
  lastRenewError?: string;
  /** Renewal failure callback (optional) — hosts can hook logging/alerting into it. */
  onRenewError?: (err: string) => void;
  /** Stop renewal + best-effort remove the mapping. */
  stop(): Promise<void>;
}

export class PortmapUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PortmapUnavailableError";
  }
}

/** Probe result cache (G6): a full probe on every expose takes ~6s (SSDP 3s + NAT-PMP 3s) —
 *  gateway capabilities rarely change, so cache per gateway for 60s. An explicit controlUrl needs no probing. */
const probeCache = new Map<string, { at: number; probe: PortmapProbe }>();
const PROBE_TTL = 60_000;

async function cachedProbe(gateway: string, ssdpTimeoutMs?: number): Promise<PortmapProbe> {
  const hit = probeCache.get(gateway);
  if (hit && Date.now() - hit.at < PROBE_TTL) return hit.probe;
  const probe = await probePortmap({ gateway, ssdpTimeoutMs });
  probeCache.set(gateway, { at: Date.now(), probe });
  return probe;
}

async function pickBackend(opts: EnsureMappingOptions): Promise<{ backend: UpnpBackend | NatPmpBackend | SshRouterBackend; probe: PortmapProbe }> {
  const gateway = opts.gateway ?? (() => {
    throw new PortmapUnavailableError("portmap: no gateway given and none could be detected");
  })();
  const method: PortmapMethod = opts.method ?? "auto";

  // ssh-router: explicit SSH backend, no LAN protocol probing needed.
  if (method === "ssh-router") {
    if (!opts.sshRouter) throw new PortmapUnavailableError("method ssh-router requires opts.sshRouter {host,preset,...}");
    return { backend: new SshRouterBackend(opts.sshRouter), probe: { gateway: opts.sshRouter.host, ipClass: "unknown" } };
  }
  if (method === "upnp" && opts.controlUrl) {
    const backend = new UpnpBackend(gateway, {
      controlUrl: opts.controlUrl,
      serviceType: opts.serviceType ?? "urn:schemas-upnp-org:service:WANIPConnection:1",
    });
    return { backend, probe: { gateway, ipClass: "unknown" } };
  }

  const probe = await cachedProbe(gateway, opts.ssdpTimeoutMs);

  const tryUpnp = async (): Promise<UpnpBackend> => {
    if (opts.controlUrl) {
      return new UpnpBackend(gateway, { controlUrl: opts.controlUrl, serviceType: opts.serviceType ?? "urn:schemas-upnp-org:service:WANIPConnection:1" });
    }
    // M4: an explicit check instead of a double non-null assertion — probe.ok true but no controlUrl gets a clear error
    if (!probe.upnp?.ok || !probe.upnp.controlUrl || !probe.upnp.serviceType)
      throw new PortmapUnavailableError("gateway has no UPnP IGD (or probe result incomplete)");
    return new UpnpBackend(gateway, { controlUrl: probe.upnp.controlUrl, serviceType: probe.upnp.serviceType });
  };
  const tryPcp = async (): Promise<NatPmpBackend> => {
    if (!probe.pcp?.ok) throw new PortmapUnavailableError("gateway has no NAT-PMP/PCP on udp/5351");
    return new NatPmpBackend(gateway);
  };

  let backend: UpnpBackend | NatPmpBackend | SshRouterBackend;
  if (method === "upnp") backend = await tryUpnp();
  else if (method === "pcp") backend = await tryPcp();
  else {
    // auto: prefer UPnP (queryable + explicit delete), fall back to NAT-PMP/PCP
    backend = await tryUpnp().catch(() => tryPcp());
  }
  return { backend, probe };
}

/** Registry of live mappings keyed by expose key (`<configDir>:<name>`). */
const active = new Map<string, MapHandle>();

export function listPortmaps(): Array<MapHandle & { key: string }> {
  return [...active].map(([key, h]) => ({ ...h, key }));
}

export async function stopPortmap(key: string): Promise<boolean> {
  const h = active.get(key);
  if (!h) return false;
  active.delete(key);
  await h.stop();
  return true;
}

/**
 * Establish (and keep alive) an external-port → internalPort mapping on the
 * default/explicit gateway. Returns a handle whose `stop()` removes it.
 */
export async function ensurePortmap(name: string, internalPort: number, opts: EnsureMappingOptions = {}): Promise<MapHandle> {
  const { backend, probe } = await pickBackend(opts);
  if (probe.ipClass === "cgnat")
    throw new PortmapUnavailableError(
      "external IP is CGNAT (RFC 6598 shared address) — port mapping cannot be reached from the internet; use a tunnel provider",
    );
  const internalIp = await localIpFor(probe.gateway);
  const mapping =
    "kind" in backend && backend.kind === "upnp"
      ? await (backend as UpnpBackend).add({ ...opts, internalPort, internalIp })
      : "kind" in backend && backend.kind === "ssh-router"
        ? await (backend as SshRouterBackend).add({ ...opts, internalPort, internalIp, name })
        : await (backend as NatPmpBackend).add({ ...opts, internalPort, internalIp });
  const externalIp =
    probe.externalIp ??
    ("getExternalIp" in backend
      ? await (backend as UpnpBackend | NatPmpBackend | SshRouterBackend).getExternalIp()
      : undefined);
  if (!externalIp) throw new PortmapUnavailableError("could not determine external IP");
  // F3: classify the final externalIp uniformly — the ssh-router path reports probe.ipClass as "unknown", and
  // CGNAT/private addresses must be checked again once the real public IP is known (otherwise mappings are silently useless behind carrier NAT).
  if (classifyExternalIp(externalIp) === "cgnat" || classifyExternalIp(externalIp) === "private") {
    // The mapping already exists — roll it back as far as possible before failing so no orphan rule is left
    try {
      if ("kind" in backend && backend.kind === "upnp") await (backend as UpnpBackend).remove(mapping.externalPort, mapping.protocol);
      else if ("kind" in backend && backend.kind === "ssh-router")
        await (backend as SshRouterBackend).remove(mapping.externalPort, mapping.protocol, name, { internalIp, internalPort });
      else await (backend as NatPmpBackend).remove(mapping.internalPort, mapping.externalPort, mapping.protocol);
    } catch { /* best effort */ }
    throw new PortmapUnavailableError(
      `external IP ${externalIp} is CGNAT/private (RFC 6598 or RFC 1918) — port mapping cannot be reached from the internet; use a tunnel provider`,
    );
  }

  // Renewal loop at half-life — UPnP renew == re-Add; NAT-PMP renew == re-MAP.
  // ssh-router rules are static: no renewal, and removal is by tag.
  const isSshRouter = "kind" in backend && backend.kind === "ssh-router";
  const intervalMs = isSshRouter ? 0 : Math.max(30_000, (mapping.leaseSeconds / 2) * 1000);
  let stopped = false;
  let renewing: Promise<void> | null = null;
  let lastRenewError: string | undefined;
  let onRenewError: ((err: string) => void) | undefined;
  const timer = intervalMs
    ? setInterval(
        () => {
          if (renewing || stopped) return;
          renewing = (async () => {
            try {
              // Renewal must be anchored to the already-assigned external port (renew = refresh the lease, not reallocate) —
              // otherwise suggested=0 / a random port lets the gateway switch ports (the UPnP 718 retry may even
              // drift to a new port) and the mapping URL stops working.
              const renewOpts = { ...opts, internalPort, internalIp, externalPort: mapping.externalPort };
              if ("kind" in backend && backend.kind === "upnp")
                await (backend as UpnpBackend).add(renewOpts);
              else await (backend as NatPmpBackend).add(renewOpts);
              lastRenewError = undefined; // cleared after a successful renewal
            } catch (e) {
              // M5: renewal failures are no longer silent — record + callback (a finite lease still self-heals as a backstop,
              // but the host needs to know the mapping may have expired).
              lastRenewError = (e as Error).message;
              onRenewError?.(lastRenewError);
            } finally {
              renewing = null;
            }
          })();
        },
        intervalMs,
      )
    : null;
  timer?.unref?.();

  const handle: MapHandle = {
    mapping,
    externalIp,
    probe,
    get lastRenewError() {
      return lastRenewError;
    },
    set onRenewError(cb: ((err: string) => void) | undefined) {
      onRenewError = cb;
    },
    get onRenewError() {
      return onRenewError;
    },
    stop: async () => {
      if (stopped) return; // M2: idempotent (stopping twice removes once)
      stopped = true;
      active.delete(name); // registry cleanup — stop() must mirror stopPortmap()
      if (timer) clearInterval(timer);
      try {
        if ("kind" in backend && backend.kind === "upnp")
          await (backend as UpnpBackend).remove(mapping.externalPort, mapping.protocol);
        else if ("kind" in backend && backend.kind === "ssh-router")
          await (backend as SshRouterBackend).remove(
            mapping.externalPort,
            mapping.protocol,
            mapping.description.replace("service-tunnels:", ""),
            { internalIp: mapping.internalIp, internalPort: mapping.internalPort },
          );
        else await (backend as NatPmpBackend).remove(mapping.internalPort, mapping.externalPort, mapping.protocol);
      } catch {
        // best effort — the lease self-expires anyway (ssh-router: sweep())
      }
      // Cleanup attached to this mapping (e.g. firewall rules — only the ones opened this time)
      if (opts.onStopCleanup) {
        try {
          await opts.onStopCleanup();
        } catch { /* best effort */ }
      }
    },
  };
  // M1: re-registering the same name stops the old handle first (its timer stops with it), avoiding a leak
  const prev = active.get(name);
  if (prev) await prev.stop().catch(() => {});
  active.set(name, handle);
  return handle;
}

export { PortmapError } from "./upnp.ts";
export { probePortmap, defaultGateway, classifyExternalIp, type PortmapProbe, type ExternalIpClass, type UpnpProbe } from "./probe.ts";
export type { PortmapAddRequest, PortmapMapping } from "./upnp.ts";
export { SshRouterBackend, type RouterPreset, type SshRouterOptions } from "./ssh-router.ts";
