import type { TunnelMeta } from "./tunnels.ts";

/** Provider groups shown in tunnel pickers. VPN is always listed first. */
export type TunnelGroupId = "vpn" | "tunnel";

export interface TunnelGroupDef {
  id: TunnelGroupId;
  order: number;
  labelKey: string;
}

export const TUNNEL_GROUPS: readonly TunnelGroupDef[] = [
  { id: "vpn", order: 0, labelKey: "tunnelGroup.vpn" },
  { id: "tunnel", order: 1, labelKey: "tunnelGroup.tunnel" },
];

export const DEFAULT_TUNNEL_GROUP: TunnelGroupId = "tunnel";
export const DEFAULT_TUNNEL_ORDER = 100;

export function tunnelGroupOf(meta?: TunnelMeta): TunnelGroupId {
  return meta?.group === "vpn" ? "vpn" : "tunnel";
}

export function tunnelOrderOf(meta?: TunnelMeta): number {
  return typeof meta?.order === "number" && Number.isFinite(meta.order) ? meta.order : DEFAULT_TUNNEL_ORDER;
}

export interface GroupedTunnelTypes {
  id: TunnelGroupId;
  order: number;
  labelKey: string;
  types: string[];
}

/** Group tunnel types in display order: group order (VPN first), then
 *  meta.order (EasyTier before Tailscale), then favorites, then the caller's
 *  within-group comparator, then name. Empty groups are omitted. */
export function groupTunnelTypes(
  types: string[],
  metas: Record<string, TunnelMeta | undefined>,
  opts?: { compareWithin?: (a: string, b: string) => number },
): GroupedTunnelTypes[] {
  const buckets = new Map<TunnelGroupId, string[]>();
  for (const t of types) {
    const g = tunnelGroupOf(metas[t]);
    const list = buckets.get(g) ?? [];
    list.push(t);
    buckets.set(g, list);
  }
  const out: GroupedTunnelTypes[] = [];
  for (const def of [...TUNNEL_GROUPS].sort((a, b) => a.order - b.order)) {
    const list = buckets.get(def.id);
    if (!list || list.length === 0) continue;
    list.sort((a, b) => {
      const oa = tunnelOrderOf(metas[a]);
      const ob = tunnelOrderOf(metas[b]);
      if (oa !== ob) return oa - ob;
      const fa = metas[a]?.favorite ? 1 : 0;
      const fb = metas[b]?.favorite ? 1 : 0;
      if (fa !== fb) return fb - fa;
      const custom = opts?.compareWithin?.(a, b) ?? 0;
      if (custom !== 0) return custom;
      return a.localeCompare(b);
    });
    out.push({ id: def.id, order: def.order, labelKey: def.labelKey, types: list });
  }
  return out;
}

/** Flat display order (useful for CLI/docs/tests). */
export function orderTunnelTypes(
  types: string[],
  metas: Record<string, TunnelMeta | undefined>,
  opts?: { compareWithin?: (a: string, b: string) => number },
): string[] {
  return groupTunnelTypes(types, metas, opts).flatMap((g) => g.types);
}
