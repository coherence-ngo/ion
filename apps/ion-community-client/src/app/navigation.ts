import type { CapabilitySnapshot, RouteId } from "../domain/types";

export interface NavigationItem {
  id: RouteId;
  label: string;
  shortLabel: string;
}

export const desktopNavigation: NavigationItem[] = [
  { id: "welcome", label: "Home", shortLabel: "Home" },
  { id: "communities", label: "Communities", shortLabel: "Communities" },
  { id: "feed", label: "Feed", shortLabel: "Feed" },
  { id: "moderation", label: "Moderation", shortLabel: "Moderation" },
  { id: "publish", label: "Publish", shortLabel: "Publish" },
  { id: "identity", label: "Identity", shortLabel: "Identity" },
  { id: "devices", label: "Devices", shortLabel: "Devices" },
  { id: "link", label: "Link a device", shortLabel: "Link" },
  { id: "recovery", label: "Recovery", shortLabel: "Recovery" },
  { id: "providers", label: "Providers", shortLabel: "Providers" },
  { id: "diagnostics", label: "Diagnostics", shortLabel: "Diagnostics" },
  { id: "settings", label: "Settings", shortLabel: "Settings" },
];

const mobileRouteIds: ReadonlySet<RouteId> = new Set([
  "welcome",
  "feed",
  "publish",
  "devices",
  "providers",
  "settings",
]);

export const mobileNavigation: NavigationItem[] = desktopNavigation.filter((item) =>
  mobileRouteIds.has(item.id),
);

export const readOnlyMobileNavigation = desktopNavigation.filter((item) =>
  ["welcome", "diagnostics", "settings"].includes(item.id),
);

export const androidPairingNavigation = desktopNavigation.filter((item) =>
  ["welcome", "link", "diagnostics", "settings"].includes(item.id),
);

export const androidRemoteReadNavigation = desktopNavigation.filter((item) =>
  ["welcome", "feed", "link", "providers", "diagnostics", "settings"].includes(item.id),
);

export type JourneyGroupId = "read-share" | "identity-devices" | "connection-custody";

export interface NavigationGroup {
  id: JourneyGroupId;
  label: string;
  items: NavigationItem[];
}

const journeyGroupRoutes: Array<[JourneyGroupId, string, RouteId[]]> = [
  ["read-share", "Read & share", ["communities", "feed", "publish", "moderation"]],
  ["identity-devices", "Identity & devices", ["identity", "devices", "diagnostics"]],
  ["connection-custody", "Connections & recovery", ["providers", "link", "recovery"]],
];

const desktopItemsById = new Map(desktopNavigation.map((item) => [item.id, item]));

export const desktopNavigationGroups: NavigationGroup[] = journeyGroupRoutes.map(
  ([id, label, routeIds]) => ({
    id,
    label,
    items: routeIds
      .map((routeId) => desktopItemsById.get(routeId))
      .filter((item): item is NavigationItem => item !== undefined),
  }),
);

export function groupedNavigation(active: NavigationItem[]): NavigationGroup[] {
  const activeIds = new Set(active.map((item) => item.id));
  return desktopNavigationGroups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => activeIds.has(item.id)),
    }))
    .filter((group) => group.items.length > 0);
}

export type RuntimeSurface = CapabilitySnapshot["runtime_surface"];

export interface SurfaceNavigation {
  rail: NavigationItem[];
  mobile: NavigationItem[];
}

export function surfaceNavigation(runtimeSurface: RuntimeSurface): SurfaceNavigation {
  switch (runtimeSurface) {
    case "android_root_free_pairing_remote_read":
      return { rail: androidRemoteReadNavigation, mobile: androidRemoteReadNavigation };
    case "android_root_free_pairing":
      return { rail: androidPairingNavigation, mobile: androidPairingNavigation };
    case "android_read_only_truth_shell":
    case "ios_read_only_truth_shell":
      return { rail: readOnlyMobileNavigation, mobile: readOnlyMobileNavigation };
    default:
      return { rail: desktopNavigation, mobile: mobileNavigation };
  }
}

export function mobileOverflowDestinations(
  reachable: NavigationItem[],
  mobileNav: NavigationItem[],
): NavigationItem[] {
  const mobileIds = new Set(mobileNav.map((item) => item.id));
  return reachable.filter(
    (item) => item.id !== "welcome" && item.id !== "settings" && !mobileIds.has(item.id),
  );
}
