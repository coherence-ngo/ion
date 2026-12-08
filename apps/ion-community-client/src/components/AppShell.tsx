import {
  Activity,
  Compass,
  Fingerprint,
  Home,
  KeyRound,
  LifeBuoy,
  Link2,
  Network,
  Newspaper,
  PenLine,
  Scale,
  Settings,
} from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import type { RouteId } from "../domain/types";
import { groupedNavigation, surfaceNavigation } from "../app/navigation";

const routeIcons = {
  welcome: Home,
  communities: Compass,
  feed: Newspaper,
  moderation: Scale,
  publish: PenLine,
  identity: Fingerprint,
  devices: KeyRound,
  link: Link2,
  recovery: LifeBuoy,
  providers: Network,
  diagnostics: Activity,
  settings: Settings,
} satisfies Record<RouteId, typeof Home>;

interface AppShellProps {
  route: RouteId;
  onNavigate: (route: RouteId) => void;
  identityId: string | null;
  runtimeSurface: "browser_fallback" | "desktop_connected" | "android_read_only_truth_shell" | "android_root_free_pairing" | "android_root_free_pairing_remote_read" | "ios_read_only_truth_shell";
  androidPairingPhase: "pending" | "active" | null;
  androidPairingVerified: boolean;
  mainRef: { current: HTMLElement | null };
  children: ComponentChildren;
}

export function AppShell({
  route,
  onNavigate,
  identityId,
  runtimeSurface,
  androidPairingPhase,
  androidPairingVerified,
  mainRef,
  children,
}: AppShellProps) {
  const readOnlyMobile = runtimeSurface === "android_read_only_truth_shell" || runtimeSurface === "ios_read_only_truth_shell";
  const androidRemoteRead = runtimeSurface === "android_root_free_pairing_remote_read";
  const androidPairing = runtimeSurface === "android_root_free_pairing" || androidRemoteRead;
  const { rail: railItems, mobile: mobileItems } = surfaceNavigation(runtimeSurface);
  const railGroups = groupedNavigation(railItems);
  const railRef = useRef<HTMLElement>(null);
  const [railDismissed, setRailDismissed] = useState(false);
  useEffect(() => {
    function dismiss(event: KeyboardEvent) {
      if (event.key === "Escape" && railRef.current?.matches(":hover, :focus-within")) {
        setRailDismissed(true);
      }
    }
    document.addEventListener("keydown", dismiss);
    return () => document.removeEventListener("keydown", dismiss);
  }, []);

  const custodyLine = androidPairing
    ? androidPairingVerified
      ? "Device key verified · main key elsewhere"
      : androidPairingPhase === "active"
        ? "Linked device · locked"
        : androidPairingPhase === "pending" ? "Pairing request pending" : "No linked device open"
    : identityId
      ? `Local identity · ${identityId.slice(0, 10)}…${identityId.slice(-6)}`
      : readOnlyMobile
        ? "Read-only preview"
        : "No identity open";
  return (
    <div class="app-shell" data-read-only-mobile={readOnlyMobile}>
      <a class="skip-link" href="#main-content">
        Skip to content
      </a>
      <aside class="desktop-rail" ref={railRef} data-dismissed={railDismissed}
        onPointerEnter={() => setRailDismissed(false)} onFocusIn={() => setRailDismissed(false)}>
        <button
          class="wordmark"
          data-active={route === "welcome"}
          onClick={() => onNavigate("welcome")}
          aria-current={route === "welcome" ? "page" : undefined}
          aria-label="Ion home"
        >
          <span class="wordmark__orb" aria-hidden="true" />
          <span class="rail-caption">
            <strong>Ion home</strong>
          </span>
        </button>
        <nav class="desktop-nav" aria-label="Primary navigation">
          {railGroups.map((group) => (
            <div class="nav-group" role="group" aria-label={group.label} key={group.id}>
              {group.items.map((item) => {
                const Icon = routeIcons[item.id];
                return (
                  <button
                    class="nav-item"
                    data-active={route === item.id}
                    aria-current={route === item.id ? "page" : undefined}
                    onClick={() => onNavigate(item.id)}
                    key={item.id}
                  >
                    <Icon size={20} strokeWidth={1.7} aria-hidden="true" />
                    <span class="rail-caption">{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
        <div class="rail-footer">
          <p class="rail-custody rail-caption">{custodyLine}</p>
          <button
            class="nav-item"
            data-active={route === "settings"}
            aria-current={route === "settings" ? "page" : undefined}
            onClick={() => onNavigate("settings")}
          >
            <Settings size={20} strokeWidth={1.7} aria-hidden="true" />
            <span class="rail-caption">Settings</span>
          </button>
        </div>
      </aside>

      <div class="workspace">
        <header class="topbar">
          <div class="mobile-brand">
            <span class="wordmark__orb" aria-hidden="true" />
            <strong>ION</strong>
          </div>
          <p class="topbar__custody">{custodyLine}</p>
        </header>
        <main id="main-content" ref={mainRef} tabIndex={-1} class="main-content">
          {children}
        </main>
      </div>

      <nav
        class="mobile-nav"
        data-count={mobileItems.length}
        aria-label="Mobile primary navigation"
      >
        {mobileItems.map((item) => {
          const Icon = routeIcons[item.id];
          return (
            <button
              class="mobile-nav__item"
              data-active={route === item.id}
              aria-current={route === item.id ? "page" : undefined}
              onClick={() => onNavigate(item.id)}
              key={item.id}
            >
              <Icon size={20} strokeWidth={1.8} aria-hidden="true" />
              <span>{item.shortLabel}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
