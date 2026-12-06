import {
  Activity,
  Compass,
  Fingerprint,
  Home,
  KeyRound,
  LifeBuoy,
  Link2,
  Moon,
  Network,
  Newspaper,
  PenLine,
  Scale,
  Settings,
  Sun,
} from "lucide-preact";
import type { ComponentChildren } from "preact";
import type { RouteId } from "../domain/types";
import { groupedNavigation, surfaceNavigation } from "../app/navigation";
import type { ThemePreference } from "../app/theme";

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
  theme: "light" | "dark";
  themePreference: ThemePreference;
  onThemePreference: (theme: ThemePreference) => void;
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
  theme,
  themePreference,
  onThemePreference,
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
  const toggleTheme = () => {
    onThemePreference(theme === "dark" ? "light" : "dark");
  };
  const themeToggleLabel = `Use ${theme === "dark" ? "light" : "dark"} appearance`;
  const SettingsNavIcon = routeIcons.settings;
  const themeIcon =
    theme === "dark" ? (
      <Sun size={19} strokeWidth={1.8} aria-hidden="true" />
    ) : (
      <Moon size={19} strokeWidth={1.8} aria-hidden="true" />
    );

  return (
    <div class="app-shell" data-read-only-mobile={readOnlyMobile}>
      <a class="skip-link" href="#main-content">
        Skip to content
      </a>
      <aside class="desktop-rail">
        <button
          class="wordmark"
          data-active={route === "welcome"}
          onClick={() => onNavigate("welcome")}
          aria-label="Ion home"
        >
          <span class="wordmark__orb" aria-hidden="true" />
          <span>
            <strong>ION</strong>
            <small>Community client</small>
          </span>
        </button>
        <nav class="desktop-nav" aria-label="Primary navigation">
          {railGroups.map((group) => (
            <div class="nav-group" role="group" aria-labelledby={`nav-group-${group.id}`} key={group.id}>
              <span class="nav-group__label" id={`nav-group-${group.id}`}>
                {group.label}
              </span>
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
                    <Icon size={19} strokeWidth={1.8} aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
        <div class="rail-footer">
          <p class="rail-custody">{custodyLine}</p>
          <div class="rail-footer__controls">
            <button
              class="nav-item"
              data-active={route === "settings"}
              aria-current={route === "settings" ? "page" : undefined}
              onClick={() => onNavigate("settings")}
            >
              <SettingsNavIcon size={19} strokeWidth={1.8} aria-hidden="true" />
              <span>Settings</span>
            </button>
            <button
              class="icon-button"
              onClick={toggleTheme}
              aria-label={themeToggleLabel}
              title={`Theme: ${themePreference}`}
            >
              {themeIcon}
            </button>
          </div>
        </div>
      </aside>

      <div class="workspace">
        <header class="topbar">
          <div class="mobile-brand">
            <span class="wordmark__orb" aria-hidden="true" />
            <strong>ION</strong>
          </div>
          <p class="topbar__custody">{custodyLine}</p>
          <button
            class="icon-button"
            onClick={toggleTheme}
            aria-label={themeToggleLabel}
            title={`Theme: ${themePreference}`}
          >
            {themeIcon}
          </button>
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
