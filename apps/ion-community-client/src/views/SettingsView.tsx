import { Compass, Laptop, Moon, Sun } from "lucide-preact";
import type { ThemePreference } from "../app/theme";
import {
  mobileOverflowDestinations,
  surfaceNavigation,
  type RuntimeSurface,
} from "../app/navigation";
import type { RouteId } from "../domain/types";
import { ViewHeader } from "./ViewHeader";

interface SettingsViewProps {
  onTour?: () => void;
  preference: ThemePreference;
  resolvedTheme: "light" | "dark";
  onPreference: (theme: ThemePreference) => void;
  runtimeSurface: RuntimeSurface;
  onNavigate: (route: RouteId) => void;
}

const themeOptions: Array<{
  id: ThemePreference;
  label: string;
  description?: string;
  Icon: typeof Laptop;
}> = [
  { id: "system", label: "System", description: "Follow this device", Icon: Laptop },
  { id: "light", label: "Light", Icon: Sun },
  { id: "dark", label: "Dark", Icon: Moon },
];

export function SettingsView({ onTour, preference, resolvedTheme, onPreference, runtimeSurface, onNavigate }: SettingsViewProps) {
  const nav = surfaceNavigation(runtimeSurface);
  const furtherDestinations = mobileOverflowDestinations(nav.rail, nav.mobile);

  return (
    <div class="view-stack">
      <ViewHeader title="Settings" />

      <section aria-labelledby="appearance-title">
        <div class="section-heading"><div><h2 id="appearance-title">Appearance</h2></div><span class="section-heading__meta">Currently {resolvedTheme}</span></div>
        <div class="theme-options" role="radiogroup" aria-label="Appearance preference">
          {themeOptions.map(({ id, label, description, Icon }) => (
            <label class="theme-option" data-selected={preference === id} key={id}>
              <input
                type="radio"
                name="theme"
                value={id}
                checked={preference === id}
                onChange={() => onPreference(id)}
              />
              <Icon size={20} strokeWidth={1.8} aria-hidden="true" />
              <span><strong>{label}</strong>{description && <small>{description}</small>}</span>
            </label>
          ))}
        </div>
      </section>

      <section class="settings-row">
        <Compass size={20} aria-hidden="true" />
        <button class="tour-link" disabled={!onTour} onClick={onTour}>Welcome tour</button>
      </section>

      {furtherDestinations.length > 0 ? (
        <section class="settings-destinations" aria-labelledby="destinations-title">
          <div class="settings-destinations__heading">
            <Compass size={20} aria-hidden="true" />
            <strong id="destinations-title">More tools</strong>
          </div>
          <ul class="settings-destinations__list">
            {furtherDestinations.map((item) => (
              <li key={item.id}>
                <button class="settings-destinations__link" onClick={() => onNavigate(item.id)}>
                  {item.label}
                </button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

    </div>
  );
}
