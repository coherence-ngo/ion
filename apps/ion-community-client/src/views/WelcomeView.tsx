import "./welcome.css";
import { hasVerifiedAndroidDeviceCustody } from "../domain/androidPairing";
import type {
  AndroidPairingSnapshot,
  DiagnosticKey,
  ProviderInspectionSnapshot,
  RecoveredIdentitySnapshot,
  RouteId,
  RuntimeSnapshots,
} from "../domain/types";

interface WelcomeViewProps {
  onTour?: () => void;
  snapshots: RuntimeSnapshots;
  androidPairingSnapshot: AndroidPairingSnapshot | null | undefined;
  recoveredIdentity: RecoveredIdentitySnapshot | null;
  remoteProvider: ProviderInspectionSnapshot | null;
  onNavigate: (route: RouteId) => void;
}

interface HomeAction {
  label: string;
  route: RouteId;
}

interface HomeHeader {
  title: string;
  note: string;
  primary: HomeAction;
  secondary?: HomeAction;
}

function statusPresentation(state: DiagnosticKey): string {
  switch (state) {
    case "authoritative_within_scope":
      return "Authoritative within scope";
    case "valid_non_authoritative":
      return "Valid, not authoritative";
    case "conflicting":
      return "Conflicting";
    case "unsupported":
      return "Unsupported";
    case "invalid":
      return "Invalid";
    case "unobserved":
      return "Unobserved";
    case "unverified":
      return "Unverified";
  }
}

function shortenedIdentity(identityId: string): string {
  return `${identityId.slice(0, 10)}…${identityId.slice(-6)}`;
}

export function WelcomeView({
  onTour,
  snapshots,
  androidPairingSnapshot,
  recoveredIdentity,
  remoteProvider,
  onNavigate,
}: WelcomeViewProps) {
  const runtimeSurface = snapshots.capabilities.runtime_surface;
  const readOnlyTruthShell =
    runtimeSurface === "android_read_only_truth_shell" || runtimeSurface === "ios_read_only_truth_shell";
  const androidRemoteRead = runtimeSurface === "android_root_free_pairing_remote_read";
  const androidPairing = runtimeSurface === "android_root_free_pairing" || androidRemoteRead;
  const desktopConnected = runtimeSurface === "desktop_connected";
  const androidPairingVerified = hasVerifiedAndroidDeviceCustody(androidPairingSnapshot);

  const header: HomeHeader = (() => {
    if (readOnlyTruthShell) {
      return {
        title: "Read-only preview",
        note: "Explore sample verification results. This build keeps no keys and cannot contact providers.",
        primary: { label: "View diagnostics", route: "diagnostics" },
      };
    }
    if (androidRemoteRead) {
      if (remoteProvider) {
        return {
          title: "Your provider is ready",
          note: `Your feed shows records from ${remoteProvider.binding.operatorLabel} for this session.`,
          primary: { label: "Open feed", route: "feed" },
          secondary: { label: "View provider", route: "providers" },
        };
      }
      return {
        title: "Choose a provider",
        note: "Open a signed provider file to read its feed for this session.",
        primary: { label: "Choose provider file", route: "providers" },
        secondary: { label: "View linked device", route: "link" },
      };
    }
    if (androidPairing) {
      if (androidPairingVerified) {
        return {
          title: "This phone is linked",
          note: "The device key was checked this session. Your main key stays elsewhere. Posting is unavailable here.",
          primary: { label: "Check device key", route: "link" },
          secondary: { label: "View diagnostics", route: "diagnostics" },
        };
      }
      return {
        title: "Pair this phone",
        note: "This phone gets its own key. Your main key stays on your original device.",
        primary: { label: "Link this phone", route: "link" },
        secondary: { label: "View diagnostics", route: "diagnostics" },
      };
    }
    if (desktopConnected && recoveredIdentity) {
      return {
        title: recoveredIdentity.profile.display_name ?? "Your identity",
        note: "Your identity is open on this device.",
        primary: { label: "Open communities", route: "communities" },
        secondary: { label: "Write a post", route: "publish" },
      };
    }
    if (desktopConnected) {
      return {
        title: "Welcome to Ion",
        note: "Explore public requests. Open an identity when you’re ready to sign.",
        primary: { label: "Browse communities", route: "communities" },
        secondary: { label: "Open a saved identity", route: "recovery" },
      };
    }
    return {
      title: "Read-only browser preview",
      note: "Explore sample posts. Use the installed app to sign or share your own.",
      primary: { label: "View sample feed", route: "feed" },
      secondary: { label: "View diagnostics", route: "diagnostics" },
    };
  })();

  const { primary, secondary } = header;

  const custodyFacts = desktopConnected && recoveredIdentity
    ? (() => {
        const devices = recoveredIdentity.devices;
        const revoked = devices.filter((device) => device.revoked).length;
        const localKeys = devices.filter((device) => device.secret_present_on_this_installation).length;
        return [
          { term: "Identity ID", value: shortenedIdentity(recoveredIdentity.identity_id) },
          { term: "Reconstruction", value: statusPresentation(recoveredIdentity.reconstruction_state) },
          { term: "Profile", value: statusPresentation(recoveredIdentity.profile.state) },
          {
            term: "Devices",
            value: `${devices.length} delegated · ${revoked} revoked · ${localKeys} secret${localKeys === 1 ? "" : "s"} held here`,
          },
          { term: "Records", value: `${recoveredIdentity.records.length}` },
          {
            term: "Root secret on this device",
            value: recoveredIdentity.root_secret_present_on_this_installation ? "Present" : "Absent",
          },
        ];
      })()
    : null;

  return (
    <div class="view-stack welcome-view">
      <header class="home-header">
        <h1>{header.title}</h1>
        <p class="home-note">{header.note}</p>
        <div class="home-actions">
          <button class="primary-button" onClick={() => onNavigate(primary.route)}>
            {primary.label}
          </button>
          {secondary ? (
            <button class="secondary-button" onClick={() => onNavigate(secondary.route)}>
              {secondary.label}
            </button>
          ) : null}
          {desktopConnected && !recoveredIdentity && <button class="tour-link" onClick={() => onNavigate("identity")}>Create an identity</button>}
          {onTour && <button class="tour-link" onClick={onTour}>Take a quick tour</button>}
        </div>
      </header>

      {custodyFacts ? (
        <section class="home-custody" aria-labelledby="home-custody-title">
          <h2 id="home-custody-title">On this device</h2>
          <dl class="definition-list">
            {custodyFacts.map((fact) => (
              <div key={fact.term}>
                <dt>{fact.term}</dt>
                <dd>{fact.value}</dd>
              </div>
            ))}
          </dl>
        </section>
      ) : null}
    </div>
  );
}
