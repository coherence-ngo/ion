import { useEffect, useRef, useState } from "preact/hooks";
import {
  hasNativeBridge,
  loadAndroidPairingSnapshot,
  loadRuntimeSnapshots,
} from "../bridge/ionBridge";
import { AppShell } from "../components/AppShell";
import { hasVerifiedAndroidDeviceCustody } from "../domain/androidPairing";
import { changed as signerChanged, currentSigner, syncReceiptIdentity } from "../domain/receiptOrganiser";
import { fallbackSnapshots } from "../domain/snapshots";
import type {
  AndroidPairingSnapshot,
  ProviderInspectionSnapshot,
  RecoveredIdentitySnapshot,
  RouteId,
  RuntimeSnapshots,
} from "../domain/types";
import { DevicesView } from "../views/DevicesView";
import { FeedView } from "../views/FeedView";
import { DiagnosticsView } from "../views/DiagnosticsView";
import { IdentityView } from "../views/IdentityView";
import { LinkDeviceView } from "../views/LinkDeviceView";
import { ModerationView } from "../views/ModerationView";
import { ProvidersView } from "../views/ProvidersView";
import { PublishView } from "../views/PublishView";
import { RecoveryView } from "../views/RecoveryView";
import { SettingsView } from "../views/SettingsView";
import { CommunitiesView } from "../views/CommunitiesView";
import { WelcomeView } from "../views/WelcomeView";
import { surfaceNavigation } from "./navigation";
import { useThemePreference } from "./theme";

const tourKey = "ion.welcome-tour.seen";
function offerTour() {
  try { return !localStorage.getItem(tourKey); } catch { return true; }
}
const stops: Partial<Record<RouteId, string>> = {
  identity: "Your identity holds your name and public profile. Your private keys stay on your device.",
  link: "Link this phone with a request file. Your main key stays on the device that approves it.",
  providers: "A provider keeps copies of records. You choose which one to read from.",
  feed: "Each post shows its author. Open the record details for its source.",
  diagnostics: "Look up what each verification result means and what this build can do.",
};

export function App() {
  const androidRuntime = /Android/i.test(navigator.userAgent);
  const [route, setRoute] = useState<RouteId>(() => (hasNativeBridge() || offerTour() ? "welcome" : "feed"));
  const [ready, setReady] = useState(!hasNativeBridge());
  const [snapshots, setSnapshots] = useState<RuntimeSnapshots>(() =>
    /Android/i.test(navigator.userAgent)
      ? {
          ...fallbackSnapshots,
          capabilities: {
            ...fallbackSnapshots.capabilities,
            runtime_surface: "android_read_only_truth_shell",
            source: "Android native snapshot pending; mobile actions remain fail-closed",
          },
        }
      : fallbackSnapshots,
  );
  const [recoveredIdentity, setRecoveredIdentity] = useState<RecoveredIdentitySnapshot | null>(null);
  const [remoteProvider, setRemoteProvider] = useState<ProviderInspectionSnapshot | null>(null);
  const [androidPairing, setAndroidPairing] = useState<AndroidPairingSnapshot | null | undefined>(
    () => (androidRuntime ? null : undefined),
  );
  const [androidPairingLoadFailed, setAndroidPairingLoadFailed] = useState(false);
  const { preference, resolved, setPreference } = useThemePreference();
  const mainRef = useRef<HTMLElement>(null);

  useEffect(() => {
    let active = true;
    loadRuntimeSnapshots().then((next) => {
      if (active) { setSnapshots(next); setReady(true); }
    });
    if (androidRuntime) {
      loadAndroidPairingSnapshot()
        .then((next) => {
          if (active) {
            setAndroidPairing(next);
            setAndroidPairingLoadFailed(false);
          }
        })
        .catch(() => {
          if (active) setAndroidPairingLoadFailed(true);
        });
    }
    return () => {
      active = false;
    };
  }, [androidRuntime]);

  const refreshAndroidPairing = async () => {
    if (!androidRuntime) return;
    setAndroidPairingLoadFailed(false);
    try {
      const next = await loadAndroidPairingSnapshot();
      setAndroidPairing(next);
    } catch (error) {
      setAndroidPairingLoadFailed(true);
      throw error;
    }
  };

  const androidPairingVerified = hasVerifiedAndroidDeviceCustody(androidPairing);
  const androidRemoteReadOnly = snapshots.capabilities.runtime_surface === "android_root_free_pairing_remote_read";

  const [offer, setOffer] = useState(offerTour);
  const [tourStep, setTourStep] = useState<number | null>(null);
  const tourHeading = useRef<HTMLHeadingElement>(null);
  const routes = surfaceNavigation(snapshots.capabilities.runtime_surface).rail;
  const tourRoutes: RouteId[] = (["identity", "link", "providers", "feed", "diagnostics"] as RouteId[])
    .filter(id => routes.some(item => item.id === id))
    .filter(id => id !== "link" || !routes.some(item => item.id === "identity"))
    .slice(0, 3);
  const rememberTour = () => {
    setOffer(false);
    try { localStorage.setItem(tourKey, "1"); } catch { /* Session dismissal still works. */ }
  };
  const visitStop = (index: number) => {
    rememberTour();
    setTourStep(index);
    setRoute(tourRoutes[index]);
    window.scrollTo(0, 0);
    requestAnimationFrame(() => tourHeading.current?.focus({ preventScroll: true }));
  };
  const resumeCommunity = useRef(false);
  const [receiptVisit, setReceiptVisit] = useState(0);
  useEffect(() => {
    const returnToReceipt = () => {
      resumeCommunity.current = false;
      setTourStep(null);
      setRoute("communities");
      setReceiptVisit(value => value + 1);
      requestAnimationFrame(() => mainRef.current?.focus({ preventScroll: true }));
    };
    const refreshSigner = () => {
      const signer = currentSigner();
      if (signer) setRecoveredIdentity(signer.snapshot);
    };
    window.addEventListener(signerChanged, refreshSigner);
    window.addEventListener("ion-receipt-saved", returnToReceipt);
    return () => {
      window.removeEventListener(signerChanged, refreshSigner);
      window.removeEventListener("ion-receipt-saved", returnToReceipt);
    };
  }, []);
  const navigate = (next: RouteId) => {
    if (next === "recovery" || next === "identity") {
      if (route === "welcome" || route === "communities") resumeCommunity.current = true;
    } else {
      resumeCommunity.current = false;
    }
    setTourStep(null);
    setRoute(next);
    window.scrollTo({ top: 0, left: 0, behavior: "instant" });
    requestAnimationFrame(() => mainRef.current?.focus({ preventScroll: true }));
  };

  const changeIdentity = (identity: RecoveredIdentitySnapshot) => {
    syncReceiptIdentity(identity);
    setRecoveredIdentity(identity);
  };

  const identityOpened = (identity: RecoveredIdentitySnapshot) => {
    changeIdentity(identity);
    if (resumeCommunity.current) navigate("communities");
  };

  const currentView = (() => {
    switch (route) {
      case "communities":
        return <CommunitiesView receiptVisit={receiptVisit} consumeReceiptVisit={() => setReceiptVisit(0)} />;
      case "welcome":
        return (
          <WelcomeView
            onTour={ready && offer ? () => visitStop(0) : undefined}
            snapshots={snapshots}
            androidPairingSnapshot={androidPairing}
            recoveredIdentity={recoveredIdentity}
            remoteProvider={remoteProvider}
            onNavigate={navigate}
          />
        );
      case "feed":
        return (
          <FeedView
            remoteProvider={remoteProvider}
            androidRemoteOnly={androidRemoteReadOnly}
            onOpenRecovery={() => navigate("recovery")}
            onOpenProviders={() => navigate("providers")}
          />
        );
      case "moderation":
        return <ModerationView />;
      case "publish":
        return (
          <PublishView
            identity={recoveredIdentity}
            onIdentityChange={changeIdentity}
          />
        );
      case "identity":
        return (
          <IdentityView
            onOpenRecovery={() => navigate("recovery")}
            identity={recoveredIdentity}
            onIdentityChange={identityOpened}
          />
        );
      case "devices":
        return (
          <DevicesView
            identity={recoveredIdentity}
            onIdentityChange={changeIdentity}
            onNavigate={navigate}
          />
        );
      case "link":
        return (
          <LinkDeviceView
            identity={recoveredIdentity}
            onIdentityChange={changeIdentity}
            androidPairing={androidPairing}
            onAndroidPairingChange={setAndroidPairing}
            onAndroidPairingRefresh={refreshAndroidPairing}
            androidPairingLoadFailed={androidPairingLoadFailed}
          />
        );
      case "recovery":
        return (
          <RecoveryView
            identity={recoveredIdentity}
            onRecovered={identityOpened}
            onNavigate={navigate}
          />
        );
      case "providers":
        return (
          <ProvidersView
            providers={snapshots.providers}
            remoteProvider={remoteProvider}
            androidRemoteOnly={androidRemoteReadOnly}
            onRemoteProviderChange={setRemoteProvider}
          />
        );
      case "diagnostics":
        return <DiagnosticsView snapshots={snapshots} />;
      case "settings":
        return (
          <SettingsView
            onTour={ready ? () => visitStop(0) : undefined}
            preference={preference}
            resolvedTheme={resolved}
            onPreference={setPreference}
            runtimeSurface={snapshots.capabilities.runtime_surface}
            onNavigate={navigate}
          />
        );
    }
  })();

  return (
    <AppShell
      route={route}
      onNavigate={navigate}
      theme={resolved}
      themePreference={preference}
      onThemePreference={setPreference}
      identityId={recoveredIdentity?.identity_id ?? androidPairing?.request?.identityId ?? null}
      runtimeSurface={snapshots.capabilities.runtime_surface}
      androidPairingPhase={androidPairing?.phase ?? null}
      androidPairingVerified={androidPairingVerified}
      mainRef={mainRef}
    >
      {tourStep !== null && tourRoutes[tourStep] === route && (
        <section class="tour-stop" aria-labelledby="tour-title">
          <div><h2 id="tour-title" tabIndex={-1} ref={tourHeading}>Welcome tour · {tourStep + 1} of {tourRoutes.length}</h2>
            <p>{stops[route]}</p></div>
          <div class="tour-controls">
            {tourStep > 0 && <button onClick={() => visitStop(tourStep - 1)}>Back</button>}
            {tourStep < tourRoutes.length - 1
              ? <><button onClick={() => navigate(route)}>End tour</button><button class="secondary-button" onClick={() => visitStop(tourStep + 1)}>Next</button></>
              : <button class="secondary-button" onClick={() => navigate("welcome")}>Finish tour</button>}
          </div>
        </section>
      )}
      {currentView}
    </AppShell>
  );
}
