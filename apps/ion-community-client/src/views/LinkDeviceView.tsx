import { Link2 } from "lucide-preact";
import { hasNativeBridge } from "../bridge/ionBridge";
import { AndroidPairingFlow } from "../components/AndroidPairingFlow";
import { DevicePairingFlow } from "../components/DevicePairingFlow";
import { StatusBadge } from "../components/StatusBadge";
import type { AndroidPairingSnapshot, RecoveredIdentitySnapshot } from "../domain/types";
import { ViewHeader } from "./ViewHeader";

interface LinkDeviceViewProps {
  identity: RecoveredIdentitySnapshot | null;
  onIdentityChange: (identity: RecoveredIdentitySnapshot) => void;
  androidPairing: AndroidPairingSnapshot | null | undefined;
  androidPairingLoadFailed: boolean;
  onAndroidPairingChange: (snapshot: AndroidPairingSnapshot) => void;
  onAndroidPairingRefresh: () => Promise<void>;
}

export function LinkDeviceView({
  identity,
  onIdentityChange,
  androidPairing,
  androidPairingLoadFailed,
  onAndroidPairingChange,
  onAndroidPairingRefresh,
}: LinkDeviceViewProps) {
  const android = androidPairing !== undefined;
  const native = hasNativeBridge();
  return (
    <div class="view-stack">
      <ViewHeader
        title="Link a device"
        description={
          android
            ? "Create a request on this phone. Approve it on the device holding your main key."
            : "The new device makes its own key. Exchange the request and approval files to link it."
        }
        aside={
          <StatusBadge tone={native ? "informational" : "warning"}>
            <Link2 size={13} aria-hidden="true" />{" "}
            {android ? "Android key storage" : native ? "File transfer" : "Native app required"}
          </StatusBadge>
        }
      />

      {android ? (
        <AndroidPairingFlow
          snapshot={androidPairing}
          snapshotLoadFailed={androidPairingLoadFailed}
          onSnapshotChange={onAndroidPairingChange}
          onRefresh={onAndroidPairingRefresh}
        />
      ) : (
        <DevicePairingFlow identity={identity} onIdentityChange={onIdentityChange} />
      )}
    </div>
  );
}
