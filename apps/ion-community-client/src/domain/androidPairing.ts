import type { AndroidPairingSnapshot } from "./types";

type AndroidPairingVerificationFacts = Pick<
  AndroidPairingSnapshot,
  | "authorityCheckedInThisProcess"
  | "rootSecretPresentOnThisInstallation"
  | "locallyHeldDeviceSecretCount"
>;

export function hasVerifiedAndroidDeviceCustody(
  snapshot: AndroidPairingVerificationFacts | null | undefined,
): boolean {
  return (
    snapshot?.authorityCheckedInThisProcess === true &&
    snapshot.rootSecretPresentOnThisInstallation === false &&
    snapshot.locallyHeldDeviceSecretCount === 1
  );
}
