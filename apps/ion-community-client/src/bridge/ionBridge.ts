import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import { useSigner, type Custody } from "../domain/receiptOrganiser";
import { fallbackSnapshots } from "../domain/snapshots";
import { parseAndroidPairingCapsuleExportSnapshot } from "../domain/clientOperations";
import type {
  AndroidPairingBeginResult,
  AndroidPairingCapsuleExportSnapshot,
  AndroidPairingCompletionResult,
  AndroidPairingExportResult,
  AndroidPairingSnapshot,
  AndroidPairingUnlockResult,
  BegunDevicePairing,
  CommunityDisclosureSnapshot,
  ConfirmedImagePublication,
  CompletedProviderSwitch,
  ConfirmedTextPublication,
  ConfirmedDevicePairingApproval,
  LocalAuthorshipQueueSnapshot,
  ModerationInspectionSnapshot,
  OfflineSyncSnapshot,
  PreparedProviderSwitch,
  PreparedDevicePairingApproval,
  PreparedDeviceRevocation,
  PreparedIdentityCreation,
  PreparedImageManifestPublication,
  PreparedImageTextPublication,
  PreparedProfileUpdate,
  PreparedTextPublication,
  ProfileFields,
  ProviderDeliveryQueueSnapshot,
  ProviderDeliverySnapshot,
  ProviderFeedSnapshot,
  ProviderInspectionSnapshot,
  ProviderComparisonSnapshot,
  PublicationBundleExportSnapshot,
  ContinuityExitBundleExportSnapshot,
  PublicEventExportSnapshot,
  RecoveredIdentitySnapshot,
  RuntimeSnapshots,
} from "../domain/types";

interface PendingProviderSwitchInvocation {
  vaultPath: string;
  credentialPath: string;
  admissionPath: string;
  outputDirectory: string;
  targetEventId: string;
  sourceProviderId: string;
  sourceManifestId: string;
  replacementEndpointOrigin: string;
}

let pendingProviderSwitchInvocation: PendingProviderSwitchInvocation | null = null;

export function hasNativeBridge(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function requireNativeBridge(): void {
  if (!hasNativeBridge()) throw { code: "native_bridge_required" };
}

let creatingSigner: {paths:Custody; summary:string}|null=null;

export async function prepareNewIdentity(): Promise<PreparedIdentityCreation | null> {
  requireNativeBridge();
  const vaultPath = await save({
    title: "Create your encrypted Ion vault",
    defaultPath: "ion-identity.ionvault",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;

  const credentialPath = await save({
    title: "Create the separate recovery credential",
    defaultPath: "ion-recovery.ioncredential",
  });
  if (typeof credentialPath !== "string") return null;

  await invoke<{ created: true }>("generate_credential_file", { credentialPath });
  try {
    const prepared=await invoke<PreparedIdentityCreation>("prepare_identity_creation", {
      vaultPath,
      credentialPath,
    });
    creatingSigner={paths:{vaultPath,credentialPath},summary:prepared.signingReview.summaryId};
    return prepared;
  } catch (error) {
    await cancelPendingOperation().catch(() => undefined);
    throw error;
  }
}

export async function confirmIdentityCreation(summaryId: string): Promise<RecoveredIdentitySnapshot> {
  requireNativeBridge();
  const snapshot=await invoke<RecoveredIdentitySnapshot>("confirm_identity_creation", { summaryId });
  if(creatingSigner?.summary===summaryId)useSigner(creatingSigner.paths,snapshot);
  creatingSigner=null;
  return snapshot;
}

export async function prepareExistingProfileUpdate(
  profile: ProfileFields,
): Promise<PreparedProfileUpdate | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault to update",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;

  return invoke<PreparedProfileUpdate>("prepare_profile_update", {
    vaultPath,
    credentialPath,
    displayName: profile.displayName,
    biography: profile.biography,
  });
}

export async function confirmProfileUpdate(summaryId: string): Promise<RecoveredIdentitySnapshot> {
  requireNativeBridge();
  return invoke<RecoveredIdentitySnapshot>("confirm_profile_update", { summaryId });
}

export async function prepareTextPublication(
  text: string,
): Promise<PreparedTextPublication | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault for this local authored event",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;

  return invoke<PreparedTextPublication>("prepare_text_publication", {
    vaultPath,
    credentialPath,
    text,
  });
}

export async function confirmTextPublication(
  summaryId: string,
): Promise<ConfirmedTextPublication> {
  requireNativeBridge();
  return invoke<ConfirmedTextPublication>("confirm_text_publication", { summaryId });
}

export async function prepareImagePublication(
  text: string,
  altText: string,
): Promise<PreparedImageManifestPublication | null> {
  requireNativeBridge();
  const imagePath = await open({
    multiple: false,
    directory: false,
    title: "Choose one static PNG image",
    filters: [{ name: "PNG image", extensions: ["png"] }],
  });
  if (typeof imagePath !== "string") return null;
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault for this local image post",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;

  try {
    return await invoke<PreparedImageManifestPublication>("prepare_image_publication", {
      vaultPath,
      credentialPath,
      imagePath,
      text,
      altText,
    });
  } catch (error) {
    await cancelPendingOperation().catch(() => undefined);
    throw error;
  }
}

export async function confirmImageManifestPublication(
  summaryId: string,
): Promise<PreparedImageTextPublication> {
  requireNativeBridge();
  return invoke<PreparedImageTextPublication>("confirm_image_manifest_publication", {
    summaryId,
  });
}

export async function confirmImageTextPublication(
  summaryId: string,
): Promise<ConfirmedImagePublication> {
  requireNativeBridge();
  return invoke<ConfirmedImagePublication>("confirm_image_text_publication", { summaryId });
}

export async function inspectLocalAuthorshipQueue(): Promise<LocalAuthorshipQueueSnapshot | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault whose local queue you want to inspect",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;

  return invoke<LocalAuthorshipQueueSnapshot>("inspect_local_authorship_queue", {
    vaultPath,
    credentialPath,
  });
}

async function chooseProviderDeliveryCustody(
  title: string,
): Promise<{ vaultPath: string; credentialPath: string } | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title,
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;
  return { vaultPath, credentialPath };
}

export async function verifyAndSelectProvider(
  eventId: string,
  endpointOrigin: string,
): Promise<ProviderDeliverySnapshot | null> {
  const custody = await chooseProviderDeliveryCustody(
    "Choose the Ion vault holding this queued exact event",
  );
  if (!custody) return null;
  return invoke<ProviderDeliverySnapshot>("verify_and_select_provider", {
    ...custody,
    eventId,
    endpointOrigin,
  });
}

export async function inspectProviderStatus(
  endpointOrigin: string,
): Promise<ProviderInspectionSnapshot> {
  requireNativeBridge();
  return invoke<ProviderInspectionSnapshot>("inspect_provider_status", { endpointOrigin });
}

export async function selectRemoteProvider(): Promise<ProviderInspectionSnapshot | null> {
  requireNativeBridge();
  return invoke<ProviderInspectionSnapshot | null>("select_remote_provider");
}

export async function inspectCommunityDisclosure(): Promise<CommunityDisclosureSnapshot | null> {
  requireNativeBridge();
  return invoke<CommunityDisclosureSnapshot | null>("inspect_community_disclosure");
}

export async function inspectProviderComparison(): Promise<ProviderComparisonSnapshot | null> {
  requireNativeBridge();
  return invoke<ProviderComparisonSnapshot | null>("inspect_provider_comparison");
}

export async function inspectModerationCase(): Promise<ModerationInspectionSnapshot | null> {
  requireNativeBridge();
  const directoryPath = await open({
    multiple: false,
    directory: true,
    title: "Choose one folder of exact public moderation evidence",
  });
  if (typeof directoryPath !== "string") return null;
  return invoke<ModerationInspectionSnapshot>("inspect_moderation_case", { directoryPath });
}

export async function loadProviderFeed(
  endpointOrigin: string,
  beforeObservedAtMs?: number,
  beforeEventId?: string,
): Promise<ProviderFeedSnapshot> {
  requireNativeBridge();
  return invoke<ProviderFeedSnapshot>("load_provider_feed", {
    endpointOrigin,
    beforeObservedAtMs: beforeObservedAtMs ?? null,
    beforeEventId: beforeEventId ?? null,
  });
}

export async function loadRemoteProviderFeed(
  beforeObservedAtMs?: number,
  beforeEventId?: string,
): Promise<ProviderFeedSnapshot> {
  requireNativeBridge();
  return invoke<ProviderFeedSnapshot>("load_remote_provider_feed", {
    beforeObservedAtMs: beforeObservedAtMs ?? null,
    beforeEventId: beforeEventId ?? null,
  });
}

export async function inspectProviderDeliveries(): Promise<ProviderDeliveryQueueSnapshot | null> {
  const custody = await chooseProviderDeliveryCustody(
    "Choose the Ion vault whose provider delivery journal you want to inspect",
  );
  if (!custody) return null;
  return invoke<ProviderDeliveryQueueSnapshot>("inspect_provider_deliveries", custody);
}

async function invokeProviderDeliveryAction(
  command: "reconcile_queued_event",
  eventId: string,
  providerId: string,
  manifestId: string,
): Promise<ProviderDeliverySnapshot | null> {
  const custody = await chooseProviderDeliveryCustody(
    "Choose the Ion vault holding this provider delivery journal",
  );
  if (!custody) return null;
  return invoke<ProviderDeliverySnapshot>(command, {
    ...custody,
    eventId,
    providerId,
    manifestId,
  });
}

export async function submitQueuedEvent(
  eventId: string,
  providerId: string,
  manifestId: string,
  admissionRequired: boolean,
): Promise<ProviderDeliverySnapshot | null> {
  if (!admissionRequired) throw { code: "provider_admission_not_required" };
  const custody = await chooseProviderDeliveryCustody(
    "Choose the Ion vault holding this provider delivery journal",
  );
  if (!custody) return null;
  const admissionPath = await open({
    multiple: false,
    directory: false,
    title: "Choose this provider's local admission for this write",
    filters: [{ name: "Ion provider admission", extensions: ["json"] }],
  });
  if (typeof admissionPath !== "string") return null;
  return invoke<ProviderDeliverySnapshot>("submit_queued_event", {
    ...custody,
    eventId,
    providerId,
    manifestId,
    admissionPath,
  });
}

export async function armOfflineSync(
  delivery: ProviderDeliverySnapshot,
): Promise<OfflineSyncSnapshot | null> {
  const custody = await chooseProviderDeliveryCustody(
    "Choose the Ion vault holding this provider delivery journal",
  );
  if (!custody) return null;
  const admissionPath = await open({
    multiple: false,
    directory: false,
    title: "Choose this provider's local admission for app-lifetime offline synchronisation",
    filters: [{ name: "Ion provider admission", extensions: ["json"] }],
  });
  if (typeof admissionPath !== "string") return null;

  return invoke<OfflineSyncSnapshot>("arm_offline_sync", {
    ...custody,
    admissionPath,
    eventId: delivery.targetEventId,
    providerId: delivery.binding.providerId,
    manifestId: delivery.binding.manifestId,
  });
}

export async function pauseOfflineSync(): Promise<OfflineSyncSnapshot> {
  requireNativeBridge();
  return invoke<OfflineSyncSnapshot>("pause_offline_sync");
}

export async function inspectOfflineSync(): Promise<OfflineSyncSnapshot> {
  requireNativeBridge();
  return invoke<OfflineSyncSnapshot>("offline_sync_snapshot");
}

export async function reconcileQueuedEvent(
  eventId: string,
  providerId: string,
  manifestId: string,
): Promise<ProviderDeliverySnapshot | null> {
  return invokeProviderDeliveryAction("reconcile_queued_event", eventId, providerId, manifestId);
}

export async function exportPublicEventBytes(): Promise<PublicEventExportSnapshot | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault containing the exact public events",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;
  const outputDirectory = await save({
    title: "Create a new folder for exact public event bytes",
    defaultPath: "ion-public-events",
  });
  if (typeof outputDirectory !== "string") return null;

  return invoke<PublicEventExportSnapshot>("export_public_event_bytes", {
    vaultPath,
    credentialPath,
    outputDirectory,
  });
}

export async function exportPublicationBundle(): Promise<PublicationBundleExportSnapshot | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault containing the local image post",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;
  const outputDirectory = await save({
    title: "Create a new folder for a portable publication bundle",
    defaultPath: "ion-publication-bundle",
  });
  if (typeof outputDirectory !== "string") return null;

  return invoke<PublicationBundleExportSnapshot>("export_publication_bundle", {
    vaultPath,
    credentialPath,
    outputDirectory,
  });
}

export async function exportContinuityExitBundle(): Promise<ContinuityExitBundleExportSnapshot | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault to copy into private recovery custody",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate credential for authentication only",
  });
  if (typeof credentialPath !== "string") return null;
  const outputDirectory = await save({
    title: "Create a new private continuity exit bundle",
    defaultPath: "ion-continuity-exit",
  });
  if (typeof outputDirectory !== "string") return null;

  return invoke<ContinuityExitBundleExportSnapshot>("export_continuity_exit_bundle", {
    vaultPath,
    credentialPath,
    outputDirectory,
  });
}

export async function prepareProviderSwitch(
  source: ProviderDeliverySnapshot,
  replacementEndpointOrigin: string,
): Promise<PreparedProviderSwitch | null> {
  requireNativeBridge();
  pendingProviderSwitchInvocation = null;
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Re-open the Ion vault for this provider-switch review",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential",
  });
  if (typeof credentialPath !== "string") return null;
  const admissionPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the replacement provider's local admission",
    filters: [{ name: "Ion provider admission", extensions: ["json"] }],
  });
  if (typeof admissionPath !== "string") return null;
  const outputDirectory = await save({
    title: "Create the private post-switch continuity bundle",
    defaultPath: "ion-provider-switch-continuity",
  });
  if (typeof outputDirectory !== "string") return null;
  const invocation: PendingProviderSwitchInvocation = {
    vaultPath,
    credentialPath,
    admissionPath,
    outputDirectory,
    targetEventId: source.targetEventId,
    sourceProviderId: source.binding.providerId,
    sourceManifestId: source.binding.manifestId,
    replacementEndpointOrigin,
  };
  const prepared = await invoke<PreparedProviderSwitch>("prepare_provider_switch", {
    ...invocation,
  });
  pendingProviderSwitchInvocation = invocation;
  return prepared;
}

export async function confirmProviderSwitch(reviewId: string): Promise<CompletedProviderSwitch> {
  requireNativeBridge();
  const invocation = pendingProviderSwitchInvocation;
  pendingProviderSwitchInvocation = null;
  if (!invocation) throw { code: "provider_switch_review_missing" };
  return invoke<CompletedProviderSwitch>("confirm_provider_switch", {
    ...invocation,
    reviewId,
  });
}

export function cancelProviderSwitchReview(): void {
  pendingProviderSwitchInvocation = null;
}

export async function beginNewDevicePairing(
  identityId: string,
): Promise<BegunDevicePairing | null> {
  requireNativeBridge();
  const eventDirectory = await open({
    directory: true,
    multiple: false,
    title: "Choose the public Ion continuity event folder",
  });
  if (typeof eventDirectory !== "string") return null;

  const credentialPath = await save({
    title: "Create a separate pairing credential",
    defaultPath: "ion-pairing.ioncredential",
  });
  if (typeof credentialPath !== "string") return null;
  const pendingPath = await save({
    title: "Create encrypted pending device custody",
    defaultPath: "pending-device.ionpair",
    filters: [{ name: "Ion pending device", extensions: ["ionpair"] }],
  });
  if (typeof pendingPath !== "string") return null;
  const requestPath = await save({
    title: "Create the public pairing request",
    defaultPath: "pairing-request.json",
    filters: [{ name: "JSON", extensions: ["json"] }],
  });
  if (typeof requestPath !== "string") return null;

  return invoke<BegunDevicePairing>("begin_device_pairing", {
    identityId,
    eventDirectory,
    credentialPath,
    pendingPath,
    requestPath,
  });
}

export async function prepareDevicePairingApproval(): Promise<PreparedDevicePairingApproval | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the root-bearing Ion vault",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;
  const requestPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the public pairing request",
    filters: [{ name: "JSON", extensions: ["json"] }],
  });
  if (typeof requestPath !== "string") return null;
  const responseDirectory = await save({
    title: "Create a public pairing response folder",
    defaultPath: "ion-pairing-response",
  });
  if (typeof responseDirectory !== "string") return null;

  return invoke<PreparedDevicePairingApproval>("prepare_device_pairing_approval", {
    vaultPath,
    credentialPath,
    requestPath,
    responseDirectory,
  });
}

export async function confirmDevicePairingApproval(
  summaryId: string,
): Promise<ConfirmedDevicePairingApproval> {
  requireNativeBridge();
  return invoke<ConfirmedDevicePairingApproval>("confirm_device_pairing_approval", { summaryId });
}

export async function completeNewDevicePairing(): Promise<RecoveredIdentitySnapshot | null> {
  requireNativeBridge();
  const pendingPath = await open({
    multiple: false,
    directory: false,
    title: "Choose this device's encrypted pending custody",
    filters: [{ name: "Ion pending device", extensions: ["ionpair"] }],
  });
  if (typeof pendingPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;
  const responseDirectory = await open({
    multiple: false,
    directory: true,
    title: "Choose the public pairing response folder",
  });
  if (typeof responseDirectory !== "string") return null;
  const vaultPath = await save({
    title: "Create this device's root-free Ion vault",
    defaultPath: "ion-device.ionvault",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;

  return invoke<RecoveredIdentitySnapshot>("complete_device_pairing", {
    pendingPath,
    credentialPath,
    responseDirectory,
    vaultPath,
  });
}

export async function exportAndroidPairingContinuityCapsule(): Promise<AndroidPairingCapsuleExportSnapshot | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the Ion vault whose public continuity will be shared",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate credential for authentication only",
  });
  if (typeof credentialPath !== "string") return null;
  const outputPath = await save({
    title: "Create the public Android continuity file",
    defaultPath: "ion-android-public-continuity.json",
    filters: [{ name: "Ion Android pairing", extensions: ["json"] }],
  });
  if (typeof outputPath !== "string") return null;

  const snapshot = await invoke<unknown>(
    "export_android_pairing_continuity_capsule",
    { vaultPath, credentialPath, outputPath },
  );
  return parseAndroidPairingCapsuleExportSnapshot(snapshot);
}

export async function packAndroidPairingResponseCapsule(): Promise<AndroidPairingCapsuleExportSnapshot | null> {
  requireNativeBridge();
  const responseDirectory = await open({
    multiple: false,
    directory: true,
    title: "Choose the approved public pairing response folder",
  });
  if (typeof responseDirectory !== "string") return null;
  const outputPath = await save({
    title: "Create the public Android response file",
    defaultPath: "ion-android-pairing-response.json",
    filters: [{ name: "Ion Android pairing", extensions: ["json"] }],
  });
  if (typeof outputPath !== "string") return null;

  const snapshot = await invoke<unknown>("pack_android_pairing_response_capsule", {
    responseDirectory,
    outputPath,
  });
  return parseAndroidPairingCapsuleExportSnapshot(snapshot);
}

export async function loadAndroidPairingSnapshot(): Promise<AndroidPairingSnapshot> {
  requireNativeBridge();
  return invoke<AndroidPairingSnapshot>("android_pairing_snapshot");
}

export async function beginAndroidPairing(): Promise<AndroidPairingBeginResult> {
  requireNativeBridge();
  return invoke<AndroidPairingBeginResult>("begin_android_pairing");
}

export async function exportAndroidPairingRequest(): Promise<AndroidPairingExportResult> {
  requireNativeBridge();
  return invoke<AndroidPairingExportResult>("export_android_pairing_request");
}

export async function completeAndroidPairing(): Promise<AndroidPairingCompletionResult> {
  requireNativeBridge();
  return invoke<AndroidPairingCompletionResult>("complete_android_pairing");
}

export async function unlockAndroidPairing(): Promise<AndroidPairingUnlockResult> {
  requireNativeBridge();
  return invoke<AndroidPairingUnlockResult>("unlock_android_pairing");
}

export async function prepareDeviceRevocation(
  delegationEventId: string,
): Promise<PreparedDeviceRevocation | null> {
  requireNativeBridge();
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the root-bearing Ion vault",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose its separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;

  return invoke<PreparedDeviceRevocation>("prepare_device_revocation", {
    vaultPath,
    credentialPath,
    delegationEventId,
  });
}

export async function confirmDeviceRevocation(summaryId: string): Promise<RecoveredIdentitySnapshot> {
  requireNativeBridge();
  return invoke<RecoveredIdentitySnapshot>("confirm_device_revocation", { summaryId });
}

export async function cancelPendingOperation(): Promise<void> {
  if (!hasNativeBridge()) return;
  await invoke<void>("cancel_pending_operation");
}

export async function inspectRecoveryMaterial(): Promise<RecoveredIdentitySnapshot | null> {
  if (!hasNativeBridge()) return null;
  const vaultPath = await open({
    multiple: false,
    directory: false,
    title: "Choose encrypted Ion recovery material",
    filters: [{ name: "Ion vault", extensions: ["ionvault"] }],
  });
  if (typeof vaultPath !== "string") return null;
  const credentialPath = await open({
    multiple: false,
    directory: false,
    title: "Choose the separate opaque credential file",
  });
  if (typeof credentialPath !== "string") return null;
  const snapshot=await invoke<RecoveredIdentitySnapshot>("inspect_recovery", {vaultPath,credentialPath});
  useSigner({vaultPath,credentialPath},snapshot);
  return snapshot;
}

export function recoveryFailureCode(error: unknown): string {
  if (typeof error === "object" && error !== null && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return "recovery_inspection_failed_closed";
}

export async function loadRuntimeSnapshots(): Promise<RuntimeSnapshots> {
  if (!hasNativeBridge()) {
    return fallbackSnapshots;
  }

  try {
    const [capabilities, diagnostics, providers, session] = await Promise.all([
      invoke<RuntimeSnapshots["capabilities"]>("capability_snapshot"),
      invoke<RuntimeSnapshots["diagnostics"]>("diagnostic_reference_snapshot"),
      invoke<RuntimeSnapshots["providers"]>("provider_snapshot"),
      invoke<RuntimeSnapshots["session"]>("client_session_snapshot"),
    ]);
    return { capabilities, diagnostics, providers, session };
  } catch {
    const android = /Android/i.test(navigator.userAgent);
    return {
      ...fallbackSnapshots,
      capabilities: {
        ...fallbackSnapshots.capabilities,
        runtime_surface: android ? "android_read_only_truth_shell" : "browser_fallback",
        source: android
          ? "Android native snapshot failed; mobile actions remain fail-closed"
          : "embedded boundary snapshot; native bridge call failed closed",
      },
    };
  }
}
