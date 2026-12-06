import type {
  AndroidPairingCapsuleExportSnapshot,
  RecoveredDeviceSnapshot,
  RecoveredIdentitySnapshot,
  SigningReview,
} from "./types";

const encoder = new TextEncoder();

export type ExpectedSigningImpact = "ordinary" | "high_impact";

export interface SigningReviewAssessment {
  classification: ExpectedSigningImpact | "unsupported";
  label: string;
  issue: string | null;
}

const digestPattern = /^[0-9a-f]{64}$/i;
const nonEmptyEvenHexPattern = /^(?:[0-9a-f]{2})+$/i;
const canonicalDigestPattern = /^[0-9a-f]{64}$/;
const androidCapsuleSnapshotKeys = [
  "byteLength",
  "capsuleKind",
  "capsuleSchema",
  "delegationEventId",
  "eventCount",
  "fileLabel",
  "identityId",
  "requestId",
  "schema",
  "sha256",
  "warning",
] as const;
const continuityCapsuleWarning = "This file contains public exact Ion event evidence which may correlate an identity and its history. It contains no secret and is not proof of completeness, authority, current state, provider custody, membership, or recovery.";
const responseCapsuleWarning = "This public wrapper and metadata transport exact Ion event evidence for device pairing. They are not authority or signing-review material; authority must be rederived from the exact signed events and reconstructed continuity.";

function rejectAndroidCapsuleSnapshot(): never {
  throw { code: "android_pairing_capsule_state_uncertain" };
}

export function parseAndroidPairingCapsuleExportSnapshot(
  value: unknown,
): AndroidPairingCapsuleExportSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return rejectAndroidCapsuleSnapshot();
  }
  const snapshot = value as Record<string, unknown>;
  const keys = Object.keys(snapshot).sort();
  if (
    keys.length !== androidCapsuleSnapshotKeys.length
    || keys.some((key, index) => key !== androidCapsuleSnapshotKeys[index])
    || snapshot.schema !== "ion-community-client-android-pairing-capsule-export/1"
    || typeof snapshot.identityId !== "string"
    || !canonicalDigestPattern.test(snapshot.identityId)
    || !Number.isSafeInteger(snapshot.eventCount)
    || (snapshot.eventCount as number) < 1
    || (snapshot.eventCount as number) > 256
    || !Number.isSafeInteger(snapshot.byteLength)
    || (snapshot.byteLength as number) < 1
    || (snapshot.byteLength as number) > 25_165_824
    || typeof snapshot.sha256 !== "string"
    || !canonicalDigestPattern.test(snapshot.sha256)
    || typeof snapshot.fileLabel !== "string"
    || Array.from(snapshot.fileLabel).length < 1
    || Array.from(snapshot.fileLabel).length > 128
  ) {
    return rejectAndroidCapsuleSnapshot();
  }
  if (
    snapshot.capsuleKind === "continuity"
    && snapshot.capsuleSchema === "ion-client-public-continuity-capsule/1"
    && snapshot.requestId === null
    && snapshot.delegationEventId === null
    && snapshot.warning === continuityCapsuleWarning
    && (snapshot.eventCount as number) <= 127
  ) {
    return snapshot as unknown as AndroidPairingCapsuleExportSnapshot;
  }
  if (
    snapshot.capsuleKind === "response"
    && snapshot.capsuleSchema === "ion-client-device-pairing-response-capsule/1"
    && typeof snapshot.requestId === "string"
    && canonicalDigestPattern.test(snapshot.requestId)
    && typeof snapshot.delegationEventId === "string"
    && canonicalDigestPattern.test(snapshot.delegationEventId)
    && snapshot.warning === responseCapsuleWarning
  ) {
    return snapshot as unknown as AndroidPairingCapsuleExportSnapshot;
  }
  return rejectAndroidCapsuleSnapshot();
}

/**
 * Treat native review JSON as untrusted at the WebView boundary. In particular,
 * an unknown or mismatched impact must never be presented as an ordinary event.
 */
export function assessSigningReview(
  review: SigningReview,
  expectedImpact: ExpectedSigningImpact,
  expectedKind: string,
): SigningReviewAssessment {
  const classification = review.impact === 0
    ? "ordinary"
    : review.impact === 1
      ? "high_impact"
      : "unsupported";

  if (classification === "unsupported") {
    return {
      classification,
      label: "Unsupported impact — confirmation blocked",
      issue: "The native review returned an unknown impact classification. Discard it and update the application before continuing.",
    };
  }

  if (classification !== expectedImpact) {
    return {
      classification,
      label: classification === "high_impact" ? "High-impact authority change" : "Ordinary authored mutation",
      issue: "The review impact does not match this operation. Confirmation is blocked; discard this review and inspect the native application.",
    };
  }

  if (review.kind !== expectedKind) {
    return {
      classification,
      label: classification === "high_impact" ? "High-impact authority change" : "Ordinary authored mutation",
      issue: "The event kind does not match this operation. Confirmation is blocked; discard this review and inspect the native application.",
    };
  }

  if (
    !digestPattern.test(review.summaryId) ||
    !digestPattern.test(review.payloadSha256) ||
    !digestPattern.test(review.signatureStructureSha256) ||
    !nonEmptyEvenHexPattern.test(review.payloadHex) ||
    !nonEmptyEvenHexPattern.test(review.signatureStructureHex) ||
    !Number.isSafeInteger(review.authoredAtMs) ||
    review.authoredAtMs < 0
  ) {
    return {
      classification,
      label: classification === "high_impact" ? "High-impact authority change" : "Ordinary authored mutation",
      issue: "The native review omitted or malformed an exact byte string, digest, SummaryId, or authored-time claim. Confirmation is blocked.",
    };
  }

  return {
    classification,
    label: classification === "high_impact" ? "High-impact authority change" : "Ordinary authored mutation",
    issue: null,
  };
}

export function profileDraftIssue(displayName: string, biography: string): string | null {
  const nameBytes = encoder.encode(displayName).byteLength;
  const biographyBytes = encoder.encode(biography).byteLength;
  if (displayName.trim().length === 0) return "Display name cannot be empty.";
  if (nameBytes > 128) return "Display name exceeds the 128-byte protocol bound.";
  if (biographyBytes > 2_048) return "Biography exceeds the 2,048-byte protocol bound.";
  return null;
}

/**
 * The snapshot-visible half of the native eligibility path
 * (components/ion-client-engine prepare_profile_update → one_local_active_device):
 * one settled reconstruction, an updatable profile state, and the locally
 * held active devices. The native path additionally binds each local secret to
 * its exact delegation_event_id; that binding is not visible in a snapshot and
 * is decided authoritatively by native preparation and confirmation.
 */
function localActiveDevices(identity: RecoveredIdentitySnapshot): RecoveredDeviceSnapshot[] {
  if (identity.reconstruction_state !== "authoritative_within_scope") return [];
  if (
    identity.profile.state !== "unobserved"
    && identity.profile.state !== "authoritative_within_scope"
  ) {
    return [];
  }
  return identity.devices.filter(
    (device) =>
      device.authoritative &&
      !device.revoked &&
      device.state === "authoritative_within_scope" &&
      device.secret_present_on_this_installation,
  );
}

export function localProfileSignerIssue(identity: RecoveredIdentitySnapshot): string | null {
  if (identity.reconstruction_state !== "authoritative_within_scope") {
    return "This snapshot is not one settled authoritative reconstruction, so no profile.update signature can be prepared from it.";
  }
  if (
    identity.profile.state !== "unobserved"
    && identity.profile.state !== "authoritative_within_scope"
  ) {
    return "The public profile state is conflicting, unsupported, or unverified, so it cannot be replaced from this snapshot yet.";
  }
  const devices = localActiveDevices(identity);
  if (devices.length !== 1) {
    return `Profile mutation requires exactly one locally held active device; this snapshot reports ${devices.length}.`;
  }
  if (!devices[0].permitted_event_kinds.includes("profile.update")) {
    return "The locally held active device is not permitted to sign profile.update events.";
  }
  return null;
}

/**
 * The one locally held active device permitted to sign "profile.update",
 * identified by its delegation_event_id and key_id — the same pair the native
 * confirm path uses to select the signing secret. Null when the snapshot does
 * not show exactly one eligible signer.
 */
export function localProfileSigner(
  identity: RecoveredIdentitySnapshot,
): RecoveredDeviceSnapshot | null {
  const devices = localActiveDevices(identity);
  if (devices.length !== 1) return null;
  if (!devices[0].permitted_event_kinds.includes("profile.update")) return null;
  return devices[0];
}

export function hasLocalProfileSigner(identity: RecoveredIdentitySnapshot): boolean {
  return localProfileSignerIssue(identity) === null;
}

export interface HeldProfileReviewCustody {
  identityId: string;
  profileEventId: string | null;
  signerDelegationEventId: string;
  signerKeyId: string;
}

/**
 * The custody facts a prepared profile review is bound to, captured from the
 * identity snapshot it was prepared against: the identity, the current profile
 * event (the native confirm path rejects a changed profile event as
 * stale_prepared_operation), and the eligible local signing device by
 * delegation_event_id and key_id. Null when no eligible signer is visible.
 */
export function heldProfileReviewCustody(
  identity: RecoveredIdentitySnapshot,
): HeldProfileReviewCustody | null {
  const signer = localProfileSigner(identity);
  if (!signer) return null;
  return {
    identityId: identity.identity_id,
    profileEventId: identity.profile.event_id,
    signerDelegationEventId: signer.delegation_event_id,
    signerKeyId: signer.key_id,
  };
}

/**
 * Semantic staleness for a held profile review: stale when the identity, the
 * current profile event, or the eligible local signing device changed. Equal
 * custody content in a fresh snapshot object is not stale. The native boundary
 * still re-checks the vault bytes authoritatively at confirmation.
 */
export function heldProfileReviewIsStale(
  held: HeldProfileReviewCustody,
  identity: RecoveredIdentitySnapshot,
): boolean {
  if (held.identityId !== identity.identity_id) return true;
  if (held.profileEventId !== identity.profile.event_id) return true;
  const signer = localProfileSigner(identity);
  return (
    signer === null ||
    signer.delegation_event_id !== held.signerDelegationEventId ||
    signer.key_id !== held.signerKeyId
  );
}

export type ProfileOperationStage = "prepare" | "apply" | "discard";

export interface ProfileOperationFailureNotice {
  title: string;
  guidance: string;
}

/**
 * Truthful failure labelling per failed stage. A failed discard never claims an
 * apply was attempted, and a failed apply never claims the review is still
 * held: native confirmation consumes the review before storage work.
 */
export function profileOperationFailureNotice(
  stage: ProfileOperationStage,
): ProfileOperationFailureNotice {
  switch (stage) {
    case "discard":
      return {
        title: "Profile review not discarded",
        guidance: "The native boundary did not release the held review, so it remains active. Nothing was signed or saved, and your display name and biography draft is preserved exactly as typed. Discard it again before preparing another operation.",
      };
    case "apply":
      return {
        title: "Profile update not applied",
        guidance: "Your display name and biography draft is preserved exactly as typed; prepare a fresh review to continue.",
      };
    case "prepare":
      return {
        title: "Profile review unavailable",
        guidance: "No review is held and nothing was signed or saved.",
      };
  }
}

export function pairingIdentityIssue(identityId: string): string | null {
  if (identityId.length === 0) return "Enter the IdentityId this new device will join.";
  if (!/^[0-9a-f]{64}$/i.test(identityId)) {
    return "IdentityId must be exactly 64 hexadecimal characters.";
  }
  return null;
}

export function isDeviceActive(device: RecoveredDeviceSnapshot): boolean {
  return (
    device.authoritative && !device.revoked && device.state === "authoritative_within_scope"
  );
}

export function canPrepareDeviceRevocation(
  identity: RecoveredIdentitySnapshot,
  device: RecoveredDeviceSnapshot,
): boolean {
  return (
    identity.root_secret_present_on_this_installation &&
    identity.reconstruction_state === "authoritative_within_scope" &&
    identity.devices.filter(isDeviceActive).length > 1 &&
    isDeviceActive(device)
  );
}

export function operationFailureMessage(error: unknown): string {
  const code = operationFailureCode(error);
  switch (code) {
    case "native_bridge_required":
      return "This operation is available only in the native Ion application.";
    case "identity_destination_rejected":
    case "credential_creation_rejected":
      return "The two custody destinations were not accepted. No existing file was overwritten.";
    case "credential_state_uncertain":
      return "The credential file may have been created, but its durable state could not be proved. Do not reuse that path; choose a fresh destination.";
    case "profile_preparation_rejected":
      return "The exact operation could not be prepared from this local custody state.";
    case "receipt_already_signed":
      return "This acknowledgment is already signed. Export the public events to share it.";
    case "receipt_identity_mismatch":
      return "Choose the vault for the receiver named in this request.";
    case "text_publication_preparation_rejected":
      return "The exact text event could not be prepared from this local custody state.";
    case "image_input_rejected":
      return "The chosen image was unavailable, changed while opening, exceeded its bound, or was not an accepted static PNG. No preview or signing review was accepted.";
    case "image_publication_preparation_rejected":
      return "The exact image-manifest review could not be prepared from this local custody and sanitized image state.";
    case "image_manifest_confirmation_rejected":
      return "The image-manifest SummaryId could not safely advance to the linked text review. No completed image post was accepted.";
    case "image_text_confirmation_rejected":
      return "The linked text SummaryId could not safely complete the image post. No completed local result was accepted.";
    case "local_authorship_committed_queue_recovery_required":
      return "The exact event and updated vault were committed, but the local queue could not be proved. Do not sign this text again; inspect and recover the queue first.";
    case "committed_media_recovery_required":
      return "The exact image events and vault may already be committed, but the matching local media evidence could not be proved. Do not sign this image post again; recover the local queue and media store first.";
    case "local_media_input_rejected":
      return "The local image evidence could not be safely matched to this authenticated custody state.";
    case "local_queue_input_rejected":
      return "The selected custody could not be authenticated for local queue inspection.";
    case "local_queue_recovery_required":
      return "The local queue is missing, inconsistent, changed during inspection, or needs recovery. No queue state was accepted.";
    case "public_event_export_selection_rejected":
      return "Choose a new folder path whose parent is an existing local folder. Existing destinations are not replaced.";
    case "public_event_export_input_rejected":
      return "The selected custody could not be authenticated for exact public-event export.";
    case "public_event_export_state_uncertain":
      return "The public-event folder may have been created, but its complete durable state could not be proved. Inspect it before choosing a fresh destination.";
    case "publication_bundle_selection_rejected":
      return "Choose a new publication-bundle folder path whose parent is an existing local folder. Existing destinations are not replaced.";
    case "publication_bundle_input_rejected":
      return "The selected custody, exact events, or local image evidence could not be authenticated for bundle export.";
    case "publication_bundle_state_uncertain":
      return "The publication-bundle folder may have been created, but its complete state could not be proved. Inspect it before choosing a fresh destination.";
    case "continuity_exit_selection_rejected":
      return "Choose a new private continuity-bundle folder whose existing parent is outside the vault sidecars. Existing destinations are never replaced.";
    case "continuity_exit_input_rejected":
      return "The encrypted vault, separate credential, local media, or retained provider evidence could not be authenticated as one exact local custody view.";
    case "continuity_exit_limits_exceeded":
      return "The private continuity export exceeded its bounded delivery-target, provider-file, or aggregate-byte limits before publication. Reduce or archive local delivery evidence, then prepare a fresh export.";
    case "continuity_exit_state_uncertain":
      return "The staged private export could not be proved durable. The destination may be absent, may contain a verified root after rename, or may have been created by another local writer; inspect it and any hidden Ion staging sibling before choosing a fresh destination.";
    case "provider_switch_export_recovery_required":
      return "The replacement provider may already hold the exact event chain, but the post-switch private export was not accepted. Do not repeat the switch blindly: inspect the durable delivery journal and chosen destination, then reconcile before retrying.";
    case "identity_preparation_rejected":
      return "The identity review could not be prepared. A newly generated credential file may remain, but it contains no identity by itself.";
    case "review_confirmation_mismatch":
      return "Confirmation did not match the exact prepared SummaryId. Nothing was applied.";
    case "stale_prepared_operation":
      return "Local state changed after review. Prepare a fresh review before applying.";
    case "storage_state_uncertain":
      return "The local write may have completed, but reopening could not prove its final state. Do not retry this review; recover the vault afresh first.";
    case "storage_commit_rejected":
      return "The atomic local save was rejected. The interface has not accepted an updated identity.";
    case "pending_operation_exists":
    case "pending_operation_unavailable":
      return "Another local review is active or unavailable. Cancel it, then prepare this operation again.";
    case "local_time_rejected":
      return "The local authored-time claim was outside the accepted range. Nothing was signed.";
    case "pairing_selection_rejected":
      return "The selected pairing inputs or destinations were not accepted. No existing file was intentionally replaced.";
    case "pairing_input_rejected":
      return "The public pairing material was unreadable, changed while opening, exceeded its bound, or did not verify.";
    case "pairing_preparation_rejected":
      return "The pairing transition could not be prepared from this exact public evidence and local custody state.";
    case "pairing_output_rejected":
      return "A create-only pairing destination was unavailable. Existing files and folders were not accepted as outputs.";
    case "pairing_output_state_uncertain":
      return "One or more new pairing files may exist, but their durable state could not be proved. Inspect them before choosing fresh destinations.";
    case "pairing_response_publication_uncertain":
      return "The root vault may have advanced, but publication of the public response could not be proved. Do not approve the same request again; inspect the vault and response folder first.";
    case "pairing_completion_rejected":
      return "The response did not exactly match this device's pending custody and public identity evidence. No device vault was accepted.";
    case "android_pairing_capsule_destination_rejected":
      return "Choose a new .json file in an existing local folder. Existing files are never replaced.";
    case "android_pairing_capsule_input_rejected":
      return "The selected custody or approved public response could not be verified and packed as an exact Android handoff file.";
    case "android_pairing_capsule_state_uncertain":
      return "The public handoff file may have been created, but its exact durable bytes could not be proved. Inspect it before choosing a fresh destination.";
    case "android_pairing_capsule_platform_unsupported":
      return "Secure public handoff creation is not implemented on this desktop platform yet. No file was created.";
    case "revocation_preparation_rejected":
      return "This revocation could not be prepared from the selected root custody and exact reconstructed state.";
    case "revocation_target_unsuitable":
      return "That delegation is already revoked, not currently authoritative, or no longer matches the loaded device state.";
    case "provider_endpoint_rejected":
      return "Use a supported loopback provider origin with an explicit port and no path, credentials, query, or fragment.";
    case "remote_provider_not_selected":
      return "Choose and verify one exact signed remote-provider manifest on the Providers screen first.";
    case "remote_provider_platform_unsupported":
      return "Remote HTTPS selection is currently supported only by the Unix desktop application. This platform remained closed.";
    case "remote_provider_manifest_input_rejected":
      return "The selected remote-provider manifest was unavailable, changed while opening, exceeded its bound, or did not name one supported signed HTTPS origin.";
    case "remote_provider_manifest_rejected":
      return "The live remote manifest did not verify against the selected provider identity and exact HTTPS origin. No new remote selection was accepted.";
    case "remote_provider_manifest_substitution":
      return "The live endpoint presented a different provider, key, or manifest than the exact file you selected. The new selection was rejected.";
    case "remote_provider_dns_rejected":
      return "The remote hostname did not resolve to a bounded set of public network addresses. No endpoint was contacted through an accepted route.";
    case "remote_provider_trust_roots_unavailable":
      return "The application could not load its compiled public HTTPS trust roots. No remote connection was accepted.";
    case "remote_provider_transport_unavailable":
      return "The manifest-bound remote HTTPS operation did not return one complete attributable result. No new remote state was accepted.";
    case "remote_provider_deadline_exceeded":
      return "The bounded remote-provider deadline elapsed. No new remote state was accepted.";
    case "remote_provider_operation_in_progress":
      return "Another remote-provider check is still active. Let it finish before starting another.";
    case "remote_provider_state_unavailable":
      return "The in-memory remote-provider selection is unavailable. Select and verify the manifest again.";
    case "provider_manifest_unavailable":
      return "The provider manifest was not available from this device. No current network claim or delivery result was accepted.";
    case "provider_manifest_rejected":
    case "provider_manifest_rollback_rejected":
      return "The signed provider manifest was invalid, unsupported, or failed its successor check. No provider claim was accepted.";
    case "provider_manifest_event_limit_exceeded":
      return "At least one required exact event exceeds this provider's signed per-event limit. No provider target was selected.";
    case "provider_manifest_blob_limit_exceeded":
      return "The exact image blob exceeds this provider's signed per-blob limit. No provider target was selected.";
    case "provider_switch_input_rejected":
      return "The selected local custody or delivery journal could not be authenticated for a provider switch.";
    case "provider_switch_source_rejected":
      return "The selected source target no longer matches the exact authenticated identity, event, ProviderId, ManifestId, and local journal.";
    case "provider_switch_source_unconfirmed":
      return "This is not yet a demonstrated switch source: every required event must already have a verified signed receipt from the current provider.";
    case "provider_switch_same_provider_rejected":
      return "The replacement has the same ProviderId as the source. A manifest or endpoint change inside one provider is not presented as provider replacement.";
    case "provider_switch_review_mismatch":
      return "The confirmed ReviewId no longer matches the exact identity, source journal, replacement manifest, admission, vault inventory, or output destination. Prepare a fresh review.";
    case "provider_switch_review_missing":
      return "The local provider-switch review is no longer present. Prepare it again before confirmation.";
    case "provider_switch_identity_mismatch":
      return "The identity before, replacement delivery, and exported custody did not remain exactly the same. The ceremony stopped without accepting continuation.";
    case "provider_switch_continuation_unverified":
      return "The replacement did not return every exact event and required blob in this checked-now attempt. Some provider writes may have occurred; inspect the delivery journal before retrying.";
    case "provider_negotiation_unavailable":
      return "Current protocol negotiation could not be obtained from the named provider.";
    case "provider_negotiation_rejected":
      return "The provider negotiation did not exactly agree with the verified manifest and required client properties.";
    case "provider_status_unavailable":
      return "No current signed provider status was accepted from this device. No readiness or write claim was recorded.";
    case "provider_status_rejected":
      return "The provider status signature, manifest binding, fields, or validity window did not verify. No service claim was accepted.";
    case "provider_status_not_writable":
      return "The fresh signed provider status does not currently permit a write. Local identity and exact authored bytes are unchanged.";
    case "provider_admission_not_required":
      return "This bounded submission path requires a fresh provider status that explicitly requires provider-local admission.";
    case "provider_admission_input_rejected":
      return "The selected admission file was unavailable, unsafe to read, changed during inspection, or outside its byte and permission bounds.";
    case "provider_admission_rejected":
      return "The provider-local admission did not verify for this provider, identity, route, quota, or current validity window.";
    case "provider_transport_unavailable":
      return "The named provider could not return an attributable result. Reopen the delivery journal and reconcile before another attempt.";
    case "provider_delivery_input_rejected":
    case "provider_delivery_target_rejected":
      return "The selected custody, queued event, or provider target did not match the authenticated delivery journal.";
    case "provider_binding_stale":
      return "The provider binding changed after it was displayed. Re-verify the provider before continuing.";
    case "provider_delivery_state_uncertain":
      return "The local delivery journal may have changed, but its final durable state could not be proved. Reopen it before continuing.";
    case "provider_delivery_recovery_required":
      return "The local provider-delivery journal is missing, inconsistent, unsupported, or requires recovery. No delivery state was accepted.";
    default:
      return "The native operation failed closed. No success has been recorded.";
  }
}

export function operationFailureCode(error: unknown): string {
  if (typeof error === "object" && error !== null && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return "unknown_native_failure";
}
