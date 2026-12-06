import {
  CheckCircle2,
  Download,
  FileKey2,
  Fingerprint,
  RefreshCw,
  ShieldAlert,
  Smartphone,
} from "lucide-preact";
import { useState } from "preact/hooks";
import {
  beginAndroidPairing,
  completeAndroidPairing,
  exportAndroidPairingRequest,
  unlockAndroidPairing,
} from "../bridge/ionBridge";
import { hasVerifiedAndroidDeviceCustody } from "../domain/androidPairing";
import type { AndroidPairingSnapshot } from "../domain/types";
import { Notice } from "./Notice";
import { StatusBadge } from "./StatusBadge";

interface AndroidPairingFlowProps {
  snapshot: AndroidPairingSnapshot | null;
  snapshotLoadFailed: boolean;
  onSnapshotChange: (snapshot: AndroidPairingSnapshot) => void;
  onRefresh: () => Promise<void>;
}

function failureMessage(error: unknown): string {
  const code =
    typeof error === "object" && error !== null && "code" in error
      ? (error as { code?: unknown }).code
      : null;
  switch (code) {
    case "mobile_custody_operation_busy":
      return "Another native custody step just ran or is still open. Wait a moment, then try again.";
    case "mobile_custody_unavailable":
    case "mobile_document_unavailable":
      return "The native custody check or user-mediated step did not complete. No new custody claim is being made, and any previously committed custody was left unchanged.";
    case "mobile_custody_recovery_required":
      return "Ion found an ambiguous local custody state and stopped. Do not create another request on this phone; review the device from root custody before replacement.";
    case "android_pairing_continuity_capsule_rejected":
    case "android_pairing_initial_continuity_bounds_rejected":
      return "That continuity document did not pass the closed Android pairing checks. No device key was committed.";
    case "android_pairing_response_capsule_rejected":
    case "android_pairing_response_request_mismatch":
      return "That response did not verify for this exact request, identity, and device key. Pending custody remains unchanged.";
    default:
      return "The native pairing boundary refused this step without exposing private detail. Refresh the local state before retrying.";
  }
}

function backingLabel(snapshot: AndroidPairingSnapshot): string {
  switch (snapshot.platform.keystoreBacking) {
    case "hardware":
      return "Hardware-reported Android Keystore";
    case "software_or_emulator":
      return "Software or emulator backing";
    case "not_applicable":
      return "Not applicable";
    default:
      return "Not checked in this view";
  }
}

export function AndroidPairingFlow({
  snapshot,
  snapshotLoadFailed,
  onSnapshotChange,
  onRefresh,
}: AndroidPairingFlowProps) {
  const [busy, setBusy] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const run = async (
    label: string,
    action: () => Promise<{ snapshot: AndroidPairingSnapshot }>,
    message: string,
  ) => {
    setBusy(label);
    setFailure(null);
    setSuccess(null);
    try {
      const result = await action();
      onSnapshotChange(result.snapshot);
      setSuccess(message);
    } catch (error) {
      setFailure(failureMessage(error));
      try {
        await onRefresh();
      } catch {
        // The action's stable failure remains the useful result.
      }
    } finally {
      setBusy(null);
    }
  };

  const retryRefresh = async () => {
    setBusy("refresh");
    setFailure(null);
    setSuccess(null);
    try {
      await onRefresh();
      setSuccess("The fixed local storage and Android Keystore comparison completed.");
    } catch (error) {
      setFailure(failureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  if (!snapshot) {
    return (
      <div class="operation-stack">
        <section class="ceremony-panel" aria-labelledby="android-pairing-loading">
          <div class="ceremony-panel__heading">
            <span class="empty-state__icon"><RefreshCw size={25} aria-hidden="true" /></span>
            <div>
              <span class="eyebrow">Native custody</span>
              <h2 id="android-pairing-loading">
                {snapshotLoadFailed ? "Restart check unavailable" : "Waiting for the restart check"}
              </h2>
            </div>
          </div>
          <p>
            {snapshotLoadFailed
              ? "The fixed local files and Android Keystore inventory did not yield a complete secret-free comparison. No custody, root-absence, key-count, or authority claim is being made."
              : "Ion has not yet received a complete secret-free comparison of its fixed local files and Android Keystore alias inventory."}
          </p>
          <button class="secondary-button" disabled={Boolean(busy)} onClick={() => void retryRefresh()}>
            {busy === "refresh" ? "Checking fixed custody state…" : "Check again"}
          </button>
        </section>
        {failure ? <Notice title="Couldn’t check the saved key" tone="danger">{failure}</Notice> : null}
      </div>
    );
  }

  if (snapshot.lifecycle === "recovery_required") {
    return (
      <div class="operation-stack">
        <Notice title="Couldn’t verify this phone" tone="danger">
          Local custody and Android Keystore no longer form one unambiguous pair. Ion will not delete residue, regenerate a seed, choose a newest file, or silently create a replacement request.
        </Notice>
        <section class="ceremony-panel">
          <div class="ceremony-panel__heading">
            <span class="empty-state__icon"><ShieldAlert size={27} aria-hidden="true" /></span>
            <div><span class="eyebrow">Recovery required</span><h2>Check this device using your main key</h2></div>
          </div>
          <p>If its request may have been approved, inspect and revoke that exact device from a root-holding installation before treating any future phone as a replacement. Local forgetting and automatic repair are deliberately unavailable in this version.</p>
        </section>
      </div>
    );
  }

  const request = snapshot.request;
  const pending = snapshot.lifecycle === "ready_locked" && snapshot.phase === "pending";
  const active = snapshot.lifecycle === "ready_locked" && snapshot.phase === "active";
  const verifiedThisProcess = hasVerifiedAndroidDeviceCustody(snapshot);
  const provisioning = snapshot.lifecycle === "provisioning" || Boolean(busy);

  return (
    <div class="operation-stack">
      <section class="ceremony-result" aria-labelledby="android-pairing-state">
        <span class="ceremony-result__icon">
          {verifiedThisProcess ? <CheckCircle2 size={27} aria-hidden="true" /> : <Smartphone size={27} aria-hidden="true" />}
        </span>
        <div>
          <span class="eyebrow">Installation B · Android</span>
          <h2 id="android-pairing-state">
            {snapshot.lifecycle === "absent"
              ? "Ready to create this phone’s own device key"
              : pending
                ? "Request pending root-side review"
                : active
                  ? verifiedThisProcess
                    ? "Root-free device custody verified for this invocation"
                    : "Active custody record is locked"
                  : "Native custody step in progress"}
          </h2>
          <p>
            {snapshot.lifecycle === "absent"
              ? "Ion found no pairing custody in its fixed no-backup directory. This is local installation state—not Ion authority, recovery, completeness, membership, or human consent."
              : snapshot.warning}
          </p>
        </div>
        <StatusBadge tone={verifiedThisProcess ? "positive" : pending ? "warning" : active ? "neutral" : "informational"}>
          {verifiedThisProcess
            ? "root-free verified"
            : active
              ? "active · not reverified"
              : snapshot.lifecycle === "ready_locked"
                ? snapshot.phase
                : snapshot.lifecycle}
        </StatusBadge>
        {request ? (
          <dl class="ceremony-result__facts">
            <div><dt>IdentityId</dt><dd><code>{request.identityId}</code></dd></div>
            <div><dt>RequestId</dt><dd><code>{request.requestId}</code></dd></div>
            <div><dt>Device KeyId</dt><dd><code>{request.deviceKeyId}</code></dd></div>
            <div><dt>Requested actions</dt><dd>{request.permittedEventKinds.join(", ")}</dd></div>
            <div><dt>Scope</dt><dd>{request.scope ?? "No narrower scope"}</dd></div>
            <div><dt>Expiry</dt><dd>{request.expiresAtMs ? new Date(request.expiresAtMs).toLocaleString() : "No declared expiry"}</dd></div>
            <div><dt>Keystore backing</dt><dd>{backingLabel(snapshot)}</dd></div>
            <div><dt>Root secret on this phone</dt><dd>{verifiedThisProcess ? "Verified absent" : "Not reverified while locked"}</dd></div>
            <div><dt>Local device secrets</dt><dd>{verifiedThisProcess ? "Exactly one verified" : "Not reverified while locked"}</dd></div>
            {snapshot.delegationEventId ? <div><dt>Delegation EventId</dt><dd><code>{snapshot.delegationEventId}</code></dd></div> : null}
          </dl>
        ) : null}
      </section>

      {snapshot.lifecycle === "absent" ? (
        <section class="ceremony-panel" aria-labelledby="android-begin-title">
          <div class="ceremony-panel__heading">
            <span class="empty-state__icon"><FileKey2 size={27} aria-hidden="true" /></span>
            <div><span class="eyebrow">Step 1 · proof only</span><h2 id="android-begin-title">Open your public identity file</h2></div>
          </div>
          <p>The native picker accepts one bounded public continuity capsule. Rust reconstructs it before drawing randomness; a strong biometric then protects the new opaque vault credential. No root secret is imported.</p>
          <button
            class="primary-button"
            disabled={provisioning}
            onClick={() => void run("begin", beginAndroidPairing, "Pending device custody was created. Export the exact public request for root-side review.")}
          >
            {busy === "begin" ? "Creating protected custody…" : "Choose continuity and create request"}
          </button>
        </section>
      ) : null}

      {pending ? (
        <div class="android-pairing-actions">
          <section class="ceremony-panel" aria-labelledby="android-export-title">
            <div class="ceremony-panel__heading">
              <span class="empty-state__icon"><Download size={26} aria-hidden="true" /></span>
              <div><span class="eyebrow">Step 2 · public handoff</span><h2 id="android-export-title">Save the pairing request</h2></div>
            </div>
            <p>Ion writes through the system document picker, closes, reopens, and byte-compares the result. Observation is not a durability or approval claim.</p>
            <button
              class="primary-button"
              disabled={provisioning}
              onClick={() => void run("export", exportAndroidPairingRequest, "The exact request was written and observed on reopen. Move that public file to the root-holding installation.")}
            >
              {busy === "export" ? "Writing and checking…" : "Export pairing request"}
            </button>
          </section>
          <section class="ceremony-panel" aria-labelledby="android-complete-title">
            <div class="ceremony-panel__heading">
              <span class="empty-state__icon"><Fingerprint size={26} aria-hidden="true" /></span>
              <div><span class="eyebrow">Step 3 · response returned</span><h2 id="android-complete-title">Verify and complete</h2></div>
            </div>
            <p>Choose the public response capsule. Ion verifies it before biometric authentication, then reconstructs exactly one active device delegation into a root-free vault.</p>
            <button
              class="primary-button"
              disabled={provisioning}
              onClick={() => void run("complete", completeAndroidPairing, "This phone now holds one verified device secret and no root secret. Authoring remains deliberately disabled.")}
            >
              {busy === "complete" ? "Reconstructing root-free custody…" : "Choose response and complete"}
            </button>
          </section>
        </div>
      ) : null}

      {active ? (
        <section class="ceremony-panel" aria-labelledby="android-unlock-title">
          <div class="ceremony-panel__heading">
            <span class="empty-state__icon"><Fingerprint size={27} aria-hidden="true" /></span>
            <div><span class="eyebrow">Bounded verification</span><h2 id="android-unlock-title">Unlock and check this phone</h2></div>
          </div>
          <p>This opens the device-only vault only long enough to prove the retained request, exact delegation, root absence, and one local device secret. It retains no session and enables no signer.</p>
          <button
            class="primary-button"
            disabled={provisioning}
            onClick={() => void run("unlock", unlockAndroidPairing, "Biometric authentication reopened and reverified this root-free vault. No signing session was retained.")}
          >
            {busy === "unlock" ? "Authenticating and verifying…" : "Verify local custody"}
          </button>
        </section>
      ) : null}

      {success ? <Notice title="Pairing step complete">{success}</Notice> : null}
      {failure ? <Notice title="Pairing step failed" tone="danger">{failure}</Notice> : null}
      <Notice title="Approval still happens elsewhere" tone="warning">
        A biometric result, exported file, silence, elapsed time, or successful reconstruction is not consent. The root-holding installation must separately exact-review and approve this RequestId and device key.
      </Notice>
    </div>
  );
}
