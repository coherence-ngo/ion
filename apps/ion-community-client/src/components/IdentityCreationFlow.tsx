import { HardDrive, KeyRound, ShieldCheck } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  cancelPendingOperation,
  confirmIdentityCreation,
  hasNativeBridge,
  prepareNewIdentity,
} from "../bridge/ionBridge";
import { operationFailureMessage } from "../domain/clientOperations";
import type { PreparedIdentityCreation, RecoveredIdentitySnapshot } from "../domain/types";
import { Notice } from "./Notice";
import { SigningReviewCard } from "./SigningReviewCard";

interface IdentityCreationFlowProps {
  onApplied: (identity: RecoveredIdentitySnapshot) => void;
}

export function IdentityCreationFlow({ onApplied }: IdentityCreationFlowProps) {
  const [prepared, setPrepared] = useState<PreparedIdentityCreation | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const native = hasNativeBridge();

  useEffect(() => () => {
    void cancelPendingOperation().catch(() => undefined);
  }, []);

  const prepare = async () => {
    setBusy(true);
    setFailure(null);
    try {
      await cancelPendingOperation();
      const next = await prepareNewIdentity();
      if (next) setPrepared(next);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    setBusy(true);
    try {
      await cancelPendingOperation();
      setPrepared(null);
      setConfirmed(false);
      setFailure(null);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const apply = async () => {
    if (!prepared || !confirmed) return;
    setBusy(true);
    setFailure(null);
    try {
      const identity = await confirmIdentityCreation(prepared.signingReview.summaryId);
      onApplied(identity);
    } catch (error) {
      // A matching confirmation consumes the native preparation before its
      // fallible storage work. Never leave a review that may now be stale.
      setPrepared(null);
      setConfirmed(false);
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  if (prepared) {
    return (
      <div class="operation-stack">
        <SigningReviewCard
          review={prepared.signingReview}
          fields={[
            { label: "Signature purpose", value: "Authorize the first device delegation only" },
            { label: "Local prerequisite outside this SummaryId", value: "The identity genesis was already signed locally; its bytes are not part of the displayed delegation payload" },
            { label: "IdentityId", value: prepared.signingReview.issuerIdentity ?? "Unavailable" },
            { label: "Root signing key", value: prepared.signingReview.signingKeyRef ?? "Unavailable" },
            { label: "New device key", value: prepared.signingReview.deviceKeyId ?? "Unavailable" },
            { label: "Device public key", value: prepared.signingReview.devicePublicKeyHex ?? "Unavailable" },
            { label: "Delegated actions", value: prepared.signingReview.permittedEventKinds?.join("\n") ?? "None" },
            { label: "Authority scope", value: prepared.signingReview.scope ?? "No narrower scope" },
            { label: "Expiry", value: prepared.signingReview.expiresAtMs ? new Date(prepared.signingReview.expiresAtMs).toLocaleString() : "No declared expiry" },
            { label: "Encrypted vault", value: prepared.vaultPathLabel },
            { label: "Separate credential", value: prepared.credentialPathLabel },
            { label: "Provider contact", value: "None" },
          ]}
          warning={prepared.warning}
          confirmed={confirmed}
          applying={busy}
          onConfirmed={setConfirmed}
          onApply={apply}
          onCancel={cancel}
          expectedImpact="high_impact"
          expectedKind="key.delegate"
          reviewTitle="Approve your first device"
          confirmationNote="I approve this device permission under the displayed review ID. My identity record was signed separately. The vault is saved after confirmation."
          applyLabel="Approve device and save vault"
          applyingLabel="Signing the delegation and creating the vault…"
          cancelLabel="Cancel review"
        />
        {failure ? <Notice title="Identity creation not applied" tone="danger">{failure}</Notice> : null}
      </div>
    );
  }

  return (
    <div class="operation-stack">
      <section class="creation-panel" aria-labelledby="creation-title">
        <div class="creation-panel__intro">
          <span class="empty-state__icon"><ShieldCheck size={28} strokeWidth={1.5} aria-hidden="true" /></span>
          <div>
            <h2 id="creation-title">Create an identity on this device</h2>
            <p>Choose where to save two files. You can add your public name later.</p>
          </div>
        </div>
        <div class="custody-pair">
          <div><HardDrive size={19} aria-hidden="true" /><strong>Encrypted .ionvault</strong><span>Holds your encrypted keys and identity records.</span></div>
          <div><KeyRound size={19} aria-hidden="true" /><strong>Separate credential</strong><span>Unlocks the vault. Keep this file separately.</span></div>
        </div>
        <button class="primary-button" disabled={!native || busy} onClick={prepare}>
          {busy ? "Preparing your review…" : "Choose save locations"}
        </button>
        <small aria-live="polite">
          {native
            ? "Choosing locations signs your first identity record. You’ll review this device’s permissions before saving the vault. Existing files stay intact."
            : "Open the installed app to create an identity."}
        </small>
      </section>
      <Notice title="Your keys stay here">
        Creating an identity works offline. You decide what to share later.
      </Notice>
      {failure ? <Notice title="Identity creation unavailable" tone="danger">{failure}</Notice> : null}
    </div>
  );
}
