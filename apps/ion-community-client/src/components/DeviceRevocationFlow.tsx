import { ShieldAlert } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  cancelPendingOperation,
  confirmDeviceRevocation,
  hasNativeBridge,
  prepareDeviceRevocation,
} from "../bridge/ionBridge";
import { canPrepareDeviceRevocation, operationFailureMessage } from "../domain/clientOperations";
import type { RecoveredDeviceSnapshot, RecoveredIdentitySnapshot } from "../domain/types";
import { Notice } from "./Notice";
import { SigningReviewCard } from "./SigningReviewCard";

interface DeviceRevocationFlowProps {
  identity: RecoveredIdentitySnapshot;
  device: RecoveredDeviceSnapshot;
  onApplied: (identity: RecoveredIdentitySnapshot) => void;
  onCancel: () => void;
}

export function DeviceRevocationFlow({
  identity,
  device,
  onApplied,
  onCancel,
}: DeviceRevocationFlowProps) {
  const [prepared, setPrepared] = useState<Awaited<ReturnType<typeof prepareDeviceRevocation>>>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const native = hasNativeBridge();
  const eligible = canPrepareDeviceRevocation(identity, device);

  useEffect(() => () => {
    void cancelPendingOperation().catch(() => undefined);
  }, []);

  const prepare = async () => {
    if (!eligible) return;
    setBusy(true);
    setFailure(null);
    try {
      await cancelPendingOperation();
      const next = await prepareDeviceRevocation(device.delegation_event_id);
      if (next) {
        setPrepared(next);
        setConfirmed(false);
      }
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
      onCancel();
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
      const next = await confirmDeviceRevocation(prepared.signingReview.summaryId);
      setPrepared(null);
      setConfirmed(false);
      onApplied(next);
    } catch (error) {
      setPrepared(null);
      setConfirmed(false);
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  if (prepared) {
    const target = prepared.target;
    return (
      <div class="operation-stack device-revocation-flow">
        <SigningReviewCard
          review={prepared.signingReview}
          fields={[
            { label: "Operation", value: "Ordinary device revocation" },
            { label: "IdentityId", value: prepared.signingReview.issuerIdentity ?? "Unavailable" },
            { label: "Root signing key", value: prepared.signingReview.signingKeyRef ?? "Unavailable" },
            { label: "Root sequence", value: prepared.signingReview.signerSequence?.toString() ?? "Unavailable" },
            { label: "Root predecessor", value: prepared.signingReview.signerPrevious ?? "Genesis root" },
            { label: "Target device KeyId", value: target.keyId },
            { label: "Target delegation EventId", value: target.delegationEventId },
            { label: "Target public key", value: target.publicKeyHex },
            { label: "Accepted device head / checkpoint", value: target.acceptedHead ?? "No observed or accepted device head" },
            { label: "Target secret on this installation", value: target.secretPresentOnThisInstallation ? "Yes — local operations using it will stop" : "No — public evidence only here" },
            { label: "Current target state", value: target.authoritative && !target.revoked ? "Active and authoritative" : target.revoked ? "Already revoked" : "Not authoritative" },
            { label: "History after revocation", value: "Preserved; prior signed events remain attributable" },
          ]}
          warning={prepared.warning}
          confirmed={confirmed}
          applying={busy}
          onConfirmed={setConfirmed}
          onApply={apply}
          onCancel={cancel}
          expectedImpact="high_impact"
          expectedKind="key.revoke"
          reviewTitle="Review this exact device revocation"
          confirmationNote="I understand this high-impact root signature revokes only the displayed delegation, preserves prior history, and cannot erase copied secret material."
          applyLabel="Confirm revocation SummaryId"
          applyingLabel="Revoking this delegation…"
          cancelLabel="Keep device active and discard review"
        />
        {failure ? <Notice title="Revocation not applied" tone="danger">{failure}</Notice> : null}
      </div>
    );
  }

  return (
    <section class="revocation-intent" aria-labelledby="revocation-intent-title">
      <div class="revocation-intent__heading">
        <span class="review-icon"><ShieldAlert size={22} aria-hidden="true" /></span>
        <div><span class="eyebrow">Device permissions</span><h2 id="revocation-intent-title">Revoke this device’s permission</h2></div>
      </div>
      <dl class="review-fields">
        <div><dt>Device KeyId</dt><dd><code>{device.key_id}</code></dd></div>
        <div><dt>Delegation EventId</dt><dd><code>{device.delegation_event_id}</code></dd></div>
        <div><dt>Local secret</dt><dd>{device.secret_present_on_this_installation ? "Present on this installation" : "Not present here"}</dd></div>
        <div><dt>Current state</dt><dd>{device.revoked ? "Revoked" : device.authoritative ? "Active and authoritative" : "Not authoritative"}</dd></div>
      </dl>
      <div class="review-actions">
        <button class="danger-button" disabled={!native || !eligible || busy} onClick={prepare}>
          {busy ? "Preparing exact review…" : "Choose root custody and prepare revocation"}
        </button>
        <button class="secondary-button" disabled={busy} onClick={onCancel}>Keep device active</button>
      </div>
      {!native ? <small>Revocation is disabled in the browser preview. Use the native application.</small> : null}
      {native && !eligible ? <small>This requires settled local root custody, an active authoritative target, and at least one other active device. </small> : null}
      {failure ? <Notice title="Revocation review unavailable" tone="danger">{failure}</Notice> : null}
    </section>
  );
}
