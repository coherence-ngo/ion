import {
  ArrowRight,
  CheckCircle2,
  FileCheck2,
  FileKey2,
  FolderInput,
  KeyRound,
  ShieldCheck,
  Smartphone,
} from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  beginNewDevicePairing,
  cancelPendingOperation,
  completeNewDevicePairing,
  confirmDevicePairingApproval,
  exportAndroidPairingContinuityCapsule,
  hasNativeBridge,
  packAndroidPairingResponseCapsule,
  prepareDevicePairingApproval,
} from "../bridge/ionBridge";
import { operationFailureMessage, pairingIdentityIssue } from "../domain/clientOperations";
import type {
  AndroidPairingCapsuleExportSnapshot,
  BegunDevicePairing,
  PreparedDevicePairingApproval,
  RecoveredIdentitySnapshot,
} from "../domain/types";
import { Notice } from "./Notice";
import { SigningReviewCard } from "./SigningReviewCard";

type PairingLane = "new" | "approve" | "complete";

interface DevicePairingFlowProps {
  identity: RecoveredIdentitySnapshot | null;
  onIdentityChange: (identity: RecoveredIdentitySnapshot) => void;
}

const lanes: Array<{
  id: PairingLane;
  eyebrow: string;
  title: string;
  body: string;
  Icon: typeof Smartphone;
}> = [
  {
    id: "new",
    eyebrow: "New device · first",
    title: "Create a public request",
    body: "Create a new device key on this device. Only the public request file has to leave it.",
    Icon: FileKey2,
  },
  {
    id: "approve",
    eyebrow: "Root device",
    title: "Review and approve",
    body: "On the device holding your root vault, check the request's exact bytes, then create a public response.",
    Icon: ShieldCheck,
  },
  {
    id: "complete",
    eyebrow: "New device · final",
    title: "Create this device's vault",
    body: "Check the response against this device's pending secret, then create its root-free vault.",
    Icon: FolderInput,
  },
];

export function DevicePairingFlow({ identity, onIdentityChange }: DevicePairingFlowProps) {
  const [lane, setLane] = useState<PairingLane>(
    identity?.root_secret_present_on_this_installation ? "approve" : "new",
  );
  const [identityId, setIdentityId] = useState(identity?.identity_id ?? "");
  const [begun, setBegun] = useState<BegunDevicePairing | null>(null);
  const [prepared, setPrepared] = useState<PreparedDevicePairingApproval | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [handoffBusy, setHandoffBusy] = useState<"continuity" | "response" | null>(null);
  const [handoffResult, setHandoffResult] = useState<AndroidPairingCapsuleExportSnapshot | null>(null);
  const [handoffFailure, setHandoffFailure] = useState<string | null>(null);
  const native = hasNativeBridge();
  const identityIssue = pairingIdentityIssue(identityId);
  const anyBusy = busy || handoffBusy !== null;

  useEffect(() => () => {
    void cancelPendingOperation().catch(() => undefined);
  }, []);

  const chooseLane = async (next: PairingLane) => {
    if (next === lane) return;
    if (prepared) {
      try {
        await cancelPendingOperation();
      } catch (error) {
        setFailure(operationFailureMessage(error));
        return;
      }
    }
    setPrepared(null);
    setConfirmed(false);
    setFailure(null);
    setSuccess(null);
    setLane(next);
  };

  const begin = async () => {
    if (identityIssue) return;
    setBusy(true);
    setFailure(null);
    setSuccess(null);
    try {
      await cancelPendingOperation();
      const next = await beginNewDevicePairing(identityId);
      if (next) setBegun(next);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const prepareApproval = async () => {
    setBusy(true);
    setFailure(null);
    setSuccess(null);
    try {
      await cancelPendingOperation();
      const next = await prepareDevicePairingApproval();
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

  const cancelApproval = async () => {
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

  const approve = async () => {
    if (!prepared || !confirmed) return;
    setBusy(true);
    setFailure(null);
    try {
      const result = await confirmDevicePairingApproval(prepared.signingReview.summaryId);
      onIdentityChange(result.snapshot);
      setPrepared(null);
      setConfirmed(false);
      setSuccess(
        `Request ${result.requestId} was approved. Move the public response folder to the new device.`,
      );
    } catch (error) {
      setPrepared(null);
      setConfirmed(false);
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const complete = async () => {
    setBusy(true);
    setFailure(null);
    setSuccess(null);
    try {
      await cancelPendingOperation();
      const next = await completeNewDevicePairing();
      if (next) {
        onIdentityChange(next);
        setSuccess("This installation now holds one device secret in its own root-free vault.");
      }
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(false);
    }
  };

  const exportAndroidContinuity = async () => {
    setHandoffBusy("continuity");
    setHandoffResult(null);
    setHandoffFailure(null);
    try {
      const result = await exportAndroidPairingContinuityCapsule();
      if (result) setHandoffResult(result);
    } catch (error) {
      setHandoffFailure(operationFailureMessage(error));
    } finally {
      setHandoffBusy(null);
    }
  };

  const packAndroidResponse = async () => {
    setHandoffBusy("response");
    setHandoffResult(null);
    setHandoffFailure(null);
    try {
      const result = await packAndroidPairingResponseCapsule();
      if (result) setHandoffResult(result);
    } catch (error) {
      setHandoffFailure(operationFailureMessage(error));
    } finally {
      setHandoffBusy(null);
    }
  };

  if (prepared) {
    return (
      <div class="operation-stack">
        <SigningReviewCard
          review={prepared.signingReview}
          fields={[
            { label: "Operation", value: "Delegate authority to one distinct device" },
            { label: "Request envelope", value: "ion-client-device-pairing-request/1" },
            { label: "Response envelope", value: "ion-client-device-pairing-response/2" },
            { label: "Pairing RequestId", value: prepared.requestId },
            { label: "IdentityId", value: prepared.signingReview.issuerIdentity ?? "Unavailable" },
            { label: "Root signing key", value: prepared.signingReview.signingKeyRef ?? "Unavailable" },
            { label: "Root sequence", value: prepared.signingReview.signerSequence?.toString() ?? "Unavailable" },
            { label: "Accepted root predecessor", value: prepared.signingReview.signerPrevious ?? "Genesis" },
            { label: "Requested device KeyId", value: prepared.deviceKeyId },
            { label: "Requested device public key", value: prepared.devicePublicKeyHex },
            { label: "Delegated actions", value: prepared.permittedEventKinds.join("\n") || "None" },
            { label: "Authority scope", value: prepared.signingReview.scope ?? "No narrower scope" },
            { label: "Expiry", value: prepared.signingReview.expiresAtMs ? new Date(prepared.signingReview.expiresAtMs).toLocaleString() : "No declared expiry" },
            { label: "Public response folder", value: prepared.responseDirectoryLabel },
          ]}
          warning={prepared.warning}
          confirmed={confirmed}
          applying={busy}
          onConfirmed={setConfirmed}
          onApply={approve}
          onCancel={cancelApproval}
          expectedImpact="high_impact"
          expectedKind="key.delegate"
          reviewTitle="Review authority for this requested device"
          confirmationNote="I understand this high-impact root signature grants only the displayed device key, actions, scope and expiry; the possession request itself grants no authority."
          applyLabel="Confirm delegation SummaryId and approve"
          applyingLabel="Authorizing requested device…"
          cancelLabel="Discard pairing approval review"
        />
        {failure ? <Notice title="Pairing approval not applied" tone="danger">{failure}</Notice> : null}
      </div>
    );
  }

  return (
    <div class="operation-stack">
      <div class="pairing-lanes" role="group" aria-label="Device pairing role">
        {lanes.map(({ id, eyebrow, title, body, Icon }) => (
          <button
            key={id}
            type="button"
            aria-pressed={lane === id}
            class="pairing-lane"
            data-selected={lane === id}
            disabled={anyBusy}
            onClick={() => void chooseLane(id)}
          >
            <span class="pairing-lane__icon"><Icon size={19} strokeWidth={1.7} aria-hidden="true" /></span>
            <span><small>{eyebrow}</small><strong>{title}</strong><em>{body}</em></span>
            <ArrowRight size={17} aria-hidden="true" />
          </button>
        ))}
      </div>

      {lane === "new" ? (
        begun ? (
          <section class="ceremony-result" aria-labelledby="pairing-request-created">
            <span class="ceremony-result__icon"><CheckCircle2 size={27} aria-hidden="true" /></span>
            <div>
              <span class="eyebrow">Request created</span>
              <h2 id="pairing-request-created">Send the pairing request</h2>
              <p>{begun.warning}</p>
            </div>
            <dl class="ceremony-result__facts">
              <div><dt>RequestId</dt><dd><code>{begun.requestId}</code></dd></div>
              <div><dt>IdentityId</dt><dd><code>{begun.identityId}</code></dd></div>
              <div><dt>New device KeyId</dt><dd><code>{begun.deviceKeyId}</code></dd></div>
              <div><dt>Signature class</dt><dd>Proof only — demonstrates possession of this new device key and grants no authority</dd></div>
              <div><dt>Public envelope</dt><dd><code>ion-client-device-pairing-request/1</code></dd></div>
              <div><dt>Public request</dt><dd>{begun.requestPathLabel}</dd></div>
              <div><dt>Encrypted pending custody</dt><dd>{begun.pendingPathLabel}</dd></div>
              <div><dt>Separate credential</dt><dd>{begun.credentialPathLabel}</dd></div>
            </dl>
            <div class="review-actions">
              <button class="primary-button" onClick={() => void chooseLane("complete")}>Continue when the response returns</button>
              <button class="secondary-button" onClick={() => setBegun(null)}>Create another request</button>
            </div>
          </section>
        ) : (
          <section class="ceremony-panel" aria-labelledby="begin-pairing-title">
            <div class="ceremony-panel__heading">
              <span class="empty-state__icon"><Smartphone size={27} strokeWidth={1.5} aria-hidden="true" /></span>
              <div><span class="eyebrow">Installation B · proof-only request</span><h2 id="begin-pairing-title">Begin on the new device</h2></div>
            </div>
            <p>Choose the folder of public continuity events, then choose where to save three new files. The request carries a proof-only signature: it shows this device holds the new device key and grants no authority. The key's seed stays encrypted in the pending custody file and never enters the request or this window.</p>
            <label class="form-field">
              <span>IdentityId</span>
              <input
                value={identityId}
                onInput={(event) => setIdentityId(event.currentTarget.value)}
                autoCapitalize="none"
                autoCorrect="off"
                spellcheck={false}
                inputMode="text"
                placeholder="64 hexadecimal characters"
                aria-describedby="pairing-identity-bound"
              />
              <small id="pairing-identity-bound">Bound to the settled public identity evidence you choose next.</small>
            </label>
            {identityIssue ? <p class="field-error" role="alert">{identityIssue}</p> : null}
            <button class="primary-button" disabled={!native || anyBusy || Boolean(identityIssue)} onClick={begin}>
              {busy ? "Creating the three files…" : "Choose continuity folder and create request"}
            </button>
            <small>{native ? "Existing files are refused, so nothing is overwritten. No private vault from another device is needed." : "Pairing is disabled in the browser preview. Use the native application."}</small>
          </section>
        )
      ) : null}

      {lane === "approve" ? (
        <section class="ceremony-panel" aria-labelledby="approve-pairing-title">
          <div class="ceremony-panel__heading">
            <span class="empty-state__icon"><FileCheck2 size={27} strokeWidth={1.5} aria-hidden="true" /></span>
            <div><span class="eyebrow">Installation A</span><h2 id="approve-pairing-title">Open on a root-holding device</h2></div>
          </div>
          <p>Choose the root vault, its separate credential, the received request, and a new public response folder. Ion verifies the request and shows the exact unsigned delegation before any root signature is made.</p>
          <button class="primary-button" disabled={!native || anyBusy} onClick={prepareApproval}>
            {busy ? "Verifying request…" : "Choose custody and review request"}
          </button>
          <small>{native ? "Approval is high impact. The public response folder is written only after you confirm the exact SummaryId and the root vault is rechecked." : "Approval is disabled in the browser preview. Use the native application."}</small>
        </section>
      ) : null}

      {lane === "complete" ? (
        <section class="ceremony-panel" aria-labelledby="complete-pairing-title">
          <div class="ceremony-panel__heading">
            <span class="empty-state__icon"><KeyRound size={27} strokeWidth={1.5} aria-hidden="true" /></span>
            <div><span class="eyebrow">Installation B · custody completion · no new signature</span><h2 id="complete-pairing-title">Finish on the new device</h2></div>
          </div>
          <p>Choose this device's encrypted pending custody and credential, then the public response folder. Ion re-verifies the exact identity, request, key, and signed delegation before writing a new device-only vault. This step checks existing public signatures; it creates no new signature.</p>
          <button class="primary-button" disabled={!native || anyBusy} onClick={complete}>
            {busy ? "Verifying and creating vault…" : "Choose response and complete pairing"}
          </button>
          <small>{native ? "The completed vault holds this device key and exact public continuity—not the genesis root or another device's secret." : "Completion is disabled in the browser preview. Use the native application."}</small>
        </section>
      ) : null}

      <section class="ceremony-panel" aria-labelledby="android-file-handoff-title">
        <div class="ceremony-panel__heading">
          <span class="empty-state__icon"><Smartphone size={27} strokeWidth={1.5} aria-hidden="true" /></span>
          <div><span class="eyebrow">Desktop · Android file handoff</span><h2 id="android-file-handoff-title">Create an Android handoff file</h2></div>
        </div>
        <p>Export your public continuity, or pack an approved public response, as one file to move to Android. These actions create files only: they sign nothing, grant no authority, and never include a vault, credential, or secret key.</p>
        <div class="review-actions">
          <button class="primary-button" disabled={!native || anyBusy} onClick={exportAndroidContinuity}>
            {handoffBusy === "continuity" ? "Checking and packing continuity…" : "Export Android continuity file"}
          </button>
          <button class="secondary-button" disabled={!native || anyBusy} onClick={packAndroidResponse}>
            {handoffBusy === "response" ? "Checking approved response…" : "Pack approved Android response"}
          </button>
        </div>
        <small>{native ? "The public files can still correlate identity, device and history. Transfer and retain them with care." : "Android handoff is disabled in the browser preview. Use the native desktop application."}</small>
      </section>

      {handoffResult ? (
        <section class="ceremony-result" aria-labelledby="android-handoff-created">
          <span class="ceremony-result__icon"><CheckCircle2 size={27} aria-hidden="true" /></span>
          <div>
            <span class="eyebrow">Public Android handoff verified</span>
            <h2 id="android-handoff-created">{handoffResult.capsuleKind === "continuity" ? "Continuity file created" : "Response file created"}</h2>
            <p>{handoffResult.warning}</p>
          </div>
          <dl class="ceremony-result__facts">
            <div><dt>Envelope</dt><dd><code>{handoffResult.capsuleSchema}</code></dd></div>
            <div><dt>IdentityId</dt><dd><code>{handoffResult.identityId}</code></dd></div>
            {handoffResult.requestId ? <div><dt>RequestId</dt><dd><code>{handoffResult.requestId}</code></dd></div> : null}
            {handoffResult.delegationEventId ? <div><dt>Delegation EventId</dt><dd><code>{handoffResult.delegationEventId}</code></dd></div> : null}
            <div><dt>Exact public events</dt><dd>{handoffResult.eventCount}</dd></div>
            <div><dt>File bytes</dt><dd>{handoffResult.byteLength.toLocaleString()}</dd></div>
            <div><dt>SHA-256</dt><dd><code>{handoffResult.sha256}</code></dd></div>
            <div><dt>Public file</dt><dd>{handoffResult.fileLabel}</dd></div>
          </dl>
        </section>
      ) : null}
      {handoffFailure ? <Notice title="Android handoff rejected" tone="danger">{handoffFailure}</Notice> : null}

      {success ? <Notice title="Pairing step complete">{success}</Notice> : null}
      {failure ? <Notice title="Pairing step rejected" tone="danger">{failure}</Notice> : null}
      <Notice title="The pairing files identify you and this device" tone="warning">
        The request and response contain no private seed or vault, but they show a pairing relationship between this identity and the new device. Transfer and retain them with care. Pairing grants device authority; it is not membership, invitation, personhood, or provider registration.
      </Notice>
    </div>
  );
}
