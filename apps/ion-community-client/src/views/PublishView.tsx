import {
  Archive,
  FileOutput,
  FolderSearch2,
  ImagePlus,
  LockKeyhole,
  PackageOpen,
  PenLine,
  RadioTower,
  ShieldCheck,
  X,
} from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import {
  armOfflineSync,
  cancelPendingOperation,
  confirmImageManifestPublication,
  confirmImageTextPublication,
  confirmTextPublication,
  exportPublicationBundle,
  exportPublicEventBytes,
  hasNativeBridge,
  inspectLocalAuthorshipQueue,
  inspectOfflineSync,
  inspectProviderDeliveries,
  inspectProviderStatus,
  prepareImagePublication,
  prepareTextPublication,
  pauseOfflineSync,
  reconcileQueuedEvent,
  submitQueuedEvent,
  verifyAndSelectProvider,
} from "../bridge/ionBridge";
import { Notice } from "../components/Notice";
import { OfflineSyncControl } from "../components/OfflineSyncControl";
import {
  ImagePublicationPreview,
  LocalImagePublicationCard,
} from "../components/ImagePublicationPreview";
import {
  ProviderDeliveryCard,
  ProviderSelectionPanel,
} from "../components/ProviderDeliveryCard";
import { SigningReviewCard } from "../components/SigningReviewCard";
import { StatusBadge } from "../components/StatusBadge";
import { operationFailureCode, operationFailureMessage } from "../domain/clientOperations";
import {
  MAX_IMAGE_ALT_TEXT_BYTES,
  imageAltTextByteCount,
  imageAltTextIssue,
} from "../domain/imagePublicationOperations";
import {
  MAX_PUBLIC_TEXT_BYTES,
  localQueueStateLabel,
  publicTextByteCount,
  publicTextIssue,
  targetDeliveryEvent,
} from "../domain/publicationOperations";
import type {
  LocalAuthorshipQueueEntry,
  LocalAuthorshipQueueSnapshot,
  LocalImageMediaEntry,
  OfflineSyncSnapshot,
  PreparedImageManifestPublication,
  PreparedImageTextPublication,
  PreparedTextPublication,
  ProviderDeliverySnapshot,
  PublicEventExportSnapshot,
  PublicationBundleExportSnapshot,
  RecoveredIdentitySnapshot,
} from "../domain/types";
import { ConnectivityNotice } from "./ConnectivityNotice";
import { ReceiptComposer } from "./ReceiptComposer";
import { ViewHeader } from "./ViewHeader";
import "./sharing.css";

interface PublishViewProps {
  identity: RecoveredIdentitySnapshot | null;
  onIdentityChange: (identity: RecoveredIdentitySnapshot) => void;
}

type BusyOperation =
  | "prepare"
  | "image_prepare"
  | "image_manifest_confirm"
  | "image_text_confirm"
  | "confirm"
  | "cancel"
  | "inspect"
  | "export"
  | "bundle_export"
  | "provider_select"
  | "provider_status"
  | "delivery_inspect"
  | "delivery_submit"
  | "delivery_reconcile"
  | "offline_sync_arm"
  | "offline_sync_pause";

interface QueueEntryCardProps {
  entry: LocalAuthorshipQueueEntry;
}

function snapshotValueEqual(left: unknown, right: unknown): boolean {
  try {
    return JSON.stringify(left) === JSON.stringify(right);
  } catch {
    return false;
  }
}

function QueueEntryCard({ entry }: QueueEntryCardProps) {
  return (
    <article class="queue-entry">
      <div class="queue-entry__heading">
        <div>
          
          <h3>{entry.imageManifestId ? "Image-post text held on this device" : "Text held on this device"}</h3>
        </div>
        <StatusBadge tone="informational">Held locally</StatusBadge>
      </div>
      <dl>
        <div><dt>Local state</dt><dd>{localQueueStateLabel(entry.state)}</dd></div>
        <div><dt>Event kind</dt><dd><code>{entry.kind}</code></dd></div>
        <div><dt>EventId</dt><dd><code>{entry.eventId}</code></dd></div>
        <div><dt>Record key</dt><dd><code>{entry.recordKey}</code></dd></div>
        {entry.imageManifestId ? (
          <div><dt>Image manifest EventId</dt><dd><code>{entry.imageManifestId}</code></dd></div>
        ) : null}
      </dl>
    </article>
  );
}

export function PublishView({ identity, onIdentityChange }: PublishViewProps) {
  const [text, setText] = useState("");
  const [includeImage, setIncludeImage] = useState(false);
  const [altText, setAltText] = useState("");
  const [prepared, setPrepared] = useState<PreparedTextPublication | null>(null);
  const [preparedImageManifest, setPreparedImageManifest] =
    useState<PreparedImageManifestPublication | null>(null);
  const [preparedImageText, setPreparedImageText] =
    useState<PreparedImageTextPublication | null>(null);
  const [reviewAccepted, setReviewAccepted] = useState(false);
  const [lastQueued, setLastQueued] = useState<LocalAuthorshipQueueEntry | null>(null);
  const [lastImageMedia, setLastImageMedia] = useState<LocalImageMediaEntry | null>(null);
  const [queue, setQueue] = useState<LocalAuthorshipQueueSnapshot | null>(null);
  const [eventExport, setEventExport] = useState<PublicEventExportSnapshot | null>(null);
  const [bundleExport, setBundleExport] = useState<PublicationBundleExportSnapshot | null>(null);
  const [deliveries, setDeliveries] = useState<ProviderDeliverySnapshot[]>([]);
  const [deliveryJournalInitialized, setDeliveryJournalInitialized] = useState(false);
  const [deliveryStateStale, setDeliveryStateStale] = useState(false);
  const [offlineSync, setOfflineSync] = useState<OfflineSyncSnapshot | null>(null);
  const [offlineSyncFailure, setOfflineSyncFailure] = useState<string | null>(null);
  const [committedQueueRecovery, setCommittedQueueRecovery] = useState<string | null>(null);
  const [busy, setBusy] = useState<BusyOperation | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const native = hasNativeBridge();
  const byteCount = publicTextByteCount(text);
  const textIssue = publicTextIssue(text);
  const altIssue = includeImage ? imageAltTextIssue(altText) : null;
  const issue = textIssue ?? altIssue;
  const exactRetrievals = deliveries.filter(
    (delivery) => targetDeliveryEvent(delivery)?.state === "exact_retrieval_verified",
  ).length;

  const upsertDelivery = (next: ProviderDeliverySnapshot) => {
    setDeliveries((current) => {
      const index = current.findIndex(
        (entry) =>
          entry.targetEventId === next.targetEventId &&
          entry.binding.providerId === next.binding.providerId &&
          entry.binding.manifestId === next.binding.manifestId,
      );
      if (index < 0) return [...current, next];
      if (snapshotValueEqual(current[index], next)) return current;
      const updated = [...current];
      updated[index] = next;
      return updated;
    });
  };

  const acceptOfflineSyncSnapshot = (snapshot: OfflineSyncSnapshot) => {
    setOfflineSync((current) =>
      current && snapshotValueEqual(current, snapshot) ? current : snapshot,
    );
    setOfflineSyncFailure(null);
    if (snapshot.delivery) upsertDelivery(snapshot.delivery);
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      void cancelPendingOperation().catch(() => undefined);
    };
  }, [native]);

  useEffect(() => {
    if (!native) return;
    let active = true;
    let timer: number | undefined;

    const poll = async () => {
      try {
        const snapshot = await inspectOfflineSync();
        if (active) acceptOfflineSyncSnapshot(snapshot);
      } catch (error) {
        if (active) setOfflineSyncFailure(operationFailureMessage(error));
      } finally {
        if (active) timer = window.setTimeout(() => void poll(), 1_000);
      }
    };

    void poll();
    return () => {
      active = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [native]);

  const receiptSummaryId = useRef<string | null>(null);
  const reviewReceipt = async (receiptText: string, expectedIdentity: string) => {
    if (busy || !native) return;
    setBusy("prepare");
    setFailure(null);
    try {
      await cancelPendingOperation();
      const next = await prepareTextPublication(receiptText);
      if (!next) return;
      if (next.signingReview.issuerIdentity !== expectedIdentity || next.text !== receiptText) {
        await cancelPendingOperation();
        throw Error("Choose the vault for the receiver named in this request.");
      }
      receiptSummaryId.current = next.signingReview.summaryId;
      setPrepared(next);
      setReviewAccepted(false);
    } catch (error) {
      throw error instanceof Error ? error : Error(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const prepare = async (event: SubmitEvent) => {
    event.preventDefault();
    if (issue || busy) return;
    setBusy(includeImage ? "image_prepare" : "prepare");
    setFailure(null);
    setEventExport(null);
    setBundleExport(null);
    try {
      await cancelPendingOperation();
      if (includeImage) {
        const next = await prepareImagePublication(text, altText);
        if (next) {
          setPreparedImageManifest(next);
          setPreparedImageText(null);
          setReviewAccepted(false);
        }
      } else {
        const next = await prepareTextPublication(text);
        if (next) {
          setPrepared(next);
          setReviewAccepted(false);
        }
      }
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const cancel = async () => {
    setBusy("cancel");
    try {
      await cancelPendingOperation();
      setPrepared(null);
      setPreparedImageManifest(null);
      setPreparedImageText(null);
      setReviewAccepted(false);
      setFailure(null);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const confirm = async () => {
    if (!prepared || !reviewAccepted || busy) return;
    setBusy("confirm");
    setFailure(null);
    try {
      const result = await confirmTextPublication(prepared.signingReview.summaryId);
      setPrepared(null);
      setReviewAccepted(false);
      if (receiptSummaryId.current !== prepared.signingReview.summaryId) setText("");
      setLastQueued(result.queueEntry);
      setLastImageMedia(null);
      setQueue(null);
      onIdentityChange(result.snapshot);
    } catch (error) {
      // A matching native confirmation consumes the pending review before
      // durable queue work. Do not expose a possibly stale retry surface.
      setPrepared(null);
      setReviewAccepted(false);
      if (operationFailureCode(error) === "local_authorship_committed_queue_recovery_required") {
        if (receiptSummaryId.current !== prepared.signingReview.summaryId) setText("");
        setCommittedQueueRecovery(operationFailureMessage(error));
        setFailure(null);
      } else {
        setFailure(operationFailureMessage(error));
      }
    } finally {
      setBusy(null);
    }
  };

  const confirmImageManifest = async () => {
    if (!preparedImageManifest || !reviewAccepted || busy) return;
    setBusy("image_manifest_confirm");
    setFailure(null);
    try {
      const next = await confirmImageManifestPublication(
        preparedImageManifest.signingReview.summaryId,
      );
      setPreparedImageManifest(null);
      setPreparedImageText(next);
      setReviewAccepted(false);
    } catch (error) {
      if (operationFailureCode(error) !== "review_confirmation_mismatch") {
        // Native consumes the opaque pending manifest before its fallible
        // confirmation. Never leave a review that can only be stale.
        setPreparedImageManifest(null);
        setPreparedImageText(null);
        setReviewAccepted(false);
      }
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const confirmImageText = async () => {
    if (!preparedImageText || !reviewAccepted || busy) return;
    setBusy("image_text_confirm");
    setFailure(null);
    try {
      const result = await confirmImageTextPublication(
        preparedImageText.signingReview.summaryId,
      );
      setPreparedImageText(null);
      setPreparedImageManifest(null);
      setReviewAccepted(false);
      setText("");
      setAltText("");
      setIncludeImage(false);
      setLastQueued(result.queueEntry);
      setLastImageMedia(result.mediaEntry);
      setQueue(null);
      onIdentityChange(result.snapshot);
    } catch (error) {
      const failureCode = operationFailureCode(error);
      const recoveryRequired = [
          "committed_media_recovery_required",
          "local_authorship_committed_queue_recovery_required",
          "storage_state_uncertain",
        ].includes(failureCode);
      if (failureCode !== "review_confirmation_mismatch") {
        // Every other native path has consumed the opaque two-stage operation.
        // Clearing it prevents a misleading retry against absent native state.
        setPreparedImageText(null);
        setPreparedImageManifest(null);
        setReviewAccepted(false);
      }
      if (recoveryRequired) {
        setText("");
        setAltText("");
        setIncludeImage(false);
        setCommittedQueueRecovery(operationFailureMessage(error));
        setFailure(null);
      } else {
        setFailure(operationFailureMessage(error));
      }
    } finally {
      setBusy(null);
    }
  };

  const inspectQueue = async () => {
    if (busy) return;
    setBusy("inspect");
    setFailure(null);
    try {
      const result = await inspectLocalAuthorshipQueue();
      if (result) {
        setQueue(result);
        setLastQueued(null);
        setLastImageMedia(null);
        setCommittedQueueRecovery(null);
      }
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const exportEvents = async () => {
    if (busy) return;
    setBusy("export");
    setFailure(null);
    try {
      const result = await exportPublicEventBytes();
      if (result) setEventExport(result);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const exportBundle = async () => {
    if (busy) return;
    setBusy("bundle_export");
    setFailure(null);
    try {
      const result = await exportPublicationBundle();
      if (result) setBundleExport(result);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const selectProvider = async (eventId: string, endpointOrigin: string) => {
    if (busy || deliveryStateStale || offlineSync?.armed) return;
    setBusy("provider_select");
    setFailure(null);
    try {
      const result = await verifyAndSelectProvider(eventId, endpointOrigin);
      if (result) {
        upsertDelivery(result);
        setDeliveryJournalInitialized(true);
      }
    } catch (error) {
      const code = operationFailureCode(error);
      if (
        code === "provider_delivery_state_uncertain" ||
        code === "provider_delivery_recovery_required"
      ) {
        setDeliveryStateStale(true);
      }
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const inspectDeliveries = async () => {
    if (busy) return;
    setBusy("delivery_inspect");
    setFailure(null);
    try {
      const result = await inspectProviderDeliveries();
      if (result) {
        setDeliveries(result.entries);
        setDeliveryJournalInitialized(result.initialized);
        setDeliveryStateStale(false);
      }
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const submitDelivery = async (delivery: ProviderDeliverySnapshot) => {
    if (busy || deliveryStateStale || offlineSync?.armed) return;
    setBusy("delivery_submit");
    setFailure(null);
    try {
      const result = await submitQueuedEvent(
        delivery.targetEventId,
        delivery.binding.providerId,
        delivery.binding.manifestId,
        Boolean(delivery.binding.statusCheckedNow && delivery.binding.status?.admissionRequired),
      );
      if (result) upsertDelivery(result);
    } catch (error) {
      const code = operationFailureCode(error);
      if (
        ![
          "provider_status_unavailable",
          "provider_status_rejected",
          "provider_status_not_writable",
          "provider_admission_not_required",
          "provider_admission_input_rejected",
          "provider_admission_rejected",
        ].includes(code)
      ) {
        setDeliveryStateStale(true);
      }
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const refreshDeliveryStatus = async (delivery: ProviderDeliverySnapshot) => {
    if (busy || deliveryStateStale || offlineSync?.armed) return;
    setBusy("provider_status");
    setFailure(null);
    try {
      const inspection = await inspectProviderStatus(delivery.binding.endpointOrigin);
      if (
        inspection.binding.providerId !== delivery.binding.providerId ||
        inspection.binding.manifestId !== delivery.binding.manifestId ||
        inspection.binding.endpointOrigin !== delivery.binding.endpointOrigin
      ) {
        setFailure(
          "The provider binding changed after this target was selected. No new status claim was attached to the saved target.",
        );
        return;
      }
      upsertDelivery({ ...delivery, binding: inspection.binding });
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const reconcileDelivery = async (delivery: ProviderDeliverySnapshot) => {
    if (busy || deliveryStateStale || offlineSync?.armed) return;
    setBusy("delivery_reconcile");
    setFailure(null);
    try {
      const result = await reconcileQueuedEvent(
        delivery.targetEventId,
        delivery.binding.providerId,
        delivery.binding.manifestId,
      );
      if (result) upsertDelivery(result);
    } catch (error) {
      setDeliveryStateStale(true);
      setFailure(operationFailureMessage(error));
    } finally {
      setBusy(null);
    }
  };

  const armDeliveryOfflineSync = async (delivery: ProviderDeliverySnapshot) => {
    if (busy || deliveryStateStale) return;
    setBusy("offline_sync_arm");
    setOfflineSyncFailure(null);
    try {
      const snapshot = await armOfflineSync(delivery);
      if (!snapshot) return;
      if (mountedRef.current) acceptOfflineSyncSnapshot(snapshot);
    } catch (error) {
      setOfflineSyncFailure(operationFailureMessage(error));
    } finally {
      if (mountedRef.current) setBusy(null);
    }
  };

  const pauseDeliveryOfflineSync = async () => {
    if (busy) return;
    setBusy("offline_sync_pause");
    setOfflineSyncFailure(null);
    try {
      const snapshot = await pauseOfflineSync();
      if (mountedRef.current) acceptOfflineSyncSnapshot(snapshot);
    } catch (error) {
      if (mountedRef.current) setOfflineSyncFailure(operationFailureMessage(error));
    } finally {
      if (mountedRef.current) setBusy(null);
    }
  };

  const deliveriesFor = (eventId: string) =>
    deliveries.filter((delivery) => delivery.targetEventId === eventId);

  const deliveryControl = (entry: LocalAuthorshipQueueEntry) => {
    if (deliveryStateStale) {
      return (
        <Notice title="Reopen the delivery record" tone="warning">
          A provider operation did not return a safely accepted final view. Inspect the persisted
          provider-delivery journal before selecting, submitting or reconciling again.
        </Notice>
      );
    }
    const eventDeliveries = deliveriesFor(entry.eventId);
    return (
      <div class="provider-delivery-list">
        {eventDeliveries.map((delivery) => (
          <ProviderDeliveryCard
            key={`${delivery.binding.providerId}:${delivery.binding.manifestId}`}
            delivery={delivery}
            busy={busy !== null}
            offlineSync={offlineSync}
            offlineSyncBusy={busy === "offline_sync_arm" || busy === "offline_sync_pause"}
            onSubmit={(next) => void submitDelivery(next)}
            onReconcile={(next) => void reconcileDelivery(next)}
            onRefreshStatus={(next) => void refreshDeliveryStatus(next)}
            onArmOfflineSync={(next) => void armDeliveryOfflineSync(next)}
          />
        ))}
        <ProviderSelectionPanel
          entry={entry}
          busy={busy !== null}
          manualActionsBlocked={offlineSync?.armed === true}
          native={native}
          onSelect={(eventId, endpointOrigin) => void selectProvider(eventId, endpointOrigin)}
        />
      </div>
    );
  };

  return (
    <div class="view-stack publish-view">
      <ViewHeader
        title="Write a post"
        description="Write and sign a post on this device. You choose whether to send it to a provider."
        aside={
          <StatusBadge tone={exactRetrievals > 0 ? "positive" : lastQueued || queue?.entries.length ? "warning" : "informational"}>
            {exactRetrievals > 0
              ? `${exactRetrievals} exact retrieval${exactRetrievals === 1 ? "" : "s"}`
              : lastQueued || queue?.entries.length
                ? "Queued locally"
                : "Provider unselected"}
          </StatusBadge>
        }
      />

      {native ? <ConnectivityNotice surface="publish" /> : null}

      <OfflineSyncControl
        snapshot={offlineSync}
        native={native}
        busy={busy !== null}
        pausing={busy === "offline_sync_pause"}
        failure={offlineSyncFailure}
        onPause={() => void pauseDeliveryOfflineSync()}
      />

      {committedQueueRecovery ? (
        <Notice title="Local custody recovery required before signing again" tone="warning">
          {committedQueueRecovery}
        </Notice>
      ) : null}

      {preparedImageManifest ? (
        <div class="operation-stack">
          <ImagePublicationPreview image={preparedImageManifest} stage="manifest" />
          <SigningReviewCard
            review={preparedImageManifest.signingReview}
            fields={[
              { label: "Signature purpose", value: "Publish a manifest for this exact sanitized PNG" },
              { label: "Sanitized media type", value: preparedImageManifest.mediaType },
              {
                label: "Exact PNG dimensions",
                value: `${preparedImageManifest.width} × ${preparedImageManifest.height} px`,
              },
              {
                label: "Exact PNG byte count",
                value: `${preparedImageManifest.byteLength.toLocaleString()} bytes`,
              },
              { label: "Exact PNG SHA-256", value: preparedImageManifest.sha256 },
              { label: "Full public image description", value: preparedImageManifest.altText },
            ]}
            warning={preparedImageManifest.warning}
            confirmed={reviewAccepted}
            applying={busy !== null}
            onConfirmed={setReviewAccepted}
            onApply={confirmImageManifest}
            onCancel={cancel}
            expectedImpact="ordinary"
            expectedKind="content.image.manifest"
            reviewTitle="Review the sanitized image manifest"
            confirmationNote="I understand this confirmation signs only the manifest inside the pending native operation; it does not yet change the vault, media store, queue, or provider."
            applyLabel="Confirm SummaryId and prepare text review"
            applyingLabel="Signing manifest in pending memory…"
            cancelLabel="Discard the entire image post"
          />
          {failure ? <Notice title="Image manifest not signed" tone="danger">{failure}</Notice> : null}
        </div>
      ) : preparedImageText ? (
        <div class="operation-stack">
          <ImagePublicationPreview image={preparedImageText} stage="text" />
          <SigningReviewCard
            review={preparedImageText.signingReview}
            fields={[
              { label: "Signature purpose", value: "Publish this text linked to the reviewed image manifest" },
              { label: "Full public text", value: preparedImageText.text },
              {
                label: "UTF-8 byte count",
                value: `${publicTextByteCount(preparedImageText.text).toLocaleString()} bytes`,
              },
              { label: "Referenced image manifest EventId", value: preparedImageText.imageManifestId },
              { label: "Record key", value: preparedImageText.recordKey },
              { label: "Local queue", value: preparedImageText.queuePathLabel },
            ]}
            warning={preparedImageText.warning}
            confirmed={reviewAccepted}
            applying={busy !== null}
            onConfirmed={setReviewAccepted}
            onApply={confirmImageText}
            onCancel={cancel}
            expectedImpact="ordinary"
            expectedKind="content.text.publish"
            reviewTitle="Review the text linked to this image"
            confirmationNote="I understand this second confirmation commits the reviewed manifest and linked text to local custody before rebuilding their public sidecars."
            applyLabel="Confirm SummaryId and commit image post"
            applyingLabel="Committing exact image post locally…"
            cancelLabel="Discard the entire image post"
          />
          {failure ? <Notice title="Image post text not signed" tone="danger">{failure}</Notice> : null}
        </div>
      ) : prepared ? (
        <div class="operation-stack">
          <SigningReviewCard
            review={prepared.signingReview}
            fields={[
              { label: "Signature purpose", value: "Publish this exact public text" },
              { label: "Full public text", value: prepared.text },
              {
                label: "UTF-8 byte count",
                value: `${publicTextByteCount(prepared.text).toLocaleString()} bytes`,
              },
              { label: "Record key", value: prepared.recordKey },
              { label: "Local queue", value: prepared.queuePathLabel },
            ]}
            warning={prepared.warning}
            confirmed={reviewAccepted}
            applying={busy !== null}
            onConfirmed={setReviewAccepted}
            onApply={confirm}
            onCancel={cancel}
            expectedImpact="ordinary"
            expectedKind="content.text.publish"
            reviewTitle="Review this public text event"
            confirmationNote="I understand this ordinary authored signature commits only the displayed text event to local custody and does not contact a provider."
            applyLabel="Confirm text SummaryId and queue locally"
            applyingLabel="Signing and queueing exact text…"
            cancelLabel="Discard text review"
          />
          {failure ? <Notice title="Post wasn’t signed" tone="danger">{failure}</Notice> : null}
        </div>
      ) : (
        <section class="publication-composer" aria-labelledby="publication-composer-title">
          <div class="publication-composer__intro">
            <span class="composer-mark" aria-hidden="true"><PenLine size={25} /></span>
            <div>
              
              <h2 id="publication-composer-title">Post text</h2>
              <p>You’ll review the text before signing.</p>
            </div>
          </div>
          {native && <ReceiptComposer identityId={identity?.identity_id} busy={busy !== null} review={reviewReceipt}/>}
          <form onSubmit={prepare}>
            <label class="form-field publication-text-field">
              <span>Public text</span>
              <textarea
                value={text}
                onInput={(event) => setText(event.currentTarget.value)}
                rows={9}
                placeholder="Write something worth carrying with you."
                aria-describedby="public-text-bound"
              />
              <small id="public-text-bound">
                1–{MAX_PUBLIC_TEXT_BYTES.toLocaleString()} UTF-8 bytes · {byteCount.toLocaleString()} used · no normalisation
              </small>
            </label>
            {text.length > 0 && textIssue ? <p class="field-error" role="alert">{textIssue}</p> : null}

            {includeImage ? (
              <section class="image-attachment-draft" aria-labelledby="image-attachment-title">
                <div class="image-attachment-draft__heading">
                  <span class="image-attachment-draft__icon" aria-hidden="true"><ImagePlus size={21} /></span>
                  <div>
                    
                    <h3 id="image-attachment-title">Add an image description</h3>
                    <p>Ion checks and re-encodes the image before you sign.</p>
                  </div>
                  <button
                    class="image-attachment-draft__remove"
                    type="button"
                    aria-label="Remove image from this draft"
                    onClick={() => {
                      setIncludeImage(false);
                      setAltText("");
                    }}
                  >
                    <X size={18} aria-hidden="true" />
                  </button>
                </div>
                <label class="form-field image-alt-field">
                  <span>Public image description</span>
                  <textarea
                    value={altText}
                    onInput={(event) => setAltText(event.currentTarget.value)}
                    rows={3}
                    placeholder="Describe what matters in the image and why it is here."
                    aria-describedby="image-alt-bound"
                  />
                  <small id="image-alt-bound">
                    Required · 1–{MAX_IMAGE_ALT_TEXT_BYTES.toLocaleString()} UTF-8 bytes · {imageAltTextByteCount(altText).toLocaleString()} used
                  </small>
                </label>
                {altText.length > 0 && altIssue ? <p class="field-error" role="alert">{altIssue}</p> : null}
                <div class="image-safety-note">
                  <ShieldCheck size={17} aria-hidden="true" />
                  <span>Source path and source bytes are not displayed. The review uses only a bounded sanitized PNG and its exact digest.</span>
                </div>
              </section>
            ) : (
              <button
                class="image-add-button"
                type="button"
                disabled={busy !== null}
                onClick={() => setIncludeImage(true)}
              >
                <span class="image-add-button__icon" aria-hidden="true"><ImagePlus size={22} /></span>
                <span>
                  <strong>Add one image</strong>
                  <small>Static PNG · sanitized locally · two exact signing reviews</small>
                </span>
              </button>
            )}
            <div class="publication-composer__actions">
              <button
                class="primary-button"
                disabled={!native || Boolean(issue) || busy !== null || committedQueueRecovery !== null}
                type="submit"
              >
                <LockKeyhole size={17} aria-hidden="true" />
                {busy === "image_prepare"
                  ? "Sanitizing and preparing image review…"
                  : busy === "prepare"
                    ? "Preparing exact review…"
                    : includeImage
                      ? "Choose PNG and custody"
                      : "Choose custody and prepare review"}
              </button>
              <small>
                {includeImage
                  ? "File choice prepares the first review. It does not sign or contact a provider."
                  : "Preparation does not sign, save, or contact a provider."}
              </small>
            </div>
          </form>
          {!native ? (
            <Notice title="Native application required">
              Browser preview keeps local file selection, signing and queue controls disabled.
            </Notice>
          ) : null}
          {failure ? (
            <Notice title={includeImage ? "Publication review unavailable" : "Text review unavailable"} tone="danger">
              {failure}
            </Notice>
          ) : null}
        </section>
      )}

      {lastQueued ? (
        <section class="queue-result" aria-labelledby="queue-result-title">
          <div class="queue-result__copy">
            <span class="queue-result__icon" aria-hidden="true"><Archive size={22} /></span>
            <div>
              
              <h2 id="queue-result-title">Signed and queued locally</h2>
              <p>
                No provider was selected or contacted. Exact blob and event states remain visibly separate.
              </p>
            </div>
          </div>
          {lastImageMedia ? (
            <LocalImagePublicationCard mediaEntry={lastImageMedia} queueEntry={lastQueued} />
          ) : (
            <QueueEntryCard entry={lastQueued} />
          )}
          {deliveryControl(lastQueued)}
        </section>
      ) : null}

      <section aria-labelledby="local-evidence-title">
        <div class="section-heading">
          <div>
            
            <h2 id="local-evidence-title">Open or export a signed record</h2>
          </div>
          <span class="section-heading__meta">Queue and export do not create a receipt</span>
        </div>
        <div class="publish-tools">
          <button
            class="secondary-button"
            disabled={!native || busy !== null}
            onClick={inspectQueue}
          >
            <FolderSearch2 size={17} aria-hidden="true" />
            {busy === "inspect" ? "Inspecting and recovering…" : "Choose custody to inspect and recover"}
          </button>
          <button
            class="secondary-button"
            disabled={!native || busy !== null}
            onClick={exportEvents}
          >
            <FileOutput size={17} aria-hidden="true" />
            {busy === "export" ? "Creating folder…" : "Choose custody and new folder"}
          </button>
          <button
            class="secondary-button"
            disabled={!native || busy !== null}
            onClick={exportBundle}
          >
            <PackageOpen size={17} aria-hidden="true" />
            {busy === "bundle_export" ? "Creating bundle…" : "Choose custody and bundle folder"}
          </button>
          <button
            class="secondary-button"
            disabled={!native || busy !== null}
            onClick={inspectDeliveries}
          >
            <RadioTower size={17} aria-hidden="true" />
            {busy === "delivery_inspect" ? "Inspecting evidence…" : "Inspect provider deliveries"}
          </button>
        </div>
        <small class="publish-tools__note">
          Inspection recovers staged media and held events; exports create new secret-free folders;
          delivery inspection reopens the persisted provider journal. None of these contact a
          provider or create a receipt.
        </small>
      </section>

      {queue ? (
        <section class="queue-inspection" aria-labelledby="queue-inspection-title">
          <div class="queue-inspection__heading">
            <div>
              <span class="eyebrow">{queue.initialized ? "Authenticated local publications" : "Local publications"}</span>
              <h2 id="queue-inspection-title">
                {queue.initialized
                  ? `${queue.entries.length} queued event${queue.entries.length === 1 ? "" : "s"}`
                  : "No queue created yet"}
              </h2>
            </div>
            <StatusBadge tone="informational">
              {queue.initialized ? "Held locally" : "Not initialised"}
            </StatusBadge>
          </div>
          <code class="queue-inspection__identity">{queue.identityId}</code>
          <small class="queue-inspection__location">Local folder · {queue.locationLabel}</small>
          {queue.recoveredMediaEntries > 0 ||
          queue.discardedUncommittedMediaStages > 0 ||
          queue.recoveredQueueEntries > 0 ? (
            <Notice title="Queue recovered">
              Recovered {queue.recoveredMediaEntries.toLocaleString()} committed media entr{queue.recoveredMediaEntries === 1 ? "y" : "ies"}, rebuilt {queue.recoveredQueueEntries.toLocaleString()} queue entr{queue.recoveredQueueEntries === 1 ? "y" : "ies"}, and discarded {queue.discardedUncommittedMediaStages.toLocaleString()} validated vault-digest-bound pre-vault stage{queue.discardedUncommittedMediaStages === 1 ? "" : "s"}. No signature was retried.
            </Notice>
          ) : null}
          {queue.entries.length > 0 ? (
            <div class="queue-entry-list">
              {queue.entries.map((entry) => {
                const mediaEntry = entry.imageManifestId
                  ? queue.mediaEntries.find(
                      (media) =>
                        media.targetEventId === entry.eventId &&
                        media.manifestEventId === entry.imageManifestId,
                    )
                  : undefined;
                return (
                  <div class="queue-entry-with-delivery" key={entry.eventId}>
                    {entry.imageManifestId ? (
                      mediaEntry ? (
                        <LocalImagePublicationCard queueEntry={entry} mediaEntry={mediaEntry} />
                      ) : (
                        <Notice title="Image data unavailable" tone="danger">
                          Native inspection did not return the exact media sidecar for this signed
                          image post. Preserve custody and reopen recovery; do not continue delivery.
                        </Notice>
                      )
                    ) : (
                      <QueueEntryCard entry={entry} />
                    )}
                    {mediaEntry || !entry.imageManifestId ? deliveryControl(entry) : null}
                  </div>
                );
              })}
            </div>
          ) : (
            <div class="queue-empty">
              <Archive size={24} aria-hidden="true" />
              <strong>{queue.initialized ? "No locally queued text events" : "Nothing has been queued"}</strong>
              <span>
                {queue.initialized
                  ? "The selected authenticated queue is empty."
                  : "This authenticated vault has no local authorship queue folder yet."}
              </span>
            </div>
          )}
          <Notice title="Queue boundary" tone="warning">{queue.warning}</Notice>
        </section>
      ) : null}

      {!queue && !lastQueued && (deliveryJournalInitialized || deliveries.length > 0) ? (
        <section class="delivery-journal" aria-labelledby="delivery-journal-title">
          <div class="section-heading">
            <div>
              
              <h2 id="delivery-journal-title">
                {deliveries.length} delivery target{deliveries.length === 1 ? "" : "s"}
              </h2>
            </div>
            <StatusBadge tone="informational">Reopened locally</StatusBadge>
          </div>
          {deliveryStateStale ? (
            <Notice title="Reopen the delivery record" tone="warning">
              The last provider operation did not return a safely accepted final view. Inspect the
              persisted provider-delivery journal again before taking another action.
            </Notice>
          ) : deliveries.length > 0 ? (
            <div class="provider-delivery-list">
              {deliveries.map((delivery) => (
                <ProviderDeliveryCard
                  key={`${delivery.targetEventId}:${delivery.binding.providerId}:${delivery.binding.manifestId}`}
                  delivery={delivery}
                  busy={busy !== null}
                  offlineSync={offlineSync}
                  offlineSyncBusy={busy === "offline_sync_arm" || busy === "offline_sync_pause"}
                  onSubmit={(next) => void submitDelivery(next)}
                  onReconcile={(next) => void reconcileDelivery(next)}
                  onRefreshStatus={(next) => void refreshDeliveryStatus(next)}
                  onArmOfflineSync={(next) => void armDeliveryOfflineSync(next)}
                />
              ))}
            </div>
          ) : (
            <p>No provider selection has been persisted for this authenticated local queue.</p>
          )}
          <Notice title="Restart boundary" tone="warning">
            Reopened entries show saved signed manifests. Their “negotiation not checked now” label
            is intentional; inspection alone made no fresh network claim.
          </Notice>
        </section>
      ) : null}

      {eventExport ? (
        <section class="event-export-result" aria-labelledby="event-export-result-title">
          <FileOutput size={23} aria-hidden="true" />
          <div>
            
            <h2 id="event-export-result-title">Exact public event bytes exported</h2>
            <p>
              {eventExport.eventCount} event{eventExport.eventCount === 1 ? "" : "s"} written to <strong>{eventExport.directoryLabel}</strong>.
            </p>
            <code>{eventExport.identityId}</code>
            <small>{eventExport.warning}</small>
          </div>
        </section>
      ) : null}

      {bundleExport ? (
        <section class="event-export-result publication-bundle-result" aria-labelledby="publication-bundle-result-title">
          <PackageOpen size={23} aria-hidden="true" />
          <div>
            
            <h2 id="publication-bundle-result-title">Publication bundle exported locally</h2>
            <p>
              {bundleExport.eventCount} exact event{bundleExport.eventCount === 1 ? "" : "s"} and {bundleExport.blobCount} exact image blob{bundleExport.blobCount === 1 ? "" : "s"} written to <strong>{bundleExport.directoryLabel}</strong>.
            </p>
            <code>{bundleExport.identityId}</code>
            <small>{bundleExport.warning}</small>
          </div>
        </section>
      ) : null}

      <details class="sharing-boundary">
        <summary>What each delivery state proves</summary>
        <p>
          A local signature proves user-held authorship. A verified relay receipt proves only the
          named provider's observation. “Exact bytes retrieved from [provider]” means a fresh read
          rederived this EventId from that provider; it still does not prove long-term retention,
          completeness, custody, general availability or delivery elsewhere.
        </p>
      </details>

      {identity ? (
        <small class="publication-loaded-identity">Current in-memory view · {identity.identity_id}</small>
      ) : null}
    </div>
  );
}
