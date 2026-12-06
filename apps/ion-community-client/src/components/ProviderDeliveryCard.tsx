import {
  CheckCircle2,
  Clock3,
  GitBranch,
  Image as ImageIcon,
  Network,
  RadioTower,
  RefreshCw,
  Send,
  ShieldQuestion,
} from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  blobDeliveryPresentation,
  formatImageByteLength,
} from "../domain/imagePublicationOperations";
import {
  canArmOfflineSyncTarget,
  offlineSyncPresentation,
  offlineSyncTargetsDelivery,
  offlineSyncTimestamp,
} from "../domain/offlineSyncOperations";
import {
  providerDeliveryPresentation,
  providerEndpointIssue,
  providerNegotiationLabel,
  targetDeliveryEvent,
} from "../domain/publicationOperations";
import {
  providerStatusExpiresAtMs,
  providerStatusPresentation,
} from "../domain/providerOperations";
import { feedStatePresentation } from "../domain/providerFeedOperations";
import type {
  LocalAuthorshipQueueEntry,
  OfflineSyncSnapshot,
  ProviderDeliverySnapshot,
  ProviderRefusalHistoryEntry,
} from "../domain/types";
import { Notice } from "./Notice";
import { ProviderStatusClaim } from "./ProviderStatusClaim";
import { StatusBadge } from "./StatusBadge";

interface ProviderDeliveryCardProps {
  delivery: ProviderDeliverySnapshot;
  busy: boolean;
  offlineSync: OfflineSyncSnapshot | null;
  offlineSyncBusy: boolean;
  onSubmit: (delivery: ProviderDeliverySnapshot) => void;
  onReconcile: (delivery: ProviderDeliverySnapshot) => void;
  onRefreshStatus: (delivery: ProviderDeliverySnapshot) => void;
  onArmOfflineSync: (delivery: ProviderDeliverySnapshot) => void;
}

interface ProviderSelectionPanelProps {
  entry: LocalAuthorshipQueueEntry;
  busy: boolean;
  manualActionsBlocked: boolean;
  native: boolean;
  onSelect: (eventId: string, endpointOrigin: string) => void;
}

export function ProviderSelectionPanel({
  entry,
  busy,
  manualActionsBlocked,
  native,
  onSelect,
}: ProviderSelectionPanelProps) {
  const [endpointOrigin, setEndpointOrigin] = useState("http://127.0.0.1:8787");
  const issue = providerEndpointIssue(endpointOrigin);
  return (
    <section class="provider-selection-panel" aria-labelledby={`provider-selection-${entry.eventId}`}>
      <div class="provider-selection-panel__heading">
        <span class="composer-mark"><Network size={20} aria-hidden="true" /></span>
        <div>
          <span class="eyebrow">Destination</span>
          <h3 id={`provider-selection-${entry.eventId}`}>Verify a provider before submitting</h3>
        </div>
      </div>
      <p>
        Enter one explicit loopback origin. The native boundary verifies its signed manifest,
        current protocol negotiation and short-lived signed status before showing the named claims
        below. Verifying does not submit this event; writes stay disabled unless fresh status says
        writes are accepted and provider-local admission is required.
      </p>
      <label class="form-field">
        <span>Provider origin</span>
        <input
          value={endpointOrigin}
          onInput={(event) => setEndpointOrigin(event.currentTarget.value)}
          inputMode="url"
          autoCapitalize="none"
          autoCorrect="off"
          spellcheck={false}
          aria-describedby={`provider-origin-help-${entry.eventId}`}
        />
        <small id={`provider-origin-help-${entry.eventId}`}>Loopback HTTP with an explicit port; no path, query or embedded credentials.</small>
      </label>
      {issue ? <p class="field-error" role="alert">{issue}</p> : null}
      <button
        class="secondary-button"
        disabled={!native || busy || manualActionsBlocked || Boolean(issue)}
        onClick={() => onSelect(entry.eventId, endpointOrigin)}
      >
        <ShieldQuestion size={16} aria-hidden="true" />
        {busy ? "Verifying signed provider claims…" : "Verify provider and review choice"}
      </button>
      {!native ? <small>Provider verification is disabled in the browser preview.</small> : null}
      {manualActionsBlocked ? <small>Pause offline synchronisation before selecting another provider target.</small> : null}
    </section>
  );
}

function joined(values: string[], empty: string): string {
  return values.length > 0 ? values.join(" · ") : empty;
}

function observedTime(value?: string): string {
  if (!value) return "No verified observation receipt";
  const milliseconds = Number(value);
  if (!Number.isSafeInteger(milliseconds)) return `${value} ms`;
  return `${new Date(milliseconds).toLocaleString()} · ${value} ms`;
}

function AbsoluteProviderTime({ value }: { value: number }) {
  const time = offlineSyncTimestamp(value);
  return time.dateTime ? <time dateTime={time.dateTime}>{time.label}</time> : <span>{time.label}</span>;
}

function RefusalHistory({
  label,
  entries,
}: {
  label: string;
  entries: ProviderRefusalHistoryEntry[];
}) {
  if (entries.length === 0) return null;
  return (
    <section class="provider-refusal-history">
      <h4>{label}</h4>
      <ol>
        {entries.map((entry, index) => {
          const observed = offlineSyncTimestamp(entry.observedAtMs);
          return (
            <li key={`${entry.attemptCount}:${entry.observedAtMs}:${index}`}>
              <span>Attempt {entry.attemptCount}</span>
              {observed.dateTime ? <time dateTime={observed.dateTime}>{observed.label}</time> : <span>{observed.label}</span>}
              <span>HTTP {entry.httpStatus}</span>
              <code>{entry.refusalCode}</code>
              <span>{entry.retryable ? "Endpoint marked retryable" : "Endpoint marked terminal"}</span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

export function ProviderDeliveryCard({
  delivery,
  busy,
  offlineSync,
  offlineSyncBusy,
  onSubmit,
  onReconcile,
  onRefreshStatus,
  onArmOfflineSync,
}: ProviderDeliveryCardProps) {
  const [disclosureAccepted, setDisclosureAccepted] = useState(false);
  const [nowMs, setNowMs] = useState(Date.now());
  const target = targetDeliveryEvent(delivery);
  const presentation = target
    ? providerDeliveryPresentation(
        target.state,
        target.retryable,
        delivery.binding.operatorLabel,
        target.attemptCount,
      )
    : providerDeliveryPresentation("unsupported", false, delivery.binding.operatorLabel);
  const blobPresentation = delivery.blob
    ? blobDeliveryPresentation(
        delivery.blob.state,
        delivery.blob.retryable,
        delivery.binding.operatorLabel,
        delivery.blob.attemptCount,
      )
    : null;
  const manifest = delivery.binding.signedManifest;
  const blobAllowsEventAction =
    !delivery.blob || delivery.blob.state === "exact_retrieval_verified";
  const submit = delivery.blob
    ? blobPresentation?.action === "submit" ||
      (blobAllowsEventAction && presentation.action === "submit")
    : presentation.action === "submit";
  const reconcile = delivery.blob
    ? blobPresentation?.action === "reconcile" ||
      (blobAllowsEventAction && presentation.action === "reconcile")
    : presentation.action === "reconcile";
  const statusPresentation = providerStatusPresentation(delivery.binding, nowMs);
  const statusPermitsSubmission = statusPresentation.permitsSubmission;
  const manualActionsBlocked = offlineSync?.armed === true;
  const runtimeMatches = offlineSyncTargetsDelivery(offlineSync, delivery);
  const runtimePresentation = runtimeMatches && offlineSync
    ? offlineSyncPresentation(offlineSync.state, offlineSync.armed)
    : null;
  const canArmOfflineSync = canArmOfflineSyncTarget(offlineSync, delivery);
  const hasRefusalHistory = Boolean(
    delivery.blob?.refusalHistory?.length ||
      delivery.events.some((event) => Boolean(event.refusalHistory?.length)),
  );
  const projectionHistory = delivery.providerProjectionHistory ?? [];
  const deliveryDomId = `${delivery.targetEventId}-${delivery.binding.providerId}-${delivery.binding.manifestId}`;

  useEffect(() => {
    setDisclosureAccepted(false);
  }, [
    delivery.binding.manifestId,
    delivery.binding.status,
    delivery.blob?.state,
    delivery.blob?.attemptCount,
    target?.state,
    target?.attemptCount,
  ]);

  useEffect(() => {
    const expiresAtMs = providerStatusExpiresAtMs(delivery.binding);
    if (expiresAtMs === null || expiresAtMs <= Date.now()) return;
    const timer = window.setTimeout(
      () => setNowMs(Date.now()),
      Math.min(expiresAtMs - Date.now() + 25, 2_147_000_000),
    );
    return () => window.clearTimeout(timer);
  }, [delivery.binding]);

  return (
    <article class="provider-delivery-card" aria-labelledby={`provider-delivery-${deliveryDomId}`}>
      <div class="provider-delivery-card__heading">
        <div>
          <span class="eyebrow">Provider-attributed delivery</span>
          <h3 id={`provider-delivery-${deliveryDomId}`}>{delivery.binding.operatorLabel}</h3>
        </div>
        <StatusBadge tone={presentation.tone}>Event · {presentation.label}</StatusBadge>
      </div>

      <p class="provider-delivery-card__detail">{presentation.detail}</p>

      {runtimeMatches && offlineSync && runtimePresentation ? (
        <section class="provider-offline-runtime" aria-label="Offline sync runtime for this provider target">
          <RadioTower size={17} aria-hidden="true" />
          <div>
            <span class="eyebrow">This session</span>
            <strong>{runtimePresentation.label}</strong>
            <small>{runtimePresentation.detail}</small>
            {offlineSync.armed &&
            (delivery.providerProjection ||
              offlineSync.state === "exact_retrieval_verified" ||
              offlineSync.state === "conflict_observed") ? (
              <small>
                Latest bounded worker observation: <AbsoluteProviderTime value={offlineSync.lastTransitionAtMs} />.
                The one-second interface poll reads native session memory; it does not contact the
                provider or refresh this evidence.
              </small>
            ) : null}
          </div>
          <span>{offlineSync.sessionWriteAttempts} / {offlineSync.maxSessionWriteAttempts} writes</span>
          {offlineSync.nextAttemptAtMs !== null ? (() => {
            const next = offlineSyncTimestamp(offlineSync.nextAttemptAtMs);
            return next.dateTime
              ? <time dateTime={next.dateTime}>Next operation {next.label}</time>
              : <span>Next operation {next.label}</span>;
          })() : null}
        </section>
      ) : null}

      <dl class="provider-delivery-summary">
        <div><dt>Target EventId</dt><dd><code>{delivery.targetEventId}</code></dd></div>
        <div><dt>ProviderId</dt><dd><code>{delivery.binding.providerId}</code></dd></div>
        <div><dt>ManifestId</dt><dd><code>{delivery.binding.manifestId}</code></dd></div>
        <div><dt>Endpoint origin</dt><dd><code>{delivery.binding.endpointOrigin}</code></dd></div>
        <div><dt>Operator identity</dt><dd>{delivery.binding.operatorIdentity}</dd></div>
        <div><dt>Jurisdiction claims</dt><dd>{joined(manifest.jurisdictions, "None declared")}</dd></div>
        <div><dt>Retention claim</dt><dd>{manifest.retention} · {manifest.retentionLimits}</dd></div>
        <div><dt>Quota / pricing</dt><dd>{manifest.quotaOrPricing}</dd></div>
        <div><dt>Attempt count</dt><dd>{target?.attemptCount ?? 0}</dd></div>
        <div><dt>Verified observation</dt><dd>{observedTime(target?.receiptObservedAtMs)}</dd></div>
        {target?.httpStatus ? <div><dt>HTTP result</dt><dd>{target.httpStatus}</dd></div> : null}
        {target?.refusalCode ? <div><dt>Unsigned endpoint response code</dt><dd><code>{target.refusalCode}</code></dd></div> : null}
      </dl>

      {delivery.blob && blobPresentation ? (
        <section class="provider-blob-delivery" aria-labelledby={`provider-blob-${deliveryDomId}`}>
          <div class="provider-blob-delivery__heading">
            <span class="provider-blob-delivery__icon" aria-hidden="true"><ImageIcon size={19} /></span>
            <div>
              <span class="eyebrow">Image transfer</span>
              <h3 id={`provider-blob-${deliveryDomId}`}>Image file</h3>
            </div>
            <StatusBadge tone={blobPresentation.tone}>{blobPresentation.label}</StatusBadge>
          </div>
          <p>{blobPresentation.detail}</p>
          <dl>
            <div><dt>Blob SHA-256</dt><dd><code>{delivery.blob.blobDigest}</code></dd></div>
            <div><dt>Exact byte length</dt><dd>{formatImageByteLength(delivery.blob.byteLength)} · {delivery.blob.byteLength.toLocaleString()} bytes</dd></div>
            <div><dt>Blob attempt count</dt><dd>{delivery.blob.attemptCount}</dd></div>
            <div><dt>Signed status checked now</dt><dd>{delivery.blob.statusCheckedNow ? "Yes" : "No"}</dd></div>
            <div><dt>Blob admission checked now</dt><dd>{delivery.blob.admissionCheckedNow ? "Yes" : "No"}</dd></div>
            <div>
              <dt>Fresh exact GET</dt>
              <dd>
                {delivery.blob.exactRetrievalCheckedNow
                  ? "Checked in this command · digest and length matched"
                  : "Not checked in this returned view"}
              </dd>
            </div>
            {delivery.blob.httpStatus ? <div><dt>Unsigned HTTP result</dt><dd>{delivery.blob.httpStatus}</dd></div> : null}
            {delivery.blob.refusalCode ? <div><dt>Unsigned endpoint response code</dt><dd><code>{delivery.blob.refusalCode}</code></dd></div> : null}
          </dl>
          <small>{delivery.blob.warning}</small>
        </section>
      ) : null}

      {delivery.providerProjection ? (() => {
        const projection = delivery.providerProjection;
        const state = feedStatePresentation(projection.publicationState);
        return (
          <section class="provider-projection" aria-labelledby={`provider-projection-${deliveryDomId}`}>
            <div class="provider-projection__heading">
              <span aria-hidden="true"><GitBranch size={19} /></span>
              <div>
                <span class="eyebrow">Provider-relative Core projection</span>
                <h3 id={`provider-projection-${deliveryDomId}`}>Reconstructed publication evidence</h3>
              </div>
              <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
            </div>

            <Notice title="Omitted events remain unknown" tone="warning">
              This projection uses only the exact events supplied in this evidence set. It does not
              prove that the provider supplied every relevant event.
            </Notice>

            <div class="provider-projection__clocks" aria-label="Three distinct time claims">
              <div>
                <Clock3 size={16} aria-hidden="true" />
                <span>Authored claim</span>
                <strong><AbsoluteProviderTime value={projection.authored.atMs} /></strong>
                <small>Signed event field · not effective time</small>
              </div>
              <div>
                <Clock3 size={16} aria-hidden="true" />
                <span>Provider-observed claim</span>
                <strong><AbsoluteProviderTime value={projection.observed.atMs} /></strong>
                <small>Signed receipt · not global time</small>
              </div>
              <div>
                <Clock3 size={16} aria-hidden="true" />
                <span>Effective procedure</span>
                <strong>{projection.effective.state.replaceAll("_", " ")}</strong>
                <small>{projection.effective.procedure} · no effective timestamp</small>
              </div>
            </div>

            <dl class="provider-projection__evidence">
              <div><dt>Evidence-set digest</dt><dd><code>{projection.evidence.evidenceSetDigest}</code></dd></div>
              <div><dt>Supplied exact EventIds</dt><dd>{projection.evidence.suppliedEventIds.length}</dd></div>
              <div><dt>Conflict branches</dt><dd>{projection.evidence.conflictEventIds.length}</dd></div>
              <div><dt>Omission claim</dt><dd><code>{projection.evidence.omissionClaim}</code></dd></div>
              <div><dt>Core diagnostics</dt><dd>{joined(projection.diagnostics, "None returned")}</dd></div>
            </dl>

            <details class="provider-projection__branches">
              <summary>Inspect supplied and conflicting EventIds</summary>
              <div>
                <h4>Supplied evidence</h4>
                <ol>{projection.evidence.suppliedEventIds.map((eventId) => <li key={eventId}><code>{eventId}</code></li>)}</ol>
                <h4>Conflict branches</h4>
                {projection.evidence.conflictEventIds.length > 0 ? (
                  <ol>{projection.evidence.conflictEventIds.map((eventId) => <li key={eventId}><code>{eventId}</code></li>)}</ol>
                ) : <p>No conflict branch is named in this supplied evidence set.</p>}
              </div>
            </details>
          </section>
        );
      })() : null}

      {projectionHistory.length > 0 ? (
        <section class="provider-projection-history" aria-labelledby={`provider-projection-history-${deliveryDomId}`}>
          <div class="provider-projection-history__heading">
            <GitBranch size={18} aria-hidden="true" />
            <div>
              <span class="eyebrow">Historical local evidence</span>
              <h3 id={`provider-projection-history-${deliveryDomId}`}>Persisted selected-provider projections</h3>
            </div>
            <StatusBadge tone="warning">Not checked now</StatusBadge>
          </div>
          <p>
            Reopened local history preserves earlier projection digests and conflict branches. Each
            entry is relative to evidence supplied by the selected provider; omissions remain unknown.
          </p>
          <ol>
            {projectionHistory.map((entry, index) => {
              const observed = offlineSyncTimestamp(entry.observedAtMs);
              const historicalState = feedStatePresentation(entry.publicationState);
              return (
                <li key={`${entry.projectionDigest}:${entry.observedAtMs}:${index}`}>
                  <div class="provider-projection-history__time">
                    <span>Local observation record</span>
                    {observed.dateTime ? <time dateTime={observed.dateTime}>{observed.label}</time> : <span>{observed.label}</span>}
                  </div>
                  <dl>
                    <div><dt>Target EventId</dt><dd><code>{entry.targetEventId}</code></dd></div>
                    <div><dt>Preserved publication state</dt><dd><StatusBadge tone={historicalState.tone}>{historicalState.label}</StatusBadge></dd></div>
                    <div><dt>Projection digest</dt><dd><code>{entry.projectionDigest}</code></dd></div>
                    <div><dt>Evidence-set digest</dt><dd><code>{entry.evidenceSetDigest}</code></dd></div>
                    <div><dt>Exact retrieval digest</dt><dd><code>{entry.exactRetrievalDigest}</code></dd></div>
                    <div><dt>Diagnostics</dt><dd>{joined(entry.diagnostics, "None preserved")}</dd></div>
                    <div><dt>Omission claim</dt><dd><code>{entry.omissionClaim}</code></dd></div>
                  </dl>
                  <div class="provider-projection-history__conflicts">
                    <strong>{entry.conflictEventIds.length} preserved conflict branch{entry.conflictEventIds.length === 1 ? "" : "es"}</strong>
                    {entry.conflictEventIds.length > 0 ? (
                      <ol>{entry.conflictEventIds.map((eventId) => <li key={eventId}><code>{eventId}</code></li>)}</ol>
                    ) : <small>No conflict branch was named in this historical entry.</small>}
                  </div>
                </li>
              );
            })}
          </ol>
        </section>
      ) : null}

      <div class="provider-negotiation-state" data-current={delivery.binding.negotiationCheckedNow}>
        {delivery.binding.negotiationCheckedNow ? <CheckCircle2 size={17} aria-hidden="true" /> : <ShieldQuestion size={17} aria-hidden="true" />}
        <div>
          <strong>{providerNegotiationLabel(delivery.binding.negotiationCheckedNow)}</strong>
          <small>
            {delivery.binding.negotiationCheckedNow
              ? `${delivery.binding.protocolVersion ?? "No selected protocol"} · ${joined(delivery.binding.selectedProfiles, "No selected profile")}`
              : "This is persisted local evidence, not a current reachability or readiness observation."}
          </small>
        </div>
      </div>

      <ProviderStatusClaim binding={delivery.binding} nowMs={nowMs} />

      <details class="provider-disclosure-details">
        <summary>Review the signed provider choice and limits</summary>
        <dl>
          <div><dt>Manifest lineage</dt><dd>Version {manifest.manifestVersion} · previous {manifest.previousManifestId ?? "none declared"}</dd></div>
          <div><dt>Provider public key</dt><dd><code>{manifest.providerPublicKeyHex}</code></dd></div>
          <div><dt>Operator</dt><dd>{manifest.operatorLabel} · {manifest.operatorIdentity}</dd></div>
          <div><dt>Signed endpoint claims</dt><dd>{joined(manifest.endpoints, manifest.endpoint)}</dd></div>
          <div><dt>Capabilities</dt><dd>{joined(manifest.capabilities, "None declared")}</dd></div>
          <div><dt>Protocol versions</dt><dd>{joined(manifest.supportedProtocolVersions, "None declared")}</dd></div>
          <div><dt>Profiles</dt><dd>{joined(manifest.supportedProfiles, "None declared")}</dd></div>
          <div><dt>Storage implementation</dt><dd>{manifest.storageImplementation}</dd></div>
          <div><dt>Sponsorship</dt><dd>{manifest.sponsorshipTerms}</dd></div>
          <div><dt>Billing principal</dt><dd>{manifest.billingPrincipal}</dd></div>
          <div><dt>Intermediary fees</dt><dd>{manifest.intermediaryFees.length > 0 ? manifest.intermediaryFees.map((fee) => `${fee.intermediaryIdentity}: ${fee.feeBasisPoints} bp`).join(" · ") : "None declared"}</dd></div>
          <div><dt>Dependencies</dt><dd>{joined(manifest.dependencies, "None declared")}</dd></div>
          <div><dt>Upstream dependencies</dt><dd>{joined(manifest.upstreamDependencies, "None declared")}</dd></div>
          <div><dt>Content policies</dt><dd>{joined(manifest.contentPolicies, "None declared")}</dd></div>
          <div><dt>Moderation references</dt><dd>{joined(manifest.moderationPolicyReferences, "None declared")}</dd></div>
          <div><dt>Classifier references</dt><dd>{joined(manifest.classifierReferences, "None declared")}</dd></div>
          <div><dt>Appeal routes</dt><dd>{joined(manifest.appealRoutes, "None declared")}</dd></div>
          <div><dt>Custody guarantees</dt><dd>{joined(manifest.custodyGuarantees, "None declared")}</dd></div>
          <div><dt>Availability audit references</dt><dd>{joined(manifest.availabilityAuditReferences, "None declared")}</dd></div>
          <div><dt>Operator disclosures</dt><dd>{joined(manifest.operatorDisclosures, "None declared")}</dd></div>
          <div><dt>Exit export route</dt><dd>{manifest.exitExportRoute}</dd></div>
          <div><dt>Exit and migration</dt><dd>{manifest.exitAndMigrationProcess}</dd></div>
          <div><dt>Event limit</dt><dd>{manifest.quotas.maxEvents.toLocaleString()} events · {manifest.quotas.maxEventBytes.toLocaleString()} bytes each</dd></div>
          <div><dt>Blob limit</dt><dd>{manifest.quotas.maxBlobs.toLocaleString()} blobs · {manifest.quotas.maxBlobBytes.toLocaleString()} bytes each</dd></div>
          <div><dt>Data limit</dt><dd>{manifest.quotas.maxTotalDataBytes.toLocaleString()} retained bytes claimed</dd></div>
          <div><dt>Continuity / replay</dt><dd>{manifest.quotas.maxContinuityBundleBytes.toLocaleString()} bundle bytes · {manifest.quotas.maxSseReplayRecords.toLocaleString()} replay records</dd></div>
          <div><dt>Connection limit</dt><dd>{manifest.quotas.maxConnections.toLocaleString()} connections</dd></div>
          <div><dt>Authored-event boundary</dt><dd>{manifest.authoredEventBoundary}</dd></div>
        </dl>
      </details>

      {hasRefusalHistory ? (
        <details class="provider-refusal-disclosure">
          <summary>Review preserved unsigned endpoint refusals</summary>
          <p>
            Later progress does not erase earlier HTTP refusals. These observations are preserved
            as endpoint output, not ProviderId-signed decisions.
          </p>
          {delivery.events.map((event) => (
            <RefusalHistory
              key={event.eventId}
              label={`Event ${event.eventId}`}
              entries={event.refusalHistory ?? []}
            />
          ))}
          <RefusalHistory label="Image blob" entries={delivery.blob?.refusalHistory ?? []} />
        </details>
      ) : null}

      {(submit && statusPermitsSubmission) || canArmOfflineSync ? (
        <label class="provider-choice-confirmation">
          <input
            type="checkbox"
            checked={disclosureAccepted}
            onChange={(event) => setDisclosureAccepted(event.currentTarget.checked)}
          />
          <span>
            <strong>I reviewed this named provider, signed manifest, endpoint and limits.</strong>
            <small>Saved status is not treated as current. Manual submission requires fresh signed status; an armed worker re-verifies status and provider-local admission immediately before every write. Bearer bytes are not returned to this interface.</small>
          </span>
        </label>
      ) : null}

      {submit && !statusPermitsSubmission ? (
        <Notice title="Manual write requires fresh status and admission" tone="warning">
          {statusPresentation.detail} Manual submission remains disabled. An explicitly armed
          worker may wait, but it must reverify fresh write evidence before every attempt.
        </Notice>
      ) : null}

      {manualActionsBlocked ? (
        <Notice title="One offline worker owns delivery operations" tone="warning">
          Pause offline synchronisation in the control above before manually selecting, checking,
          submitting or reconciling a provider target.
        </Notice>
      ) : null}

      <div class="review-actions">
        {canArmOfflineSync ? (
          <button
            class="secondary-button"
            disabled={busy || offlineSyncBusy || !disclosureAccepted}
            onClick={() => onArmOfflineSync(delivery)}
          >
            <RadioTower size={16} aria-hidden="true" />
            {offlineSyncBusy ? "Arming offline synchronisation…" : "Arm offline synchronisation"}
          </button>
        ) : null}
        {submit ? (
          statusPermitsSubmission ? (
            <button
              class="primary-button"
              disabled={busy || manualActionsBlocked || !disclosureAccepted}
              onClick={() => {
                if (providerStatusPresentation(delivery.binding, Date.now()).permitsSubmission) {
                  onSubmit(delivery);
                }
              }}
            >
              <Send size={16} aria-hidden="true" />
              {busy
                ? "Submitting exact bytes…"
                : delivery.blob?.state === "endpoint_response_refused" || target?.state === "endpoint_response_refused"
                  ? "Choose admission and retry exact bytes"
                  : delivery.blob
                    ? "Choose admission and submit blob + events"
                    : "Choose admission and submit exact event"}
            </button>
          ) : (
            <button class="secondary-button" disabled={busy || manualActionsBlocked} onClick={() => onRefreshStatus(delivery)}>
              <RefreshCw size={16} aria-hidden="true" />
              {busy ? "Checking signed status…" : "Refresh signed provider status"}
            </button>
          )
        ) : null}
        {reconcile ? (
          <button class="primary-button" disabled={busy || manualActionsBlocked} onClick={() => onReconcile(delivery)}>
            <RefreshCw size={16} aria-hidden="true" />
            {busy
              ? "Checking provider evidence…"
              : delivery.blob?.state === "put_response_observed"
                ? "Verify exact blob retrieval"
                : delivery.blob?.state === "endpoint_response_refused"
                  ? "Check exact blob retrieval without writing"
                  : delivery.blob?.state === "submission_outcome_unknown"
                  ? "Reconcile blob outcome"
                  : target?.state === "endpoint_response_refused"
                    ? "Check exact event evidence without writing"
                  : target?.state === "receipt_verified_retrieval_pending"
                    ? "Verify exact event retrieval"
                    : "Reconcile provider evidence"}
          </button>
        ) : null}
      </div>

      <details class="delivery-chain-details">
        <summary>{delivery.events.length} exact event{delivery.events.length === 1 ? "" : "s"} in dependency order</summary>
        <ol>
          {delivery.events.map((event) => (
            <li key={event.eventId}>
              <code>{event.eventId}</code>
              <span>{providerDeliveryPresentation(event.state, event.retryable, delivery.binding.operatorLabel, event.attemptCount).label}</span>
            </li>
          ))}
        </ol>
      </details>

      <Notice title="Provider evidence boundary" tone="warning">{delivery.warning}</Notice>
    </article>
  );
}
