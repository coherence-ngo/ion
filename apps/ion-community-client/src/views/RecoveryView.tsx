import { ArchiveRestore, ArrowRightLeft, Check, Download, PackageCheck } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  cancelProviderSwitchReview,
  confirmProviderSwitch,
  exportContinuityExitBundle,
  hasNativeBridge,
  inspectProviderDeliveries,
  inspectRecoveryMaterial,
  prepareProviderSwitch,
  recoveryFailureCode,
} from "../bridge/ionBridge";
import { Notice } from "../components/Notice";
import { StatusBadge } from "../components/StatusBadge";
import { operationFailureMessage } from "../domain/clientOperations";
import { providerEndpointIssue } from "../domain/publicationOperations";
import type {
  CompletedProviderSwitch,
  ContinuityExitBundleExportSnapshot,
  PreparedProviderSwitch,
  ProviderDeliverySnapshot,
  RecoveredIdentitySnapshot,
  RouteId,
} from "../domain/types";
import { ViewHeader } from "./ViewHeader";

interface RecoveryViewProps {
  identity: RecoveredIdentitySnapshot | null;
  onRecovered: (identity: RecoveredIdentitySnapshot) => void;
  onNavigate: (route: RouteId) => void;
}

function failureMessage(code: string): string {
  switch (code) {
    case "recovery_selection_rejected":
      return "Choose two distinct absolute regular files. The vault must end in .ionvault.";
    case "recovery_input_rejected":
      return "An input was unreadable, changed while opening, was a link, or exceeded its bound.";
    case "recovery_material_rejected":
      return "The material could not be authenticated and reconstructed. A wrong credential and tampered vault deliberately look the same here.";
    default:
      return "Inspection failed closed. No identity snapshot was accepted.";
  }
}

export function RecoveryView({ identity, onRecovered, onNavigate }: RecoveryViewProps) {
  const [inspecting, setInspecting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [continuityExport, setContinuityExport] =
    useState<ContinuityExitBundleExportSnapshot | null>(null);
  const [exporting, setExporting] = useState(false);
  const [sources, setSources] = useState<ProviderDeliverySnapshot[]>([]);
  const [selectedSource, setSelectedSource] = useState("");
  const [replacementEndpoint, setReplacementEndpoint] = useState("http://127.0.0.1:8788");
  const [preparedSwitch, setPreparedSwitch] = useState<PreparedProviderSwitch | null>(null);
  const [switchAccepted, setSwitchAccepted] = useState(false);
  const [completedSwitch, setCompletedSwitch] = useState<CompletedProviderSwitch | null>(null);
  const [switchBusy, setSwitchBusy] = useState<string | null>(null);
  const [switchFailure, setSwitchFailure] = useState<string | null>(null);
  const native = hasNativeBridge();
  const endpointIssue = providerEndpointIssue(replacementEndpoint);
  const selected = sources.find(
    (source) => `${source.targetEventId}:${source.binding.providerId}:${source.binding.manifestId}` === selectedSource,
  );

  useEffect(() => () => cancelProviderSwitchReview(), []);

  const inspect = async () => {
    setFailure(null);
    setInspecting(true);
    try {
      const recovered = await inspectRecoveryMaterial();
      if (recovered) onRecovered(recovered);
    } catch (error) {
      setFailure(failureMessage(recoveryFailureCode(error)));
    } finally {
      setInspecting(false);
    }
  };

  const exportContinuity = async () => {
    setExporting(true);
    setFailure(null);
    setContinuityExport(null);
    try {
      const result = await exportContinuityExitBundle();
      if (result) setContinuityExport(result);
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setExporting(false);
    }
  };

  const inspectSwitchSources = async () => {
    setSwitchBusy("inspect");
    setSwitchFailure(null);
    setPreparedSwitch(null);
    setCompletedSwitch(null);
    cancelProviderSwitchReview();
    try {
      const journal = await inspectProviderDeliveries();
      if (!journal) return;
      setSources(journal.entries);
      const first = journal.entries[0];
      setSelectedSource(
        first
          ? `${first.targetEventId}:${first.binding.providerId}:${first.binding.manifestId}`
          : "",
      );
    } catch (error) {
      setSwitchFailure(operationFailureMessage(error));
    } finally {
      setSwitchBusy(null);
    }
  };

  const prepareSwitch = async () => {
    if (!selected || endpointIssue || switchBusy) return;
    setSwitchBusy("prepare");
    setSwitchFailure(null);
    setPreparedSwitch(null);
    setCompletedSwitch(null);
    setSwitchAccepted(false);
    try {
      const prepared = await prepareProviderSwitch(selected, replacementEndpoint);
      if (prepared) setPreparedSwitch(prepared);
    } catch (error) {
      setSwitchFailure(operationFailureMessage(error));
    } finally {
      setSwitchBusy(null);
    }
  };

  const confirmSwitch = async () => {
    if (!preparedSwitch || !switchAccepted || switchBusy) return;
    setSwitchBusy("confirm");
    setSwitchFailure(null);
    try {
      const result = await confirmProviderSwitch(preparedSwitch.reviewId);
      setCompletedSwitch(result);
      setPreparedSwitch(null);
      setSwitchAccepted(false);
    } catch (error) {
      setSwitchFailure(operationFailureMessage(error));
      setPreparedSwitch(null);
      setSwitchAccepted(false);
    } finally {
      setSwitchBusy(null);
    }
  };

  return (
    <div class="view-stack">
      <ViewHeader
        title="Recovery"
        description="Open an identity from your saved files. You can recover it even if your original provider is offline."
        aside={<StatusBadge tone={identity ? "positive" : native ? "informational" : "warning"}>{identity ? "Reconstructed" : native ? "Desktop inspection" : "Native app required"}</StatusBadge>}
      />

      <section class="recovery-drop" aria-labelledby="recovery-drop-title">
        {identity ? <Check size={31} strokeWidth={1.7} aria-hidden="true" /> : <ArchiveRestore size={31} strokeWidth={1.5} aria-hidden="true" />}
        <h2 id="recovery-drop-title">{identity ? "Identity recovered" : "Open recovery files"}</h2>
        <p>
          {identity
            ? "The interface received only a secret-free view. The opened custody session has already been dropped."
            : "Choose the encrypted .ionvault file, then its separate opaque credential file. Rust reads and verifies both; the interface never receives their bytes."}
        </p>
        {identity ? <code class="recovery-identity-id">{identity.identity_id}</code> : null}
        <div class="recovery-actions">
          <button class="primary-button" disabled={!native || inspecting} onClick={inspect}>
            {inspecting ? "Inspecting locally…" : identity ? "Inspect different material" : "Choose recovery material"}
          </button>
          {identity ? <button class="secondary-button" onClick={() => onNavigate("identity")}>Open identity</button> : null}
        </div>
        {!native ? <small>This browser preview cannot open local custody. Run the Tauri application.</small> : null}
      </section>

      {failure ? <Notice title="Couldn’t open recovery files" tone="danger">{failure}</Notice> : null}

      <section class="ceremony-panel" aria-labelledby="continuity-export-title">
        <div class="ceremony-panel__heading">
          <span class="empty-state__icon"><Download size={25} aria-hidden="true" /></span>
          <div>
            
            <h2 id="continuity-export-title">Back up your identity</h2>
          </div>
        </div>
        <p>
          Copy the exact encrypted vault, every public event authenticated inside it, locally held
          image bytes, and the signed provider manifests and relay receipts retained by this client.
          The separate credential is deliberately left out, so keep it somewhere else.
        </p>
        <button class="primary-button" disabled={!native || exporting} onClick={() => void exportContinuity()}>
          {exporting ? "Building and rechecking the bundle…" : "Export private continuity bundle"}
        </button>
        {continuityExport ? (
          <Notice title="Private continuity bundle verified">
            {continuityExport.eventCount} exact events, {continuityExport.blobCount} blobs, {continuityExport.providerManifestCount} signed provider manifests and {continuityExport.relayReceiptCount} signed relay receipts were re-read at <code>{continuityExport.directoryLabel}</code>; provider signatures were reverified before atomic publication. Root manifest digest: <code>{continuityExport.rootManifestSha256}</code>. The credential was not copied.
          </Notice>
        ) : null}
      </section>

      <section class="ceremony-panel" aria-labelledby="provider-switch-title">
        <div class="ceremony-panel__heading">
          <span class="empty-state__icon"><ArrowRightLeft size={25} aria-hidden="true" /></span>
          <div>
            
            <h2 id="provider-switch-title">Switch providers</h2>
          </div>
        </div>
        <p>
          Start from one target whose current provider already issued signed relay receipts. The
          replacement must be a distinct verified loopback provider. Confirmation sends the same
          exact event chain, checks fresh retrieval, then creates the private continuity bundle.
        </p>
        <button class="secondary-button" disabled={!native || Boolean(switchBusy)} onClick={() => void inspectSwitchSources()}>
          {switchBusy === "inspect" ? "Inspecting local provider evidence…" : "Inspect receipt-backed switch sources"}
        </button>
        {sources.length > 0 ? (
          <>
            <label class="form-field">
              <span>Current provider target</span>
              <select value={selectedSource} onChange={(event) => {
                setSelectedSource(event.currentTarget.value);
                setPreparedSwitch(null);
                setCompletedSwitch(null);
                cancelProviderSwitchReview();
              }}>
                {sources.map((source) => {
                  const key = `${source.targetEventId}:${source.binding.providerId}:${source.binding.manifestId}`;
                  return <option value={key} key={key}>{source.binding.operatorLabel} · {source.targetEventId.slice(0, 12)}…</option>;
                })}
              </select>
              <small>Native confirmation rejects a source unless every required event has a verified signed receipt.</small>
            </label>
            <label class="form-field">
              <span>Replacement provider origin</span>
              <input
                value={replacementEndpoint}
                onInput={(event) => {
                  setReplacementEndpoint(event.currentTarget.value);
                  setPreparedSwitch(null);
                  setCompletedSwitch(null);
                  cancelProviderSwitchReview();
                }}
                inputMode="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellcheck={false}
              />
              <small>A different ProviderId is mandatory; HTTP is accepted only on literal loopback with an explicit port.</small>
            </label>
            {endpointIssue ? <p class="field-error" role="alert">{endpointIssue}</p> : null}
            <button class="primary-button" disabled={Boolean(endpointIssue) || Boolean(switchBusy)} onClick={() => void prepareSwitch()}>
              {switchBusy === "prepare" ? "Preparing exact switch review…" : "Prepare provider-switch review"}
            </button>
          </>
        ) : null}

        {preparedSwitch ? (
          <div class="provider-switch-review" tabIndex={-1}>
            <div class="provider-delivery-card__heading">
              <div><h3>Exact local switch review</h3></div>
              <StatusBadge tone="warning">Explicit confirmation</StatusBadge>
            </div>
            <dl class="provider-delivery-summary">
              <div><dt>Identity before and after</dt><dd><code>{preparedSwitch.identityId}</code></dd></div>
              <div><dt>Target event</dt><dd><code>{preparedSwitch.targetEventId}</code></dd></div>
              <div><dt>Source</dt><dd>{preparedSwitch.source.operatorLabel}<br /><code>{preparedSwitch.source.providerId}</code><br />manifest <code>{preparedSwitch.source.manifestId}</code></dd></div>
              <div><dt>Replacement</dt><dd>{preparedSwitch.replacement.operatorLabel}<br /><code>{preparedSwitch.replacement.providerId}</code><br />manifest <code>{preparedSwitch.replacement.manifestId}</code><br /><code>{preparedSwitch.replacement.endpointOrigin}</code></dd></div>
              <div><dt>Replacement admission</dt><dd><code>{preparedSwitch.replacement.admission?.admissionId ?? "unavailable"}</code></dd></div>
              <div><dt>Exact continuation</dt><dd>{preparedSwitch.exactEventCount} events · {preparedSwitch.blobCount} blobs</dd></div>
              <div><dt>Reviewed local inventory</dt><dd>{preparedSwitch.continuityInventory.eventCount} events · {preparedSwitch.continuityInventory.blobCount} blobs · {preparedSwitch.continuityInventory.deliveryTargetCount} delivery targets · {preparedSwitch.continuityInventory.providerManifestCount} manifests · {preparedSwitch.continuityInventory.relayReceiptCount} receipts · {preparedSwitch.continuityInventory.providerEvidenceByteLength} provider-evidence bytes</dd></div>
              <div><dt>Event inventory digest</dt><dd><code>{preparedSwitch.continuityInventory.eventInventorySha256}</code></dd></div>
              <div><dt>Media inventory digest</dt><dd><code>{preparedSwitch.continuityInventory.mediaInventorySha256}</code></dd></div>
              <div><dt>Delivery inventory digest</dt><dd><code>{preparedSwitch.continuityInventory.deliveryInventorySha256}</code></dd></div>
              <div><dt>Recovery custody</dt><dd>Encrypted vault copied; credential excluded; {preparedSwitch.recoveryCustody.rootRecoveryAvailable ? "root-bearing" : "device-only"} custody</dd></div>
              <div><dt>ReviewId</dt><dd><code>{preparedSwitch.reviewId}</code></dd></div>
            </dl>
            <Notice title="Completeness boundary" tone="warning">
              {preparedSwitch.completenessLimitations[0]} {preparedSwitch.completenessLimitations[2]}
            </Notice>
            <label class="review-confirmation">
              <input type="checkbox" checked={switchAccepted} onChange={(event) => setSwitchAccepted(event.currentTarget.checked)} />
              <span>I reviewed the exact same IdentityId, target, source and distinct replacement provider evidence, the full local event/media/delivery inventory counts and digests, the encrypted-vault/credential split, and the local completeness limits.</span>
            </label>
            <div class="recovery-actions">
              <button class="primary-button" disabled={!switchAccepted || Boolean(switchBusy)} onClick={() => void confirmSwitch()}>
                {switchBusy === "confirm" ? "Switching and checking exact retrieval…" : "Confirm switch and export"}
              </button>
              <button class="secondary-button" disabled={Boolean(switchBusy)} onClick={() => {
                cancelProviderSwitchReview();
                setPreparedSwitch(null);
                setSwitchAccepted(false);
              }}>Cancel review</button>
            </div>
          </div>
        ) : null}

        {completedSwitch ? (
          <Notice title="Same identity continued through the replacement">
            <PackageCheck size={18} aria-hidden="true" /> Identity <code>{completedSwitch.identityId}</code> was freshly retrieved from distinct ProviderId <code>{completedSwitch.replacementProviderId}</code>. The private continuity bundle is at <code>{completedSwitch.continuityBundle.directoryLabel}</code>. This is checked-now local evidence, not a durability or remote-operation claim.
          </Notice>
        ) : null}
        {switchFailure ? <Notice title="Provider switch stopped safely" tone="danger">{switchFailure}</Notice> : null}
      </section>

      <Notice title="Keep a backup of your keys" tone="warning">
        Losing every usable root, device, and recovery secret is not solved by a provider copy.
        This client must never imply otherwise.
      </Notice>

      <Notice title="Mobile adapter remains unverified">
        This connected picker path is constructed for desktop files. iOS security-scoped URLs and
        Android content URIs require their reviewed native adapters before mobile recovery can be
        called supported.
      </Notice>
    </div>
  );
}
