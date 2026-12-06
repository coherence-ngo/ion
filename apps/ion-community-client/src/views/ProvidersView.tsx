import {
  BookOpen,
  Database,
  Network,
  Scale,
  ShieldQuestion,
  WalletCards,
} from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import {
  hasNativeBridge,
  inspectCommunityDisclosure,
  inspectProviderComparison,
  inspectProviderStatus,
  selectRemoteProvider,
} from "../bridge/ionBridge";
import { Notice } from "../components/Notice";
import { ProviderStatusClaim } from "../components/ProviderStatusClaim";
import { StatusBadge } from "../components/StatusBadge";
import { operationFailureCode, operationFailureMessage } from "../domain/clientOperations";
import {
  COMMUNITY_SELECTION_DIGEST_BOUNDARY,
  COMMUNITY_SELECTION_DIGEST_LABEL,
  providerFundingClaimLabel,
  replaceCommunityDisclosureSelection,
} from "../domain/communityDisclosureOperations";
import {
  PROVIDER_COMPARISON_DIGEST_BOUNDARY,
  PROVIDER_COMPARISON_DIGEST_LABEL,
  replaceProviderComparisonSelection,
} from "../domain/providerComparisonOperations";
import {
  providerStatusExpiresAtMs,
  providerStatusPresentation,
} from "../domain/providerOperations";
import { providerEndpointIssue } from "../domain/publicationOperations";
import type {
  CommunityDisclosureProvider,
  CommunityDisclosureSnapshot,
  ProviderComparisonSnapshot,
  ProviderInspectionSnapshot,
  ProviderManifestDisclosure,
  ProviderSnapshot,
} from "../domain/types";
import { ViewHeader } from "./ViewHeader";

interface ProvidersViewProps {
  providers: ProviderSnapshot;
  remoteProvider: ProviderInspectionSnapshot | null;
  androidRemoteOnly: boolean;
  onRemoteProviderChange: (provider: ProviderInspectionSnapshot | null) => void;
}

const DEFAULT_LOOPBACK_PROVIDER = "http://127.0.0.1:8787";

const PROVIDER_MANIFEST_FIELD_LABELS: Record<keyof ProviderManifestDisclosure, string> = {
  manifestVersion: "Manifest version",
  previousManifestId: "Previous ManifestId",
  protocol: "Provider protocol",
  transportStatus: "Transport status",
  providerId: "ProviderId",
  manifestId: "ManifestId",
  operatorLabel: "Operator label claim",
  operatorIdentity: "Operator identity claim",
  endpoint: "Endpoint claim",
  endpoints: "Transport endpoints",
  providerPublicKeyHex: "Provider public key",
  jurisdictions: "Jurisdictions",
  contentPolicies: "Content policies",
  storageImplementation: "Storage implementation",
  retention: "Retention claim",
  retentionLimits: "Retention limits",
  quotaOrPricing: "Quota or pricing",
  sponsorshipTerms: "Sponsorship terms",
  billingPrincipal: "Billing principal",
  intermediaryFees: "Intermediary fees",
  moderationPolicyReferences: "Moderation policy references",
  classifierReferences: "Classifier references",
  appealRoutes: "Appeal routes",
  custodyGuarantees: "Custody guarantees",
  availabilityAuditReferences: "Availability audit references",
  operatorDisclosures: "Operator disclosures",
  capabilities: "Capabilities",
  supportedProtocolVersions: "Supported protocol versions",
  supportedProfiles: "Supported profiles",
  dependencies: "Dependencies",
  upstreamDependencies: "Upstream dependencies",
  exitExportRoute: "Exit export route",
  exitAndMigrationProcess: "Exit and migration process",
  quotas: "Resource quotas",
  authoredEventBoundary: "Authored-event boundary",
};

const PROVIDER_MANIFEST_FIELDS = Object.entries(PROVIDER_MANIFEST_FIELD_LABELS) as Array<
  [keyof ProviderManifestDisclosure, string]
>;

function providerComparisonFailureMessage(error: unknown): string {
  switch (operationFailureCode(error)) {
    case "provider_comparison_input_rejected":
      return "A selected public manifest was unavailable, unsafe to read, linked, changed during inspection, empty, or outside its byte bound.";
    case "provider_comparison_manifest_rejected":
    case "provider_comparison_provider_rejected":
      return "A selected manifest was invalid, unsupported, unsigned, or mismatched to its exact signed endpoint claim.";
    case "provider_comparison_collision":
      return "Choose two distinct manifest files carrying distinct signed provider identities.";
    default:
      return operationFailureMessage(error);
  }
}

function formatComparisonValue(value: unknown): string {
  if (value === null || value === undefined) return "None";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) {
    if (value.length === 0) return "None declared";
    return value
      .map((entry) => {
        if (typeof entry !== "object" || entry === null) return String(entry);
        return Object.entries(entry)
          .map(([key, item]) => `${humanizeField(key)}: ${String(item)}`)
          .join(" · ");
      })
      .join("\n");
  }
  if (typeof value === "object") {
    return Object.entries(value)
      .map(([key, item]) => `${humanizeField(key)}: ${String(item)}`)
      .join("\n");
  }
  return String(value);
}

function humanizeField(value: string): string {
  return value
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replaceAll("_", " ")
    .toLowerCase();
}

function comparisonResultFor(
  comparison: ProviderComparisonSnapshot,
  field: keyof ProviderManifestDisclosure,
): "same" | "different" | "unreported" {
  const snakeField = field.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`);
  return comparison.comparison.find(
    (entry) =>
      entry.field === field ||
      entry.field === snakeField ||
      entry.field === `signedClaim.${field}` ||
      entry.field === `signed_claim.${snakeField}`,
  )?.result ?? "unreported";
}

function disclosureFailureMessage(error: unknown): string {
  switch (operationFailureCode(error)) {
    case "community_disclosure_profile_rejected":
      return "The bundled construction profile no longer matches its pinned exact bytes. No disclosure was accepted.";
    case "community_disclosure_input_rejected":
      return "A selected public file was unavailable, unsafe to read, linked, changed during inspection, empty, or outside its byte bound.";
    case "community_disclosure_rules_rejected":
      return "The selected rules were not valid bounded text carrying the required non-conformance warning.";
    case "community_disclosure_provider_rejected":
      return "A selected provider manifest was invalid, unsigned, mismatched to its endpoint, or did not declare relay and serving.";
    case "community_disclosure_provider_collision":
      return "Primary and secondary must be distinct signed provider claims, files, keys, identifiers and endpoints.";
    default:
      return operationFailureMessage(error);
  }
}

function listOrNone(values: string[]): string {
  return values.length > 0 ? values.join(" · ") : "None declared";
}

function humanize(value: string): string {
  return value.replaceAll("_", " ");
}

function feeDisclosure(provider: CommunityDisclosureProvider): string {
  const fees = provider.signedClaim.intermediaryFees;
  return fees.length > 0
    ? fees
        .map((fee) => `${fee.intermediaryIdentity}: ${fee.feeBasisPoints} basis points`)
        .join(" · ")
    : "None declared";
}

function CommunityProviderCard({ provider }: { provider: CommunityDisclosureProvider }) {
  const claim = provider.signedClaim;
  return (
    <article class="community-provider-card">
      <div class="provider-delivery-card__heading">
        <div>
          <span class="eyebrow">{provider.draftRole} draft role</span>
          <h3>{claim.operatorLabel}</h3>
        </div>
        <StatusBadge tone="warning">Signed claim</StatusBadge>
      </div>
      <dl class="community-provider-facts">
        <div><dt>ProviderId</dt><dd><code>{claim.providerId}</code></dd></div>
        <div><dt>ManifestId</dt><dd><code>{claim.manifestId}</code></dd></div>
        <div><dt>Operator identity claim</dt><dd>{claim.operatorIdentity}</dd></div>
        <div><dt>Endpoint claim</dt><dd><code>{claim.endpoint}</code></dd></div>
      </dl>
      <small>
        Manifest SHA-256 <code>{provider.manifestSha256}</code>. Its signature attributes these
        claims; it does not prove truth, service, custody or independence.
      </small>
    </article>
  );
}

export function ProvidersView({
  providers,
  remoteProvider,
  androidRemoteOnly,
  onRemoteProviderChange,
}: ProvidersViewProps) {
  const native = hasNativeBridge();
  const [endpointOrigin, setEndpointOrigin] = useState(DEFAULT_LOOPBACK_PROVIDER);
  const [inspection, setInspection] = useState<ProviderInspectionSnapshot | null>(null);
  const [checking, setChecking] = useState<"loopback" | "remote" | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [remoteFailure, setRemoteFailure] = useState<string | null>(null);
  const [comparison, setComparison] = useState<ProviderComparisonSnapshot | null>(null);
  const [loadingComparison, setLoadingComparison] = useState(false);
  const [comparisonFailure, setComparisonFailure] = useState<string | null>(null);
  const [disclosure, setDisclosure] = useState<CommunityDisclosureSnapshot | null>(null);
  const [loadingDisclosure, setLoadingDisclosure] = useState(false);
  const [disclosureFailure, setDisclosureFailure] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(Date.now());
  const issue = providerEndpointIssue(endpointOrigin);
  const activeInspection = inspection ?? remoteProvider;
  const binding = activeInspection?.binding;
  const remoteTrust = activeInspection?.remoteTrust;
  const presentation = binding ? providerStatusPresentation(binding, nowMs) : null;

  useEffect(() => {
    if (!binding) return;
    const expiresAtMs = providerStatusExpiresAtMs(binding);
    if (expiresAtMs === null || expiresAtMs <= Date.now()) return;
    const timer = window.setTimeout(
      () => setNowMs(Date.now()),
      Math.min(expiresAtMs - Date.now() + 25, 2_147_000_000),
    );
    return () => window.clearTimeout(timer);
  }, [binding]);

  const inspect = async () => {
    if (!native || checking !== null || issue) return;
    setChecking("loopback");
    setFailure(null);
    setRemoteFailure(null);
    try {
      const result = await inspectProviderStatus(endpointOrigin);
      setInspection(result);
      setNowMs(Date.now());
    } catch (error) {
      setFailure(operationFailureMessage(error));
    } finally {
      setChecking(null);
    }
  };

  const inspectRemote = async () => {
    if (!native || checking !== null) return;
    setChecking("remote");
    setFailure(null);
    setRemoteFailure(null);
    setInspection(null);
    onRemoteProviderChange(null);
    try {
      const result = await selectRemoteProvider();
      if (result) {
        onRemoteProviderChange(result);
        setNowMs(Date.now());
      }
    } catch (error) {
      setRemoteFailure(operationFailureMessage(error));
    } finally {
      setChecking(null);
    }
  };

  const loadDisclosure = async () => {
    if (!native || loadingDisclosure) return;
    setLoadingDisclosure(true);
    setDisclosureFailure(null);
    try {
      await replaceCommunityDisclosureSelection(inspectCommunityDisclosure, setDisclosure);
    } catch (error) {
      setDisclosure(null);
      setDisclosureFailure(disclosureFailureMessage(error));
    } finally {
      setLoadingDisclosure(false);
    }
  };

  const loadComparison = async () => {
    if (!native || loadingComparison) return;
    setLoadingComparison(true);
    setComparisonFailure(null);
    try {
      await replaceProviderComparisonSelection(inspectProviderComparison, setComparison);
    } catch (error) {
      setComparison(null);
      setComparisonFailure(providerComparisonFailureMessage(error));
    } finally {
      setLoadingComparison(false);
    }
  };

  if (androidRemoteOnly) {
    const selected = remoteProvider;
    const selectedBinding = selected?.binding;
    const selectedTrust = selected?.remoteTrust;

    return (
      <div class="view-stack android-remote-provider-view">
        <ViewHeader
          title="Choose a provider"
          description="Choose the provider’s signed file. Ion checks it against the live service and remembers your selection for this session."
          aside={
            <StatusBadge tone={selectedTrust ? "informational" : "neutral"}>
              {selectedTrust ? "Manifest and live claims matched" : "No provider selected"}
            </StatusBadge>
          }
        />

        <Notice title="What the signature tells you" tone="warning">
          Selection does not establish provider honesty, independence, completeness, retention,
          custody, community authority, or future availability. Read-only network activity still
          reveals the selected hostname, request timing, and requested public identifiers.
        </Notice>

        <section class="provider-inspector provider-inspector--remote" aria-labelledby="android-remote-provider-title">
          <div class="provider-selection-panel__heading">
            <span class="composer-mark"><Network size={20} aria-hidden="true" /></span>
            <div>
              
              <h2 id="android-remote-provider-title">Select and verify a provider</h2>
            </div>
          </div>
          <p>
            The renderer supplies no URL, path, manifest bytes, proxy, credential, identity, or
            trust root. Starting a selection clears the previous in-memory anchor; cancellation
            or rejection leaves no provider selected.
          </p>
          <button
            class="primary-button"
            disabled={!native || checking !== null}
            onClick={() => void inspectRemote()}
          >
            <ShieldQuestion size={16} aria-hidden="true" />
            {checking === "remote" ? "Verifying manifest and live HTTPS…" : "Choose signed provider manifest"}
          </button>
          {remoteFailure ? (
            <Notice title="Remote provider not accepted" tone="danger">{remoteFailure}</Notice>
          ) : null}
        </section>

        {selectedBinding ? (
          <section class="provider-inspection-result android-remote-provider-result" aria-labelledby="android-remote-provider-result-title" aria-live="polite">
            <div class="provider-delivery-card__heading">
              <div>
                
                <h2 id="android-remote-provider-result-title">{selectedBinding.operatorLabel}</h2>
              </div>
              <StatusBadge tone={selectedTrust ? "informational" : "warning"}>
                {selectedTrust ? "Read anchor verified" : "Trust details unavailable"}
              </StatusBadge>
            </div>
            <dl class="provider-delivery-summary android-remote-trust-grid">
              <div><dt>Operator identity claim</dt><dd>{selectedBinding.operatorIdentity}</dd></div>
              <div><dt>Endpoint derived from manifest</dt><dd><code>{selectedBinding.endpointOrigin}</code></dd></div>
              <div><dt>ProviderId</dt><dd><code>{selectedBinding.providerId}</code></dd></div>
              <div><dt>ManifestId</dt><dd><code>{selectedBinding.manifestId}</code></dd></div>
              <div><dt>Selected manifest SHA-256</dt><dd><code>{selectedTrust?.selectedManifestSha256 ?? "Not returned"}</code></dd></div>
              <div><dt>Selected manifest bytes</dt><dd>{selectedTrust?.selectedManifestByteLength.toLocaleString() ?? "Not returned"}</dd></div>
              <div><dt>Provider key SHA-256</dt><dd><code>{selectedTrust?.providerPublicKeySha256 ?? "Not returned"}</code></dd></div>
              <div><dt>Live negotiation</dt><dd>{selectedBinding.negotiationCheckedNow ? "Checked now against selected manifest" : "Not established"}</dd></div>
              <div><dt>Signed status</dt><dd>{selectedBinding.statusCheckedNow ? "Checked now · expiring provider claim" : "Not established"}</dd></div>
              <div><dt>Network trust path</dt><dd>{selectedTrust ? "Public DNS pinned · Rustls public roots · redirects and proxies disabled" : "Not returned"}</dd></div>
            </dl>
            <Notice title="What was checked" tone="warning">
              {selected?.warning} The provider supplies signed service claims and selected evidence;
              it does not supply Ion identity, content authorship, membership, or protocol authority.
            </Notice>
            <small class="android-remote-session-note">
              This selection is memory-only. Force-stop, process death, restart, upgrade, backup,
              or device transfer requires a fresh exact manifest selection.
            </small>
          </section>
        ) : (
          <section class="provider-empty" aria-labelledby="android-provider-empty-title">
            <span class="empty-state__icon"><Network size={30} strokeWidth={1.5} aria-hidden="true" /></span>
            <div>
              <h2 id="android-provider-empty-title">No remote provider selected</h2>
              <p>Select one exact manifest above before opening its read-only feed.</p>
            </div>
          </section>
        )}
      </div>
    );
  }

  if (!native) {
    return (
      <div class="view-stack">
        <ViewHeader
          title="Providers"
          description="Check a provider on this device or open a remote provider’s signed file."
          aside={<StatusBadge tone="neutral">Not checked</StatusBadge>}
        />

        <section class="provider-inspector" aria-labelledby="provider-native-required-title">
          <div class="provider-selection-panel__heading">
            <span class="composer-mark"><Network size={20} aria-hidden="true" /></span>
            <div>
              
              <h2 id="provider-native-required-title">Open the installed app to check a provider</h2>
            </div>
          </div>
          <p>
            This browser preview cannot read provider manifests, contact any endpoint, or hold a
            selection. The native Ion application provides four read-only inspection tools:
          </p>
          <dl class="definition-list">
            <div><dt>Compare providers</dt><dd>Check two signed manifests locally and place every attributed claim side by side.</dd></div>
            <div><dt>Review a community disclosure</dt><dd>Combine one rules draft and two signed manifests without enrolling anyone.</dd></div>
            <div><dt>Choose provider file</dt><dd>Bind one exact signed manifest to a live HTTPS origin for this session.</dd></div>
            <div><dt>Inspect a loopback provider</dt><dd>Verify a local service’s signed manifest, negotiation, and fresh status.</dd></div>
          </dl>
          <Notice title="Provider checks unavailable">{providers.warning}</Notice>
        </section>

        <Notice title="Identity remains local">
          An unreachable provider is not a lost identity. This screen reports a named provider as
          unreachable from this device; it never reports “Ion is down.”
        </Notice>
      </div>
    );
  }

  return (
    <div class="view-stack">
      <ViewHeader
        title="Providers"
        description="Check a provider on this device or open a remote provider’s signed file."
        aside={
          <StatusBadge tone={presentation?.tone ?? "neutral"}>
            {presentation?.label ?? "Not checked"}
          </StatusBadge>
        }
      />

      <section class="provider-comparison-panel" aria-labelledby="provider-comparison-title">
        <div class="provider-selection-panel__heading">
          <span class="composer-mark"><Scale size={20} aria-hidden="true" /></span>
          <div>
            
            <h2 id="provider-comparison-title">Compare providers without choosing one</h2>
          </div>
        </div>
        <p>
          Choose two signed provider manifests through the native file picker. The client checks
          their exact bytes and signatures locally, then places every attributed claim side by
          side. It makes no network request and does not rank, recommend or select a provider.
        </p>
        <button
          class="primary-button"
          disabled={!native || loadingComparison}
          onClick={() => void loadComparison()}
        >
          <Scale size={16} aria-hidden="true" />
          {loadingComparison ? "Checking two exact manifests…" : "Choose two signed manifests"}
        </button>
        {comparisonFailure ? (
          <Notice title="Provider comparison not accepted" tone="danger">
            {comparisonFailure}
          </Notice>
        ) : null}
        {!comparison && !comparisonFailure ? (
          <div class="provider-comparison-empty" aria-live="polite">
            <strong>No providers selected for comparison</strong>
            <span>No signed claim has been accepted, contacted, ranked or made active.</span>
          </div>
        ) : null}
      </section>

      {comparison ? (
        <section class="provider-comparison-result" aria-labelledby="provider-comparison-result-title" aria-live="polite">
          <div class="provider-delivery-card__heading">
            <div>
              
              <h2 id="provider-comparison-result-title">Two claims, no winner</h2>
            </div>
            <StatusBadge tone="warning">No provider selected</StatusBadge>
          </div>

          <Notice title="Comparison is not trust, service or independence" tone="warning">
            Both signatures attribute claims to their provider keys. They do not prove truth,
            current service, retention, custody, organisational independence or Ion authority.
            “Different” is not “better”, and there is deliberately no choose-provider action here.
          </Notice>

          <dl class="provider-comparison-meta">
            <div>
              <dt>Relationship</dt>
              <dd>{comparison.providerRelationship === "same_operator_declared" ? "Same operator declared" : "Independence unverified"}</dd>
            </div>
            <div><dt>Network checked</dt><dd>Not checked</dd></div>
            <div><dt>Recommendation</dt><dd>None</dd></div>
            <div><dt>Authority</dt><dd>None</dd></div>
            <div class="provider-comparison-digest">
              <dt>Comparison SHA-256</dt>
              <dd>
                <code>{comparison.comparisonSha256}</code>
                <span>{PROVIDER_COMPARISON_DIGEST_LABEL} · format <code>{comparison.schema}</code></span>
                <small>{PROVIDER_COMPARISON_DIGEST_BOUNDARY}</small>
              </dd>
            </div>
          </dl>

          <div class="provider-comparison-manifests" aria-label="Compared manifest files">
            {comparison.providers.map((provider) => (
              <article key={provider.side}>
                <span class="eyebrow">{provider.side} manifest</span>
                <strong>{provider.signedClaim.operatorLabel}</strong>
                <dl>
                  <div><dt>Exact file SHA-256</dt><dd><code>{provider.manifestSha256}</code></dd></div>
                  <div><dt>Exact file length</dt><dd>{provider.manifestByteLength.toLocaleString()} bytes</dd></div>
                </dl>
                <small>Signed provider claim; not truth or current service.</small>
              </article>
            ))}
          </div>

          <div class="provider-comparison-table" role="table" aria-label="Every verified provider manifest field">
            {PROVIDER_MANIFEST_FIELDS.map(([field, label]) => {
              const result = comparisonResultFor(comparison, field);
              return (
                <article class="provider-comparison-row" data-result={result} role="row" key={field}>
                  <header role="rowheader">
                    <strong>{label}</strong>
                    <StatusBadge tone={result === "different" ? "informational" : result === "same" ? "neutral" : "warning"}>
                      {result === "unreported" ? "Not classified" : result}
                    </StatusBadge>
                  </header>
                  <div class="provider-comparison-cell" role="cell">
                    <span>Left · {comparison.providers[0].signedClaim.operatorLabel}</span>
                    <output>{formatComparisonValue(comparison.providers[0].signedClaim[field])}</output>
                  </div>
                  <div class="provider-comparison-cell" role="cell">
                    <span>Right · {comparison.providers[1].signedClaim.operatorLabel}</span>
                    <output>{formatComparisonValue(comparison.providers[1].signedClaim[field])}</output>
                  </div>
                </article>
              );
            })}
          </div>

          <details class="community-limitations provider-comparison-limitations">
            <summary>Comparison limitations</summary>
            <ul>
              {comparison.limitations.map((limitation) => (
                <li key={limitation}>{humanize(limitation)}</li>
              ))}
            </ul>
          </details>
        </section>
      ) : null}

      <section class="community-disclosure-panel" aria-labelledby="community-disclosure-title">
        <div class="provider-selection-panel__heading">
          <span class="composer-mark"><BookOpen size={20} aria-hidden="true" /></span>
          <div>
            
            <h2 id="community-disclosure-title">Review a bounded community disclosure</h2>
          </div>
        </div>
        <p>
          Choose one public rules draft and two signed provider manifests. The client combines
          those exact files with the pinned construction profile, without contacting a provider,
          enrolling anyone, accepting an invitation or granting authority.
        </p>
        <button
          class="primary-button"
          disabled={!native || loadingDisclosure}
          onClick={() => void loadDisclosure()}
        >
          <BookOpen size={16} aria-hidden="true" />
          {loadingDisclosure ? "Reading exact public disclosures…" : "Choose disclosure files"}
        </button>
        {disclosureFailure ? (
          <Notice title="Community disclosure not accepted" tone="danger">
            {disclosureFailure}
          </Notice>
        ) : null}
      </section>

      {disclosure ? (
        <section class="community-disclosure-result" aria-labelledby="community-disclosure-result-title">
          <div class="provider-delivery-card__heading">
            <div>
              
              <h2 id="community-disclosure-result-title">Selected community picture</h2>
            </div>
            <StatusBadge tone="warning">No authority</StatusBadge>
          </div>

          <dl class="community-disclosure-meta">
            <div class="community-selection-digest">
              <dt>Selection SHA-256</dt>
              <dd>
                <code>{disclosure.selectionSha256}</code>
                <span>{COMMUNITY_SELECTION_DIGEST_LABEL} · format <code>{disclosure.schema}</code></span>
                <small>{COMMUNITY_SELECTION_DIGEST_BOUNDARY}</small>
              </dd>
            </div>
            <div><dt>Pilot profile</dt><dd>{disclosure.pilotProfile.release}</dd></div>
            <div><dt>Profile SHA-256</dt><dd><code>{disclosure.pilotProfile.sha256}</code></dd></div>
            <div><dt>Formal Core Gates</dt><dd>{disclosure.pilotProfile.formalCoreGatesPassed}</dd></div>
            <div><dt>Provider relationship</dt><dd>{humanize(disclosure.providerRelationship)}</dd></div>
          </dl>

          <article class="community-disclosure-section">
            <div class="section-heading">
              <div><h3>Community rules draft</h3></div>
              <StatusBadge tone="warning">Adoption not assessed</StatusBadge>
            </div>
            <pre class="community-rules-text">{disclosure.communityRules.text}</pre>
            <small>
              SHA-256 <code>{disclosure.communityRules.sha256}</code> · {disclosure.communityRules.byteLength.toLocaleString()} bytes.
              Selection does not establish adoption or community association.
            </small>
          </article>

          <Notice title="Participation remains held" tone="warning">
            Role: {humanize(disclosure.participation.role)}. State: {humanize(disclosure.participation.state)}.
            Invitation, bootstrap and participant enrolment remain held; this view cannot grant authority.
          </Notice>

          <div class="community-provider-grid">
            {disclosure.providers.map((provider) => (
              <CommunityProviderCard key={provider.draftRole} provider={provider} />
            ))}
          </div>

          <div class="community-disclosure-detail-grid">
            <article>
              <WalletCards size={19} aria-hidden="true" />
              <h3>Funding</h3>
              {disclosure.providers.map((provider) => (
                <dl key={provider.draftRole}>
                  <div><dt>{providerFundingClaimLabel(provider.draftRole, "pricing")}</dt><dd>{provider.signedClaim.quotaOrPricing}</dd></div>
                  <div><dt>{providerFundingClaimLabel(provider.draftRole, "sponsorship")}</dt><dd>{provider.signedClaim.sponsorshipTerms}</dd></div>
                  <div><dt>{providerFundingClaimLabel(provider.draftRole, "billing principal")}</dt><dd>{provider.signedClaim.billingPrincipal}</dd></div>
                  <div><dt>{providerFundingClaimLabel(provider.draftRole, "intermediary fees")}</dt><dd>{feeDisclosure(provider)}</dd></div>
                </dl>
              ))}
              <small>Provider-attributed fields only. Pilot state: {humanize(disclosure.funding.pilotState)}.</small>
            </article>
            <article>
              <Database size={19} aria-hidden="true" />
              <h3>Retention</h3>
              {disclosure.providers.map((provider) => (
                <dl key={provider.draftRole}>
                  <div><dt>{provider.draftRole} claim</dt><dd>{provider.signedClaim.retention}</dd></div>
                  <div><dt>Limits claim</dt><dd>{provider.signedClaim.retentionLimits}</dd></div>
                </dl>
              ))}
              <small>No elapsed retention, deletion, custody or enforcement proof. Pilot state: {humanize(disclosure.retention.pilotState)}.</small>
            </article>
            <article>
              <Scale size={19} aria-hidden="true" />
              <h3>Appeal routes</h3>
              {disclosure.providers.map((provider) => (
                <dl key={provider.draftRole}>
                  <div><dt>{provider.draftRole} provider routes</dt><dd>{listOrNone(provider.signedClaim.appealRoutes)}</dd></div>
                </dl>
              ))}
              <small>Provider route claims are not an operated human appeal process. Human route state: {humanize(disclosure.appeal.humanRouteState)}.</small>
            </article>
          </div>

          <details class="community-limitations">
            <summary>Disclosure limitations</summary>
            <ul>
              {disclosure.limitations.map((limitation) => (
                <li key={limitation}>{limitation.replaceAll("_", " ")}</li>
              ))}
            </ul>
          </details>
        </section>
      ) : null}

      <section class="provider-inspector provider-inspector--remote" aria-labelledby="remote-provider-title">
        <div class="provider-selection-panel__heading">
          <span class="composer-mark"><Network size={20} aria-hidden="true" /></span>
          <div>
            
            <h2 id="remote-provider-title">Choose provider file</h2>
          </div>
        </div>
        <p>
          Choose one exact signed manifest in the native file picker. Its provider identity and
          HTTPS origin are checked again against the live service before this session accepts it.
          The browser supplies no URL, path, proxy, credential or write request.
        </p>
        <button
          class="primary-button"
          disabled={!native || checking !== null}
          onClick={() => void inspectRemote()}
        >
          <ShieldQuestion size={16} aria-hidden="true" />
          {checking === "remote" ? "Binding manifest to live HTTPS…" : "Choose and verify signed manifest"}
        </button>
        <small>
          Initial selection is session-only and read-only. Remote feed reads reuse this exact
          manifest anchor; publication remains on the separate loopback delivery path.
        </small>
        {remoteProvider ? (
          <div class="remote-provider-selection" aria-live="polite">
            <div class="provider-delivery-card__heading">
              <div>
                
                <h3>{remoteProvider.binding.operatorLabel}</h3>
              </div>
              <StatusBadge tone="informational">Session only</StatusBadge>
            </div>
            <dl class="provider-delivery-summary">
              <div><dt>Endpoint</dt><dd><code>{remoteProvider.binding.endpointOrigin}</code></dd></div>
              <div><dt>ProviderId</dt><dd><code>{remoteProvider.binding.providerId}</code></dd></div>
              <div><dt>ManifestId</dt><dd><code>{remoteProvider.binding.manifestId}</code></dd></div>
              <div><dt>Selected manifest SHA-256</dt><dd><code>{remoteProvider.remoteTrust?.selectedManifestSha256 ?? "Unavailable"}</code></dd></div>
            </dl>
          </div>
        ) : null}
        {remoteFailure ? (
          <Notice title="Remote provider not accepted" tone="danger">{remoteFailure}</Notice>
        ) : null}
      </section>

      <section class="provider-inspector" aria-labelledby="provider-inspector-title">
        <div class="provider-selection-panel__heading">
          <span class="composer-mark"><Network size={20} aria-hidden="true" /></span>
          <div>
            
            <h2 id="provider-inspector-title">Inspect signed provider status</h2>
          </div>
        </div>
        <p>
          This checks a literal loopback origin, its signed manifest, current negotiation and
          short-lived signed status. It does not select an application-wide provider or contact a
          community directory.
        </p>
        <label class="form-field">
          <span>Provider origin</span>
          <input
            value={endpointOrigin}
            onInput={(event) => {
              setEndpointOrigin(event.currentTarget.value);
              setInspection(null);
              setFailure(null);
            }}
            inputMode="url"
            autoCapitalize="none"
            autoCorrect="off"
            spellcheck={false}
            aria-describedby="provider-inspector-help"
          />
          <small id="provider-inspector-help">
            Loopback HTTP with an explicit port; no path, query or embedded credentials.
          </small>
        </label>
        {issue ? <p class="field-error" role="alert">{issue}</p> : null}
        <button
          class="primary-button"
          disabled={!native || checking !== null || Boolean(issue)}
          onClick={() => void inspect()}
        >
          <ShieldQuestion size={16} aria-hidden="true" />
          {checking === "loopback" ? "Checking signed provider claims…" : "Inspect signed provider claims"}
        </button>
        {failure ? <Notice title="Provider status not accepted" tone="danger">{failure}</Notice> : null}
      </section>

      {binding ? (
        <section class="provider-inspection-result" aria-labelledby="provider-inspection-result-title" aria-live="polite">
          <div class="provider-delivery-card__heading">
            <div>
              <span class="eyebrow">
                {remoteTrust ? "Manifest-bound remote HTTPS in this session" : "Verified loopback attribution in this session"}
              </span>
              <h2 id="provider-inspection-result-title">{binding.operatorLabel}</h2>
            </div>
            <StatusBadge tone={presentation?.tone ?? "neutral"}>
              {presentation?.label ?? "No fresh signed status"}
            </StatusBadge>
          </div>
          <dl class="provider-delivery-summary">
            <div><dt>ProviderId</dt><dd><code>{binding.providerId}</code></dd></div>
            <div><dt>ManifestId</dt><dd><code>{binding.manifestId}</code></dd></div>
            <div><dt>Endpoint reached</dt><dd><code>{binding.endpointOrigin}</code></dd></div>
            <div><dt>Operator identity claim</dt><dd>{binding.operatorIdentity}</dd></div>
          </dl>
          {remoteTrust ? (
            <dl class="provider-delivery-summary remote-provider-trust-facts">
              <div><dt>Selected manifest SHA-256</dt><dd><code>{remoteTrust.selectedManifestSha256}</code></dd></div>
              <div><dt>Selected manifest bytes</dt><dd>{remoteTrust.selectedManifestByteLength.toLocaleString()}</dd></div>
              <div><dt>Provider key SHA-256</dt><dd><code>{remoteTrust.providerPublicKeySha256}</code></dd></div>
              <div><dt>Network constraint</dt><dd>Public DNS answers pinned · redirects and proxies disabled</dd></div>
            </dl>
          ) : null}
          <ProviderStatusClaim binding={binding} nowMs={nowMs} />
          <Notice title="Provider evidence boundary" tone="warning">
            {activeInspection?.warning} This inspection made no publication, custody, durability,
            community-membership, independence or global-availability claim.
          </Notice>
          {remoteTrust ? (
            <Notice title="Remote trust origin">
              HTTPS was checked now with Rustls and compiled Mozilla public roots, TLS 1.2 or
              later, one bounded public-DNS route, no redirects and no proxy. This is neither
              community authority nor independent operation evidence.
            </Notice>
          ) : null}
        </section>
      ) : (
        <section class="provider-empty" aria-labelledby="provider-empty-title">
          <span class="empty-state__icon"><Network size={30} strokeWidth={1.5} aria-hidden="true" /></span>
          <div>
            <h2 id="provider-empty-title">No application-wide endpoint configured</h2>
            <p>{providers.warning}</p>
          </div>
        </section>
      )}

      <Notice title="Identity remains local">
        An unreachable provider is not a lost identity. This screen reports a named provider as
        unreachable from this device; it never reports “Ion is down.”
      </Notice>
    </div>
  );
}
