import {
  ArrowDown,
  ArchiveRestore,
  CircleOff,
  Clock3,
  FileClock,
  Image as ImageIcon,
  LoaderCircle,
  Newspaper,
  RadioTower,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
} from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import {
  hasNativeBridge,
  loadProviderFeed,
  loadRemoteProviderFeed,
} from "../bridge/ionBridge";
import { Notice } from "../components/Notice";
import { StatusBadge } from "../components/StatusBadge";
import {
  feedStatePresentation,
  feedTimestampLabel,
  mergeProviderFeedPage,
  providerFeedConflictEvidence,
  providerFeedMatchesBinding,
  providerFeedFailureMessage,
  providerFeedVisibleContent,
} from "../domain/providerFeedOperations";
import { providerEndpointIssue } from "../domain/publicationOperations";
import type {
  DiagnosticKey,
  ProviderFeedItemSnapshot,
  ProviderFeedSnapshot,
  ProviderInspectionSnapshot,
} from "../domain/types";
import { ConnectivityNotice } from "./ConnectivityNotice";
import { ViewHeader } from "./ViewHeader";
import "./sharing.css";

const DEFAULT_LOOPBACK_PROVIDER = "http://127.0.0.1:8787";
const SYNTHETIC_PROVIDER_ID = "a1".repeat(32);
const SYNTHETIC_OMISSION_CLAIM =
  "selected_provider_supplied_events_only_omitted_events_unknown" as const;
const SYNTHETIC_CONFLICT_BRANCH_IDS = [
  "bb9cbbf3c1c0710005159e4012c2e49cab1349ceb0c55d035cb14a168f66892f",
  "cbc700edddac808b6b0fd4b9c2d4cc10ef88e857632144e2a350d1c30034608a",
];

const SYNTHETIC_FEED: ProviderFeedSnapshot = {
  schema: "ion.community-client-provider-feed@0.1",
  providerId: SYNTHETIC_PROVIDER_ID,
  providerManifestId: "b2".repeat(32),
  operatorLabel: "Neighbour Node · layout preview",
  operatorIdentity: "synthetic-layout-operator",
  endpointOrigin: DEFAULT_LOOPBACK_PROVIDER,
  order: "provider_receipt_observed_at_desc_event_id_desc",
  state: "current",
  items: [
    {
      eventId: "c3".repeat(32),
      identityId: "d4".repeat(32),
      recordKey: "e5".repeat(32),
      displayName: "Amina R.",
      profileState: "authoritative_within_scope",
      publicationState: "current",
      text: "Repair night is open this Thursday. Bring the thing that stopped working; tools and patient hands are already here.",
      imageManifests: ["f6".repeat(32)],
      authored: { atMs: 1_788_192_540_000, claim: "signed_event_field_not_effective_time" },
      observed: {
        providerId: SYNTHETIC_PROVIDER_ID,
        atMs: 1_788_192_612_000,
        claim: "signed_provider_receipt_not_global_time",
      },
      effective: {
        procedure: "ion.core@0.1 reconstruction",
        state: "current",
        atMs: null,
      },
      evidence: {
        evidenceSetDigest: "70".repeat(32),
        suppliedEventIds: ["c3".repeat(32)],
        conflictEventIds: [],
        omissionClaim: SYNTHETIC_OMISSION_CLAIM,
      },
      diagnostics: ["authoritative_within_scope"],
    },
    {
      eventId: "17".repeat(32),
      identityId: "28".repeat(32),
      recordKey: "39".repeat(32),
      displayName: "River Street Library",
      profileState: "authoritative_within_scope",
      publicationState: "superseded",
      text: "Seed swap table: the first draft remains visible as history while its replacement carries the corrected opening time.",
      imageManifests: [],
      authored: { atMs: 1_788_188_100_000, claim: "signed_event_field_not_effective_time" },
      observed: {
        providerId: SYNTHETIC_PROVIDER_ID,
        atMs: 1_788_188_220_000,
        claim: "signed_provider_receipt_not_global_time",
      },
      effective: {
        procedure: "ion.core@0.1 reconstruction",
        state: "superseded",
        atMs: null,
      },
      evidence: {
        evidenceSetDigest: "71".repeat(32),
        suppliedEventIds: ["17".repeat(32), "28".repeat(32)],
        conflictEventIds: [],
        omissionClaim: SYNTHETIC_OMISSION_CLAIM,
      },
      diagnostics: ["authoritative_within_scope"],
    },
    {
      eventId: "4a".repeat(32),
      identityId: "5b".repeat(32),
      recordKey: "6c".repeat(32),
      displayName: null,
      profileState: "unverified",
      publicationState: "retracted",
      text: null,
      imageManifests: [],
      authored: { atMs: 1_788_181_020_000, claim: "signed_event_field_not_effective_time" },
      observed: {
        providerId: SYNTHETIC_PROVIDER_ID,
        atMs: 1_788_181_170_000,
        claim: "signed_provider_receipt_not_global_time",
      },
      effective: {
        procedure: "ion.core@0.1 reconstruction",
        state: "retracted",
        atMs: null,
      },
      evidence: {
        evidenceSetDigest: "72".repeat(32),
        suppliedEventIds: ["4a".repeat(32), "5b".repeat(32), "6c".repeat(32)],
        conflictEventIds: [],
        omissionClaim: SYNTHETIC_OMISSION_CLAIM,
      },
      diagnostics: ["unverified", "authoritative_within_scope"],
    },
    {
      eventId: SYNTHETIC_CONFLICT_BRANCH_IDS[1],
      identityId: "81".repeat(32),
      recordKey: "82".repeat(32),
      displayName: "Conflict evidence example",
      profileState: "conflicting",
      publicationState: "conflicting",
      text: "This ordinary text is deliberately present in synthetic input and must not be displayed.",
      imageManifests: ["83".repeat(32)],
      authored: { atMs: 1_788_170_100_000, claim: "signed_event_field_not_effective_time" },
      observed: {
        providerId: SYNTHETIC_PROVIDER_ID,
        atMs: 1_788_170_220_000,
        claim: "signed_provider_receipt_not_global_time",
      },
      effective: {
        procedure: "ion.core@0.1 reconstruction",
        state: "conflicting",
        atMs: null,
      },
      evidence: {
        evidenceSetDigest: "73".repeat(32),
        suppliedEventIds: [
          "9cb2914b801fc3b80f768902309efdcabafa65fb909c71482c36e853d250ce3e",
          "84".repeat(32),
          "85".repeat(32),
          ...SYNTHETIC_CONFLICT_BRANCH_IDS,
        ],
        conflictEventIds: SYNTHETIC_CONFLICT_BRANCH_IDS,
        omissionClaim: SYNTHETIC_OMISSION_CLAIM,
      },
      diagnostics: ["conflicting"],
    },
  ],
  nextBefore: null,
  limitations: [
    "Synthetic presentation data only.",
    "No event, receipt, manifest or image bytes were loaded.",
  ],
  warning: "This is an inert layout preview. No provider endpoint was contacted.",
};

const DIAGNOSTIC_LABELS: Record<DiagnosticKey, string> = {
  invalid: "Invalid",
  conflicting: "Conflicting",
  unsupported: "Unsupported",
  unobserved: "Unobserved",
  unverified: "Unverified",
  valid_non_authoritative: "Valid · non-authoritative",
  authoritative_within_scope: "Authoritative within scope",
};

function shortened(value: string): string {
  return value.length > 22 ? `${value.slice(0, 10)}…${value.slice(-8)}` : value;
}

interface FeedCardProps {
  item: ProviderFeedItemSnapshot;
  synthetic: boolean;
  androidRemoteOnly: boolean;
  onOpenRecovery: () => void;
  onOpenProviders: () => void;
}

function FeedCard({ item, synthetic, androidRemoteOnly, onOpenRecovery, onOpenProviders }: FeedCardProps) {
  const conflict = providerFeedConflictEvidence(item);
  const state = feedStatePresentation(conflict ? "conflicting" : item.publicationState);
  const visibleContent = providerFeedVisibleContent(item);
  const name = visibleContent?.displayName ?? `Identity ${shortened(item.identityId)}`;
  const textBoundary = item.publicationState === "retracted"
    ? "The publication is retracted within the supplied evidence; text is not exposed here."
    : "Core reconstruction does not expose text for this state within the supplied evidence.";

  return (
    <li class="provider-feed-entry">
      <span class="provider-feed-entry__rail" aria-hidden="true">
        <span />
      </span>
      <article
        class={`feed-card${conflict ? " feed-card--conflict" : ""}`}
        aria-labelledby={`feed-item-${item.eventId}`}
      >
        <header class="feed-card__header">
          <div class="feed-card__author">
            <span class="feed-card__avatar" aria-hidden="true">
              {visibleContent?.displayName?.slice(0, 1).toUpperCase() ?? <ShieldCheck size={17} />}
            </span>
            <div>
              <span class="feed-card__source">{synthetic ? "Synthetic identity" : "Core profile"}</span>
              <h2 id={`feed-item-${item.eventId}`}>{name}</h2>
            </div>
          </div>
          <StatusBadge tone={state.tone}>{state.label}</StatusBadge>
        </header>

        {conflict ? (
          <section class="feed-conflict" aria-labelledby={`feed-conflict-${item.eventId}`}>
            <header class="feed-conflict__heading">
              <span class="feed-conflict__icon" aria-hidden="true">
                <TriangleAlert size={24} strokeWidth={1.8} />
              </span>
              <div>
                <span class="eyebrow">Unresolved exact evidence</span>
                <h3 id={`feed-conflict-${item.eventId}`}>Competing branches are visible</h3>
                <p>
                  No winner has been selected. Ordinary text and media are withheld while this
                  conflict remains visible.
                </p>
              </div>
            </header>

            <div class="feed-conflict__summary">
              <div>
                <span>Supplied evidence</span>
                <strong>{conflict.suppliedEventCount} exact EventIds</strong>
              </div>
              <div>
                <span>Evidence-set digest</span>
                <code>{conflict.evidenceSetDigest}</code>
              </div>
            </div>

            <div class="feed-conflict__branches">
              <strong>Exact competing branch EventIds</strong>
              {conflict.branchEventIds.length > 0 ? (
                <ol>
                  {conflict.branchEventIds.map((eventId) => (
                    <li key={eventId}><code>{eventId}</code></li>
                  ))}
                </ol>
              ) : (
                <p>No branch EventId was named in this supplied evidence set.</p>
              )}
            </div>

            <div class="feed-conflict__boundary">
              <strong>Omission boundary</strong>
              <p>
                This is only the selected provider's supplied evidence. Events it omitted remain
                unknown and may change reconstruction.
              </p>
              <code>{conflict.omissionClaim}</code>
            </div>

            <div class="feed-conflict__actions" aria-label="Safe conflict actions">
              {!androidRemoteOnly ? (
                <button class="secondary-button" onClick={onOpenRecovery}>
                  <ArchiveRestore size={17} aria-hidden="true" />
                  Inspect or export recovery
                </button>
              ) : null}
              <button class="secondary-button" onClick={onOpenProviders}>
                <RadioTower size={17} aria-hidden="true" />
                {androidRemoteOnly ? "View provider" : "Choose another provider"}
              </button>
            </div>
          </section>
        ) : visibleContent && visibleContent.text !== null ? (
          <p class="feed-card__text">{visibleContent.text}</p>
        ) : (
          <p class="feed-card__text feed-card__text--withheld">{textBoundary}</p>
        )}

        {visibleContent && visibleContent.imageManifests.length > 0 ? (
          <div class="feed-media-reference" aria-label="Signed image references">
            <span class="feed-media-reference__visual" aria-hidden="true">
              <ImageIcon size={25} strokeWidth={1.6} />
              <i />
            </span>
            <div>
              <span>Image reference only</span>
              <strong>
                {visibleContent.imageManifests.length} signed image manifest
                {visibleContent.imageManifests.length === 1 ? "" : "s"}
              </strong>
              <small>Blob bytes are not decoded by this feed page.</small>
            </div>
          </div>
        ) : null}

        <p class="feed-card__meta">
          <span data-clock="authored" title={`Signed authored-time claim: ${item.authored.claim}`}>
            <FileClock size={14} aria-hidden="true" />
            Authored {feedTimestampLabel(item.authored.atMs)}
          </span>
          <span
            data-clock="observed"
            title={`Signed provider receipt claim: ${item.observed.claim}`}
          >
            <Clock3 size={14} aria-hidden="true" />
            Provider receipt {feedTimestampLabel(item.observed.atMs)}
          </span>
        </p>

        <footer class="feed-card__footer">
          <details class="feed-card__evidence">
            <summary>Exact references</summary>
            <dl>
              <div><dt>EventId</dt><dd><code>{item.eventId}</code></dd></div>
              <div><dt>IdentityId</dt><dd><code>{item.identityId}</code></dd></div>
              <div><dt>Record key</dt><dd><code>{item.recordKey ?? "Not reconstructed"}</code></dd></div>
              <div><dt>Profile state</dt><dd>{DIAGNOSTIC_LABELS[item.profileState]}</dd></div>
              <div>
                <dt>Reconstruction diagnostics</dt>
                <dd>{item.diagnostics.map((diagnostic) => DIAGNOSTIC_LABELS[diagnostic]).join(" · ")}</dd>
              </div>
              <div><dt>Authored-time claim</dt><dd><code>{item.authored.claim}</code></dd></div>
              <div><dt>Provider receipt claim</dt><dd><code>{item.observed.claim}</code></dd></div>
              {(visibleContent?.imageManifests ?? []).map((manifest) => (
                <div key={manifest}><dt>Image manifest</dt><dd><code>{manifest}</code></dd></div>
              ))}
            </dl>
          </details>
        </footer>
      </article>
    </li>
  );
}

interface FeedViewProps {
  remoteProvider: ProviderInspectionSnapshot | null;
  androidRemoteOnly: boolean;
  onOpenRecovery: () => void;
  onOpenProviders: () => void;
}

export function FeedView({ remoteProvider, androidRemoteOnly, onOpenRecovery, onOpenProviders }: FeedViewProps) {
  const native = hasNativeBridge();
  const [desktopSourceMode, setSourceMode] = useState<"loopback" | "remote">("loopback");
  const [endpointOrigin, setEndpointOrigin] = useState(DEFAULT_LOOPBACK_PROVIDER);
  const [feed, setFeed] = useState<ProviderFeedSnapshot | null>(null);
  const [loading, setLoading] = useState<"initial" | "older" | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const requestId = useRef(0);
  const sourceMode = androidRemoteOnly ? "remote" : desktopSourceMode;
  const remoteAnchor = remoteProvider
    ? `${remoteProvider.binding.providerId}:${remoteProvider.binding.manifestId}:${remoteProvider.binding.endpointOrigin}:${remoteProvider.remoteTrust?.selectedManifestSha256 ?? "missing-trust-anchor"}`
    : null;
  const previousRemoteAnchor = useRef(remoteAnchor);
  const issue = sourceMode === "loopback" ? providerEndpointIssue(endpointOrigin) : null;
  const boundRemoteFeed = feed && remoteProvider && providerFeedMatchesBinding(feed, remoteProvider.binding)
    ? feed
    : null;
  const visibleFeed = native ? (androidRemoteOnly ? boundRemoteFeed : feed) : SYNTHETIC_FEED;
  const synthetic = !native;

  useEffect(() => () => {
    requestId.current += 1;
  }, []);

  useEffect(() => {
    if (!androidRemoteOnly || previousRemoteAnchor.current === remoteAnchor) return;
    previousRemoteAnchor.current = remoteAnchor;
    requestId.current += 1;
    setFeed(null);
    setFailure(null);
    setLoading(null);
  }, [androidRemoteOnly, remoteAnchor]);

  const chooseSourceMode = (nextMode: "loopback" | "remote") => {
    if (androidRemoteOnly) return;
    if (nextMode === sourceMode) return;
    requestId.current += 1;
    setSourceMode(nextMode);
    setFeed(null);
    setFailure(null);
    setLoading(null);
  };

  const load = async (older: boolean) => {
    if (
      !native
      || loading !== null
      || issue
      || (sourceMode === "remote" && !remoteProvider)
    ) return;
    const cursor = older ? feed?.nextBefore : null;
    if (older && !cursor) return;
    const activeRequest = ++requestId.current;
    setLoading(older ? "older" : "initial");
    setFailure(null);
    if (!older) setFeed(null);
    try {
      const page = sourceMode === "remote"
        ? await loadRemoteProviderFeed(cursor?.observedAtMs, cursor?.eventId)
        : await loadProviderFeed(endpointOrigin, cursor?.observedAtMs, cursor?.eventId);
      if (requestId.current !== activeRequest) return;
      if (
        sourceMode === "remote"
        && remoteProvider
        && !providerFeedMatchesBinding(page, remoteProvider.binding)
      ) {
        setFailure(
          "The returned page did not match the exact remote provider selected in this session. No new page was accepted.",
        );
        return;
      }
      if (older && feed) {
        const merged = mergeProviderFeedPage(feed, page);
        if (!merged) {
          setFailure(
            "The next page changed attribution or repeated an EventId across the exclusive cursor. The displayed page remains unchanged.",
          );
          return;
        }
        setFeed(merged);
      } else {
        setFeed(page);
      }
    } catch (error) {
      if (requestId.current === activeRequest) setFailure(providerFeedFailureMessage(error));
    } finally {
      if (requestId.current === activeRequest) setLoading(null);
    }
  };

  const sourcePanel = (
      <section class="feed-source-panel" aria-labelledby="feed-source-title">
        <div class="feed-source-panel__heading">
          <span class="composer-mark"><RadioTower size={20} aria-hidden="true" /></span>
          <div>
            <h2 id="feed-source-title">{androidRemoteOnly ? "Read the selected remote provider" : "Choose how this page is sourced"}</h2>
          </div>
        </div>
        {!androidRemoteOnly ? (
          <div class="feed-source-modes" role="group" aria-label="Provider source type">
            <button
              class={sourceMode === "loopback" ? "primary-button" : "secondary-button"}
              aria-pressed={sourceMode === "loopback"}
              onClick={() => chooseSourceMode("loopback")}
            >
              Loopback on this device
            </button>
            <button
              class={sourceMode === "remote" ? "primary-button" : "secondary-button"}
              aria-pressed={sourceMode === "remote"}
              onClick={() => chooseSourceMode("remote")}
            >
              Selected remote HTTPS
            </button>
          </div>
        ) : null}
        {sourceMode === "loopback" ? (
          <label class="form-field">
            <span>Provider origin</span>
            <input
              value={endpointOrigin}
              readOnly={!native}
              onInput={(event) => {
                requestId.current += 1;
                setEndpointOrigin(event.currentTarget.value);
                setFeed(null);
                setFailure(null);
                setLoading(null);
              }}
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellcheck={false}
              aria-describedby="feed-source-help"
            />
            <small id="feed-source-help">
              Loopback HTTP with an explicit port. Loading is deliberate; editing this field makes no request.
            </small>
          </label>
        ) : remoteProvider ? (
          <div class="feed-remote-anchor" aria-live="polite">
            <Notice title={`Selected remote · ${remoteProvider.binding.operatorLabel}`}>
              {androidRemoteOnly
                ? "This screen has no remote URL field. Reads remain bound to the exact in-memory selection below; this surface cannot submit or upload anything."
                : "This screen has no remote URL field. Reads remain bound to the exact in-memory selection below and cannot submit events, blobs, admission or credentials."}
            </Notice>
            <dl class="provider-feed-provenance__facts">
              <div><dt>Endpoint</dt><dd><code>{remoteProvider.binding.endpointOrigin}</code></dd></div>
              <div><dt>ProviderId</dt><dd><code>{androidRemoteOnly ? remoteProvider.binding.providerId : shortened(remoteProvider.binding.providerId)}</code></dd></div>
              <div><dt>ManifestId</dt><dd><code>{androidRemoteOnly ? remoteProvider.binding.manifestId : shortened(remoteProvider.binding.manifestId)}</code></dd></div>
              {androidRemoteOnly ? (
                <div><dt>Selected manifest SHA-256</dt><dd><code>{remoteProvider.remoteTrust?.selectedManifestSha256 ?? "Not returned"}</code></dd></div>
              ) : null}
            </dl>
            {androidRemoteOnly ? (
              <Notice title="Remote evidence boundary" tone="warning">
                The signed operator label and service claims are attributable to this manifest;
                they are not truth, community authority, completeness, or future availability.
              </Notice>
            ) : null}
          </div>
        ) : (
          <div class="feed-remote-anchor">
            <Notice title="Exact signed manifest required">
              Select and verify the remote provider on the Providers screen first. No endpoint is
              inferred from configuration, environment or previous provider content.
            </Notice>
            <button class="secondary-button" onClick={onOpenProviders}>Open Providers</button>
          </div>
        )}
        {issue ? <p class="field-error" role="alert">{issue}</p> : null}
        <button
          class="primary-button"
          disabled={loading !== null || Boolean(issue) || (sourceMode === "remote" && !remoteProvider)}
          onClick={() => void load(false)}
        >
          {loading === "initial" ? (
            <LoaderCircle class="feed-spin" size={17} aria-hidden="true" />
          ) : (
            <RefreshCw size={17} aria-hidden="true" />
          )}
          {loading === "initial"
            ? "Loading one bounded page…"
            : feed
              ? `Reload ${sourceMode === "remote" ? "selected remote" : "this provider"}`
              : sourceMode === "remote"
                ? "Load selected remote feed"
                : "Load this provider's feed"}
        </button>
      </section>
  );

  return (
    <div class="view-stack feed-view">
      <ViewHeader
        title="Feed"
        description={synthetic
          ? "Sample posts from this preview."
          : androidRemoteOnly
            ? "Showing one page from your selected provider, in its receipt order."
            : "Read one page at a time from the provider you choose."}
        aside={synthetic ? null : (
          <StatusBadge tone={visibleFeed ? "positive" : "neutral"}>
            {visibleFeed ? "Provider page loaded" : "No page loaded"}
          </StatusBadge>
        )}
      />

      {!synthetic ? <ConnectivityNotice surface="feed" /> : null}

      {failure ? (
        <Notice title="Couldn’t load the full feed" tone="danger">{failure}</Notice>
      ) : null}

      {!synthetic && !visibleFeed ? sourcePanel : null}

      {!synthetic && !visibleFeed ? (
        <div class="feed-empty-state" role="status">
          <CircleOff size={28} aria-hidden="true" />
          <h2>No provider page loaded</h2>
          <p>Posts appear here after one bounded page loads successfully. Until then no posts are displayed, and nothing is requested on its own.</p>
        </div>
      ) : null}

      {visibleFeed ? (
        <section
          class="provider-feed-surface"
          aria-labelledby={synthetic ? undefined : "provider-feed-title"}
          aria-label={synthetic ? "Sample posts" : undefined}
          aria-live="polite"
        >
          {!synthetic ? (
            <header class="provider-feed-provenance">
              <span class="provider-feed-provenance__icon" aria-hidden="true">
                <Newspaper size={20} />
              </span>
              <div>
                <h2 id="provider-feed-title">{visibleFeed.operatorLabel}</h2>
                <p>{visibleFeed.operatorIdentity}</p>
              </div>
            </header>
          ) : null}

          {visibleFeed.state === "empty" ? (
            <div class="feed-empty-state">
              <CircleOff size={28} aria-hidden="true" />
              <h2>No items in this provider page</h2>
              <p>The attributable bounded response verified and contained no feed entries.</p>
            </div>
          ) : (
            <ol class="provider-feed-list">
              {visibleFeed.items.map((item) => (
                <FeedCard
                  item={item}
                  synthetic={synthetic}
                  androidRemoteOnly={androidRemoteOnly}
                  onOpenRecovery={onOpenRecovery}
                  onOpenProviders={onOpenProviders}
                  key={item.eventId}
                />
              ))}
            </ol>
          )}

          {!synthetic && visibleFeed.nextBefore ? (
            <div class="provider-feed-more">
              <button
                class="secondary-button"
                disabled={loading !== null}
                onClick={() => void load(true)}
              >
                {loading === "older" ? (
                  <LoaderCircle class="feed-spin" size={17} aria-hidden="true" />
                ) : (
                  <ArrowDown size={17} aria-hidden="true" />
                )}
                {loading === "older" ? "Loading older page…" : "Older from this provider"}
              </button>
              <small>Uses this provider's unsigned cursor, matching the last verified receipt tuple.</small>
            </div>
          ) : null}

          <details class="feed-boundary-disclosure">
            <summary>{synthetic ? "About these sample posts" : "Evidence boundary and page limitations"}</summary>
            <p>
              {synthetic
                ? "These posts are inert design samples held in the app. No provider endpoint was contacted and no events, receipts or manifests were loaded."
                : sourceMode === "remote"
                  ? "Loaded from the selected remote HTTPS provider in signed receipt order."
                  : "Loaded from this loopback provider in signed receipt order."}
            </p>
            <dl class="provider-feed-provenance__facts">
              <div><dt>Endpoint</dt><dd><code>{visibleFeed.endpointOrigin}</code></dd></div>
              <div><dt>ProviderId</dt><dd><code>{androidRemoteOnly ? visibleFeed.providerId : shortened(visibleFeed.providerId)}</code></dd></div>
              <div><dt>ManifestId</dt><dd><code>{androidRemoteOnly ? visibleFeed.providerManifestId : shortened(visibleFeed.providerManifestId)}</code></dd></div>
              {androidRemoteOnly ? (
                <div><dt>Page order</dt><dd>Provider receipt observed time · descending · EventId tie-break</dd></div>
              ) : null}
            </dl>
            <p>
              <strong>States are relative to supplied evidence.</strong> Current, superseded,
              retracted and every absence-sensitive state mean only within the exact events
              {synthetic ? " shown in these samples" : " this selected provider supplied"}.
              Omitted events remain unknown and could change reconstruction.
            </p>
            <p>{visibleFeed.warning}</p>
            {visibleFeed.limitations.length > 0 ? (
              <ul>
                {visibleFeed.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}
              </ul>
            ) : null}
          </details>
        </section>
      ) : null}

      {!synthetic && visibleFeed ? (
        <details class="feed-source-disclosure">
          <summary>Change source or reload</summary>
          {sourcePanel}
        </details>
      ) : null}
    </div>
  );
}
