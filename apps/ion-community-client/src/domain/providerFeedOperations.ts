import { operationFailureCode, operationFailureMessage } from "./clientOperations";
import type {
  ProviderBindingSnapshot,
  ProviderFeedItemSnapshot,
  ProviderFeedPublicationState,
  ProviderFeedSnapshot,
  StatusTone,
} from "./types";

export interface FeedStatePresentation {
  label: string;
  tone: StatusTone;
}

export interface ProviderFeedConflictEvidence {
  branchEventIds: string[];
  evidenceSetDigest: string;
  suppliedEventCount: number;
  omissionClaim: ProviderFeedItemSnapshot["evidence"]["omissionClaim"];
}

export interface ProviderFeedVisibleContent {
  displayName: string | null;
  text: string | null;
  imageManifests: string[];
}

export function providerFeedItemHasConflict(item: ProviderFeedItemSnapshot): boolean {
  return item.publicationState === "conflicting"
    || item.effective.state === "conflicting"
    || item.profileState === "conflicting"
    || item.diagnostics.includes("conflicting")
    || item.evidence.conflictEventIds.length > 0;
}

export function providerFeedConflictEvidence(
  item: ProviderFeedItemSnapshot,
): ProviderFeedConflictEvidence | null {
  if (!providerFeedItemHasConflict(item)) return null;
  return {
    branchEventIds: item.evidence.conflictEventIds,
    evidenceSetDigest: item.evidence.evidenceSetDigest,
    suppliedEventCount: item.evidence.suppliedEventIds.length,
    omissionClaim: item.evidence.omissionClaim,
  };
}

export function providerFeedVisibleContent(
  item: ProviderFeedItemSnapshot,
): ProviderFeedVisibleContent | null {
  if (providerFeedItemHasConflict(item)) return null;
  return {
    displayName: item.displayName,
    text: item.text,
    imageManifests: item.imageManifests,
  };
}

export function providerFeedMatchesBinding(
  feed: ProviderFeedSnapshot,
  binding: Pick<ProviderBindingSnapshot, "providerId" | "manifestId" | "endpointOrigin">,
): boolean {
  return feed.providerId === binding.providerId
    && feed.providerManifestId === binding.manifestId
    && feed.endpointOrigin === binding.endpointOrigin;
}

export function feedStatePresentation(
  state: ProviderFeedPublicationState | string | null | undefined,
): FeedStatePresentation {
  switch (state) {
    case "current":
      return { label: "Current within supplied evidence", tone: "positive" };
    case "superseded":
      return { label: "Superseded within supplied evidence", tone: "neutral" };
    case "retracted":
      return { label: "Retracted within supplied evidence", tone: "warning" };
    case "conflicting":
      return { label: "Conflicting within supplied evidence", tone: "danger" };
    case "unverified":
      return { label: "Unverified", tone: "warning" };
    case "unsupported":
      return { label: "Unsupported", tone: "violet" };
    case "valid_non_authoritative":
      return { label: "Valid · non-authoritative", tone: "informational" };
    default:
      return { label: "Unknown preserved publication state", tone: "neutral" };
  }
}

export function feedTimestampLabel(value: number): string {
  if (!Number.isSafeInteger(value) || value < 0) return "Invalid signed time claim";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return `${value} ms`;
  return `${date.toLocaleDateString(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
  })} · ${date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  })}`;
}

export function mergeProviderFeedPage(
  current: ProviderFeedSnapshot,
  older: ProviderFeedSnapshot,
): ProviderFeedSnapshot | null {
  if (
    current.providerId !== older.providerId ||
    current.providerManifestId !== older.providerManifestId ||
    current.endpointOrigin !== older.endpointOrigin ||
    current.order !== older.order
  ) {
    return null;
  }

  const currentEventIds = new Set(current.items.map((item) => item.eventId));
  if (older.items.some((item) => currentEventIds.has(item.eventId))) return null;
  const items = [...current.items, ...older.items];
  return {
    ...older,
    state: items.length > 0 ? "current" : "empty",
    items,
  };
}

export function providerFeedFailureMessage(error: unknown): string {
  switch (operationFailureCode(error)) {
    case "provider_feed_deadline_exceeded":
      return "The bounded whole-feed deadline elapsed. No new page was accepted.";
    case "provider_feed_capability_unavailable":
      return "This provider did not prove the indexing and serving capabilities required for a feed page.";
    case "provider_feed_cursor_rejected":
      return "The page cursor was not accepted. The already displayed provider view remains unchanged.";
    case "provider_feed_unavailable":
    case "provider_feed_event_unavailable":
    case "provider_feed_receipt_unavailable":
    case "provider_feed_identity_index_unavailable":
      return "The selected provider could not supply one complete bounded page and its exact reconstruction evidence.";
    case "provider_feed_page_rejected":
    case "provider_feed_event_rejected":
    case "provider_feed_receipt_rejected":
    case "provider_feed_evidence_rejected":
    case "provider_feed_identity_index_rejected":
    case "provider_feed_receipt_event_mismatch":
    case "provider_feed_evidence_bound_exceeded":
      return "The provider page or its exact event evidence did not verify within the client bounds. No new page was accepted.";
    default:
      return operationFailureMessage(error);
  }
}
