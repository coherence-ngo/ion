export const CHRONOLOGICAL_INDEX_PATH = "/v0/index/chronological";
export const MAX_CHRONOLOGICAL_PAGE_SIZE = 20;

export const CHRONOLOGICAL_INDEX_LIMITATIONS = [
  "selected_provider_view_not_globally_complete",
  "receipt_observed_time_is_provider_claim_not_effective_time",
  "event_id_tie_break_is_pagination_only_not_chronology_or_authority",
  "page_membership_and_cursor_are_unsigned_service_metadata",
  "provider_index_does_not_prove_community_membership",
] as const;

export interface ChronologicalIndexCursor {
  observedAtMs: number;
  eventId: string;
}

export interface ChronologicalIndexQuery {
  limit: number;
  before: ChronologicalIndexCursor | null;
}

export interface ChronologicalIndexCandidate {
  eventId: string;
  observedAtMs: number;
}

export interface ChronologicalIndexPage<T extends ChronologicalIndexCandidate> {
  items: T[];
  nextBefore: ChronologicalIndexCursor | null;
}

export type ChronologicalGateResult = {
  accepted: true;
  release: () => void;
} | {
  accepted: false;
  retryAfterSeconds: number;
};

const CANONICAL_DECIMAL = "(?:0|[1-9][0-9]*)";
const DIGEST = "[0-9a-f]{64}";
const QUERY = new RegExp(
  `^${CHRONOLOGICAL_INDEX_PATH}\\?limit=(${CANONICAL_DECIMAL})`
    + `(?:&before_observed_at_ms=(${CANONICAL_DECIMAL})&before_event_id=(${DIGEST}))?$`,
  "u",
);

function safeDecimal(value: string, minimum: number, maximum: number): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new Error("chronological index query is outside its numeric bounds");
  }
  return parsed;
}

/** Parse the raw request target without URL normalization or percent decoding. */
export function parseChronologicalIndexQuery(rawPath: string): ChronologicalIndexQuery {
  const match = QUERY.exec(rawPath);
  if (match === null) throw new Error("chronological index query violates its exact grammar");
  const limit = safeDecimal(match[1], 1, MAX_CHRONOLOGICAL_PAGE_SIZE);
  if (match[2] === undefined || match[3] === undefined) return { limit, before: null };
  return {
    limit,
    before: {
      observedAtMs: safeDecimal(match[2], 0, Number.MAX_SAFE_INTEGER),
      eventId: match[3],
    },
  };
}

export function compareChronologicalCandidatesNewestFirst(
  left: ChronologicalIndexCandidate,
  right: ChronologicalIndexCandidate,
): number {
  if (left.observedAtMs !== right.observedAtMs) {
    return left.observedAtMs < right.observedAtMs ? 1 : -1;
  }
  return left.eventId < right.eventId ? 1 : left.eventId > right.eventId ? -1 : 0;
}

function isBeforeCursor(
  candidate: ChronologicalIndexCandidate,
  cursor: ChronologicalIndexCursor,
): boolean {
  return candidate.observedAtMs < cursor.observedAtMs
    || (candidate.observedAtMs === cursor.observedAtMs && candidate.eventId < cursor.eventId);
}

export function chronologicalIndexPage<T extends ChronologicalIndexCandidate>(
  candidates: readonly T[],
  query: ChronologicalIndexQuery,
): ChronologicalIndexPage<T> {
  return chronologicalIndexPageFromOrdered(
    [...candidates].sort(compareChronologicalCandidatesNewestFirst),
    query,
  );
}

export function chronologicalIndexPageFromOrdered<T extends ChronologicalIndexCandidate>(
  ordered: readonly T[],
  query: ChronologicalIndexQuery,
): ChronologicalIndexPage<T> {
  const before = query.before;
  const eligible = before === null
    ? ordered
    : ordered.filter((candidate) => isBeforeCursor(candidate, before));
  const items = eligible.slice(0, query.limit);
  const last = items.at(-1);
  return {
    items,
    nextBefore: eligible.length > items.length && last !== undefined
      ? { observedAtMs: last.observedAtMs, eventId: last.eventId }
      : null,
  };
}

/** Process-global preview protection; deliberately does not identify clients. */
export class ChronologicalRequestGate {
  private active = 0;
  private acceptedInWindow = 0;
  private windowStartedMs: number | null = null;
  private readonly maximumRequests: number;
  private readonly windowMs: number;
  private readonly maximumConcurrent: number;

  constructor(
    maximumRequests: number,
    windowMs: number,
    maximumConcurrent: number,
  ) {
    if (!Number.isSafeInteger(maximumRequests) || maximumRequests < 1
      || !Number.isSafeInteger(windowMs) || windowMs < 1
      || !Number.isSafeInteger(maximumConcurrent) || maximumConcurrent < 1) {
      throw new Error("chronological request gate bounds are invalid");
    }
    this.maximumRequests = maximumRequests;
    this.windowMs = windowMs;
    this.maximumConcurrent = maximumConcurrent;
  }

  tryAcquire(nowMs = Date.now()): ChronologicalGateResult {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
      throw new Error("chronological request gate time is invalid");
    }
    if (this.active >= this.maximumConcurrent) {
      return { accepted: false, retryAfterSeconds: 1 };
    }
    if (this.windowStartedMs === null
      || nowMs < this.windowStartedMs
      || nowMs - this.windowStartedMs >= this.windowMs) {
      this.windowStartedMs = nowMs;
      this.acceptedInWindow = 0;
    }
    if (this.acceptedInWindow >= this.maximumRequests) {
      const remaining = this.windowMs - (nowMs - this.windowStartedMs);
      return {
        accepted: false,
        retryAfterSeconds: Math.max(1, Math.ceil(remaining / 1000)),
      };
    }
    this.active += 1;
    this.acceptedInWindow += 1;
    let released = false;
    return {
      accepted: true,
      release: () => {
        if (released) return;
        released = true;
        this.active -= 1;
      },
    };
  }
}
