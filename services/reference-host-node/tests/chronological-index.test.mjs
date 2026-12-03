import assert from "node:assert/strict";
import test from "node:test";

import {
  CHRONOLOGICAL_INDEX_LIMITATIONS,
  ChronologicalRequestGate,
  chronologicalIndexPage,
  chronologicalIndexPageFromOrdered,
  compareChronologicalCandidatesNewestFirst,
  parseChronologicalIndexQuery,
} from "../src/chronological-index.ts";

const a = "1".repeat(64);
const b = "2".repeat(64);
const c = "f".repeat(64);

test("chronological query accepts only the exact bounded raw grammar", () => {
  assert.deepEqual(
    parseChronologicalIndexQuery("/v0/index/chronological?limit=20"),
    { limit: 20, before: null },
  );
  assert.deepEqual(
    parseChronologicalIndexQuery(
      `/v0/index/chronological?limit=1&before_observed_at_ms=0&before_event_id=${a}`,
    ),
    { limit: 1, before: { observedAtMs: 0, eventId: a } },
  );

  for (const requestTarget of [
    "/v0/index/chronological",
    "/v0/index/chronological?limit=0",
    "/v0/index/chronological?limit=21",
    "/v0/index/chronological?limit=01",
    "/v0/index/chronological?limit=1&unknown=1",
    "/v0/index/chronological?limit=1&limit=1",
    `/v0/index/chronological?before_observed_at_ms=1&before_event_id=${a}&limit=1`,
    "/v0/index/chronological?limit=1&before_observed_at_ms=1",
    `/v0/index/chronological?limit=1&before_event_id=${a}`,
    `/v0/index/chronological?limit=1&before_event_id=${a}&before_observed_at_ms=1`,
    `/v0/index/chronological?limit=1&before_observed_at_ms=01&before_event_id=${a}`,
    `/v0/index/chronological?limit=1&before_observed_at_ms=9007199254740992&before_event_id=${a}`,
    `/v0/index/chronological?limit=1&before_observed_at_ms=1&before_event_id=${c.toUpperCase()}`,
    "/v0/index/chronological?limit=%31",
  ]) {
    assert.throws(() => parseChronologicalIndexQuery(requestTarget), /chronological index/u);
  }
});

test("chronological pages are newest-first with an EventId-desc tie break and exclusive cursor", () => {
  const candidates = [
    { eventId: a, observedAtMs: 10, value: "oldest" },
    { eventId: b, observedAtMs: 20, value: "tie-lower" },
    { eventId: c, observedAtMs: 20, value: "tie-higher" },
  ];
  const first = chronologicalIndexPage(candidates, { limit: 2, before: null });
  assert.deepEqual(first.items.map((item) => item.eventId), [c, b]);
  assert.deepEqual(first.nextBefore, { observedAtMs: 20, eventId: b });

  const ordered = [...candidates].sort(compareChronologicalCandidatesNewestFirst);
  assert.deepEqual(chronologicalIndexPageFromOrdered(ordered, {
    limit: 2,
    before: null,
  }), first);

  const second = chronologicalIndexPage(candidates, { limit: 2, before: first.nextBefore });
  assert.deepEqual(second.items.map((item) => item.eventId), [a]);
  assert.equal(second.nextBefore, null);
  assert.deepEqual(candidates.map((item) => item.eventId), [a, b, c]);
  assert.deepEqual(CHRONOLOGICAL_INDEX_LIMITATIONS, [
    "selected_provider_view_not_globally_complete",
    "receipt_observed_time_is_provider_claim_not_effective_time",
    "event_id_tie_break_is_pagination_only_not_chronology_or_authority",
    "page_membership_and_cursor_are_unsigned_service_metadata",
    "provider_index_does_not_prove_community_membership",
  ]);
});

test("chronological request gate bounds concurrency and a fixed global window", () => {
  const gate = new ChronologicalRequestGate(2, 10_000, 1);
  const first = gate.tryAcquire(1_000);
  assert.equal(first.accepted, true);
  assert.deepEqual(gate.tryAcquire(1_001), { accepted: false, retryAfterSeconds: 1 });
  if (first.accepted) {
    first.release();
    first.release();
  }

  const second = gate.tryAcquire(1_002);
  assert.equal(second.accepted, true);
  if (second.accepted) second.release();
  assert.deepEqual(gate.tryAcquire(1_003), { accepted: false, retryAfterSeconds: 10 });

  const reset = gate.tryAcquire(11_000);
  assert.equal(reset.accepted, true);
  if (reset.accepted) reset.release();
});
