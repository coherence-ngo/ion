import assert from "node:assert/strict";
import test from "node:test";

import {
  parseNodeLifecycleSchedulerEnabled,
  runNodeLifecycleSchedulerLoop,
} from "../src/lifecycle.ts";

function report(observedAtMs) {
  return {
    schema: "ion.provider-lifecycle-report@0.1",
    provider_id: "00".repeat(32),
    manifest_id: "11".repeat(32),
    mode: "dry_run",
    observed_at_ms: observedAtMs,
    managed: 1,
    checked: 1,
    integrity_failed: 0,
    purge_eligible: 0,
    purged: 0,
    control_status: "valid",
    recovery_status: "none",
    limitations: [
      "local_primary_copy_only",
      "provider_clock_not_core_time",
      "self_check_not_custody_audit",
      "no_backup_or_universal_deletion_proof",
    ],
  };
}

test("lifecycle scheduler serializes recurring passes, stops cleanly, and fails closed", async () => {
  assert.equal(parseNodeLifecycleSchedulerEnabled(undefined), false);
  assert.equal(parseNodeLifecycleSchedulerEnabled("disabled"), false);
  assert.equal(parseNodeLifecycleSchedulerEnabled("enabled"), true);
  assert.throws(
    () => parseNodeLifecycleSchedulerEnabled("true"),
    /must be enabled or disabled/u,
  );

  const times = [1_000, 2_000];
  const delays = [60_000, 120_000, 180_000];
  const passes = [];
  const evidence = [];
  let active = 0;
  let waits = 0;
  let failures = 0;
  await runNodeLifecycleSchedulerLoop({
    nowMs: () => times.shift(),
    nextDelayMs: async () => delays.shift(),
    wait: async () => ++waits < 3,
    runPass: async (observedAtMs) => {
      active += 1;
      assert.equal(active, 1);
      await Promise.resolve();
      passes.push(observedAtMs);
      active -= 1;
      return report(observedAtMs);
    },
    onPass: (item, delayMs) => evidence.push([item.observed_at_ms, delayMs]),
    onFailure: () => { failures += 1; },
  });
  assert.deepEqual(passes, [1_000, 2_000]);
  assert.deepEqual(evidence, [[1_000, 60_000], [2_000, 120_000]]);
  assert.equal(failures, 0);

  await runNodeLifecycleSchedulerLoop({
    nowMs: () => 3_000,
    nextDelayMs: async () => 60_000,
    wait: async () => true,
    runPass: async () => { throw new Error("private hostile evidence detail"); },
    onPass: () => assert.fail("failed pass emitted success evidence"),
    onFailure: () => { failures += 1; },
  });
  assert.equal(failures, 1);
});
