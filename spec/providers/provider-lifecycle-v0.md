# Ion provider custody lifecycle v0

- Status: Proposed / unratified
- Scope: Provider-local custody checks and term-end primary-copy purge
- Governing ADR: ADR 0019
- Requirements: `ION-CON-002`, `ION-CON-003`, `ION-CON-004`, `ION-CON-022`,
  `ION-CON-023`, `ION-CON-026`, `ION-CON-047`, `ION-CON-051`, `ION-CON-053`,
  `ION-CON-055`, `ION-ENG-021`, `ION-ENG-036`, `ION-ENG-038`, `ION-ENG-039`

This contract is provider-service policy. It defines no Ion event, clock,
authority, membership, custody truth, or universal deletion claim.

## 1. Control

The operator atomically replaces `<data-root>/ops/lifecycle.json` with exact
deterministic JSON:

```json
{"schema":"ion.provider-lifecycle-control@0.1","mode":"dry_run","check_interval_ms":86400000,"purge_grace_ms":86400000}
```

Keys are in that order and no others are allowed. `mode` is `disabled`,
`dry_run`, or `enforced`. Both intervals are safe positive integers from one
minute through 30 days. Missing control means `disabled`. A malformed present
file disables lifecycle mutation and reports `control_invalid`; it never blocks
exact reads or continuity export.

## 2. Deterministic pass

A pass accepts one explicit safe `observed_at_ms` and runs under the provider's
single-writer boundary. It:

1. recovers or refuses any unfinished lifecycle journal;
2. loads bounded exact custody, Core, and provider evidence;
3. reconstructs custody with the profile reducer;
4. selects only authoritative receipts issued by this provider and bound to
   exact locally retrievable blobs;
5. groups those receipts by blob and uses the greatest retention end;
6. performs a complete SHA-256 read check when the configured interval is due;
7. reports pre-term missing/corrupt bytes as `integrity_failed` without minting
   an Ion audit event; and
8. after `latest_end_ms + purge_grace_ms`, reports `purge_eligible`, or in
   `enforced` mode journals and removes the local blob plus its attribution.

The pass never deletes events, event metadata, relay/source receipts, provider
evidence, continuity source bundles, operation journals, admissions, or vaults.
An object with absent, rejected, conflicting, pending, foreign-provider, or
incomplete custody evidence is `not_managed`, never purge eligible.

## 3. State and report

Lifecycle state is local derived cache and may contain only blob digest, last
complete-check time/result, and the controlling receipt EventId. It is mode
0600, bounded by the provider blob limit, and not exported as Ion history.

The report schema `ion.provider-lifecycle-report@0.1` has exact ordered fields:

```text
schema, provider_id, manifest_id, mode, observed_at_ms,
managed, checked, integrity_failed, purge_eligible, purged,
control_status, recovery_status, limitations
```

Counts are bounded non-negative integers. `limitations` is the exact sorted set:

```text
local_primary_copy_only
provider_clock_not_core_time
self_check_not_custody_audit
no_backup_or_universal_deletion_proof
```

Public diagnostics expose only the report aggregates. Per-object details are
operator-local and must not enter logs.

## 4. Evidence and failure classes

- Valid: exact active receipt and blob stay present; exact expired receipt is
  dry-run eligible or locally purged in enforced mode.
- Invalid: malformed control, malformed custody evidence, digest mismatch, or
  journal mismatch fails lifecycle mutation closed.
- Conflicting/pending: preserved as evidence but never managed or deleted.
- Unsupported: unknown profile/status/report versions fail closed without
  changing old bytes.
- Migration: `ion.provider-status@0.1` remains unchanged; any public retention
  status successor needs its own version and downgrade fixture.
- Catastrophic exit: exact event retrieval and continuity export remain
  available in every lifecycle mode and after safe journal recovery.

The current same-project implementation has three bounded surfaces. The standalone
tool is an explicit host-stopped drill with `offlineExclusive=true` and a
crash-detecting lock that live hosts do not honour. Separately, both reference
hosts accept one operator-local canonical startup trigger and run the same
evidence-derived pass inside their own writer boundaries before listening. A
malformed control disables lifecycle mutation without blocking exact reads or
continuity export; an invalid trigger or unresolved journal refuses startup.
Node reconstructs through SDK/WASM and Rust uses native Core; both stream
directory evidence under hard entry ceilings, and a shared 4 MiB state bound
covers the canonical 10,000-object maximum on read and write. Focused tests
cover valid and invalid paths, recovery, one exact local purge, and unchanged
event/continuity bytes. Gate promotion still requires recurring scheduling,
elapsed unattended operation, independently monitored reports, unrelated
custodians, backup-policy evidence, and external review.
