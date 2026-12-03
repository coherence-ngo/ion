# Ion provider namespace allocation v0

- Status: Proposed / unratified; technical-preparation surface
- Scope: Provider-local shared namespace quota and bounded backup planning
- Governing ADR: ADR 0026
- Requirements: `ION-CON-001`, `ION-CON-004`, `ION-CON-008`--`ION-CON-011`,
  `ION-CON-024`, `ION-CON-025`, `ION-CON-027`, `ION-CON-051`, `ION-CON-053`,
  `ION-CON-055`, `ION-ECON-003`, `ION-ECON-005`, `ION-ECON-006`,
  `ION-ECON-009`, `ION-ECON-016`, `ION-ENG-036`, `ION-ENG-038`,
  `ION-ENG-039`

This document defines provider-service inputs only. It adds no Ion event,
identity, membership, capability, sponsorship, custody, authority or Core
validity rule.

## 1. Signed policy

The policy uses the existing deterministic-JSON signed envelope:

```text
body, signed_payload_hex, signature_hex
```

The provider signs ASCII `ion:provider-namespace-allocation:v0`, one zero byte,
then the exact body bytes. `PolicyId` is SHA-256 over ASCII
`ion:provider-namespace-allocation:id:v0`, one zero byte, the exact payload and
signature bytes.

The document is at most 64 KiB. The body has exactly these ordered keys:

```text
schema = ion.provider-namespace-allocation@0.1
provider_id
policy_nonce_hex
previous_policy_id
allocations
statement
```

`provider_id` and the 32-byte random `policy_nonce_hex` are lowercase 32-byte
hex. `previous_policy_id` MUST be null: policy succession is not implemented by
this first slice and any non-null value is unsupported. The exact statement is:

```text
provider-local namespace service allocation; no identity membership capability validity custody or authority
```

The provider key must derive `provider_id`. A present malformed or unsupported
policy fails namespace writes closed. A missing policy means namespace
allocation is not implemented and MUST fail startup for a deployment claiming
multi-namespace operation.

## 2. Allocation records

`allocations` contains 1 through 256 records, strictly sorted by `profile_id`
then `namespace_id`, with no duplicate selector. Each record has exactly:

```text
profile_id
namespace_id
max_events
max_retained_bytes
partition_id
```

`profile_id` is exactly `ion.dev-namespace@0.2` or
`ion.dev-namespace@0.3`. `namespace_id` is a lowercase 32-byte NamespaceId.
Both quota values are positive safe integers, bounded by the provider's signed
global manifest maxima.

`partition_id` is lowercase SHA-256 over ASCII
`ion:provider-namespace-partition:v0`, one zero byte, `provider_id`, one zero
byte, UTF-8 `profile_id`, one zero byte, and the raw 32-byte NamespaceId. It is
provider-local routing metadata, never an Ion identifier.

## 3. Verified mutation accounting

The provider first performs the ordinary closed Core/profile verification. A
mutation is namespace-chargeable only when that result supplies an allowed
`profile_id`, a valid NamespaceId and a storable disposition. Caller labels,
headers, admissions, provider rows and arrival order cannot choose the
selector.

Under one writer boundary the provider:

1. derives every newly persisted event's selector and actual non-negative
   retained growth, including provider metadata and receipt growth;
2. groups charges by selector and rejects an absent allocation;
3. loads a bounded usage record keyed by `partition_id`;
4. rejects any group that would exceed either closed maximum;
5. reserves all affected counters before object writes; and
6. commits all namespace counters and chargeable event objects within the
   claimed writer/storage boundary, or recovers to the exact pre-state or
   complete intended post-state; an ambiguous third state must freeze rather
   than be guessed. Provider-wide admission reservations remain separate and
   may conservatively over-count after a crash, but namespace usage must never
   under-count retained chargeable objects.

An existing EventId with byte-identical stored bytes charges zero events. A v0
continuity import still charges any newly retained source-receipt bytes, and
either path charges positive metadata-reconciliation growth. An ordinary direct
duplicate with no retained growth charges zero. A stored EventId with different
bytes rejects. Multi-namespace imports are all-or-nothing. Core events and
unsupported profiles never borrow a namespace allocation.

The usage record has exact fields:

```text
schema = ion.provider-namespace-usage@0.1
provider_id
profile_id
namespace_id
partition_id
events
retained_bytes
policy_id
```

Counters are bounded non-negative safe integers and must name the exact current
PolicyId. Decreasing a maximum below current usage makes new writes refuse;
deleting history to fit a quota is prohibited. A later succession design must
migrate counters without reset before this slice may accept a successor.

## 4. Logical backup partition plan

A partition-plan artifact is deterministic JSON with exact fields:

```text
schema = ion.provider-namespace-backup-partition-plan@0.1
provider_id
policy_id
profile_id
namespace_id
partition_id
usage_sha256
namespace_records
shared_core_dependencies
limitations
```

Both caller-declared record arrays are unique and sorted by `{kind, object_id}`.
Each entry names `kind`, a 32-byte lowercase object identifier, byte length and
SHA-256. `namespace_records` declarations must name the selected profile and
namespace. `shared_core_dependencies` declarations must name Core events and
are visibly shared rather than assigned ownership.

The limitations are exactly:

```text
caller_supplied_inventory_not_object_or_dependency_verification
logical_partition_not_confidentiality_boundary
provider_snapshot_not_off_host_durability_proof
standalone_blobs_excluded_without_verified_namespace_relation
partition_inventory_not_complete_restore_or_custody_proof
```

The evaluator rejects another declared namespace, duplicate object, unsupported
kind or malformed identifier. It does **not** receive object bytes or complete
reconstruction evidence and therefore cannot verify supplied digests, selector
reconstruction, usage completeness or omitted dependencies. Its output is a
plan, never a constructed partition or backup. A whole-provider backup
containing several namespaces MUST NOT use this schema or be described as one
community's backup.

## 5. Result classes and migration

Closed results are:

```text
applied
duplicate_no_charge
namespace_unallocated
namespace_quota_exceeded
policy_invalid
policy_unsupported
usage_invalid
partition_contaminated
```

Unknown schema versions reject. A non-null `previous_policy_id` is unsupported;
this slice accepts only usage bound to its exact current initial PolicyId. No
downgrade can reset usage or reinterpret a 0.1 plan.

## 6. Promotion boundary

The preparation evaluator exercises these closed calculations using synthetic
already-verified metadata. Separately, both same-project serving hosts enforce
the event/continuity selector and reserve usage before persistence; the Rust
deployment backup path validates and checksum-binds the policy and usage state.
For policy-backed direct event submission and v0 continuity import, each host
now uses its own closed, bounded implementation-local journal across namespace
usage, event metadata/receipts and the exact event commit marker. Startup
finishes a wholly intended state, rolls an exact prior/intended mixture back,
and refuses an unclassifiable third state; each runtime also refuses a non-empty
journal belonging to the other implementation. These private formats are not
Ion or provider interchange formats. The finite local state corpus is not an
actual power-loss, storage-controller, multi-process or operated recovery test;
the Node host additionally requires one process per data root. Neither host
constructs the partition plan from stored objects. Blob attribution, complete
per-community restore, policy succession, off-host durability, confidential
tenant isolation, operator independence and external review remain separate
blockers.
