# Ion provider namespace allocation, blob binding and isolated archive v1

- Status: Proposed / unratified; specification-only review surface
- Implementation boundary: reserved schemas and signature domains MUST NOT be
  emitted by a release until ADR 0027 receives attributable disposition
- Scope: Provider-local namespace accounting, explicit media binding,
  same-ProviderId allocation succession, isolated archive creation and staged
  restore
- Governing ADR: ADR 0027
- Preserves: every `ion.provider-namespace-allocation@0.1`,
  `ion.provider-namespace-usage@0.1` and
  `ion.provider-namespace-backup-partition-plan@0.1` byte and meaning
- Requirements: `ION-CON-001`--`ION-CON-004`, `ION-CON-008`--`ION-CON-011`,
  `ION-CON-023`--`ION-CON-027`, `ION-CON-047`, `ION-CON-051`, `ION-CON-053`,
  `ION-CON-055`, `ION-ECON-003`, `ION-ECON-005`, `ION-ECON-006`,
  `ION-ECON-009`, `ION-ECON-016`, `ION-METHOD-004`--`ION-METHOD-007`,
  `ION-ENG-036`--`ION-ENG-039`

This document defines provider-service inputs and artifacts. It creates no Ion
Core event, EventId, identity, membership, capability, ownership, custody,
retention promise, confidentiality, sponsorship or community authority. A
provider result never changes the validity or meaning of an authored event.

## 1. Version and legacy boundary

The formats in this document are additive:

```text
ion.provider-namespace-blob-binding@0.1
ion.provider-namespace-allocation@0.2
ion.provider-namespace-usage@0.2
ion.provider-namespace-blob-index@0.1
ion.provider-namespace-retention-transition@0.1
ion.provider-namespace-archive@0.1
```

An implementation MUST version-dispatch before interpretation. It MUST NOT:

- parse a v0.1 allocation, usage record or partition plan as any format above;
- reinterpret an `ion.dev-namespace@0.2` or `@0.3` exercise
  `subject_digest` as an EventId, manifest, blob or binding;
- infer a binding from a header, bearer, account, filesystem path, database row,
  upload order, matching digest or application state; or
- describe the v0.1 caller-declared partition plan as an archive.

Every blob retained before a valid 0.1 binding is applied is `unassigned` for
namespace accounting, even when old events appear related. Migration requires
new provider-signed binding bytes.

Unknown schemas are unsupported, not an invitation to retry under an older
schema. Unsupported or invalid provider state freezes affected namespace writes
while exact reads, verification and export remain available. A deployment
readiness check may fail; the data service MUST prefer an explicit degraded
read-only state over making intact stored objects unreachable solely because an
allocation file is absent or invalid.

## 2. Common deterministic signed-document contract

Bindings, successor policies, retention transitions and archive manifests use
the existing deterministic-JSON envelope with exactly these ordered fields:

```text
body
signed_payload_hex
signature_hex
```

The payload is the exact UTF-8 deterministic JSON encoding of `body`. JSON
numbers are non-negative safe integers. Unknown, duplicate or misordered keys;
invalid UTF-8; non-canonical JSON; body/payload disagreement; trailing bytes;
uppercase or odd-length hex; and wrong signature length reject before semantic
application. An envelope is at most 64 KiB except the archive manifest, which is
at most 16 MiB.

The provider key derives `ProviderId` using the existing
`ion:provider-id:v0` domain. The existing provider-local `partition_id`
derivation remains exactly:

```text
SHA-256(
  ASCII "ion:provider-namespace-partition:v0" || 0x00 ||
  raw ProviderId || 0x00 || UTF-8 profile_id || 0x00 || raw NamespaceId
)
```

`partition_id` remains provider routing metadata, never an Ion identifier.

## 3. Explicit namespace-to-blob binding

### 3.1 Signed binding

The receiving provider signs ASCII `ion:provider-namespace-blob-binding:v0`,
one zero byte, then the exact body bytes. `BindingId` is SHA-256 over ASCII
`ion:provider-namespace-blob-binding:id:v0`, one zero byte, the exact payload and
signature bytes.

The body has exactly these ordered fields:

```text
schema = ion.provider-namespace-blob-binding@0.1
provider_id
binding_nonce_hex
profile_id
namespace_id
issuer_identity_id
exercise_key_id
publish_exercise_event_id
publication_event_id
image_manifest_event_id
blob_id
blob_length
authority_snapshot_observed_at_ms
authority_snapshot_event_ids
authority_snapshot_root_sha256
authority_snapshot_result
source_archive_id
source_binding_id
statement
```

Every non-null identifier is 32-byte lowercase hex. `binding_nonce_hex` is a
fresh 32-byte random value. `profile_id` is exactly
`ion.dev-namespace@0.2` or `ion.dev-namespace@0.3`. `blob_length` is 1 through
10 MiB and `blob_id` is SHA-256 of the exact blob bytes.
`authority_snapshot_observed_at_ms` is a non-negative safe integer and is
provider-observed service time only. `authority_snapshot_event_ids` contains 1
through 512 unique EventIds in raw-byte order and the exact evidence bytes total
at most 64 MiB. `authority_snapshot_result` is exactly
`authoritative_publish_at_snapshot`.
`source_archive_id` and `source_binding_id` are either both null for a direct
binding or both present for a different-provider archive import. The statement
is exactly:

```text
provider-local namespace blob allocation only; no identity membership capability validity ownership custody confidentiality or authority
```

The binding signature is Ed25519 under the receiving provider public key from
which `provider_id` is derived. `issuer_identity_id` and `exercise_key_id`
identify the exact referenced exercise evidence; neither key signs the binding.
The binding is a new provider service-allocation act, not an Ion event, not an
exercise-key role, and not retrospective meaning assigned to the referenced
exercise.

The authority snapshot root is exactly:

```text
SHA-256(
  ASCII "ion:provider-namespace-authority-snapshot:v0" || 0x00 ||
  uint32_be(event_count) ||
  for each EventId in authority_snapshot_event_ids:
    raw EventId || uint64_be(exact_event_byte_length) || exact event bytes
)
```

The listed set includes the exercise, publication, image manifest and the
complete Core/profile authority, signer, delegation, predecessor, revocation
and conflict evidence observed by the provider under the binding writer
snapshot. The provider retains every exact listed event byte for as long as it
retains the binding. The root and result are provider-signed binding fields; the
observation time is neither authored time nor proof that the provider observed
all globally available evidence.

### 3.2 Closed reconstruction before application

The provider applies a binding only after it independently reconstructs all of
the following from exact stored or transaction-supplied bytes:

1. `provider_id` equals the receiving provider's derived ProviderId and the
   provider signature verifies under the public key from which it is derived.
2. Every authority-snapshot EventId resolves to the exact retained bytes, the
   array and byte bounds hold, and recomputation equals
   `authority_snapshot_root_sha256`.
3. Closed reconstruction using only that exact snapshot set makes
   `publish_exercise_event_id` accepted, settled and authoritative as a
   `capability.exercise` in the named profile and NamespaceId, with result
   exactly `authoritative_publish_at_snapshot`.
4. The exercise action is exactly `publish`.
5. The binding's `issuer_identity_id` and `exercise_key_id` equal the exercise's
   exact issuer and exercise KeyId.
6. `publication_event_id` is an authoritative same-issuer Core
   `content.text.publish` event whose manifest list contains
   `image_manifest_event_id` exactly once.
7. `image_manifest_event_id` is an authoritative same-issuer Core
   `content.image.manifest` event naming the exact `blob_id` and `blob_length`.
8. The exact blob bytes are present, within the provider's signed global bounds,
   and match both digest and length.
9. Every required Core signer/delegation/profile dependency is present and
   settled; missing, conflicting, unsupported or unverified evidence is not
   invented.
10. For a direct binding both source fields are null and the snapshot is the
   complete relevant local observation set captured immediately before that
   application. For an archive import,
   `source_archive_id` is an independently verified different-provider
   ArchiveId and `source_binding_id` identifies an included source binding with
   exactly the same profile, NamespaceId, issuer, exercise key, exercise,
   publication, manifest, blob digest, blob length, authority-snapshot EventIds,
   root and result. The destination records its own observation time, verifies
   the historical source snapshot and derives current authority separately
   before serving.

The old exercise subject is ignored. It need not equal any identifier above.
An implementation MUST NOT report that the binding made the content community-
authoritative, owned, private or custodied. The binding records the provider's
classification for service accounting and archive closure; it is not proof
that the author or community consented to that classification.

The stable binding-intent key is
`(provider_id, binding_nonce_hex)`. Two byte-different, otherwise valid
BindingIds with one intent key conflict. Neither applies.

Historical verification always replays the immutable provider-signed snapshot
and can therefore establish only that the provider recorded a valid
authoritative result over those exact bytes at application. A separate current
projection over later observations reports `currently_authoritative`,
`historical_revoked`, `historical_retracted`, `historical_conflicting` or
`current_state_unknown`. A later state never rewrites the snapshot result and a
historically valid binding never makes currently revoked or retracted content
servable.

### 3.3 Multi-binding and charging

A mutation carries 1 through 256 complete signed bindings in strict decoded-byte
order by:

```text
(blob_id, profile_id, namespace_id, BindingId)
```

The array is unique. An implementation may physically receive a shared blob
once, but it reconstructs each binding independently. One invalid,
non-authoritative, conflicting, unsupported, unallocated or exhausted entry
refuses the entire mutation before any binding, counter or object becomes
committed.

For each distinct `(partition_id, blob_id)` not already committed, charge:

- one `bound_blobs`; and
- the full exact `blob_length` in `retained_bytes`.

This full-size logical charge occurs for every namespace bound to the blob even
when the physical store deduplicates the bytes. Arrival order never selects a
payer. Additional valid bindings of the same blob to the same partition do not
charge the blob length or blob count again, but charge any actual newly retained
binding document, index, metadata and receipt growth.

A byte-identical existing binding with no retained growth returns
`duplicate_no_charge`. A stored BindingId with different bytes rejects. The
provider-wide physical-byte quota separately charges actual physical growth.

Later exercise revocation, content supersession/retraction, retention expiry,
custody release or blob deletion does not remove the binding from attributable
history and does not decrement these monotonic counters. Current serving and
authority projections are recomputed separately from later evidence under the
closed statuses in Section 3.2.

### 3.4 Derived binding index

Each partition has one deterministic current index with exactly:

```text
schema = ion.provider-namespace-blob-index@0.1
provider_id
profile_id
namespace_id
partition_id
policy_id
entries
```

Each entry has exactly:

```text
blob_id
blob_length
state
binding_ids
retention_transition_ids
```

Entries are unique and sorted by raw `blob_id`. `binding_ids` is a non-empty
unique raw-byte-sorted array. `retention_transition_ids` is a unique array in
strict transition-sequence order. `state` is exactly `retained`, `expired`,
`released`, or `deleted`. Every BindingId must resolve to a retained exact
binding document, including every authority-snapshot byte, selecting this
partition and blob. `retained` requires the exact blob bytes and an empty
transition array. Every other state requires a non-empty, complete transition
lineage whose replay produces that state. This version defines no reverse
transition or reintroduction after an entry leaves `retained`; a future
versioned lifecycle is required. A new binding targeting such an entry is
`binding_conflicting`.

Unequal lengths for one BlobId, missing binding/snapshot/transition bytes, an
unbound blob, a cross-partition binding, missing bytes for a `retained` entry,
present ordinary blob bytes for a non-retained entry, or a count different from
the usage record is `usage_invalid` and freezes writes.

The index retains historical committed bindings. It is provider metadata and is
not public status, authority or proof the provider still possesses the blob.
`bound_blobs` counts every unique blob ever committed to the partition; changing
an index entry away from `retained` does not decrement it.

### 3.5 Signed retention transition

The provider signs ASCII `ion:provider-namespace-retention-transition:v0`, one
zero byte, then the exact body bytes. `TransitionId` is SHA-256 over ASCII
`ion:provider-namespace-retention-transition:id:v0`, one zero byte, the exact
payload and signature bytes.

The body has exactly these ordered fields:

```text
schema = ion.provider-namespace-retention-transition@0.1
provider_id
transition_nonce_hex
profile_id
namespace_id
partition_id
policy_id
policy_sequence
blob_id
blob_length
transition_sequence
previous_transition_id
binding_index_before_sha256
from_state
to_state
reason
observed_at_ms
statement
```

Identifiers and the nonce are 32-byte lowercase hex; only
`previous_transition_id` may be null. Integers are non-negative safe integers.
`observed_at_ms` is provider-observed service time, not authored or protocol
effective time. `reason` is exactly `retention_expired`, `custody_released`, or
`physical_deletion`, matching `to_state` `expired`, `released`, or `deleted`.
The statement is exactly:

```text
provider-local retention state only; no universal deletion custody confidentiality authority or absence-of-copy proof
```

The transition applies only when its provider signature verifies, provider and
partition derive exactly, policy fields name the current policy, blob fields
match the current exact index, and `binding_index_before_sha256` is both the
hash of that current index and the hash named by current usage. The first
transition has sequence zero and null predecessor. Each later transition
increments by one and names the exact prior TransitionId. Allowed edges are
only:

```text
retained -> expired | released | deleted
expired  -> released | deleted
released -> deleted
```

`deleted` is terminal. Two otherwise valid transitions from the same exact
index/transition head conflict; nonce, arrival order, filename and observed time
select neither. The stable transition-intent key is
`(provider_id, transition_nonce_hex)`; byte-different valid transitions with one
intent key also conflict.

Application deterministically appends the new TransitionId to that entry,
changes only its state, hashes the exact after-index bytes, and creates a usage
successor naming the prior usage and after-index. Counters never decrease. Exact
new transition/index/usage/history metadata growth is added to
`retained_bytes`; mandatory expiry/release/deletion may move usage above the
current maximum and then leaves ordinary writes blocked. The provider reserves
bounded control-plane capacity for these transitions.

The transition, index/usage successor and removal of ordinary blob visibility
commit in one journalled mutation. `expired`, `released`, and `deleted` all
require the blob to be absent from the ordinary serving store after commit;
signed retention state separately discloses backup purge limits. A transition
signature attributes only the provider's local state claim and is never proof
that all copies were deleted or custody ended elsewhere.

## 4. Allocation policy 0.2 and linear succession

### 4.1 Signed policy

The provider signs ASCII `ion:provider-namespace-allocation:v1`, one zero byte,
then the exact body bytes. The v1 `PolicyId` is SHA-256 over ASCII
`ion:provider-namespace-allocation:id:v1`, one zero byte, the exact payload and
signature bytes. This does not alter the v0 PolicyId calculation.

The body has exactly:

```text
schema = ion.provider-namespace-allocation@0.2
provider_id
policy_sequence
policy_nonce_hex
previous_policy
allocations
statement
```

`policy_sequence` is a safe integer. `policy_nonce_hex` is fresh 32-byte
lowercase hex. `previous_policy` is null or has exactly:

```text
schema
policy_id
```

The policy statement is exactly:

```text
provider-local namespace allocation archive and restore policy; no identity membership capability validity ownership custody confidentiality or authority
```

The provider key must derive `provider_id`. A fresh provider with no prior
policy, usage, binding or namespace object may create sequence zero with null
predecessor. Otherwise null is a downgrade refusal.

Migration from one exact `ion.provider-namespace-allocation@0.1` policy creates
sequence one and names that schema and exact v0 PolicyId. A v0.2 successor names
the exact current v0.2 PolicyId and increments sequence by one. No other
predecessor schema is supported.

Every accepted signed policy is retained in provider history. Exactly one valid
head may exist. Two policies naming the same predecessor are `policy_conflict`;
neither arrival time nor file selection chooses one. A broken link, skipped
sequence, ProviderId change, missing predecessor, ancestor rollback or deleted
history freezes namespace writes.

### 4.2 Allocation records

`allocations` contains 1 through 256 records, strictly sorted by `profile_id`
then `namespace_id`, with no duplicate selector. Each has exactly:

```text
profile_id
namespace_id
state
max_events
max_retained_bytes
max_bound_blobs
partition_id
```

The profile and NamespaceId rules remain those of v0.1. `state` is `active` or
`retired`. Maxima are positive safe integers no greater than the signed global
manifest maxima. `partition_id` uses the unchanged v0 derivation.

Every predecessor allocation remains present. An active record may become
retired but cannot disappear. A retired record refuses new namespace events and
bindings while preserving usage, history, reads and export. Maxima may increase
or decrease. A maximum below current usage does not invalidate history or delete
objects; it refuses new writes for that selector until a later valid policy has
sufficient bounds.

New selectors begin with exact zero usage records created in the same policy-
activation transaction. Existing selectors carry counters without reduction.

### 4.3 Usage record 0.2

The current usage record has exactly:

```text
schema = ion.provider-namespace-usage@0.2
provider_id
profile_id
namespace_id
partition_id
events
retained_bytes
bound_blobs
policy_id
policy_sequence
previous_usage_sha256
binding_index_sha256
```

Counters are bounded monotonic safe integers. `previous_usage_sha256` is null
only for a proven empty initial allocation; otherwise it is SHA-256 of the exact
predecessor usage bytes. Every predecessor remains in provider history through
the initial record, and every exact binding-index byte named by any usage record
also remains.
`binding_index_sha256` is SHA-256 of the exact current deterministic binding
index. The record names the exact active policy and sequence.

Every allocation, including a zero-usage allocation, has one current usage
record. Missing, extra, duplicate, crossed, non-canonical or history-unreachable
usage is invalid. The provider audits usage and binding indexes before enabling
writes and before archive or backup creation.

### 4.4 v0.1 usage migration

Migration is one journalled writer transaction:

1. verify the complete v0.1 policy and every present v0.1 usage record;
2. inspect the complete bounded event store through the closed verifier;
3. refuse if a selector has stored namespace material but no v0.1 usage record,
   because zero and lost accounting are indistinguishable;
4. carry `events` and `retained_bytes` exactly for every predecessor allocation;
5. set `bound_blobs` to zero and create an empty binding index, because all old
   blobs are unassigned;
6. create exact zero records only for proven object-free predecessor or new
   allocations; and
7. commit policy head, all usage records, indexes and history together.

Installing a first policy over an optional/unmetered non-empty namespace store
is `usage_migration_required`, not zero usage. Removing the policy while usage,
binding, history or namespace objects exist is a downgrade refusal.

## 5. Mutation atomicity and crash recovery

Every direct event write, continuity import, binding application, retention
transition, policy activation and restore runs under one provider writer
boundary. Before object writes the provider performs all verification, derives
every selector and charge, loads every current usage/index precondition, checks
every applicable limit and creates one bounded transaction journal.

The durable sequence is:

1. persist and sync a journal binding the current policy head, exact before-
   state digests, exact after-state digests, sorted charges and staged object
   inventory;
2. reserve all affected counters and binding-index updates;
3. write exact objects to a non-serving staging area;
4. verify staged lengths, digests, selectors and dependency relations again;
5. publish one durable commit marker; and
6. make the complete committed generation visible, then retire the journal.

Internal journal bytes may differ across storage implementations. Observable
results, all-or-nothing visibility, no-under-count and recovery behaviour may
not.

At startup or before any writer action:

- no commit marker means staged objects are not visible; exact verified before
  state may be restored;
- a complete commit marker means the exact after state is completed;
- mixed, missing or unverifiable preimages retain the greater conservative
  counters, preserve all evidence and freeze affected writes;
- a crash may over-count but must never expose an object whose required charge
  is absent; and
- reads and export of previously committed exact objects remain available.

Archive/backup creation requires no unresolved transaction. Fault evidence must
cover crashes before journal durability, between several namespace reservations,
during object staging, immediately before and after commit, during cleanup and
on repeated recovery.

## 6. Exact isolated namespace archive

### 6.1 Artifact tree and signature

An archive is a closed directory artifact with exactly `manifest.json` and an
`objects` directory. It refuses symlinks, hard links, devices, sockets, FIFOs,
path traversal, case-fold collisions and unlisted files. Transport packaging is
non-normative; unpacking must reproduce the exact tree.

`manifest.json` is the signed deterministic envelope. The provider signs ASCII
`ion:provider-namespace-archive:v0`, one zero byte, then the exact body bytes.
`ArchiveId` is SHA-256 over ASCII `ion:provider-namespace-archive:id:v0`, one
zero byte, the exact payload and signature bytes.

The body has exactly:

```text
schema = ion.provider-namespace-archive@0.1
source_provider_id
source_manifest_id
source_policy_id
source_policy_sequence
profile_id
namespace_id
partition_id
archive_nonce_hex
created_at_ms
current_usage_sha256
inventory
closure
retention
completeness
limitations
```

`archive_nonce_hex` is fresh 32-byte lowercase hex. `created_at_ms` is
provider-observed service time only. It is not authored or effective protocol
time. `current_usage_sha256` is the SHA-256 of the exact current usage bytes at
the writer freeze and must appear in `closure.usage_record_sha256`. Provider,
policy and partition identifiers remain service metadata.

### 6.2 Inventory

Each inventory entry has exactly:

```text
path
class
object_id
byte_length
sha256
```

Entries are unique and sorted by raw ASCII `path`. Allowed classes and paths are:

```text
namespace_event       objects/namespace-events/{EventId}.cbor
shared_core_event     objects/shared-core-events/{EventId}.cbor
content_event         objects/content-events/{EventId}.cbor
binding               objects/bindings/{BindingId}.json
blob                  objects/blobs/{BlobId}.bin
binding_index         objects/binding-index/{sha256}.json
retention_transition  objects/retention-transitions/{TransitionId}.json
provider_metadata     objects/provider-metadata/{sha256}.json
provider_policy       objects/policies/{PolicyId}.json
provider_usage        objects/usage/{sha256}.json
source_manifest       objects/source-manifest/{ManifestId}.json
retention_state       objects/retention/{sha256}.json
```

For an event, binding, blob, retention transition, policy or source manifest,
`object_id` is its exact derived identifier. For other provider metadata it is
SHA-256 of exact bytes. Every `sha256` is over the exact file bytes and equals
`object_id` where the identifier itself is a raw SHA-256 content digest. EventId
and signed-document identifier rules remain distinct and are independently
rederived.

Initial bounds are 20,000 inventory entries, 10 MiB per blob, 16 MiB manifest,
and total object bytes no greater than the source provider's signed global data
maximum. Checked arithmetic and pre-allocation count/byte checks are mandatory.

### 6.3 Closure

`closure` has exactly these raw-byte-sorted unique arrays:

```text
namespace_event_ids
shared_core_event_ids
content_event_ids
binding_ids
blob_ids
retention_transition_ids
binding_index_sha256
provider_metadata_sha256
policy_ids
usage_record_sha256
retention_state_sha256
```

Every closure member resolves to exactly one inventory file of the matching
class. `usage_record_sha256` contains every exact usage record from the current
record through its v0.2 null-predecessor root or exact v0.1 migration root.
`binding_index_sha256` contains every
exact index named by any of those records or by any included retention
transition. `retention_transition_ids` contains every transition referenced by
any included index and its complete linear predecessor chain.

The builder runs under a writer freeze with no unresolved journal and derives
the archive from stored objects:

1. inspect every retained event and select every storable event whose closed
   verifier supplies the exact `(profile_id, NamespaceId)`, including pending,
   conflicting, revoked and non-authoritative evidence;
2. add the minimal complete Core signer/delegation, namespace-controller,
   capability, predecessor and conflict evidence required to reconstruct those
   selected events without choosing a branch;
3. add every retained binding selecting the partition, every exact event byte
   in its signed authority snapshot, its publish exercise, same-author
   publication and image manifest, plus all required Core/profile dependencies;
4. add every exact blob whose binding-index state is `retained` and verify its
   digest and length, but no absent blob bytes for `expired`, `released`, or
   `deleted` entries;
5. add every retention transition referenced by an included binding index,
   every predecessor TransitionId through the null root, and every exact
   before-index named by those transitions;
6. add the complete usage lineage from `current_usage_sha256` through the null
   root and every exact binding-index byte named by any included usage record;
   every transition before-index must already be present or is added explicitly;
7. add only provider metadata/receipts required to audit those selected objects,
   the complete policy lineage, exact signed source manifest and exact
   retention/deletion state; and
8. independently repeat reconstruction from the assembled tree, byte-compare
   inventory and closure, replay every transition/index and usage link, verify
   monotonic counters, and recompute the current object-derived counter lower
   bounds. Historical counters are preserved exactly and never inferred lower
   from a smaller current object set.

Shared Core dependencies are visibly labelled. They are not assigned community
ownership. The builder does not follow unrelated content/contact references
merely because one identity appears in the closure. Another namespace's event
is contamination unless it is a Core dependency with no namespace selector.

Missing bytes, mismatched digests, an unindexed retained binding/blob, missing
bytes for an index entry marked `retained`, an omitted dependency, an unknown
semantic profile, unresolved storage residue or inability to distinguish
another namespace refuses archive creation. No partial archive is emitted.

### 6.4 Retention, completeness and limitations

`retention` has exactly:

```text
source_enforcement              # enforced | not_implemented
state_object_sha256
restore_serving_state = quarantine_until_reapplied
```

The state object references the exact source manifest, records replayable
per-blob expiry/release/deletion state and discloses backup purge status without
including secrets or unrelated incident data. `state_object_sha256` must resolve
to the exact inventory file and appear in `closure.retention_state_sha256`. Its
per-blob state must agree with
the replayed signed transition heads. `not_implemented` is honest state, but a
non-synthetic restore MUST NOT begin serving until the destination has an
adopted and tested retention procedure.

The state object is deterministic JSON with exactly:

```text
schema = ion.provider-namespace-archive-retention-state@0.1
source_provider_id
source_manifest_id
profile_id
namespace_id
partition_id
source_enforcement              # enforced | not_implemented
backup_purge_state              # enforced | not_implemented
entries
```

Each entry has exactly `blob_id`, `state`, and `transition_ids`. Entries cover
every binding-index entry once in raw BlobId order. State uses the index's
closed values, transition IDs are in transition-sequence order, and both must
equal replay of the exact included transition lineage. The two enforcement
fields are attributable source claims, not proof of elapsed enforcement or
absence of copies.

`completeness` is exactly:

```text
complete_for_source_provider_retained_partition_at_export
```

The limitations are exactly these strings in raw-ASCII order:

```text
not_confidentiality_boundary
not_global_history_completeness_proof
not_independent_custody_or_durability_proof
retention_and_deletion_claims_require_operated_evidence
shared_core_dependencies_may_correlate_public_activity
source_provider_accounting_is_attribution_not_protocol_authority
```

The archive contains no participant recovery material, private key, provider or
TLS secret, backup-encryption key, admission/bearer, authorisation header, raw
IP/timing data, private plaintext, unrelated support/incident record or whole
provider snapshot.

## 7. Staged fail-closed restore and migration

### 7.1 Common preflight

Restore accepts only an exact closed archive tree and performs:

1. count/byte/path/type preflight before expensive work;
2. archive and source-provider signature/identifier verification;
3. exact inventory length/digest verification with no missing or extra file;
4. independent Core/profile/binding authority-snapshot reconstruction and
   closure comparison;
5. complete policy, usage, binding-index and retention-transition lineage
   verification, including every exact referenced index byte;
6. monotonic-counter and current object-derived lower-bound checks;
7. retention/deletion-state validation; and
8. destination-policy, capacity and conflict checks.

Failure returns one closed code and exposes no staged object through ordinary
reads, indexes or exports.

### 7.2 Same-ProviderId restore

Same-provider restore requires an independently supplied provider key deriving
the exact source ProviderId, a fresh or explicitly frozen target, and an expected
policy head. The archive head may equal that expectation. It MUST NOT overwrite
a known descendant head, competing head or committed target object with unequal
bytes. Source counters and binding indexes are preserved exactly and may be
raised only when recomputation finds an omitted charge; any ambiguity freezes
writes rather than lowering them. Every source usage, referenced historical
index and retention transition remains byte-identical and reachable.

### 7.3 Different-provider import

A destination with a different ProviderId verifies the source signatures as
attribution only. It does not install the source policy, usage, partition ID or
provider metadata as destination authority. Under its own active allocation it:

1. re-verifies every Ion event and binding dependency;
2. derives its own partition ID;
3. retains exact source bindings as source accounting/history only and, for
   each admitted retained source binding and blob, creates a fresh
   destination-provider binding whose source fields name the exact ArchiveId
   and source BindingId, whose EventIds/root/result preserve the verified
   historical source snapshot, and whose observation time records the
   destination import, without claiming that the source provider, author or
   community chose the destination provider;
4. computes destination event, retained-byte and bound-blob counters from the
   complete imported tree, charging full blob size for the destination
   namespace; and
5. atomically accepts all selected bytes or none.

Provider migration does not change identity, NamespaceId, authored bytes or
history. Publication through the destination remains subject to its own service
admission and any newly required binding act. Later revocation, retraction or
conflict derived at the destination prevents serving even when the historical
source snapshot remains valid.

### 7.4 Staging and crash boundary

Validated objects are written to a non-serving, non-nested staging root. The
restorer reopens and re-verifies every staged file, persists a transaction
journal and exact before/after roots, then publishes one commit marker. Only the
complete committed generation becomes visible.

A crash before commit leaves the old target visible and the stage recoverable or
discardable. A crash after a valid commit completes the new generation. Mixed,
missing or unverifiable state preserves both evidence sets, exposes neither
partial state as complete and freezes writes. Cleanup never deletes the last
verified source or target copy automatically.

Before serving, the destination re-applies expiry, revocation, retraction and
deletion state and reports whether enforcement is operational. Restore existence
is not durability, custody or deletion proof.

## 8. Closed results and precedence

The complete result-code namespace for this proposal is:

```text
applied
duplicate_no_charge
namespace_unallocated
namespace_quota_exceeded
policy_invalid
policy_unsupported
policy_conflict
usage_invalid
usage_migration_required
binding_invalid
binding_unsupported
binding_conflicting
binding_non_authoritative
retention_transition_invalid
retention_transition_unsupported
retention_transition_conflicting
blob_unavailable
blob_mismatch
archive_invalid
archive_unsupported
archive_incomplete
archive_contaminated
restore_conflict
restore_migration_required
restore_committed
```

One mutation produces no partial success. Primary precedence is:

1. bounded byte/JSON/tree/envelope/signature failure → the applicable
   `*_invalid` result;
2. well-formed authenticated unknown schema/profile/object kind → the
   applicable `*_unsupported` result;
3. competing valid evidence with no specified winner → `policy_conflict`,
   `binding_conflicting`, `retention_transition_conflicting` or
   `restore_conflict`;
4. settled snapshot evidence lacking the claimed authoritative publish result →
   `binding_non_authoritative`;
5. valid selector with no allocation → `namespace_unallocated`;
6. valid allocation exceeding a bound → `namespace_quota_exceeded`;
7. exact blob absence or mismatch → `blob_unavailable` or `blob_mismatch`;
8. complete archive shape with missing usage/index/transition or other closure
   bytes → `archive_incomplete`; and
9. another namespace in the selected inventory → `archive_contaminated`.

Secondary diagnostics are bounded and deterministic and never contain secret or
object bytes. HTTP status selection is provider transport policy; it cannot
change these results or event validity.

## 9. Required case corpus

### 9.1 Valid

- Fresh sequence-zero policy on an empty provider and exact zero usage/index for
  every allocation.
- v0.1 policy/usage migration carrying event and retained-byte counters exactly
  with zero bound blobs.
- First exact binding with authoritative publish exercise, same-author
  publication/manifest, matching blob bytes and an exactly replayable signed
  authority snapshot.
- Later revocation/retraction changes current serving state without invalidating
  the exact authoritative-at-application snapshot.
- Direct binding has null source fields; a different-provider import creates a
  fresh destination-provider binding naming the exact source archive/binding.
- Byte-identical duplicate with no growth.
- Second binding to the same blob/namespace charging metadata only.
- One sorted batch binding a shared blob to two namespaces, charging full blob
  length and one blob count to both.
- Exact maximum event, byte and blob charge.
- Linear policy successor increasing a maximum; successor reducing a maximum
  below usage remains valid but write-blocked.
- Linear retained-to-expired-to-deleted transitions with exact before-index,
  transition and usage/index successor bytes.
- Complete archive with explicit shared Core dependencies, complete usage and
  transition lineages, and every referenced binding-index byte.
- Same-provider empty-target restore and different-provider all-or-nothing
  import/re-accounting.

### 9.2 Invalid

- Non-canonical/oversized document, wrong key order, payload mismatch, signature
  substitution, invalid ProviderId/nonce/identifier or unsafe integer.
- Binding provider signature, issuer, exercise key, namespace, publication
  author, manifest, digest or length mismatch.
- Missing/unsorted authority-snapshot evidence, root mismatch, omitted exact
  snapshot byte or a snapshot that does not replay the claimed authority.
- Only one source field present, or source archive/binding relation mismatch.
- Retention transition with wrong signature, policy, partition, blob, before-
  index, predecessor, sequence, edge, reason or state.
- Caller label/header/account/path selecting a namespace not produced by closed
  reconstruction.
- Duplicate/unsorted allocation, batch, index, inventory or closure member.
- Usage/index count disagreement, missing zero-usage record, absent history,
  counter decrease or stored identifier with unequal bytes.
- Archive omitting a usage predecessor, referenced binding index, transition,
  transition before-index or authority-snapshot byte.
- Archive digest/length mismatch, extra/unlisted file, symlink/hard link/special
  entry, path traversal or malformed retention state.

### 9.3 Conflicting

- Two signed policy successors naming one predecessor; neither wins by arrival.
- Two byte-different valid bindings with one stable binding-intent key.
- Two valid retention transitions from one index/transition head, or two
  byte-different transitions with one stable transition-intent key.
- Publish-exercise/controller/signer conflict making current authority unsettled.
- Competing archive source manifests/policy heads or unequal target object under
  the same identifier.
- Known destination policy descendant or fork confronted by a stale archive.

### 9.4 Unsupported

- Authenticated unknown policy, binding, retention-transition or archive schema,
  or unknown usage/index schema reached from authenticated provider state.
- Unknown namespace profile, object class or retention-state version.
- Provider-key succession presented as same-ProviderId policy succession.
- Binding requiring unavailable profile/reference semantics.
- v0.1 partition plan presented to the archive or restore path.

### 9.5 Migration

- v0.1 usage present and carried exactly; old blobs remain unassigned.
- Missing v0.1 usage with proven object-free selector becomes exact zero.
- Missing v0.1 usage with selected stored objects returns
  `usage_migration_required`.
- New provider-signed bindings after migration charge old physical blobs without
  inferring old consent.
- Same-provider policy sequence and usage-history links survive backup/restore.
- Every usage predecessor and referenced binding index survives byte-identically.
- Different-provider import re-derives partition/accounting while preserving all
  authored bytes and source attribution.

### 9.6 Downgrade

- Policy removal while usage/binding/history or namespace objects exist.
- Ancestor policy installed over a known descendant or policy sequence skipped.
- Old runtime launched against v0.2 policy/usage/binding state: writes freeze;
  bytes are not parsed as v0.1.
- v0.2 usage relabelled as v0.1, or a v0.1 plan relabelled as an archive.
- Stale archive offered over a newer target head.
- Retention state omitted or changed to enable serving earlier than the source
  evidence permits.
- Authority-snapshot evidence, a usage/index predecessor or a retention-
  transition link removed, relabelled or replaced.

### 9.7 Crash and continuity

- Crash before journal persistence changes nothing.
- Crash after one of several namespace reservations but before staging produces
  no under-count and no visible object.
- Crash during binding/index/object staging exposes no partial binding.
- Crash during a retention transition exposes neither an unrecorded state
  change nor a non-retained index with ordinarily visible blob bytes.
- Crash immediately before/after commit deterministically recovers old/new
  complete state or freezes writes.
- Restore crash at every stage leaves the prior committed target readable and
  never serves the partial archive.
- Repeated recovery is idempotent.
- Allocation loss/exhaustion/invalidity never changes EventId, identity,
  NamespaceId, event validity or exact-read/export eligibility.
- Original-provider loss plus archive import through a different ProviderId does
  not require the original domain, directory, app cache or database format.

## 10. Privacy, operation and promotion boundary

Binding and allocation data is linkable service metadata. Public status may
expose only coarse capacity/readiness totals, never NamespaceIds, IdentityIds,
BindingIds, per-community usage or archive membership. Detailed state is shared
only with the affected community/operator under a declared access-controlled
channel.

A provider can sign an unfair otherwise-valid allocation, over-count within
this conservative model or use quota refusal to deny service. The signature
makes that provider decision attributable; it does not make it honest or
consensual. Interfaces must label it as provider accounting rather than an
author or community act and must preserve exact-read/export exit paths. An
authority snapshot proves only the exact evidence set the provider signed; it
cannot prove that the provider did not omit available adverse evidence.

An archive is not encrypted by this format. An operator transport/storage layer
should encrypt it where appropriate, but encryption does not turn it into a
confidentiality, deletion or custody proof. Backups and archives must not extend
the source retention term silently; restore re-applies tombstones/expiry before
serving. Real participant data remains prohibited until runtime/configuration,
purge, backup treatment, lane refusal and sample-log evidence exist.

Local fixtures may establish only proposed same-project construction. Promotion
of the literal per-community quota/archive outcome additionally requires:

- attributable adoption of ADR 0027 and this exact spec digest;
- Rust and Node observable-result parity;
- crash/fault and complete fresh-state restore evidence;
- off-host restrictive archive operation and retention/deletion tests;
- a clean-room verifier/builder disagreement ledger;
- independent provider-security and privacy review with no unresolved High or
  Critical finding;
- applicable accessibility and jurisdiction-specific legal review before a
  participant pilot; and
- unrelated operator and new-provider exit operation.

Silence, same-project review, a passing local suite, an archive checksum or a
provider signature is not independent review, operation, custody, durability,
confidentiality, deletion proof or Gate passage.
