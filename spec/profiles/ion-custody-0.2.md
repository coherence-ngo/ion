---
document_status: proposed
profile_id: ion.custody@0.2
status: proposed-unratified
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
owners: [unassigned]
last_reviewed: 2026-08-13
security_review: missing
specification_role: ion-core-profile
normativity: candidate
conformance_subjects: [rust-core, wasm-binding, typescript-sdk, rust-provider-role, node-provider-role]
requirements: [ION-CON-002, ION-CON-003, ION-CON-004, ION-CON-008, ION-CON-022, ION-CON-023, ION-CON-026, ION-CON-028, ION-CON-047, ION-CON-053, ION-CON-055, ION-ENG-003, ION-ENG-004, ION-ENG-011, ION-ENG-017, ION-ENG-021, ION-ENG-036, ION-ENG-039]
---

# Custody profile 0.2

This candidate carries bounded availability, custody, audit, release and repair
claims in the permanent Ion event envelope. It is not Gate 8 passage, a storage
guarantee, a legal agreement, deployed operation, or proof that two provider
keys belong to two organisations.

`ion.custody@0.1` is a non-normative component experiment with private record
bytes and raw signer keys. Its RecordIds are not EventIds. Implementations MUST
NOT relabel, rehash or replay 0.1 bytes as 0.2 events. A migration creates new
0.2 events and may explicitly reference old evidence as a blob.

## Permanent envelope and bounds

Every event uses wire `[0,0]`, profile `["ion.custody",0,2]`, the exact
14-field Ion/COSE envelope, a non-null IdentityId and KeyId, null scope, no blob
references or extensions, and a canonical body selected by the closed kind.
The kinds are `availability.request`, `custody.receipt`, `custody.audit`,
`custody.release`, and `custody.repair`.

The reducer accepts at most 256 events, 2 MiB aggregate event bytes, 32 provider
bindings, 64 KiB per event and 16 KiB per body. Object length is 1–10 MiB in
this finite slice. Retention duration is 1 millisecond through ten 365-day
years. Signed authored, term and observation times are safe integers and never
select identity authority, resolve a fork, or prove elapsed retention.

## Signers and provider identity

An availability request has exactly one Core proof naming a settled,
authoritative, unrevoked, non-expiring, null-scope direct device delegated only
for `availability.request`. Its signer chain begins independently at sequence
zero.

Provider infrastructure events have no capability proof. They use the sole,
current, non-rotated, profile-dedicated root of a service-controlled Core
identity. Supplied Core evidence containing any other authoritative, accepted
event signed by that root makes the binding non-authoritative; rejected or
bad-signature claims cannot suppress the provider. The identity
genesis nonce is exactly:

```text
SHA-256('ion:provider-identity-nonce:v0.2\0' || provider_manifest_public_key)
```

The same public key signs the provider manifest, identity genesis and custody
events. ProviderId remains the distinct value
`SHA-256('ion:provider-id:v0\0' || public_key)`; it is never treated as an
IdentityId. This binding proves control by one key, not legal identity,
operator independence, competence or future performance. Version 0.2 rejects
provider root rotation rather than inventing manifest/key-history finality.

Provider input contains exact signed manifest payload/signature and exact
identity-genesis bytes. The reducer rechecks the signature, deterministic
ProviderId and manifest identifier, embedded `ion.provider-manifest@0.2`
schema, embedded public key, `custody` capability, `ion.custody@0.2` support,
deterministic genesis nonce, derived IdentityId and sole Core root. The full
closed JSON manifest shape, quotas and disclosures MUST additionally pass the
Gate 9 verifier. The profile check is a minimal cryptographic binding, not a
second complete Gate 9 implementation. If the same ProviderId/manifest pair is
presented with different service IdentityIds or genesis EventIds, the pair is
conflicting and no input-order winner is selected. A later manifest revision
should bind the exact service IdentityId/genesis directly.

Each provider root chain begins with its exact genesis EventId as predecessor:
the first custody event is sequence one. Missing predecessors preserve pending
evidence. Sibling heads preserve conflict. Input order, EventId order and time
choose no winner.

## Bodies and semantics

`availability.request` binds a nonce, event-or-blob discriminator, exact
EventId/SHA-256 blob identifier, byte length, retention duration, replica and
operator-diversity targets, preserve-only or direct-reference delivery,
maximum resource units, funding kind, and an exact sponsor/contract digest only
for sponsor funding.

`custody.receipt` binds that request, ProviderId, exact manifest identifier,
object kind/id/length, retention start/end, service class, operator/upstream
disclosures, funding reference, and the exact mandatory independence
limitation. Its term length MUST equal the requested duration. It is a signed
promise by the provider actually claiming custody; it is not a relay receipt
and does not prove later retention.

`custody.audit` binds a receipt, custodian ProviderId, auditor ProviderId and
manifest, object id/length, challenge nonce, pass/fail outcome and observation.
Version 0.2 uses complete-object retrieval plus SHA-256 only. A pass includes
the exact observed id and length. A failure includes no observed id and zero
length. The auditor ProviderId MUST differ from the custodian ProviderId, but
that difference still does not prove an independent organisation.

`custody.release` binds the exact receipt and its provider/manifest plus an
observed release time and closed reason. It does not rewrite the earlier term
or promise.

`custody.repair` binds one failed audit, one surviving receipt and one new
replacement receipt for the same request/object/length. Failed, surviving and
replacement receipt providers MUST be three distinct ProviderIds. The
coordinator binds its own manifest and signs the complete lineage. A repair
claim does not itself copy bytes: a provider API must retrieve, hash and store
the exact object before issuing the replacement receipt and repair event. Both
same-project reference providers implement that blob-only action in this
candidate, Rust through native Core and Node through the SDK/WASM boundary.

## Machine results, trust and exit

Results use the shared closed `Disposition`, closed reason, exact missing
dependencies, and input-aligned event result. `authoritative=true` means only
that the Core/manifest-linked signer was authorised to make the attributable
profile claim. It never means retention truth, organisational independence,
funding validity or legal enforceability.

Malformed bytes reject. Missing Core, manifest or semantic dependencies remain
pending. Valid but mismatched requests, receipts, audits, releases and repairs
are attributable without authority. Per-signer forks preserve conflict.
Unknown profiles and the 0.1 component format are not reinterpreted.

Catastrophic exit requires exact 0.2 events, every Core genesis/delegation
dependency, signed provider manifests, and unchanged object bytes. A client or
replacement provider can reconstruct claims without Memory/Experience or the
original host. The profile adds no plaintext content to logs or events, but
durable provider, funding, audit and repair lineages remain correlatable.

## Reference surfaces and evidence boundary

The generic service-free WASM registry and private unpublished TypeScript SDK
sign/review and reconstruct 0.2 from exact raw Core, provider and custody
evidence. These are same-project consumers, not an independent implementation
or published stable interface.

Both same-project reference hosts implement exact blob-only service evidence,
receipt, complete loopback retrieval/hash audit, release, and repair. They
require local retrievability before receipt, copy only exact verified survivor
bytes, reject provider substitution, persist signer history across restart, and
stage quota/storage mutation as one operation. Rust uses native Core; Node uses
the actual SDK/WASM boundary. The Node repair wrapper carries only the named
custody events, not arbitrary earlier auditor-chain history; unavailable
predecessors fail closed.

The focused reference evidence covers one request, three provider receipts, a
failed full-retrieval audit, exact lineage repair and one substituted receipt
rejection. One bounded three-host same-project Rust smoke exercises a real
failure/repair copy path. A separate cross-host proof obtains an exact Node
receipt, restarts Node from disk, and verifies authoritative release from its
persisted signer head. The Node implementation exposes exact
receipt/audit/release/repair routes, but the proof does not demonstrate arbitrary
prior auditor-chain transport. This evidence does not prove event custody,
custody-aware continuity/export, scheduled audits, elapsed retention,
term/deletion enforcement, sponsorship/payment, external operation/remote TLS
endpoints, provider-key succession, independent reproduction, unrelated
infrastructure, ratification or Gate 8 passage. Signed events and a successful
loopback audit do not prove future performance or organisational independence.

## Continuity v1 reference contract

ADR 0018 and provider HTTP §7 define additive
`ion.continuity-bundle@1`. This section fixes the custody-specific reference
relations; it changes no 0.2 event bytes, custody authority, or retention claim.

`profile.inspect-references` returns signed envelope capability proofs and the
signer predecessor separately. Its custody `semantic_event_refs` are exactly:

| Kind | Relation | EventId source | Replay rule |
| --- | --- | --- | --- |
| `availability.request` with event object | `requested_event_object` | body object ID | exact referenced-subject leaf |
| `availability.request` with blob object | none | — | blob object rule below |
| `custody.receipt` | `availability_request` | request EventId | recurse as custody evidence |
| `custody.audit` | `audited_receipt` | receipt EventId | recurse as custody evidence |
| `custody.release` | `released_receipt` | receipt EventId | recurse as custody evidence |
| `custody.repair` | `failed_audit` | failed audit EventId | recurse as custody evidence |
| `custody.repair` | `replacement_receipt` | replacement receipt EventId | recurse as custody evidence |
| `custody.repair` | `surviving_receipt` | surviving receipt EventId | recurse as custody evidence |

Rows are ordered by ASCII relation then decoded EventId. The event object named
by a request is exact raw event evidence, but its semantics are not required to
make the request an attributable custody claim. It MUST be in the closed
reference-inspector registry and is emitted as a non-recursing
`referenced_subject` with its exact inspection result. An unsupported profile
or unknown wire version fails `profile_version_unsupported`; v1 does not carry
an opaque unknown-profile leaf.

Custody `provider_refs` are exactly:

| Kind | Relation | ProviderId | ManifestId |
| --- | --- | --- | --- |
| `custody.receipt` | `receipt_provider` | receipt provider | receipt manifest |
| `custody.audit` | `audited_custodian` | custodian | null; resolved through `audited_receipt` |
| `custody.audit` | `auditor_provider` | auditor | auditor manifest |
| `custody.release` | `release_provider` | provider | manifest |
| `custody.repair` | `repair_coordinator` | coordinator | coordinator manifest |

An unpaired ProviderId never authorizes a binding. The semantic receipt/audit
lineage must resolve it to the same exact pair before reconstruction succeeds.
Every paired reference carries the exact signed manifest payload/signature and
deterministic service-identity genesis in the bundle. Those bytes also supply
the service root's sequence-zero predecessor. ProviderId and ManifestId are
rederived; neither caller nor exporter projects a trusted binding.

`object_refs` are exact `custodied_object` relations. Availability request and
receipt use body object kind, digest, and length. Audit and repair use
`dependency_typed`, their body digest/length, and the referenced
receipt/request lineage to resolve exact event versus blob type. Release
inherits its object only through the referenced receipt and emits no separate
object row. A disagreement rejects. Event objects are exact referenced-subject
bytes. Blob objects follow the v1 `referenced_only`, explicitly requested
`inline_exact`, or `unavailable_at_export` policy; only semantic events
contribute objects, never chain-witness-only events.

The closed custody `opaque_digest_refs` are `challenge_nonce`,
`funding_reference`, `request_nonce`, and `sponsor_or_contract`. Null optional
values emit no row. These are never EventIds, blob IDs, or provider evidence by
shape.

For reverse-lineage selection, the allowed incoming relations are
`availability_request`, `audited_receipt`, `released_receipt`, `failed_audit`,
`replacement_receipt`, and `surviving_receipt`. The caller explicitly names
incoming receipts/audits/releases/repairs within the request limit; providers
do not enumerate every local claim about a person's request or object.

For every semantic custody signer, v1 includes every locally observed head and
complete same-profile predecessor path as `chain_witness`. This closes the
current prior-auditor gap without adding Node-only wrapper fields. Arbitrary
prior custodian/auditor/coordinator events can therefore travel as exact chain
witness bytes within the 256-event/2 MiB profile bounds. Their unrelated
requests, receipts, objects, provider references, and blobs do not recurse.
They are still signature-, provider-, and Core-authority checked. If current
reconstruction cannot use such a witness without unrelated semantic evidence,
the bundle fails `checkpoint_required`; it never truncates or selects a branch.

Global provider signer chains can correlate unrelated public custody claims and
eventually exceed the finite bound. Version 1 therefore claims neither a
privacy-preserving per-identity archive nor arbitrary-length continuity.
Provider signer partitioning or a ratified checkpoint/succession event remains
a future decision. This contract does not establish elapsed retention,
scheduled audit truth, organisational independence, funding/payment, or legal
custody.
