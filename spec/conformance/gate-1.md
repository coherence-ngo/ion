---
protocol_version: "ion.core@0.0"
status: draft-unratified
canonical_source: "ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md"
owners:
  - unassigned
last_reviewed: 2026-08-05
review_due: 2026-08-12
security_review: missing
evidence:
  - ION-EVID-G1-SPECS
  - ION-EVID-G1-FIXTURES
  - ION-EVID-G1-PARITY
document_status: draft
specification_role: ion-core
profile_id: null
normativity: normative
conformance_subjects:
  - rust-core
  - wasm-binding
  - typescript-sdk
  - independent-fixture-checker
requirements:
  - ION-METHOD-001
  - ION-METHOD-002
  - ION-METHOD-003
  - ION-METHOD-004
  - ION-METHOD-005
  - ION-METHOD-006
  - ION-METHOD-007
  - ION-ENG-007
  - ION-ENG-009
  - ION-ENG-010
  - ION-ENG-034
  - ION-ENG-035
  - ION-ENG-036
  - ION-ENG-037
  - ION-G1-WRITE-001
  - ION-G1-WRITE-002
  - ION-G1-WRITE-003
  - ION-G1-WRITE-004
  - ION-G1-WRITE-005
  - ION-G1-WRITE-006
  - ION-G1-WRITE-007
  - ION-G1-WRITE-008
  - ION-G1-WRITE-009
  - ION-G1-IMPLEMENT-001
  - ION-G1-IMPLEMENT-002
  - ION-G1-IMPLEMENT-003
  - ION-G1-IMPLEMENT-004
  - ION-G1-IMPLEMENT-005
  - ION-G1-IMPLEMENT-006
  - ION-G1-IMPLEMENT-007
  - ION-G1-IMPLEMENT-008
  - ION-G1-IMPLEMENT-009
  - ION-G1-PASS-001
  - ION-G1-PASS-002
  - ION-G1-PASS-003
  - ION-G1-PASS-004
provisional_mechanisms:
  - ION-PROV-GATE-1-EVIDENCE-MANIFEST-001
---

# Ion Core Gate 1 conformance contract

Gate 1 proves constitution, ontology, and event-integrity agreement across the
four named roles. It is not full Ion Core conformance, an Ion provider, Preview 0,
No Home Server, production security, or independent review.

This contract refines the canonical Gate 1 pass condition (§59.1, lines
4281–4309) without changing its requirements. It binds the role definitions in
[`roles.md`](roles.md) to the result taxonomy in
[`verification-results.md`](verification-results.md).

## Current status

**Not passed.** Candidate specifications, machine contracts, six bytes-first
inputs, and a bounded Rust event slice exist as local development evidence. No
complete reviewed fixture corpus, four-role parity report, qualifying
adversarial review record, or independent review evidence is recorded.

## Phase 0 entry condition

Gate 1 work must use the Phase 0 control plane rather than bypass it:

- immutable canonical source digest and release provenance;
- stable `ION-CON-*`, `ION-ECON-*`, `ION-METHOD-*`, `ION-ENG-*`, and `ION-G1-*`
  requirement IDs;
- ADR 0004 role/file naming and proposed ADRs 0009–0010 result and operation
  semantics;
- the threat, review, privacy, and claims ledgers;
- honest evidence lifecycle:
  `planned → implemented → observed-pass | observed-fail | blocked`.

An ADR marked `Proposed` blocks gate promotion, stability, compatibility, and
conformance claims. An implementation may nevertheless target it only when
explicitly versioned `0.0.1-dev` and labelled experimental, in order to generate
fixtures and disagreement evidence. Such evidence may inform ratification; it
does not make the proposal authoritative. Any implementation depending on ADR
0009 remains ineligible for promotion until the decision is ratified or an
integrating decision replaces it.

## Gate 1 subjects

The required role IDs are exactly:

```text
rust-core
wasm-binding
typescript-sdk
independent-fixture-checker
```

Every role must process the same corpus manifest and exact fixture bytes. The
Rust, WASM, and TypeScript paths may share semantic code as disclosed. The
specification-only checker must not. Agreement among the first three is
cross-runtime/binding evidence; agreement with the fourth is source-isolated
semantic evidence, not an independent security review.

## Required specification evidence

`ION-G1-WRITE-001` through `ION-G1-WRITE-009` require:

```text
spec/constitution.md
spec/economic-constitution.md
spec/ontology.md
spec/identity.md
spec/events.md
spec/time-and-observation.md
spec/extensions-and-profiles.md
spec/threat-model.md
tests/fixtures/gate-1/ deterministic valid and invalid fixtures
```

Each normative file must cite stable requirements, distinguish locked and
provisional semantics, state trust/privacy/dependency/residual-risk limits, and
name unresolved decisions. A present file is not evidence that its semantics are
complete or mutually consistent.

## Required semantic surfaces

`ION-G1-IMPLEMENT-001` through `ION-G1-IMPLEMENT-009` require evidence for:

1. deterministic encoding;
2. event identifiers;
3. signatures;
4. identity genesis;
5. device delegation;
6. bounded hostile-input parsing;
7. critical and optional extension/profile treatment;
8. the complete verification-result taxonomy;
9. cross-role fixture consumption.

For Gate 1, reconstructed state is limited to the normalized verification state
defined in `verification-results.md`. Complete local user-state reconstruction is
Gate 2 work. Complete clean-room semantic reconstruction is an Ion 1.0 condition.

### Gate 1 operation bounds

The closed Gate 1A operation registry contains exactly `event.verify`. The
separate `blob.digest.verify` operation is not registered because the current
draft does not yet define its digest suite, domain, raw-byte/manifest boundary,
or migration rules. The planned blob-digest-mismatch case is deferred and MUST
NOT be passed through `event.verify`. This leaves 85 executable event cases and
seven deferred planning rows after the executed D-series reclassifications:
`ION-PROTO-2026-0003` deferred the critical-to-optional downgrade row because
no registered critical extension exists under `ion.core@0.0`, and
`ION-PROTO-2026-0005` deferred the two observation/effective-time rows until
their governing model exists. Deferral is never counted as implemented
functionality. (Proposed ADR 0010; executed decisions
`ION-PROTO-2026-0003` and `ION-PROTO-2026-0005`, 2026-09-11)

One Gate 1 reconstruction request accepts at most 1,024 complete input objects
and at most 16,777,216 aggregate input bytes after manifest lengths are summed
with checked arithmetic. Both limits are checked before allocating per-object
state or performing cryptography. Exceeding either emits
`ION.VERIFY.SYNTAX.BOUND_EXCEEDED` for the request, applies no partial state, and
does not imply that an otherwise valid individual event became protocol-invalid.

These are provisional `0.0.1-dev` operation limits, not a claim that an identity
history ends at 1,024 events. A caller may evaluate declared pages or subsets,
but the result must identify that exact evidence view and retain the operation
limitation `completeness_not_globally_provable`; splitting input cannot be used
to hide a known fork or claim complete state. (`ION-ENG-009`, `ION-ENG-010`,
`ION-ENG-034`)

Every executable event fixture uses a closed request. The first six
single-input fixtures use this exact semantic template, with only
`subject_input_label` and the derived `evidence_view_id` varying by fixture:

```text
schema_version: 0.0.1-dev
operation: event.verify
subject_input_label: <the one selected input label>
protocol_version: { major: 0, minor: 0 }
profiles: [{ id: ion.core, major: 0, minor: 0 }]
claimed_subject: null
claimed_action_and_scope: null
state_requirement: gate1_normalized
observation_requirement:
  required: false
  policy_reference: null
  eligible_observer_ids: []
  minimum_distinct_observers: 0
  accepted_receipt_kinds: []
  maximum_clock_uncertainty_ms: null
supplied_reference_ids: []
evidence_view_id: <derived from the exact input view>
evaluation_point_ms: null
resource_limits:
  maximum_input_objects: 1024
  maximum_aggregate_input_bytes: 16777216
  maximum_decoded_items: 2048
  maximum_nesting_depth: 16
  maximum_reference_count: 0
  maximum_evidence_events: 0
operation_limitations:
  - completeness_not_globally_provable
  - device_event_authority_outside_gate1_minimum
```

Later evidence, observation, time, identifier-claim, and authority fixtures
change only the fields their case purpose requires, within the same closed
operation and published maxima. A role MUST echo the exact request claim,
reference set, evidence view, and operation limitations into the applicable
result fields; it may not silently drop or substitute them.

The published maxima for both `maximum_reference_count` and
`maximum_evidence_events` are 1,024; each request may declare a lower cap. The
reference count is exactly `supplied_reference_ids.length`. The evidence-event
count is every admitted input object other than the uniquely selected subject
input, counted at the transport boundary whether or not its bytes parse. The
first six single-input fixtures therefore admit zero references and zero
evidence events, while still admitting their one selected subject.

The result MUST preserve `observation.policy_reference` exactly from the
request. Required observation cannot become `not_required`. A non-null
`claimed_action_and_scope` cannot become authority `not_requested`; a null claim
permits only `not_requested` or `not_evaluated`, and an authoritative result
requires a non-null claim and emitted scope. These are cross-field implications,
not additional result echo fields. `evaluation_point_ms` intentionally has no
generic echo: reviewed expected results and differential cases that vary that
point fix its semantics, because a report echo could not prove it was used.

`EvidenceViewId` is conformance-only. For each exact input `B_i`, derive
`D_i = SHA-256(B_i)` and
`R_i = uint64be(length(B_i)) || D_i`; sort records by `(D_i, length)` while
preserving duplicates, then compute:

```text
SHA-256(
  ASCII("ion:conformance:evidence-view:v0") || 0x00 ||
  uint32be(input_count) || R_1 || ... || R_n
)
```

It is encoded as a dedicated typed reference
`{"type":"evidence_view_id","hex":"<64 lowercase hex>"}`. It is not an Ion
protocol identifier, completeness proof, receipt, or provider claim. The role,
controller, and collector independently derive it from the transported bytes.

## Fixture corpus contract

Every fixture is immutable under its fixture ID. A semantic correction creates a
new fixture version; it does not rewrite a result to make implementations pass.

Each fixture manifest entry must contain:

```text
fixture_id
fixture_version
case_family
requirements
canonical_source_digest
input_files[]:
  path
  media_type
  byte_length
  sha256
verification_request:
  operation
  subject_input_label
  protocol_version
  profiles
  claimed_subject
  claimed_action_and_scope
  state_requirement
  observation_requirement
  supplied_reference_ids
  evidence_view_id
  evaluation_point_ms
  resource_limits
  operation_limitations
expected:
  computed_identifiers
  primary_verdict
  primary_reason_code
  reasons[]:
    code
    subject?
    path?
  syntax
  cryptography
  semantics
  observation
  authority
  state
  disposition
```

The semantic execution path receives `input_files` and
`verification_request`, not `expected`. A neutral comparison harness reads
expected results only after a role has emitted its actual report.

Fixture IDs use a versioned, human-reviewable namespace and are unique within the
corpus. Event IDs remain derived protocol values and are never replaced by fixture
IDs. The corpus itself has a manifest digest over its ordered fixture IDs and
input digests.

Every JSON fixture, expected result, role report, comparison, and disagreement
artifact encodes a protocol value whose wire type is `bstr .size 32` as exactly
64 lowercase hexadecimal characters with no `0x` prefix. The JSON schema field
declares the binary type, such as `event_id`, `identity_id`, `key_id`,
`key_fingerprint`, or `blob_digest`; a polymorphic reference uses an object shaped
as `{ "type": "<normative-type>", "hex": "<64-lowercase-hex>" }`. An
untyped generic identifier string is forbidden. This is a deterministic test and
report representation of binary bytes, not Ion's future human/public textual
identifier encoding, which remains unresolved.

### Minimum case families

| Family | Minimum Gate 1 evidence |
| --- | --- |
| Valid | Canonical identity genesis and a valid root-to-device delegation whose normalized projection contains the exact canonical device public-key descriptor, derived identity-scoped device key ID, permitted event kinds, scope, expiry claim, and authorising root/parent reference. Gate 1 does not require or accept an ordinary device-signed event merely to prove that projection; authority for such an event kind remains unevaluated until its semantics are in scope. |
| Malformed | Truncation, invalid types, duplicate fields, trailing data, and every fixed byte/field/nesting/work limit. |
| Noncanonical | Decodable alternative encodings that must not acquire a valid event ID/state merely because a crypto library accepts their values. |
| Unsupported dispatch/kind | An unknown in-range wire tuple inside the complete permanent tag-18/four-item discovery frame, whose inline payload map begins with unique key `0`, is syntax `dispatchable` but not version-canonical. It has no Ion EventId, leaves cryptography `not_evaluated`, and reports semantics `unsupported`; an incomplete/ambiguous frame or component above 65,535 is malformed instead. Include the accepted dispatcher maximum `[65535,65535]`, the first rejected component `65536`, and a supported-wire event whose kind is unsupported. Each has its exact primary verdict, reason code, and disposition. `unsupported_algorithm` is future-only and has no Preview 0 minimum fixture because wire `[0,0]` permits only `-8`. |
| Invalid cryptography/algorithm | Signature mutation, wrong key/domain, and claimed event-ID mismatch. Blob digest mismatch is deferred until a separate blob operation is specified. A supported-wire, structurally canonical protected map `{1: integer_alg}` with `integer_alg != -8` receives its EventId, then returns `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN` / `semantic_invalid` with signature verification `not_evaluated`. Missing, extra, wrong-type, or noncanonical protected-header material has no Ion EventId. |
| Invalid semantics | Schema failure, invalid sequence/previous link, and invalid delegation cases once their governing specifications are ratified. |
| Extensions | Empty critical/optional arrays under the current empty `ion.core@0.0` extension registry; unknown optional exact-byte preservation with no added meaning or authority; unknown critical rejection; duplicate, ordering, and cross-array disjointness failures; and attempted authority smuggling through unknown material. No fixture may invent a known extension. |
| Unsupported profile | Valid base envelope with unsupported profile semantics preserved but never validated or authorised. |
| Unobserved | A case whose declared rule requires observation evidence and supplies none acceptable; authored time must not substitute. |
| Unverified | Missing or present-but-unverified referenced evidence, visibly distinct from invalid and non-authoritative. |
| Conflicting | Two individually valid events at one signer position or competing valid heads; both preserved and no silent winner. |
| Authority | Valid record that does not grant the claimed action and, where Gate 1 semantics permit, an exact authoritative-within-scope case. |
| Multiple fault | At least one fixture establishing deterministic primary-verdict precedence and complete reason ordering. |
| Migration/downgrade | Wire/profile cases relevant to the ratified Gate 1 suite, without claiming Gate 9 transport-negotiation support. Algorithm migration waits for a future ratified suite that actually permits another algorithm. |

All fixtures use synthetic public material. Secrets, private plaintext, real
assurance evidence, ballot linkage, production identifiers, and unnecessary
network metadata are forbidden.

## Per-role evidence record

Each role run must record:

- source revision and clean/dirty state;
- source tree and build/artifact digests;
- dependency lock digest;
- compiler/runtime/platform versions;
- fixture manifest and taxonomy versions/digests;
- exact command and exit status;
- complete actual result report and digest;
- elapsed/resource measurements for bounded hostile cases;
- fixture totals by verdict;
- skipped/filtered cases, which block pass;
- crash, timeout, panic, exception, or nondeterminism evidence;
- limitations and unresolved disagreements.

Immutable fixture inputs and expected results live under
`tests/fixtures/gate-1/`. Role reports, comparison output, and disagreement
records live under `tests/conformance/gate-1/`. A report runner must not copy or
rewrite the corpus into a second normative fixture location.

Repeated runs against identical inputs must emit structurally identical normative
results. Wall time, diagnostic prose, and host metadata are non-normative and
excluded from comparison.

## Parity requirements

Gate 1 passes only when every role agrees for every applicable fixture on:

- fixture ID and exact input digests;
- each typed 32-byte event/blob/identity/key identifier as lowercase 64-character
  JSON hex, or its explicit absence (`ION-G1-PASS-001`);
- signature result and reason (`ION-G1-PASS-002`);
- extension/profile preservation, rejection, unsupported state, and authority
  denial (`ION-G1-PASS-003`);
- primary verdict, all dimension states, stable reason codes, disposition, and
  normalized Gate 1 state projection (`ION-G1-PASS-004` plus
  `ION-G1-IMPLEMENT-008/009`).
- the exact request/result operation, claim, reference set, EvidenceViewId,
  state requirement, terminal completeness, canonical reason paths, and
  operation limitations (proposed ADR 0010).

Any disagreement blocks promotion. It opens a discrepancy record containing the
fixture, all four actual results, relevant specification text, owner, disposition,
and resulting specification/ADR/implementation change. The expected fixture is
changed only when public specification reasoning establishes that it was wrong.

## Security and review evidence

Gate 1 local evidence must address these Phase 0 threats:

- `ION-SEC-P0-001`: encoding/signature/identifier differential;
- `ION-SEC-P0-002`: parser bounds and resource exhaustion;
- `ION-SEC-P0-005`: extension/profile authority smuggling;
- `ION-SEC-P0-007`: competing-head suppression;
- `ION-SEC-P0-010`: false semantic conformance.

Promotion also requires the review state declared by the security controls:

- `ION-REV-RT-001` has reproducible hostile-input findings, fixes, resource
  ceilings, and rerun evidence for Gate 1;
- the formal-methods plan is opened for `ION-REV-FM-001` and
  `ION-REV-FM-002`; absence of those later reviews must remain stated;
- `ION-REV-CR-001` is scheduled before freezing the suite beyond controlled
  development and must complete before making the broader frozen-suite claim;
- `ION-REV-CI-001` remains required at Gate 10;
- `ION-REV-CI-002` remains required before Ion 1.0.

Internal agent/contributor review and the local specification-only checker do not
satisfy those independent review records.

## Promotion checklist

Gate 1 is `observed-pass` only if all answers are yes:

1. Are all Phase 0 requirement and source digests fixed and traceable?
2. Are all nine Gate 1 write requirements complete and internally consistent?
3. Are applicable provisional ADRs ratified or explicitly blocking promotion?
4. Does the immutable corpus cover every required case family?
5. Did all four role runs consume the same manifest and exact bytes?
6. Do all four agree on every normative result and state field?
7. Is source isolation of the specification-only checker evidenced?
8. Are resource bounds measured with no crash, unbounded allocation, or hang?
9. Is the disagreement ledger empty or resolved through public specification work?
10. Is `ION-REV-RT-001` complete, with the remaining review status stated honestly?
11. Do the evidence index and public claims avoid full-Core, Preview, security, or
    independent-review overclaiming?
12. Does no Gate 1 choice weaken catastrophic exit or century continuity?

If any answer is no, Gate 1 is `observed-fail` or `blocked`, never “mostly
passed.”
