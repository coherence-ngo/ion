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
  - ION-CON-002
  - ION-CON-004
  - ION-CON-006
  - ION-CON-007
  - ION-CON-018
  - ION-CON-028
  - ION-METHOD-005
  - ION-ENG-007
  - ION-ENG-009
  - ION-ENG-010
  - ION-ENG-011
  - ION-ENG-012
  - ION-ENG-013
  - ION-ENG-015
  - ION-ENG-016
  - ION-ENG-017
  - ION-ENG-018
  - ION-ENG-034
  - ION-ENG-036
  - ION-ENG-037
  - ION-G1-IMPLEMENT-006
  - ION-G1-IMPLEMENT-007
  - ION-G1-IMPLEMENT-008
  - ION-G1-IMPLEMENT-009
  - ION-G1-PASS-001
  - ION-G1-PASS-002
  - ION-G1-PASS-003
  - ION-G1-PASS-004
provisional_mechanisms:
  - ION-PROV-VERIFICATION-RESULT-ENCODING-001
  - ION-PROV-REASON-CODE-REGISTRY-001
---

# Ion Core verification-result taxonomy

This document defines the candidate Gate 1 machine semantics for reporting an Ion
verification operation. It deliberately does not compress syntax, cryptography,
semantics, observation, authority, and reconstructed state into one `valid`
boolean.

The semantic distinctions follow the canonical diagnostics contract (§58, lines
4261–4273) and engineering rule `ION-ENG-034`. The report encoding, operation
registry, evidence-view identity, and initial reason-code registry remain
provisional until ADRs 0009 and 0010 are ratified.

## Closed operation registry

The experimental `0.0.1-dev` Gate 1A registry contains exactly:

```text
event.verify
```

The operation verifies one explicitly selected event within one exact bounded
evidence view and requests the normalized Gate 1 projection. Arbitrary strings
are not extension points. `blob.digest.verify` is deliberately unregistered:
the current draft does not yet define its digest algorithm/domain,
raw-byte-versus-manifest scope, identifier profile, request dimensions, or
migration semantics. Blob bytes MUST NOT be routed through `event.verify`.

## Result model

Every result contains these independent dimensions:

```text
taxonomy_version
verification_operation
subject
primary_verdict
primary_reason_code
reasons[]:
  code
  subject?  # canonical subject ID or fixture-local input label
  path?     # logical specification/schema path
syntax
cryptography
semantics
observation
authority
state
disposition
evidence
operation_limitations
```

The fields have these meanings:

| Dimension | Question |
| --- | --- |
| `syntax` | Were the hostile input bytes bounded, decoded, structurally well formed, and canonically encoded? |
| `cryptography` | Do the claimed identifier, digest, algorithm use, and signature verify over the specified bytes? |
| `semantics` | Are the schema, event kind, Core rules, extension rules, and named profile semantics both supported and satisfied? |
| `observation` | Where the operation requires observation evidence, has acceptable signed evidence been supplied and checked? |
| `authority` | Does the verified evidence grant the exact claimed action within an explicit scope, constraints, and effective-time basis? |
| `state` | What deterministic state can be reconstructed, and do valid competing histories or missing dependencies remain? |

An earlier failure may make later dimensions `not_evaluated`. That is different
from evaluating a dimension and finding it `invalid`, `unsupported`,
`unobserved`, `unverified`, or `conflicting`.

`operation_limitations` is normative operation-scope data and must equal the
closed set in the request. It is distinct from role-report and role-claim
`limitations`, which record implementation, environment, review, and evidence
facts and are neither semantic input nor expected fixture output. The initial
event operation limitations are exactly:

```text
completeness_not_globally_provable
device_event_authority_outside_gate1_minimum
```

## Mandatory dimension states

### Syntax

```text
not_evaluated | dispatchable | malformed | noncanonical | canonical
```

- `dispatchable` means the bounded generic version frame was safely read, but the
  declared wire version's structural and canonical rules were not applied. It is
  used for `unsupported_protocol_version` and is not canonical validity.
- `malformed` means bounded decoding or structural validation cannot produce the
  event shape required for further evaluation.
- `noncanonical` means the bytes can be decoded but are not the one permitted
  deterministic encoding.
- Neither state is eligible for signature, semantic, authority, or state success.
  For primary verdict `malformed` or `noncanonical`, all computed protocol IDs are
  null and cryptography, semantics, observation, authority, and state are
  `not_evaluated`; the normalized projection is empty. Claimed input references
  may still be echoed as claims, never as computed identifiers.

### Cryptography

```text
not_evaluated | invalid | unsupported | valid
```

It contains separate subresults for `identifier`, `digest`, and `signature` where
applicable. A claimed identifier mismatch and an invalid signature remain distinct
machine facts even when both occur. `unsupported` and the primary verdict
`unsupported_algorithm` are reserved for a future ratified suite that permits an
algorithm which the verifier cannot evaluate. Preview 0 wire `[0,0]` permits
exactly algorithm `-8` with pure Ed25519, so it has no minimum
`unsupported_algorithm` fixture. Another integer algorithm is forbidden
understood semantics, not an implementation opt-out.

For a sealed role run, `cryptography.identifier.claimed` is an exact echo of the
request's `claimed_subject`, including null and its reference type. It is not a
second claim chosen by the verifier and MUST NOT be replaced by the computed
identifier. When an EventId is computed, equality or inequality is evaluated
against that preserved request claim: unequal values require identifier state
`invalid` and `ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH`; equal values require
identifier state `valid` and no identifier-mismatch reason.

The result evidence summary likewise preserves the exact sealed request context:
`evidence.supplied_reference_ids` equals `supplied_reference_ids`, and
`evidence.evidence_view_id` equals `evidence_view_id`, after only the reversible
generic/stable local-label mapping performed by the neutral collector. A role may
classify supplied references as missing or unverified, but it may not silently
drop, add, or substitute the supplied set or evidence-view identity.

### Semantics

```text
not_evaluated | invalid | unsupported | valid
```

- `invalid` means understood rules were violated.
- `unsupported` means the verifier cannot interpret required semantics.
- An unsupported optional extension may be preserved while understood base
  semantics remain `valid`; its preservation is listed explicitly.
- An unsupported critical extension makes semantics `unsupported` and the object
  is rejected by this verifier.
- An unsupported profile may be preserved, but no semantic or authority claim for
  that profile is made.

### Observation

```text
not_required | not_evaluated | unobserved | observed
```

`unobserved` is used only when the declared operation or procedure requires
observation evidence and no acceptable evidence establishes it. An authored
timestamp never upgrades this state.

### Authority

```text
not_requested | not_evaluated | unverified | non_authoritative |
authoritative_within_scope
```

- `unverified` means evidence necessary to answer the authority question is
  absent, unsupported, or not checked.
- `non_authoritative` means enough evidence was checked to conclude that the
  authentic record does not grant the claimed power.
- `authoritative_within_scope` requires an explicit claimed action and an emitted
  scope. It is never a universal status.

For a sealed request/result pair, `observation.policy_reference` is the exact
request `observation_requirement.policy_reference`, even if observation is
`not_evaluated`. A required observation MUST NOT be reported as `not_required`.
A non-null `claimed_action_and_scope` MUST NOT produce authority
`not_requested`. If that request field is null, authority is limited to
`not_requested` or `not_evaluated`; in particular, an authoritative result
requires both a non-null request claim and the non-null result scope already
required by this taxonomy.

There is deliberately no generic result echo for `evaluation_point_ms`. Its use
is established by reviewed expected results and differential cases whose
evaluation point changes while the other semantic inputs remain fixed. Merely
echoing the value would not prove that the verifier evaluated against it.

### Reconstructed state

```text
not_requested | not_evaluated | incomplete | reconstructed | conflicting
```

- `incomplete` means referenced evidence needed for the requested projection is
  unavailable or unverified.
- `conflicting` means two or more individually valid records produce unresolved
  competing histories or claims relevant to the requested projection.
- Conflicting records remain in the result. No provider order, receipt order,
  array order, or timestamp silently chooses a winner.
- `event.verify` always carries request
  `state_requirement: gate1_normalized`. A successful terminal result uses
  `reconstructed`; an earlier terminal failure uses `not_evaluated` with the
  exact empty projection. `not_requested` is not valid for this operation.

## Evidence-view identity and terminal completeness

Every request/result pair carries one non-null, dedicated
`evidence_view_id`. It identifies the exact conformance input multiset, not an
Ion protocol object. For each exact input byte string `B_i`, derive:

```text
domain = ASCII("ion:conformance:evidence-view:v0") || 0x00
D_i    = SHA-256(B_i)
R_i    = uint64be(length(B_i)) || D_i
```

Sort records by `(D_i bytewise, length(B_i))`, preserve duplicate records, and
derive:

```text
EvidenceViewId =
  SHA-256(domain || uint32be(input_count) || R_1 || ... || R_n)
```

The role computes this from transported bytes. The controller and neutral
collector independently recompute it before accepting the result. JSON uses a
dedicated reference
`{"type":"evidence_view_id","hex":"<64 lowercase hex>"}`. It MUST NOT enter
the generic Ion protocol-reference type and does not establish history,
availability, custody, observation, authority, or global completeness.

`complete_for_requested_operation` means only that the result is conclusive for
the exact bounded operation and evidence view. It does not mean a complete
identity history, complete provider view, successful role run, complete corpus,
or Gate pass. Terminal valid, invalid, malformed, noncanonical, unsupported,
and conclusive-conflict outcomes may be complete. A result with primary verdict
`unverified` or `unobserved`, or state `incomplete`, is not complete.

## Wire dispatch and EventId boundary

An unknown `wire_version` is recognized only through the permanent generic
dispatch frame in `spec/events.md`: one complete bounded tag-18/four-item object
whose inline payload map begins with one unambiguous key `0`. Its value is exactly
two unsigned components, each 0–65,535. A wrong, incomplete, ambiguous, or
out-of-range frame is malformed rather than unsupported. The remaining values
are only skipped as bounded generic CBOR; no version-specific canonicality or
meaning is claimed. Well-formed indefinite containers, chunked bstrs, and
non-shortest forms can therefore be dispatchable for an unknown version; the
generic reader does not relabel them with v0's `noncanonical` verdict. An
in-range tuple other than `[0,0]` has primary verdict
`unsupported_protocol_version` with
`ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED`, no Ion EventId, and
`syntax: dispatchable`, `cryptography: not_evaluated`, and `semantics:
unsupported`. A verifier MUST NOT apply v0 canonicality, signature, domain, or
identifier rules to bytes governed by another wire tuple. Opaque preservation or
a diagnostic digest does not create a protocol identifier.

When verification fails before any event tuple is read, including an aggregate
request-bound, duplicate request-field, or subject-selection failure, the result
uses the verification-request subject and `protocol_version.wire` is null. The
same null applies when a malformed generic frame cannot yield one unambiguous
in-range tuple. A verifier never clamps `65536`, substitutes `[0,0]`, or
otherwise invents a declared version merely to fill the report. Every
non-malformed verdict carries the exact in-range tuple that was discovered.

`protocol_version` records safely and unambiguously declared values;
`semantics.profile` records an evaluated profile. They are not synonyms. An
incomplete permanent frame discloses neither a wire tuple nor profiles. After a
different enclosing noncanonical fault, locally bounded and unambiguous
wire/profile fields may still be disclosed as declarations, but
`semantics.profile` remains null because semantic evaluation did not occur. The
first outer-nonshortest fixture therefore reports wire `[0,0]` and declared
`ion.core@0.0`, while the truncated outer fixture reports `wire: null` and an
empty profile set.

For supported wire `[0,0]`, the generic structural threshold for EventId requires
the protected bstr to decode core-deterministically to exactly `{1:
integer_alg}`. Missing key `1`, an extra protected member, a non-integer value,
noncanonical encoding, or any other structural failure yields no Ion EventId.
Once the complete v0 event otherwise reaches the structural/canonical threshold,
the verifier derives EventId over the exact complete bytes before applying the
algorithm constraint:

- `integer_alg == -8`: proceed to pure-Ed25519 signature verification;
- `integer_alg != -8`: retain the derived EventId, emit
  `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN` with primary verdict
  `semantic_invalid`, set the algorithm subresult invalid, and leave signature
  verification `not_evaluated`. The exact declared profile remains visible in
  `protocol_version.profiles`, but `semantics.profile` is null because profile
  semantics were not evaluated past the forbidden algorithm.

The accepted v0 encoder and CDDL remain stricter: they emit exactly protected
map `{1:-8}`. The generic threshold exists to classify hostile input
deterministically; it does not permit another algorithm.

## Primary verdicts

`primary_verdict` is a deterministic summary for routing and user-interface
selection. It never replaces the dimensions above.

| Verdict | Primary reason constraint | Meaning | Disposition |
| --- | --- | --- | --- |
| `malformed` | Applicable `ION.VERIFY.SYNTAX.*` failure | Input cannot be safely decoded or violates structural/resource bounds. | `reject` |
| `noncanonical` | `ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING` | Decodable bytes violate the deterministic encoding. | `reject` |
| `unsupported_protocol_version` | `ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED` | The bounded dispatcher recognizes an unknown wire tuple with syntax `dispatchable`; no version-specific canonical claim or Ion EventId is emitted, cryptography is `not_evaluated`, and semantics is `unsupported`. | `reject_unsupported` |
| `unsupported_algorithm` | `ION.VERIFY.CRYPTO.ALGORITHM_UNSUPPORTED` | A future ratified protocol suite permits the required algorithm, but this verifier cannot evaluate it. This verdict is unreachable in Preview 0 wire `[0,0]`, which permits only `-8`. | `reject_unsupported` |
| `invalid_signature` | `ION.VERIFY.CRYPTO.SIGNATURE_INVALID` or `ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID` | The signature does not verify under the declared supported rules. | `reject` |
| `identifier_mismatch` | `ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH` or `ION.VERIFY.CRYPTO.DIGEST_MISMATCH` | A supplied identifier/digest claim differs from the value derived from the exact bytes. | `reject` |
| `unsupported_event_kind` | `ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED` | The protocol envelope and cryptography are supported, but the event-kind semantics are not. | `preserve_without_semantic_claim` |
| `semantic_invalid` | Applicable understood `ION.VERIFY.SEMANTICS.*` or `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN` failure | Understood schema, signer-chain, delegation, event-kind, or other semantic rules fail. | `reject` |
| `unsupported_critical_extension` | `ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED` | A critical extension required for meaning is not supported. | `reject` |
| `unsupported_profile` | `ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED` | The base record may be preserved, but the named profile semantics are not verified. | `preserve_without_semantic_claim` |
| `conflicting` | `ION.VERIFY.STATE.COMPETING_HEADS` | Valid relevant records create unresolved competing state. | `preserve_conflict` |
| `unobserved` | Applicable `ION.VERIFY.OBSERVATION.*` failure | Required acceptable observation evidence is absent. | `preserve_pending_evidence` |
| `unverified` | Applicable `ION.VERIFY.EVIDENCE.*` or `ION.VERIFY.AUTHORITY.PROOF_MISSING` failure | Other required evidence is absent or present-but-unchecked. | `preserve_pending_evidence` |
| `valid_non_authoritative` | `ION.VERIFY.AUTHORITY.NOT_REQUESTED`, `ION.VERIFY.AUTHORITY.CLAIM_NON_AUTHORITATIVE`, or `ION.VERIFY.AUTHORITY.ACTION_NOT_GRANTED` | Checked material is authentic/valid for the requested operation but grants no claimed authority. | `accept_without_authority` |
| `valid_authoritative_within_scope` | `ION.VERIFY.AUTHORITY.WITHIN_SCOPE` | The complete supported evidence grants the exact claimed action in the emitted scope. | `accept_authority_within_scope` |

`semantic_invalid` is necessary in addition to the canonical diagnostic labels so
that an understood but invalid delegation or schema is not mislabeled as malformed,
unsupported, or merely non-authoritative.

## Deterministic primary-verdict precedence

When one hostile fixture contains several faults, implementations must not choose
whichever error they happened to encounter first. After performing every check
that is safe and applicable at the reached layer, select the first applicable
verdict in this order:

```text
malformed
> noncanonical
> unsupported_protocol_version
> unsupported_algorithm
> invalid_signature
> identifier_mismatch
> unsupported_event_kind
> semantic_invalid
> unsupported_critical_extension
> unsupported_profile
> conflicting
> unobserved
> unverified
> valid_non_authoritative
> valid_authoritative_within_scope
```

This is verdict-selection precedence, not permission to allocate, parse, hash, or
verify unsafe input after a bound has failed. A later dimension that was not
safely evaluated remains `not_evaluated`.

`unsupported_protocol_version` applies only when a bounded version-dispatch frame
can be read without assuming the unknown version's canonical, event, identifier,
or signature semantics. `unsupported_event_kind` applies only after the enclosing
protocol and cryptographic rules have been successfully evaluated. The current
14-field envelope has no independent event-schema-version field; profile version
uses `unsupported_profile`, so no separate event-version verdict exists.
Algorithm `-8` is the only permitted Preview 0 value. Another integer algorithm
is `semantic_invalid` / `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN`, with no signature
attempt; `unsupported_algorithm` remains reserved for a future ratified suite.

A relevant unresolved conflict prevents `valid_authoritative_within_scope` even
if one branch would grant the action. An irrelevant conflict may be reported as a
secondary state fact only when the requested state/authority specification
explicitly defines it as outside scope.

`invalid_signature` requires canonical supported-wire bytes and a computed
EventId, sets overall cryptography and the signature subresult to `invalid`, and
sets semantics, observation, authority, and state to `not_evaluated`.
`valid_non_authoritative` is not a weaker validity shortcut: syntax,
cryptography, and understood semantics are valid; observation is either
`not_required` or `observed`; required evidence is complete; and state is either
not requested or reconstructed. Its authority state is only `not_requested` or
`non_authoritative`, with no emitted authority scope.

## Authority success conditions

`valid_authoritative_within_scope` may be emitted only when all of these are true:

1. syntax is `canonical`;
2. cryptography is `valid`;
3. all authority-bearing Core/profile/extension semantics are supported and valid;
4. every required referenced event, schema, delegation, revocation, and procedure
   has been verified;
5. required observation/effective-time evidence is `observed`, or observation is
   expressly `not_required` by the applicable rule;
6. reconstructed state is not incomplete or relevantly conflicting;
7. the claimed action, resource/namespace, constraints, profile, effective-time
   basis, expiry, and revocation state are explicit in `authority.scope`;
8. no unknown optional material is being used to create or expand authority.

When no action was requested, a successfully verified object produces
`valid_non_authoritative`; this means the operation derived no actionable
authority, not that the issuer lacks authorship or every possible scoped right.

## Extension and profile rules

- Profile `ion.core@0.0` currently registers no extension ID. Empty critical and
  optional arrays are the only known-extension baseline; every non-empty entry
  exercises unknown-extension handling and MUST NOT be presented as supported.
- Unknown critical extension: `unsupported_critical_extension`, reject.
- Unknown optional extension irrelevant to authority: preserve exact accepted
  bytes, list the identifier, and evaluate supported base semantics.
- Unknown optional extension required by a claimed authority: authority is
  `unverified` or `non_authoritative` as the applicable specification determines;
  it can never be `authoritative_within_scope`.
- Unsupported profile: `unsupported_profile`, preserve where the forwarding
  profile requires, and do not claim to verify profile state or authority.
- Displaying an unsupported event never changes `unsupported` to `valid`.

## Initial reason-code registry

Reason codes are stable machine identifiers. Their English messages are
informative and may improve without changing the code's meaning. Once ratified,
codes are append-only, never reused, and never silently broadened. Unknown reason
codes do not imply success.

### Syntax

| Code | Meaning |
| --- | --- |
| `ION.VERIFY.SYNTAX.BOUND_EXCEEDED` | A declared byte, field, nesting, recursion, collection, or work bound was exceeded. |
| `ION.VERIFY.SYNTAX.DECODE_FAILED` | Bytes could not be decoded as the declared envelope. |
| `ION.VERIFY.SYNTAX.DUPLICATE_FIELD` | A field prohibited from duplication appeared more than once. |
| `ION.VERIFY.SYNTAX.REQUIRED_FIELD_MISSING` | A structurally required field is absent. |
| `ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID` | A field has a structurally invalid type or representation. |
| `ION.VERIFY.SYNTAX.TRAILING_DATA` | Unconsumed bytes remain where the format forbids them. |
| `ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING` | The decoded value is not encoded in the one permitted canonical form. |

### Cryptography and identifiers

| Code | Meaning |
| --- | --- |
| `ION.VERIFY.CRYPTO.SIGNATURE_INVALID` | Signature verification failed under a supported declared algorithm. |
| `ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID` | The envelope cannot supply the specified to-be-signed input. |
| `ION.VERIFY.CRYPTO.IDENTIFIER_MISMATCH` | Supplied event/blob identifier differs from the digest derived from exact bytes. |
| `ION.VERIFY.CRYPTO.DIGEST_MISMATCH` | A declared content digest does not match the supplied bytes. |
| `ION.VERIFY.CRYPTO.ALGORITHM_UNSUPPORTED` | A future ratified suite permits a required algorithm which this verifier cannot evaluate; unreachable for Preview 0 wire `[0,0]`. |
| `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN` | An understood algorithm is prohibited by the applicable version/profile; in Preview 0, a structurally valid integer algorithm other than `-8` produces this code and no signature attempt. |

### Semantics, profiles, and extensions

| Code | Meaning |
| --- | --- |
| `ION.VERIFY.SEMANTICS.SCHEMA_INVALID` | Understood event/schema constraints fail. |
| `ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED` | The bounded dispatcher found an unknown wire tuple; no Ion EventId or v0 cryptographic evaluation is available. |
| `ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED` | Required event-kind semantics are unsupported. |
| `ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED` | An unknown/unsupported critical extension is present. |
| `ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED` | Unknown optional material was retained without granting meaning or authority. |
| `ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED` | Named profile semantics are unsupported. |
| `ION.VERIFY.SEMANTICS.UNKNOWN_AUTHORITY_FORBIDDEN` | Unknown extension/profile semantics attempted to create or expand authority. |
| `ION.VERIFY.SEMANTICS.SIGNER_SEQUENCE_INVALID` | Understood signer-sequence rules fail. |
| `ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID` | Understood previous-link rules fail. |
| `ION.VERIFY.SEMANTICS.DELEGATION_INVALID` | A supplied device/key delegation violates understood rules. |

### Observation and evidence

| Code | Meaning |
| --- | --- |
| `ION.VERIFY.OBSERVATION.REQUIRED_EVIDENCE_MISSING` | The applicable rule requires observation evidence and none acceptable was supplied. |
| `ION.VERIFY.OBSERVATION.EVIDENCE_INVALID` | Supplied observation evidence failed verification. |
| `ION.VERIFY.OBSERVATION.EFFECTIVE_TIME_UNRESOLVED` | The applicable effective-time rule cannot yet be resolved. |
| `ION.VERIFY.EVIDENCE.REFERENCE_MISSING` | A required referenced event/blob/schema is unavailable. |
| `ION.VERIFY.EVIDENCE.REFERENCE_UNVERIFIED` | A required reference is present but has not been successfully verified. |

### Authority and state

| Code | Meaning |
| --- | --- |
| `ION.VERIFY.AUTHORITY.PROOF_MISSING` | The claimed action lacks required authority evidence. |
| `ION.VERIFY.AUTHORITY.NOT_REQUESTED` | The operation requested validation but no actionable authority conclusion. |
| `ION.VERIFY.AUTHORITY.CLAIM_NON_AUTHORITATIVE` | The verified record is descriptive/authentic but cannot grant the claimed action. |
| `ION.VERIFY.AUTHORITY.ACTION_NOT_GRANTED` | Verified evidence does not grant the claimed action. |
| `ION.VERIFY.AUTHORITY.SCOPE_MISMATCH` | Verified authority does not cover the claimed resource or namespace. |
| `ION.VERIFY.AUTHORITY.EXPIRED` | Authority is outside its verified effective term. |
| `ION.VERIFY.AUTHORITY.REVOKED` | Authority is revoked under the applicable verified rules. |
| `ION.VERIFY.AUTHORITY.WITHIN_SCOPE` | Complete evidence grants the exact emitted action and scope. |
| `ION.VERIFY.STATE.COMPETING_HEADS` | Two or more valid unresolved signer/state heads are relevant. |
| `ION.VERIFY.STATE.INCOMPLETE` | Required state dependencies are unavailable or unverified. |

## Reason ordering and paths

- `reasons` is an array of objects shaped as `{ code, subject?, path? }`.
- `primary_reason_code` must equal the `code` of at least one entry in `reasons`.
- `reasons` is duplicate-free and sorted by the tuple `(code, subject-or-empty,
  path-or-empty)` using ascending Unicode scalar-value order.
- The subject sort key is `""` for null, `type + ":" + hex` for a typed protocol
  reference, or `"fixture_input_label:" + fixture_input_label` for a local input
  subject. These tagged keys prevent unlike identifier domains from sharing an
  ambiguous ordering slot.
- `subject` is a canonical subject identifier when one can be derived safely. A
  malformed subject uses the fixture-local input label instead; it never invents
  an event ID.
- Human messages, stack traces, library errors, and platform exception names are
  never reason codes.
- Field paths are canonical JSON Pointers over the stable logical model, not a
  byte offset, runtime object address, filesystem location, or provider/database
  path. Null is permitted only when no logical location exists. The initial
  registered prefixes are `/request/*`, `/envelope`, `/envelope/tag`,
  `/envelope/protected/*`, `/envelope/unprotected`, `/envelope/payload`,
  `/envelope/signature`, and `/payload/*`.
- A logical field name is used even when its encoded map label is an integer.
  The COSE protected algorithm is `/envelope/protected/alg`, never
  `/envelope/protected/1`. Proposed ADR 0010 fixes all six initial primary paths.
- Secret keys, recovery material, private plaintext, and unnecessary metadata
  must never appear in result details.

## JSON representation of 32-byte values

Fixture and report JSON does not define Ion's public identifier text format. A
protocol value whose normative wire type is `bstr .size 32` is represented as a
JSON string matching `^[0-9a-f]{64}$`: exactly 64 lowercase hexadecimal
characters, with no prefix, separators, padding, or case variation. The fixture
or report schema declares its binary field type (`event_id`, `identity_id`,
`key_id`, `key_fingerprint`, `blob_digest`, or another explicitly normative
32-byte type).

Where one field may carry several protocol reference types, JSON uses:

```json
{ "type": "event_id", "hex": "0000000000000000000000000000000000000000000000000000000000000000" }
```

The `type` is the normative schema type, not a free-form label. A fixture-local
input label is separately tagged and MUST NOT share an untyped string slot with a
protocol identifier. Base32, Base58, Bech32, URI, multibase, display prefixes,
and checksums remain future human/public encoding choices and are forbidden in
Gate 1 normative comparison fields.

## Gate 1 state projection

Gate 1 compares only verification-relevant state required by identity genesis,
the exact effect of a root-to-device delegation, signer history,
extension/profile treatment, and conflicts.
It does not claim the complete local state reconstruction required by Gate 2 or
the clean-room state reconstructor required before Ion 1.0.

The normalized Gate 1 projection contains, where applicable:

```text
accepted_event_ids              # ascending bytewise identifier order
rejected_subjects               # subject reference plus primary verdict
preserved_unsupported_subjects  # subject plus profile/extension identifiers
identity_id
genesis_event_id
root_signing_keys               # canonical root descriptor, derived key ID,
                                # fingerprint, genesis event, and known heads
delegated_signing_keys          # historical valid root grants: canonical device
                                # descriptor, derived key ID, fingerprint,
                                # permitted kinds, scope, expiry claim,
                                # authorising root, and delegation event
device_event_authority          # not_evaluated at the Gate 1 minimum
revoked_signing_key_ids
known_signer_heads              # signer plus sorted head IDs
competing_heads                 # sorted branch/head sets
unresolved_dependencies         # sorted subject/reference IDs
```

`delegated_signing_keys` records the verified grant projection; its name does not
assert that a device key is currently or generally authoritative. In particular,
an expiry claim is data until an accepted effective-time procedure evaluates it.
A request with no claimed action can therefore return
`valid_non_authoritative` while preserving the valid delegation projection.

Absent values and empty collections are distinct and fixture-declared. No
implementation-local database key, insertion order, clock, provider observation,
or error message may affect the projection.

## Conformance comparison

For each fixture, all four Gate 1 roles must agree on:

- fixture ID and fixture input digests;
- computed protocol identifiers as schema-typed lowercase 64-character JSON hex,
  including explicit absence;
- every dimension state;
- primary verdict and disposition;
- primary reason code and the complete ordered structured `reasons` entries;
- unsupported profile/extension identifiers and preservation decision;
- observation and authority status/scope;
- the complete normalized Gate 1 state projection;
- the exact operation, preserved request claim and reference set, EvidenceViewId,
  terminal completeness, canonical reason paths, and operation limitations.

The report serialization is not yet a protocol object and byte-identical report
serialization is not required until its encoding is ratified. Semantic structural
equality is required now; fixture input bytes and computed protocol identifiers
remain exact byte-level comparisons.
