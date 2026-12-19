# Gate 7 moderation profile 0.2

- Status: Proposed / unratified candidate; not Gate 7 passage
- Profile: `ion.moderation@0.2`
- Wire: permanent Ion event envelope `[0, 0]`
- Governing ADR: ADR 0014
- Predecessor: none; `ion.moderation@0.1` is a non-normative component format
- Requirements: `ION-CON-002`, `ION-CON-004`, `ION-CON-008`, `ION-CON-012`,
  `ION-CON-013`, `ION-CON-014`, `ION-CON-015`, `ION-CON-018`, `ION-CON-028`,
  `ION-CON-047`, `ION-CON-053`, `ION-CON-055`, `ION-ENG-003`, `ION-ENG-004`,
  `ION-ENG-011`, `ION-ENG-017`, `ION-ENG-036`, `ION-ENG-039`

This candidate puts a finite plural-moderation vertical on the shared Ion
envelope. It attributes classifier claims, publishes inspectable restricted
policies, derives exact automatic decisions, and preserves later appeals and
human reviews without mutating their sources. It does not make classification
truth, reviewer eligibility, provider adoption, or enforcement implicit.

The earlier `ion.moderation@0.1` component records remain non-Ion development
evidence. Their RecordIds are not EventIds, and implementations MUST NOT
relabel their bytes as this profile. Migration requires newly signed 0.2 events
and any relationship between old and new evidence must be explicit.

## Shared envelope

Every event is the permanent tagged COSE_Sign1 Ion envelope and exact 14-field
payload described by `ion-event.cddl`. This candidate requires:

- wire version `[0, 0]` and profile `["ion.moderation", 0, 2]`;
- one of `classification.attest`, `policy.publish`, `policy.decision`,
  `appeal.submit`, or `review.decision`;
- non-null IdentityId and signing KeyId;
- per-key sequence/predecessor continuity, with null predecessor exactly at
  sequence zero;
- null scope, empty blob references, extensions, and transport hints;
- one capability proof naming the exact Core direct-device delegation; and
- a canonical CBOR body of at most 16 KiB inside an event of at most 64 KiB.

All profile text is non-empty printable ASCII within the field-specific bound.
This deliberately excludes Unicode and control characters from 0.2 identifiers,
contexts, routes, reason codes, and attribution labels; a future version may
define a broader normalized text repertoire explicitly.

All times are descriptive safe integers. They MUST NOT select a policy, change
rule evaluation, settle a conflict, establish eligibility, or order evidence.

## Core signer authority

The reducer consumes raw Core evidence and reconstructs authority internally.
It does not accept a caller-fabricated device projection. A device delegation
must be authoritative, settled, unrevoked, non-expiring, null-scope, and use
one exact profile-dedicated permission set:

| Role | Exact sorted permitted kinds |
| --- | --- |
| classifier | `classification.attest` |
| policy issuer | `policy.decision`, `policy.publish` |
| appellant | `appeal.submit` |
| reviewer | `review.decision` |

These direct delegations authorize the signer to issue the named declaration.
They do not establish the truth of a classifier score, the competence or
neutrality of any participant, appeal standing, reviewer eligibility, provider
adoption, or a network-wide action.

An otherwise matching expiring delegation is preserved with
`accept_without_authority` and `core_authority_expiring_unsupported`. It is not
reported as missing evidence; this profile has no evaluation-time semantics
with which to settle expiry.

Every key has one input-order-independent event chain. Exact absent
predecessors preserve pending evidence. Multiple heads preserve conflict and
remove profile authority from that signer chain. Malformed links, signatures,
profiles, and bodies reject. Duplicate complete bytes do not create a second
claim.

Machine results separate `authorized_signer` from `profile_authoritative` and
`authority_scope`. A valid classifier attestation uses
`accept_authority_within_scope` only for signer attribution, sets
`profile_authoritative=false`, and projects `truth_status=unestablished`.
Policy authority means an issuer's policy declaration; decision authority means
that issuer's exact deterministic decision. Neither means provider adoption.

## `classification.attest`

The body binds one immutable target EventId, classifier identifier, model
version, fixed `ion.moderation.categories@0.1` score schema, sorted unique
category scores, uncertainty, up to eight sorted unique evidence digests,
inference-settings digest, and descriptive creation time.

Scores use integer basis points from 0 through 10,000. Categories remain the
closed component grammar: `graphic_injury=0`, `personal_address=1`,
`targeted_threat=2`, and `documentary_context=3`. A signed score is an
attributed classifier claim, not truth or a policy action.

## `policy.publish` and restricted Policy IR

A policy binds an identifier, positive version, context, one to sixteen ordered
rules, default action, appeal route, and descriptive activation time. A rule is
an AND of one to eight sorted unique category conditions plus one action and
reason code. Conditions support only `at_least=0` and `less_than=1`. Actions
remain `accept=0`, `label=1`, `quarantine=2`, `escalate=3`, and `refuse=4`.

Evaluation consumes exactly one accepted classifier attestation. The first
rule whose every condition matches wins; a missing category makes its
condition false. If none matches, the explicit default wins with reason
`default_action`. Evaluation has no I/O, scripts, model call, clock, randomness,
environment value, arrival-order input, policy-time selection, or hidden
aggregation.

## `policy.decision`

An automatic decision binds the exact target EventId, policy EventId,
attestation EventId, context, action, sorted unique reason codes, `automatic`
flag, and descriptive creation time. It is accepted only when:

1. the policy and decision use the same IdentityId and KeyId;
2. the policy is an ancestor of the decision on that exact settled signer
   chain;
3. the attestation's target equals the decision target;
4. the decision context equals the policy context; and
5. action and reasons exactly reproduce first-match Policy IR evaluation.

A mismatch rejects. Different policy issuers may produce different inspectable
actions over the same attestation without either becoming universal truth.
Every projection sets `provider_adopted=false`; adoption and enforcement require
a separate declared provider decision outside this candidate.

## `appeal.submit` and `review.decision`

An appeal binds an existing accepted decision, statement digest, requested
action, and descriptive time. A review binds that decision, optionally an
appeal for the same decision, outcome, sorted unique reasons, reviewer
identifier, and descriptive time. Each is a new immutable event. Neither
changes the target, attestation, policy, automatic decision, or the other event.

Core proves only that an allowed key signed the event. This candidate defines
no appeal-standing or reviewer-eligibility authority. Otherwise valid appeals
and reviews therefore use `preserve_pending_evidence`, expose
`appeal_eligibility` or `reviewer_eligibility` as the missing procedure, set
eligibility false, and never gain profile authority. A provider cannot infer
eligibility or adoption from labels, identifiers, timing, or prose.

## Deterministic reconstruction and bounds

The reducer accepts at most 256 moderation events and 2 MiB of aggregate event
bytes, plus Core evidence within Core's own bounds. Output ordering is by
EventId where no semantic order exists. Semantic projections and aggregate
status are independent of evidence arrival order. `event_results` deliberately
remain aligned to caller input order. For repeated identical event bytes, which
input occurrence receives the diagnostic `duplicate_bytes` label can therefore
vary with input order without changing the deduplicated semantic projection.

This finite candidate deliberately leaves open: multi-classifier aggregation
and disagreement; calibration and representative corpora; policy
activation/supersession and current-policy selection; namespace-scoped
moderation; eligibility, panels, deadlines, remedies, and legal reporting;
provider adoption/enforcement and operated routes; retention and privacy UX;
production provider operation; ratification; and independent reproduction. The
generic local WASM and private, unpublished TypeScript SDK public call surface
support exact signing and reconstruction for this profile. Both same-project
reference hosts now admit
bounded moderation evidence and dispatch its typed continuity-v1 closure, but
that local same-project boundary is not provider adoption, operated enforcement,
or independent conformance.
Gate 7 remains in progress until the remaining required boundaries are closed
and the canonical Gate evidence is satisfied.

## Continuity v1 reference contract

ADR 0018 and provider HTTP §7 define the proposed additive
`ion.continuity-bundle@1`. This section fixes the moderation-specific reference
relations; it does not change any 0.2 event bytes or reducer semantics.

`profile.inspect-references` returns every envelope capability proof as
`capability_proof_event_ids` and the signed signer predecessor separately. Its
moderation `semantic_event_refs` are exactly:

| Kind | Relation | EventId source | Replay rule |
| --- | --- | --- | --- |
| `classification.attest` | `classified_target` | body target | include as a subject leaf; do not require moderation semantics |
| `policy.publish` | none | — | — |
| `policy.decision` | `attestation` | attestation EventId | recurse as moderation evidence |
| `policy.decision` | `policy` | policy EventId | recurse as moderation evidence |
| `policy.decision` | `decision_target` | target EventId | include as a subject leaf |
| `appeal.submit` | `appealed_decision` | decision EventId | recurse as moderation evidence |
| `review.decision` | `reviewed_appeal` | non-null appeal EventId | recurse as moderation evidence |
| `review.decision` | `reviewed_decision` | decision EventId | recurse as moderation evidence |

Rows are emitted in ASCII relation order, then EventId byte order. An absent
optional appeal emits no row. Classification `evidence_references`,
`inference_settings_digest`, appeal `statement_digest`, and any other 32-byte
evidence digest are emitted only under these closed
`opaque_digest_refs` relations: `appeal_statement`,
`classification_evidence`, and `inference_settings`. They never become EventIds
or blob references by shape. This version defines no moderation `object_refs`
or `provider_refs`.

For reverse-lineage selection, the only admitted incoming relations are
`classified_target`, `decision_target`, `attestation`, `policy`,
`appealed_decision`, `reviewed_appeal`, and `reviewed_decision`. A caller must
name each incoming event explicitly within the provider request bound. The
provider does not discover every classifier, policy, appeal, or review that
mentions a target.

Semantic relations cross signer IdentityIds and require raw Core authority for
every involved issuer. For each involved moderation signer, continuity also
carries all locally observed heads and complete predecessor paths as labelled
chain witnesses. Chain-witness-only events prove the signer graph; their
targets, policies, decisions, appeals, opaque digests, and other body references
do not recurse. A witness is still signature- and Core-authority checked. If the
0.2 reducer cannot use it without its unrelated semantic references, continuity
fails `checkpoint_required` rather than truncating the chain or treating the
selected claim as authoritative.

The global chain of a classifier or policy issuer may therefore disclose
unrelated public moderation claims. A v1 bundle is explicitly
`not_globally_complete` and not privacy-preserving. It does not establish
classifier truth, appellant standing, reviewer eligibility, provider adoption,
enforcement, or a current universal policy.

The bounded cross-host smoke materialises one actual signed
`classification.attest`, preserves it directly through both native and
SDK/WASM reducer boundaries, exports the exact claim, target leaf, signer
witness set, and Core authority from Node, then independently reconstructs and
retains the same bytes in Rust. The fixture deliberately carries a wrong-kind
Core grant and therefore remains non-authoritative; transport does not repair,
adopt, or enforce it.
