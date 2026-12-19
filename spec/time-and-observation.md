---
document_status: draft
protocol_version: "ion.core@0.0"
status: draft-unratified
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
owners:
  - unassigned
last_reviewed: 2026-08-05
review_due: 2026-08-12
security_review: missing
evidence:
  - ION-EVID-G1-SPECS
specification_role: ion-core
profile_id: ion.core@0.0
normativity: mixed
conformance_subjects:
  - rust-core
  - wasm-binding
  - typescript-sdk
  - independent-fixture-checker
requirements:
  - ION-CON-004
  - ION-CON-005
  - ION-CON-006
  - ION-CON-007
  - ION-CON-018
  - ION-CON-028
  - ION-CON-035
  - ION-CON-052
  - ION-CON-053
  - ION-ENG-003
  - ION-ENG-004
  - ION-ENG-007
  - ION-ENG-009
  - ION-ENG-010
  - ION-ENG-011
  - ION-ENG-012
  - ION-ENG-013
  - ION-ENG-017
  - ION-ENG-029
  - ION-ENG-030
  - ION-ENG-034
  - ION-ENG-037
  - ION-G1-WRITE-006
  - ION-G1-IMPLEMENT-008
  - ION-G1-PASS-004
security_controls:
  - ION-SEC-P0-004
  - ION-SEC-P0-007
  - ION-SEC-P0-009
  - ION-SEC-P0-010
  - ION-SEC-P1-005
review_requirements:
  - ION-REV-FM-001
provisional_mechanisms:
  - preview0-authored-observed-effective-time-separation
  - preview0-bounded-clock-uncertainty
  - future-explicit-observation-policy
  - future-same-observer-chain-order
  - future-observation-events-unimplemented
---

# Ion Core time semantics and future observation model — Preview 0 draft

This is a **Draft / Unratified** Gate 1 specification. It separates time claims
without inventing a global clock or winner rule. It does not implement a clock
service, register an observation-event schema, freeze Civic finality, or prove
that an observer's clock is honest.

Normative words in sections labelled **Normative** use the canonical meanings of
MUST, MUST NOT, SHOULD, and MAY. Examples and rationale are informative.

## Scope and invariant — Normative

Ion Core distinguishes:

1. **authored time** — a signed claim by the event issuer;
2. **observed time** — a separate signed claim by a provider or witness;
3. **effective time** — the result of a named, scope-specific procedure over
   declared evidence.

No one field may silently substitute for another. No Core rule establishes a
universal timeline, consensus ledger, or “latest timestamp wins” rule. This is
the direct contract of `ION-CON-005`, `ION-CON-006`, `ION-ENG-012`, and
`ION-ENG-013`.

ADR 0005 fixes `authored_at_ms` as an unsigned Unix-millisecond envelope field in
the inclusive range `0` through `9,007,199,254,740,991`; the identity delegation
body uses the same bound for `expires_at_ms`. This specification defines their
meaning and the constraints any future observation/effective-time profile must
satisfy.

## Time-result vocabulary — Normative

| Time subresult | Meaning | Candidate ADR 0009 mapping |
|---|---|---|
| `authored_claim_only` | A syntactically valid authored time exists but supplies no observation or effective authority | observation `not_required` or `unobserved`; authority not requested/unverified as the operation declares |
| `observed` | An eligible, valid observer attestation for the target exists under the declared policy | observation `observed` |
| `unobserved` | Required eligible observation evidence is absent | primary `unobserved` |
| `clock_unverified` | The observer attestation is valid but no acceptable bounded clock assumption supports a clock comparison | observation may be `observed`; authority `unverified`, primary `unverified` |
| `time_uncertain` | Bounded uncertainty overlaps the relevant deadline or interval | authority `unverified`, primary `unverified`; exact reason comes from the conformance registry |
| `before` / `after` | The declared procedure proves order for the named scope from comparable evidence | observation `observed`; feeds the authority result |
| `conflicting` | Valid observation/finality histories disagree or an observer chain forks | state/primary `conflicting` |
| `unsupported` | The required procedure, profile, clock policy, or extension is not implemented | semantics `unsupported`; corresponding unsupported primary verdict |
| `effective_within_scope` | The named procedure's complete requirements succeed for the declared scope and evidence view | `valid_authoritative_within_scope` only when every other authority condition succeeds |
| `not_effective` | The named supported procedure deterministically denies effect | `valid_non_authoritative`; exact reason comes from the conformance registry |

These labels describe time subresults, not exact reason codes or a competing
top-level verdict registry. They map to the candidate layered taxonomy in
[`spec/conformance/verification-results.md`](conformance/verification-results.md)
and Proposed ADR 0009. That conformance registry is the sole authority for exact
machine verdict and reason-code spelling.

These results are separate from byte/signature validity. A verifier MUST NOT
collapse `unobserved`, `clock_unverified`, `time_uncertain`, `conflicting`, or
`unsupported` into authority.

## Authored time — Normative

`authored_at_ms` (called authored time semantically) is signed meaning-bearing
data supplied by the author. Values outside the inclusive range
`0..9,007,199,254,740,991` are invalid. It MAY be
used for display, filtering, an author's own narrative chronology, or as one
explicit input to a profile procedure.

By itself it MUST NOT:

- order two signers or two signer forks;
- select a root rotation, revocation, supersession, constitution, or capability;
- prove that an event existed by that time;
- establish delegation issue, expiry, or revocation effect;
- override signer sequence/previous links;
- become trusted because a provider stored it in a timestamp column.

A syntactically implausible authored time may be labelled or rejected by an
explicit profile rule. Core still records that the author made the claim; local
wall-clock policy cannot silently rewrite the signed bytes.

## Observation attestations — Normative future-profile guardrail

Core profile `ion.core` version `0.0` does not yet define a supported observation
event kind or body schema. Therefore no event can acquire observation authority
from this section alone. A wire-valid event claiming unregistered observation
semantics is handled by the conformance registry as an unsupported event kind or
profile and cannot grant authority.

Deferral note (executed `ION-PROTO-2026-0005`, 2026-09-11): the two planned
observation/effective-time conformance rows (invalid observation evidence and
unresolved effective time) are reclassified deferred and generate no bytes
until the governing observation model — a supported observation event/schema,
receipt validation, clock comparison and effective-time procedure — exists
under a separately reviewed specification. No feature may obtain authority
from unsupported time semantics, and deferral is never counted as implemented
functionality.

A future supported observation must be a separate signed event issued by an
observer identity/key and bind, within its canonical signed payload:

```text
observer identity and signing key
target event identifier
observation kind and scope
observed-at claim
observer signer sequence and previous
applicable protocol/profile identifier
critical and optional extensions
```

The observer's event identifier and signature are derived under ADR 0005. HTTP
headers, database timestamps, queue order, TLS session time, file modification
time, and unsigned logs are transport evidence only and MUST NOT be represented
as signed observation.

An observation says that a named observer claims to have possessed or received
the target no later than its `observed_at` claim. It does not prove authored
time, universal publication, truth, custody, finality, or absence of another
history.

The observer event counts only after the observer signing key's own identity,
delegation, signer chain, and scope are settled under supported rules. An
observation whose authority depends on itself or on the target event in a cycle
is `unverified`, not a bootstrap exception.

Observers maintain signer sequence/previous chains like every other signer. A
fork in the relevant observer chain makes evidence depending on that branch
`conflicting` until resolved by an understood procedure. Merely seeing one
observer head never proves that no hidden head exists.

## Comparable order — Normative future-profile guardrail

For two future supported observation events `R_A` and `R_B`, a procedure may
establish `observed_before(A, B, observer)` only if:

1. both are valid observations signed under the same settled observer key chain;
2. `R_A` targets `A` and `R_B` targets `B`;
3. `R_A` is an ancestor of `R_B` through an unbroken signer-previous chain;
4. the governing policy accepts that observer and observation kind for the
   declared scope.

Numeric sequence comparison without the ancestor path is insufficient. Two
events on different forks of one observer are not comparable. Receipts from two
different observers are not ordered by their timestamps unless a separate
supported procedure explicitly defines that comparison and its trust/clock
assumptions.

This same-observer-chain relation is the candidate ordering primitive a future
delegation/revocation procedure may adopt. It is narrow evidence, not global
consensus, and is not an implemented Core 0.0 procedure.

## Observation policy — Normative future-profile guardrail

Every authority-sensitive use of observation MUST name a versioned policy in the
verification context or signed governing record. A policy MUST declare at least:

```text
policy identifier and version
scope and permitted purpose
finite eligible observer identities/keys or an explicit signed set commitment
accepted observation kinds
required distinct-observer threshold
maximum accepted clock-uncertainty bound per observer/class
deadline boundary rule
observer-fork handling
missing-evidence handling
maximum evidence/resource bounds and failure result
```

An observer is not eligible merely because it appears in one default directory.
Directory choice may help discover attestations but cannot create observation
authority (`ION-CON-052`). Each observer counts once toward a threshold; several
keys, endpoints, or receipts from the same declared observer do not manufacture
independence.

Eligible sets, thresholds, and uncertainty bounds MUST be finite. Exceeding an
evidence/resource bound returns an explicit resource-limit/unverified result; an
implementation MUST NOT silently sample evidence and then claim finality.

The verification result MUST carry the policy identifier, evaluation point,
accepted evidence identifiers, rejected evidence/reasons, and scope. Ambient
process time, provider configuration not referenced by the result, or array
iteration order cannot affect conformance output.

## Bounded clock assumptions — Normative algorithm for a declared procedure

Observed time remains a claim. A procedure that compares it to an instant MUST
declare a finite non-negative uncertainty bound `u` milliseconds for the
observer and treat the claimed Unix-millisecond time `t` as the closed interval:

```text
[t - u, t + u]
```

`t`, `u`, and any compared Unix-millisecond instant MUST each be integers in the
inclusive range `0..9,007,199,254,740,991`. Interval arithmetic uses mathematical
integers so that `t - u` may be negative without machine wraparound.

For an exclusive Unix-millisecond expiry instant `E`:

```text
definitely before expiry  iff  t + u < E
definitely expired        iff  t - u >= E
otherwise                      time_uncertain
```

The strict boundary prevents an event whose uncertainty touches expiry from
silently acquiring authority. A profile may choose another boundary only by
naming and versioning it; fixtures MUST then distinguish the exact endpoints.

No protocol-wide numeric clock tolerance is declared in this draft. A future
policy must publish a finite value, and its conformance fixtures must supply it
as input. Missing, negative, out-of-range, unbounded, non-finite, or undeclared
uncertainty yields a non-authoritative result under the conformance taxonomy,
never a guessed default.
Comparisons use mathematical integer semantics with checked conversion; machine
integer overflow is a semantic failure, never wraparound or saturation.

Clock intervals do not order different observers by default. Same-observer chain
ancestry provides causality even when the observer's wall clock is wrong.

## Effective time — Normative interface boundary

Effective time is a derived decision, not a field copied from an event:

```text
evaluate_effect(
  target_event,
  procedure_identifier_and_version,
  scope,
  exact_evidence_view,
  observation_policy,
  explicit_evaluation_point
) -> effect_result
```

The result MUST name every argument above and MUST be reproducible independent of
input/arrival order. A procedure may use signer causality, eligible
observations, explicit epochs, a declared time authority, a coordination event,
or a profile-specific combination. Unknown procedure semantics yield
`unsupported` and cannot grant authority (`ION-CON-018`).

Core profile `ion.core` version `0.0` currently registers no general
observation-based effective-time procedure. In particular, a non-null delegation
expiry cannot be declared definitely unexpired for authority unless the caller
names a separately supported procedure. A local wall clock is not that procedure.

An event may be cryptographically valid and attributable while not yet effective.
Likewise, an effective state transition does not make the event's factual claims
true.

## Future identity-time procedure — Normative safety constraints

Preview 0 defines no implementable observation, revocation, or delayed-publication
procedure. A future identity-time profile must satisfy all of these constraints:

1. delegation activation, expiry, and revocation effect do not derive from
   `authored_at_ms` alone;
2. a revocation targets the exact delegation EventId and defines a comparable
   effective boundary under an explicit policy;
3. if same-observer ancestry supplies order, the delegation observation precedes
   a device-event observation and a pre-revocation receipt is an ancestor of the
   revocation receipt on that same non-forked chain;
4. receipts from different observers remain incomparable unless the named
   procedure specifies its bounded trust and clock assumptions;
5. delayed delivery does not fabricate an observation time or erase genuine
   earlier evidence;
6. missing evidence, an observer fork, or a relevant root/signer fork prevents
   authority rather than selecting a winner;
7. every result names its evidence view and states that global completeness is
   not proven.

No “one relay is sufficient” threshold is adopted here. High-impact root,
recovery, Civic, treasury, or execution procedures require stronger separately
specified and reviewed rules.

## Scope-bounded finality — Normative future-profile guardrail

Ion Core supplies the distinction and verification interface, not one finality
algorithm. Core 0.0 registers no finality procedure. A future finality claim must
identify:

```text
scope
procedure identifier and version
facts or event-set commitment covered
opening/closing or epoch basis where applicable
eligible observers/certifiers and threshold
accepted evidence
known conflicts and missing evidence
challenge/failure state where the profile defines one
```

Finality for one identity transition, proposal, or namespace cannot order
unrelated events or grant authority outside its scope (`ION-CON-035`). Ion Civic
procedures are unsupported by Preview 0 and require their own specification.

Two valid competing finality claims remain `conflicting`; timestamp recency,
provider preference, or lexical identifier order does not select one. Later
resolution is a new attributable event and cannot erase the prior conflict.

## Reconstruction and diagnostics — Normative future-profile guardrail

When a supported future profile performs time evaluation, it MUST be a pure part
of the reconstruction described in [identity.md](identity.md). At minimum its
diagnostics expose:

```text
authored-time claim
observation event identifiers and observer identities
observer chain heads and detected forks
observation-policy identifier/version
clock uncertainty and boundary result
effective-time procedure and scope
explicit evaluation point
accepted and rejected evidence with reasons
result: observed | unobserved | clock_unverified | time_uncertain |
        conflicting | unsupported | effective_within_scope | not_effective
completeness: not globally provable
```

Caching MAY improve performance, but a provider's receipt table or wall clock is
not final authority (`ION-CON-004`).

## Trust, privacy, dependencies, and residual risk — Informative

- Trust assumptions: listed observers control their signing keys, issue receipts
  under the declared policy, and keep clocks within the policy's stated bound
  when clock comparison is used.
- Privacy limits: observation links an observer, target, time, and often network
  path. Several receipts may reveal movement and provider relationships; collect
  no more than the procedure needs.
- External dependencies: ADR 0005, identity/signer-chain reconstruction, the
  conformance registry, and future observation/profile procedures.
- Residual risks: observers can lie or collude, maintain hidden forks, withhold
  receipts, or exceed clock bounds; receipt absence is not proof an event was
  absent; a local evaluation point can be wrong; unseen signer heads remain.

This draft directly addresses `ION-SEC-P0-004`, `ION-SEC-P0-007`,
`ION-SEC-P0-009`, `ION-SEC-P0-010`, and `ION-SEC-P1-005` in the
[threat register](../docs/security/THREAT_REGISTER.md). Formal modelling required
by `ION-REV-FM-001` remains planned and missing.

## Fixture obligations — Normative

| Class | Required cases |
|---|---|
| Valid Gate 1 | Authored claim at both safe-integer bounds |
| Invalid Gate 1 | Authored time outside the safe range; unknown semantics used for effect |
| Boundary future model | Observation interval strictly before expiry, touches expiry, overlaps expiry, and begins exactly at expiry |
| Invalid future model | Negative/out-of-range/non-integer uncertainty; checked-arithmetic misuse |
| Conflicting future model | Forked observer receipts; forked revocation; two incompatible finality claims; incomparable same-observer branches |
| Unsupported | Any observation, revocation, rotation, delayed-publication, or finality kind/procedure presented as Core 0.0 authority |
| Delayed future model | Earlier signed receipt delivered later; no-receipt offline event after revocation; missing observer predecessor |
| Downgrade | Provider omits the required observation policy or substitutes an unbounded/unauthenticated clock rule |
| Resource | Evidence exceeds declared finite bound and fails explicitly without sampling |

Rust, WASM, TypeScript, and the independent fixture checker MUST agree on every
implemented Gate 1 authored-time and unsupported-semantics result before Gate 1
can pass. Every future-model case is design evidence only and is not Gate 1 pass
evidence.

## Unresolved decisions — Informative

- exact observation-event, revocation, and finality body schemas and registry entries;
- exact supported effective-time procedure for delegation expiry;
- deployed observer sets and finite numeric uncertainty bounds;
- threshold observations for high-impact identity transitions;
- recovery, disconnected-community, and temporarily partitioned operation;
- formal safety/liveness model for revocation and delayed synchronisation;
- Civic opening, closing, challenge, ratification, and finality procedures;
- long-term clock/epoch and cryptographic migration.

Until a mechanism is specified and reviewed, implementations use the conformance
registry's applicable unsupported or unverified result. They do not invent a
reason code or guess.
