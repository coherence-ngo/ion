# ADR 0029: Ion Civic suite construction order and first specification vertical

- Status: Proposed
- Implementation boundary: Unratified; Civic specification drafting may
  proceed under the recorded construction order, but no Civic event, profile
  reducer, or client surface may be activated, and no conformance or Gate
  claim may be made, before the applicable Core foundations and Civic gate
  proofs exist
- Date: 2026-09-06
- Deciders: Unratified
- Scope: The order and decomposition of Ion Civic specification work for the
  Community Demonstration Release 0.1; not any concrete event semantics,
  which each require their own profile specification
- Canonical source: `ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md` §59.2
  (Ion Civic gates), §§51--52 (invariants), §53 (Civic profile boundary)
- Requirements: `ION-CON-037`--`ION-CON-044`, `ION-CON-047`--`ION-CON-049`,
  `ION-CON-053`, `ION-CON-055`, `ION-ECON-014`--`ION-ECON-015`,
  `ION-ECON-018`--`ION-ECON-020`
- Depends on: governance decision `ION-GOV-2026-0002` (Civic suite enters
  construction scope); proposed ADRs 0013 (capability profile pattern),
  0002 (Core/Civic membership boundary), 0003 (democratic profile naming)
- Extends: None
- Supersedes: None
- Superseded by: None

## Context

The steward amended the Demonstration Release 0.1 scope on 2026-09-06 to
include the Ion Civic suite: finish the Civic specifications and their
reference implementation verticals for the Gate A--E families of canonical
§59.2. The canonical context fixes two locked facts for this work:

1. Ion Civic is a separate profile track that begins only after Ion Core
   identity, event, capability, conflict, portability, and client-integrity
   behaviour are stable; and
2. open and attributable procedures come first, because they are easier to
   inspect and debug; a privacy-preserving ballot must not be the first
   governance implementation proof.

Civic Gates A--E are currently `Not started`. Core Gates 1--10 are all `In
progress` with `0/10` passed. Construction work may proceed
specification-first under the charter, but nothing in it may be described as
Civic conformance, activation, or gate passage.

## Decision

Propose this construction order and decomposition for the Civic suite:

### 1. A-family first: membership and standing records

The first specification vertical is `ion.civic-membership@0.1`-family
(Gate A), narrowly scoped to the **signed membership and standing records**
a community needs before any governance procedure can name an electorate:

- community membership join/leave/remove/appeal events on the permanent Ion
  envelope inside one community namespace;
- standing epochs with expiry and renewal;
- challenge and review of membership facts;
- privacy-minimised evidence retention with no universal registry and no
  cross-community identifier.

The full Gate A pass condition (two independent implementations; unrelated
communities cannot automatically correlate participant credentials) is **not**
claimed by this vertical; it is the first slice toward it. Witnessed
community-presence assurance with multiple independent attestation paths is
deferred to a second A-family slice, because it depends on assurance evidence
semantics that do not exist yet.

Rationale: every later vertical needs a defensible answer to "who is the
electorate". Starting with B-family open decisions would force the electorate
snapshot to either invent membership semantics or hardcode a founder
enumeration that a later A-family spec would invalidate.

### 2. B-family second: open decisions and authority lineage

`ion.civic-open-decisions@0.1`-family (Gate B) builds on the membership
vertical: governance-procedure publication; proposal
creation/amendment/freeze; electorate snapshot over the membership vertical;
open attributable participation; outcome attestation; challenge and
resolution; bounded capability activation; execution receipt; remedy and
review. Constitutional ratification is included as a procedure kind, not as a
claim that any Ion constitution is ratified.

### 3. C-family third: offices and succession

`ion.civic-offices@0.1`-family (Gate C) defines office appointment,
acceptance, term expiry, recusal, constrained delegation, suspension and
recall, key rotation, acting appointments, and controller succession. It
consumes B-family procedures for its appointment and recall acts. Founder
departure and total controller succession are exercised as staged proofs.

### 4. E-family fourth: collective resources

`ion.civic-resources@0.1`-family (Gate E): budget authority, constrained
expenditure capabilities, procurement and conflicts, receipts and audit,
compacts between communities, delegated representation, withdrawal, dispute
procedure, and fork/material-asset disposition. It requires B and C.

### 5. D-family last: secret participation

`ion.civic-secret-participation@0.1`-family (Gate D) is **specification
drafting only** in this release: decision-specific eligibility credentials,
duplicate-participation prevention, secret ballots, public result
verification, minimal retained linkage, coercion/receipt-freeness
limitations, and migration/failure procedures. Per canonical §59.2 and
`ION-REV-CR-004`, its implementation may not begin before independent
cryptographic, privacy, accessibility, and adversarial review exists. No
implemented secret-ballot vertical is promised by the Demonstration Release
0.1 brief, and the brief's CDR-A8 wording ("open and attributable procedures
first") controls.

### Cross-cutting rules for every Civic vertical

- Each vertical is a candidate profile specification on the permanent Ion
  envelope, following the shared-envelope pattern of the existing
  `ion.moderation@0.2` and `ion.dev-namespace@0.2/@0.3` candidates, with its
  own CDDL, fixtures, reducers, and admission/continuity paths.
- Civic events never modify Core semantics; a Civic fact is always
  reconstructible from public event bytes without project infrastructure
  (catastrophic exit preserved).
- Core/Civic membership boundary (ADR 0002) holds: Core namespace
  participation is not Civic membership; no provider admission decision is a
  membership fact.
- Democratic profile naming (ADR 0003) holds: no vertical claims the name
  "democratic" for itself.
- Every vertical states its trust assumptions, privacy limits, external
  dependencies, and residual risks in its specification, and adds valid,
  invalid, conflicting, unsupported, migration, and downgrade fixtures where
  applicable.
- No Civic activation: demonstrations use synthetic identities only; any
  binding of a real person or community through a Civic vertical before the
  applicable gate proofs is prohibited.

## Security, privacy, and trust

- The order itself creates no security exposure; it minimizes it by ensuring
  electorate-defining semantics exist before procedures that rely on them.
- Membership records are correlation-sensitive: the A-family spec must
  preserve the canonical no-universal-registry rule and minimize retained
  linkage.
- D-family deferral is a safety decision, not a scheduling accident; its
  review requirements are recorded as blocking.
- The largest residual risk is semantic drift between the Civic verticals
  and the still-unratified Core ADRs (0005--0010, 0013); each Civic spec must
  bind the exact Core profile versions it depends on and rebind on any Core
  change.

## Verification and evidence

- Each vertical produces: a candidate profile specification, a CDDL grammar
  that passes `pnpm verify:cddl`-style compilation, deterministic fixture
  vectors, valid/invalid/conflicting/unsupported cases, and reducer tests
  across the actual Rust and Node/WASM paths (CDR-A6).
- Evidence honesty: every artifact is labelled candidate/same-project; no
  Civic gate claim, conformance claim, or activation claim is made.
- Progress is reported against the Demonstration Release 0.1 checklist
  CDR-A7 (Gate A--E family specifications) and CDR-A8 (reference verticals,
  open procedures first).

## Consequences

- The Civic suite becomes five ordered specification families with explicit
  dependencies, instead of a monolithic effort.
- The first concrete work item is the A-family membership/standing
  specification slice defined in section 1.
- If legal, review, or Core-gate findings reorder the families, this ADR is
  superseded by a new ADR; it never silently changes.
