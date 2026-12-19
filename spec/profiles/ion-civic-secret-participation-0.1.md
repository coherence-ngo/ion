---
document_status: proposed
profile_id: ion.civic-secret-participation@0.1
status: proposed-unratified-semantics-only-implementation-deferred
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
governing_adr: ADR 0029
owners: [unassigned]
last_reviewed: null
security_review: missing
specification_role: ion-civic-profile
normativity: candidate
conformance_subjects: []
---

# Ion Civic secret-participation profile 0.1

This semantic proposal defines the fifth Ion Civic vertical: secret
participation — confidential ballots with public result verification — in one
community namespace. It is the D-family slice of the Civic construction order
([ADR 0029](../../decisions/architecture-decision-records/0029-civic-suite-construction-order.md)).
Its status is deliberately stronger than an ordinary implementation hold:
**implementation is deferred and may not begin until the independent
cryptographic, privacy, accessibility and adversarial review required by
canonical §59.2 and `ION-REV-CR-004` exists.** Nothing here is implemented,
ratified, Gate evidence, coercion resistance, or a guarantee of ballot
secrecy. No implementation, fixture, CDDL, test harness or client surface may
be produced under this profile ID before that review is preserved.

Every client projection MUST display:

> Confidential participation is a declared mechanism with stated
> assumptions, not a guarantee of secrecy, receipt-freeness or coercion
> resistance.

## 1. Permanent distinctions

| Fact | Meaning |
| --- | --- |
| Open decision | `ion.civic-open-decisions@0.1`; attributable votes, no secrecy |
| Eligibility credential | A per-decision proof of electorate membership that does not reveal which member produced it |
| Duplicate-participation prevention | A mechanism proving at most one ballot per member without revealing the ballot |
| Ballot confidentiality | Protection of the ballot–member link under stated cryptographic assumptions |
| Result verification | Public checking of the counted ballot set and tally |
| Coercion resistance | An explicitly **future, unclaimed** property beyond this version |

Open and attributable procedures come first; this profile exists so the
Civic suite records the boundary honestly, not as a commitment to ship
secret ballots in the Demonstration Release 0.1.

## 2. Required mechanism families (normative obligations, not designs)

A future accepted version of this profile MUST specify, at minimum, each of
the following as exact versioned bytes before any implementation:

1. **Decision-specific eligibility credentials** — credentials bound to one
   electorate snapshot that are unlinkable across decisions and cannot be
   replayed into another decision.
2. **Duplicate-participation prevention** — proof that each electorate
   member participated at most once, without exposing the member–ballot
   link.
3. **Confidential ballot recording** — a recorded ballot form whose
   confidentiality rests on stated, reviewed cryptographic assumptions, with
   explicit threshold, key-custody and committee failure modes.
4. **Public result verification** — deterministic verification of the
   accepted ballot set and tally by any independent verifier with only
   public material.
5. **Minimal retained linkage** — a data-flow and retention design that
   keeps the minimum linkable material for the declared purpose, with
   deletion obligations and no universal correlation surface.
6. **Coercion and receipt-freeness limitations** — a published statement of
   what the mechanism does and does not protect against, including
   simulated-coercion, side-channel and device-compromise limits.
7. **Migration and failure procedures** — key loss, committee loss, threshold
   failure, disputed tallies, algorithm migration and downgrade paths that
   never reinterpret historical ballots.

Each family carries its own requirement IDs, threat model, formal or
machine-assisted analysis, and adversarial fixtures before acceptance.

## 3. Prohibited shortcuts

Until every review in section 5 is preserved and an accepted version exists:

- no event under this profile ID may be signed, materialized or admitted by
  any host, SDK, client or fixture generator;
- no "temporary" plaintext, weak-anonymity or pseudonymous ballot may be
  labelled as confidential participation;
- no eligibility, duplicate-prevention or tally mechanism may be invented
  in code rather than specified and reviewed; and
- no open-decisions vote may be retroactively described as secret.

## 4. Relationship to the other Civic families

This profile consumes the membership electorate exactly as
`ion.civic-open-decisions@0.1` section 7 defines it, but its ballots, once
the mechanism exists, are recorded under this profile's event set, not the
open profile's `vote.cast`. Challenge, capability activation and execution
follow the open-decisions profile's outcome machinery once a tallied result
is attested. The two participation modes never mix within one proposal.

## 5. Review and acceptance gate (blocking, in order)

1. ADR 0029 receives an attributable human decision.
2. An exact mechanism specification for each family in section 2 is
   published and frozen.
3. Independent cryptographic specialists review the assumptions, threshold
   and failure modes (`ION-REV-CR-004`).
4. Independent privacy review covers unlinkability, retained linkage and
   minimisation claims.
5. Independent accessibility review covers participation by users of
   assistive technology without exposing ballot, credential or
   coercion-sensitive state (`ION-REV-AX-004`).
6. Public guarantees, assumptions and adversarial vectors are published with
   no unresolved Critical or High finding.
7. A formal or machine-assisted model of duplicate-prevention and tally
   verification exists (`ION-REV-FM-001`).
8. Only then may an accepted version define its CDDL, fixtures and
   reference vertical, under its own new ADR.

## 6. Residual risks recorded now

- Secret participation mechanisms fail quietly: a single key-custody or
  committee error can silently destroy confidentiality or verifiability.
- Coercion resistance cannot be fully delivered by software and must never
  be claimed as a product guarantee.
- Migration of historical ballots across algorithm generations is a
  century-continuity obligation that must not be improvised later.

## 7. Closed result boundary

This version defines no event set, no reason vocabulary and no result
states. It is an obligations-and-boundaries record only.
