---
document_status: proposed
profile_id: ion.civic-resources@0.1
status: proposed-unratified-semantics-only
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
governing_adr: ADR 0029
owners: [unassigned]
last_reviewed: null
security_review: missing
specification_role: ion-civic-profile
normativity: candidate
conformance_subjects: []
---

# Ion Civic collective-resources profile 0.1

This semantic proposal defines the fourth Ion Civic vertical: bounded budget
authority, expenditure, receipts, audit, compacts and dispute handling in one
community namespace. It is the E-family slice of the Civic construction order
([ADR 0029](../../decisions/architecture-decision-records/0029-civic-suite-construction-order.md))
and is **not implemented, ratified, Gate evidence, a treasury, a bank, a
payment processor, legal custody of funds, or authority for any external
money movement**. Implementations MUST NOT emit or accept these event kinds
until the implementation hold in section 13 is lifted.

Every client projection MUST display:

> Community resource records in one Ion namespace. Attributed authority and
> receipts only, not a treasury and not third-party money custody.

## 1. Permanent distinctions

The following remain separate and MUST NOT imply one another:

| Fact | Meaning |
| --- | --- |
| Budget authority | A recorded ceiling over attributed expenditure claims |
| Expenditure capability | A Core capability that names an external payment scope |
| Receipt | A payer-side attributed claim that an external payment was made |
| Audit | A recorded review over claimed amounts and receipts |
| Compact | A recorded inter-community agreement |
| External settlement | Whatever actually happened at a bank or processor; never protocol state |

No bank, payment processor, provider, sponsor or coordinator gains political
authority merely by processing a payment. Protocol events record claims and
authority; they never hold, move or prove money. Economic invariant 1 applies:
Ion Protocol itself has no mandatory fee or toll, and nothing here introduces
one.

## 2. Profile and bounds

The profile tuple is `['ion.civic-resources', 0, 1]` on the permanent Ion
event envelope, wire version `[0, 0]`. Every event has a non-null IdentityId
issuer and signing KeyId, per-key sequence/predecessor continuity with null
predecessor exactly at sequence zero, signed scope equal to one exact
`ion.dev-namespace@0.3` NamespaceId, empty blob references, extensions and
transport hints, and a canonical CBOR body of at most 8 KiB inside an event of
at most 64 KiB. All profile text is non-empty printable ASCII within the
field-specific bound. All times are descriptive safe integers that MUST NOT
select a rule, settle a conflict or order evidence.

Amounts are unsigned safe integers in a single declared minor unit named in
the budget; this profile has no conversion, foreign exchange, interest,
rounding or inflation semantics.

The proposed reducer limit is 256 resource events and 2 MiB aggregate, with
at most 8 budgets, 64 expenditure authorizations, 256 receipts and 16
compacts in one namespace.

The closed event set is:

```text
resource.authority.grant
resource.authority.revoke
budget.publish
expenditure.authorize
expenditure.revoke
receipt.record
audit.publish
compact.sign
compact.withdraw
dispute.submit
dispute.resolve
fork.disposition
```

## 3. Administrative authority and confirmation

The current authoritative `ion.dev-namespace@0.3` controller may issue a
direct administrative grant to one IdentityId and one distinct
Core-delegated device key. The exact action codes are `budget=0`
(`budget.publish`), `authorize=1` (`expenditure.authorize`,
`expenditure.revoke`), `audit=2` (`audit.publish`) and `compact=3`
(`compact.sign`, `compact.withdraw`, `dispute.resolve`,
`fork.disposition`). Actions are a non-empty sorted subset; scope is the
exact NamespaceId; `expires_at_ms` MUST be null in authoritative 0.1
evidence; and the grant carries its own nonce and the exact current
namespace controller-state EventId.

The grantee key is Core-delegated for exactly the event kinds corresponding
to its action set and may not be a user root, namespace bootstrap/controller,
provider, release, directory, bootstrap-distribution, TLS or payment key.
Reuse across roles makes the grant non-authoritative.

Every administrative action carries the exact expected resource-state
digest. A direct controller action applies only against that state; a
delegated action remains a proposal until controller confirmation on its
settled chain, exactly as in the membership profile's section 4, with the
same fields, effect point and conflict rules. The state digest's exact
encoding is an implementation-hold dependency in section 13.

## 4. Budget publication

A `budget.publish` action contains exactly:

```text
budget_id_text_1_to_96
version             # 1..65535; immutable once referenced by an authorization
minor_unit          # printable ASCII 1..16 bytes, e.g. "cents-aud"
ceiling_amount      # 0..9007199254740991 in the declared minor unit
purpose_digest      # {sha256, byte_length}
authorizing_outcome_EventId   # settled passed B-family outcome
activation_time_ms  # descriptive only
```

A budget is a recorded ceiling over attributed claims. It holds no funds,
creates no account, and binds no external service. The recorded used amount
is the sum of active expenditure authorizations against it; the reducer
computes it deterministically. An authorization that would exceed the
ceiling is `budget_ceiling_exceeded` and never applies.

## 5. Expenditure authorization and revocation

`expenditure.authorize` names one budget and version, an amount, a payee
descriptor digest `{sha256, byte_length}`, a purpose digest and an
authorizing settled passed B-family outcome whose subject names this
authorization. It records **permission to claim**, not a payment and not an
instruction to any processor.

`expenditure.revoke` names one authorization. Revocation before a receipt
leaves the claim unspent; after a recorded receipt it still revokes future
claims but never rewrites the receipt. Duplicate authorizations are conflict
preserved, never summed silently.

## 6. Receipts and audit

`receipt.record` is signed by the authorized claimant or the `authorize`
officer and contains:

```text
authorization_EventId
payer_claimed_identity   # descriptive text 1..96 bytes; never proof of payer
amount
external_reference_digest  # {sha256, byte_length} of the payer's own record
descriptive_time_ms
```

A receipt is an **attributed claim** that an external payment matching the
authorization was made. It is not protocol proof of settlement, not an
oracle, and not audited truth. Receipt amounts MUST equal the authorization's
amount; any mismatch is `receipt_amount_mismatch` and rejects.

`audit.publish` requires the `audit` action code and names a budget, one or
more receipts, a finding (`conforming=0`, `discrepancy=1`, `unverifiable=2`),
and a statement digest. Audit records review over claims; it never rewrites
receipts or authorizations, and an `unverifiable` finding is honest
non-knowledge, not fault.

## 7. Compacts and withdrawal

`compact.sign` records an agreement between this namespace and one other
named namespace: a compact identifier, counterparty namespace descriptor
digest, terms digest, and an authorizing settled B-family outcome on each
side. This profile records only this community's side; a compact is complete
when the counterparty's own independently verifiable record exists, and no
cross-namespace authority is claimed here. `compact.withdraw` names the
compact and ends this side's recorded participation prospectively.

## 8. Disputes and fork disposition

`dispute.submit` is signed by any active member or office holder of the
namespace naming a compact, receipt, authorization or audit and a statement
digest. `dispute.resolve` requires the `compact` action code and one
outcome: `uphold=0`, `remand=1` or `void=2`, mirroring the membership review
semantics — history is never rewritten; a void record is set aside as current
authority and any replacement references the resolution.

`fork.disposition` records how named community assets and duties are
assigned when a namespace forks: it names the fork state digest, each
assigned asset class descriptor digest, and the receiving side. It creates no
consent for absent people and no ownership of a person's identity or
records. A fork that does not invent consent or material ownership remains a
canonical requirement; this event records the attribution only.

## 9. Privacy, corruption and service boundary

Budgets, authorizations, receipts and compacts are public accountability
metadata wherever published. Payee descriptors are digests; personal data,
bank details, credentials and private dispute statements are never embedded
or logged. Corruption and capture attempts are recorded, not auto-repaired:
concentration of `authorize` authority across related identities is disclosed
in projections as `authority_concentration` for member inspection. No
provider, processor or first-party service is a dependency of
reconstruction.

## 10. Continuity

Portable reconstruction requires exact Core identity/delegation evidence,
`ion.dev-namespace@0.3` genesis/constitution/controller evidence, the
complete membership and open-decisions closures of every authorizing
outcome, every selected resource event and signer predecessor, and the exact
budget, compact and audit digests. The Catastrophic Exit Test applies
unchanged. No current continuity version carries this complete closure;
until an additive carrier and independent replay exist, profile events are
not eligible for implementation or a portability claim.

## 11. Closed result boundary

Structural or cryptographic failures reject. Missing dependencies preserve
pending evidence; competing signer/controller/authorization frontiers
preserve conflict. The closed semantic reasons are:

```text
applied
duplicate_bytes
invalid_event
core_authority_missing
core_authority_revoked
signer_predecessor_missing
signer_chain_conflict
namespace_missing
namespace_conflict
controller_state_stale
controller_state_conflict
resource_state_stale
resource_state_conflict
administrative_grant_missing
administrative_grant_revoked
action_confirmation_missing
action_confirmation_conflict
result_digest_mismatch
budget_missing
budget_version_mismatch
budget_ceiling_exceeded
authorizing_outcome_missing
authorizing_outcome_conflict
authorization_missing
authorization_revoked
authorization_conflict
receipt_amount_mismatch
receipt_orphaned
audit_target_missing
audit_conflict
compact_missing
compact_withdrawn
counterparty_record_missing
dispute_missing
dispute_resolved
dispute_conflict
authority_concentration
continuity_unsupported
```

Only `accept_authority_within_scope` may change projected resource state.
`accept_without_authority`, `preserve_pending_evidence` and
`preserve_conflict` retain exact evidence without applying it.

## 12. Residual risks recorded for review

- Claims are not payments: a community can record honest-looking receipts
  over payments that never settled. Only external audit and the
  `unverifiable` finding state this honestly.
- Minor-unit arithmetic prevents hidden conversion, but budget ceilings
  still require human review of the declared unit and purpose.
- Compacts depend on the counterparty's own records; this profile cannot
  verify them.

## 13. Implementation hold and review plan

This document deliberately has no CDDL or code. Implementation begins only
after:

1. ADR 0029 receives an attributable human decision and the Core
   dependencies it names are settled, including the executed outcomes of the
   four frozen D-series proposals;
2. `ion.civic-membership@0.1` and `ion.civic-open-decisions@0.1` are
   reconciled so the authorizing-outcome consumption has one defined closed
   interpretation over their final bytes;
3. economic-invariant review confirms no mandatory fee, toll or protocol
   revenue is introduced, and jurisdiction-specific legal review of
   expenditure, procurement and fork dispositions exists;
4. an exact CDDL, deterministic signing summaries, the resource-state
   digest preimage, and valid, invalid, conflicting, unsupported, migration
   and downgrade fixtures covering every state above are reviewed;
5. the confirmation/revocation model receives formal attenuation review; and
6. audit and anti-capture reviewers can assess the actual flow.

Until then, interfaces may use synthetic mock states only and must not sign
events under this profile ID.
