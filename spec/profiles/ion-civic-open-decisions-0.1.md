---
document_status: proposed
profile_id: ion.civic-open-decisions@0.1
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

# Ion Civic open-decisions profile 0.1

This semantic proposal defines the second Ion Civic vertical: open,
attributable community decisions over the membership electorate of one
community namespace. It is the B-family slice of the Civic construction order
([ADR 0029](../../decisions/architecture-decision-records/0029-civic-suite-construction-order.md))
and is **not implemented, ratified, Gate evidence, a secret ballot, binding
external authority, democratic governance, or a claim that any Ion
constitution is ratified**. Implementations MUST NOT emit or accept these
event kinds until the implementation hold in section 15 is lifted.

Every client projection MUST display:

> Open attributable community decision in one Ion namespace. Votes are
> public and attributable; this is not a secret ballot and not verified
> democratic governance.

## 1. Permanent distinctions

The following remain separate and MUST NOT imply one another:

| Fact | Meaning |
| --- | --- |
| Membership | The `ion.civic-membership@0.1` community relationship |
| Electorate snapshot | One exact recorded membership-state frontier |
| Proposal | A frozen decision subject under one procedure |
| Vote | One attributable recorded preference |
| Outcome | A deterministic tally attestation over one frozen proposal |
| Challenge | A preserved contest of one outcome |
| Ratification | A recorded acceptance of a constitution text under a constitutional procedure; not external legal force |
| Capability activation | A recorded link from one outcome to one Core capability |
| Execution receipt | An executor's attributed claim of an external act |

A result is not authority; authority is not execution. An outcome attestation
never enforces anything, an activated capability remains authority only under
its own Core profile, and an execution receipt is an attributed claim, not
protocol proof of an external effect.

## 2. Profile and bounds

The profile tuple is `['ion.civic-open-decisions', 0, 1]` on the permanent Ion
event envelope, wire version `[0, 0]`. Every event has a non-null IdentityId
issuer and signing KeyId, per-key sequence/predecessor continuity with null
predecessor exactly at sequence zero, signed scope equal to one exact
`ion.dev-namespace@0.3` NamespaceId, empty blob references, extensions and
transport hints, and a canonical CBOR body of at most 8 KiB inside an event of
at most 64 KiB. All profile text is non-empty printable ASCII within the
field-specific bound. All times are descriptive safe integers that MUST NOT
open or close voting, select a rule, settle a conflict, establish eligibility
or order evidence.

The proposed reducer limit is 256 decision events and 2 MiB aggregate, with
at most 32 live proposals, 64 electorate members per snapshot, one vote per
member per proposal, and 8 challenges per proposal in one namespace.

The closed event set is:

```text
decision.authority.grant
decision.authority.revoke
procedure.publish
proposal.create
proposal.amend
proposal.freeze
electorate.snapshot
vote.cast
outcome.attest
challenge.submit
challenge.resolve
capability.activate
execution.receipt
```

## 3. Officer administrative authority

The current authoritative `ion.dev-namespace@0.3` controller may issue a
direct administrative grant to one IdentityId and one distinct
Core-delegated device key. The exact action codes are `conduct=0`
(`procedure.publish`, `proposal.create`, `proposal.amend`,
`proposal.freeze`, `electorate.snapshot`), `attest=1` (`outcome.attest`),
`resolve=2` (`challenge.resolve`) and `execute=3` (`capability.activate`,
`execution.receipt`). Actions are a non-empty sorted subset; scope is the
exact NamespaceId; `expires_at_ms` MUST be null in authoritative 0.1
evidence; and the grant carries its own nonce and the exact current
namespace controller-state EventId.

The grantee key is Core-delegated for exactly the event kinds corresponding
to its action set and may not be a user root, namespace bootstrap/controller,
provider, release, directory, bootstrap-distribution or TLS key. Reuse
across roles makes the grant non-authoritative. An officer holding both
`conduct` and `resolve` for one proposal MUST be disclosed in every
projection as `role_concentration`; a community instrument may require
distinct humans for those roles and software cannot verify human
distinctness.

The current controller may revoke an administrative grant. A revoked grant
cannot authorise an unconfirmed or later action. Revocation does not rewrite
a previous controller-confirmed state transition.

## 4. Causal confirmation

Every administrative action carries the exact expected decision-state
digest. A direct controller action applies only against that state. A
delegated action remains a proposal until confirmed.

An action signed directly by the exact current namespace controller is
self-confirming on its settled controller signer chain. An action signed by
an administrative grantee is only a proposal until a settled
controller-confirmed action references:

```text
action_EventId
administrative_grant_EventId
expected_controller_state_EventId
expected_rules_digest
expected_decision_state_digest
resulting_decision_state_digest
confirmation_nonce
```

The confirmation is the effect point. The state digest is over the
deterministic projection preimage and selected effective-event frontier; its
exact encoding is an implementation-hold dependency in section 15. A stale
or conflicting controller/decision state, missing confirmation, incorrect
result digest, conflicting successors or confirmation after revocation
preserves evidence without changing state. Two non-identical successors from
one expected state preserve a conflict; authored time, provider receipt time,
local time and EventId order never choose between them or substitute for
confirmation.

## 5. Procedure publication

A `procedure.publish` action contains exactly:

```text
procedure_id_text_1_to_96
version                # 1..65535
kind                   # ordinary=0 or constitutional=1
counting               # for_against_abstain=0, the only 0.1 method
minimum_for_votes      # 0..64
require_majority       # bool
challenge_closure      # by_resolution=0, the only 0.1 method
appeal_route           # {sha256, byte_length} byte-matching one route in the community descriptor
activation_time_ms     # descriptive only
```

The procedure is the closed counting rule. Evaluation consumes exactly the
settled vote set of one frozen proposal and is passed if and only if the
`for` count is at least `minimum_for_votes` and, when `require_majority` is
true, the `for` count exceeds the `against` count. Abstentions never count.
Evaluation has no I/O, script, model call, clock, randomness, environment
value, arrival-order input, or hidden aggregation. A constitutional
procedure additionally records that its subject text is a constitution
proposal; it does not make the text legally effective, and no Ion
constitution is ratified by this profile's existence.

A procedure version is immutable once used by a frozen proposal. Amendment
creates a new version; it never re-evaluates a settled outcome.

## 6. Proposal lifecycle

`proposal.create` names one procedure EventId and version, one subject
digest `{sha256, byte_length}`, a display title of at most 96 printable
ASCII bytes, and one electorate-snapshot EventId. `proposal.amend` names the
proposal and carries a new subject digest and title; it is valid only before
freeze on the same state chain. `proposal.freeze` names the proposal and
carries the expected decision-state digest; the freeze is the counting
point. The resulting state digest deterministically includes the settled
vote set, and a vote that is not part of that preimage is not counted.

A frozen proposal never reopens. Correcting a subject after freeze requires
a new proposal. A proposal whose electorate snapshot is superseded by a
later membership event is not invalidated; the snapshot is the recorded
electorate forever.

## 7. Electorate snapshot

An `electorate.snapshot` action contains exactly:

```text
membership_state_event_id
membership_state_digest
electorate_count   # 0..64
snapshot_nonce_bstr32
```

The electorate is the set of identities with active `ion.civic-membership@0.1`
membership in the exact namespace at the membership-state frontier named by
`membership_state_event_id` and `membership_state_digest`. This section is
the closed B-family consumption of the membership projection required by
that profile's implementation hold: one snapshot, one frontier, one
deterministic roster. The reducer reconstructs the roster from membership
evidence at that exact state; the snapshot body itself never embeds the
roster.

A snapshot whose named membership state is missing, conflicting or outside
the namespace preserves pending evidence and cannot ground a proposal. A
vote is eligible only from a member of the snapshot of the proposal it
names; membership acquired later never retroactively joins a recorded
electorate.

## 8. Open attributable participation

A member casts `vote.cast` with a distinct Core-delegated voting-device key
for exactly this event kind. The body contains:

```text
proposal_EventId
member_IdentityId
voting_device_KeyId
choice             # for=0, against=1, abstain=2
vote_nonce_bstr32
```

The outer Ion signature is the vote. Only the member's own key may cast it;
a controller, officer, provider, default setting or terms hyperlink cannot
vote on a person's behalf. One settled vote per member per proposal spends
that member's vote. A second non-identical vote for the same member and
proposal is `vote_spend_conflict`; no arrival order or EventId ordering
selects the winner. Repeating byte-identical evidence is a duplicate.

A vote is counted only if the member is in the proposal's electorate, the
vote is part of the frozen state preimage, the proposal is not yet frozen or
named the same pre-freeze state, and the member's membership is active at
the snapshot frontier. Otherwise the vote is preserved evidence with the
applicable reason and never changes an attested tally.

Votes are public affiliation and opinion metadata wherever published.
Coercion resistance, receipt-freeness and ballot secrecy are **not claimed
and not provided** by this profile; they are the D-family's subject and
require its independent review before any implementation exists.

## 9. Outcome attestation

`outcome.attest` requires the `attest` authority and names one frozen
proposal, one procedure EventId, the exact settled vote counts
(`for_count`, `against_count`, `abstain_count`), one `passed` boolean, and a
descriptive time. It is accepted only when the counts and `passed`
byte-match the deterministic procedure evaluation over the frozen state's
counted vote set. Any mismatch is `tally_mismatch` and rejects.

The attestation is an attributed record of the deterministic tally. It is
not authority until a capability activation references it, not enforcement,
and not provider adoption. An amendment to the procedure after freeze never
re-evaluates a settled outcome. At most one settled outcome per frozen
proposal exists; competing attestations preserve conflict.

## 10. Challenge, resolution and remedy

Any member of the proposal's electorate may sign `challenge.submit` with a
Core-delegated key of that IdentityId. It names the outcome, a statement
digest and the requested remedy. A challenge is preserved evidence; it does
not void the outcome by itself.

`challenge.resolve` requires the `resolve` authority, names exactly one
challenge, and has one outcome. `uphold=0` leaves the outcome effective and
closes that challenge. `remand=1` records a remand reason and permits only
a new resolution referencing the remand; it does not change the outcome.
`void=2` records that the outcome is set aside as current authority; a new
`outcome.attest` for the same proposal must reference the void resolution,
and history is never rewritten — all attestations remain preserved. A
resolved challenge is never re-resolved; a new challenge requires new
grounds.

The community governance instrument requires a human resolver distinct from
the human whose action is challenged; software cannot infer human identity
or independence from a key.

## 11. Bounded capability activation and execution receipts

`capability.activate` requires the `execute` authority and names one
settled outcome, one Core capability EventId, and the exact activation scope
it grants. It is valid only when the capability independently reconstructs
as authority for the named identity under its own Core profile, the outcome
passed, and the activation scope is no broader than the procedure's
declared capability activation rules digest permits. Every attenuation
rule of the Core capability algebra applies; a civic activation may never
expand a capability beyond its Core authority.

`execution.receipt` names one capability activation, an executed-action
digest `{sha256, byte_length}`, an executor identifier of at most 96
printable ASCII bytes, and a descriptive time. The receipt is the executor's
attributed claim that the named external act occurred. It is not protocol
proof of the external world, not an oracle, and not authority; no capability
derives from a receipt.

## 12. Privacy, correlation and service boundary

Vote, challenge and candidacy evidence is public opinion and affiliation
metadata wherever published. Clients must disclose this before signing.
Participation, standing, moderation outcome, review or future governance
standing is never sold in proportion to money, donations, infrastructure,
popularity or service history.

No provider, directory, database or first-party service is a dependency of
tallying or reconstruction. A provider hosting decision events may not alter
counts, hide challenges without trace, or project service refusal as
community censure. Bearer secrets, recovery material and private appeal
statements are never embedded or logged.

## 13. Continuity

Portable reconstruction requires exact Core identity/delegation evidence,
`ion.dev-namespace@0.3` genesis/constitution/controller evidence, the
complete membership closure of every electorate snapshot frontier, every
selected decision event and signer predecessor, administrative
grant/revocation and confirmation, and the exact procedure, proposal and
subject digests. The Catastrophic Exit Test applies unchanged: all of it is
reconstructible from public bytes without project infrastructure. No current
continuity version carries this complete closure; until an additive carrier
and independent replay exist, profile events are not eligible for
implementation or a portability claim.

## 14. Closed result boundary

Structural or cryptographic failures reject. Missing dependencies preserve
pending evidence; competing signer/controller/vote-spend frontiers preserve
conflict. The closed semantic reasons are:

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
decision_state_stale
decision_state_conflict
administrative_grant_missing
administrative_grant_revoked
action_confirmation_missing
action_confirmation_conflict
result_digest_mismatch
role_concentration
procedure_missing
procedure_version_mismatch
proposal_missing
proposal_amended
proposal_frozen
proposal_conflict
electorate_missing
electorate_state_missing
electorate_state_conflict
electorate_member_ineligible
vote_spend_conflict
vote_after_freeze
tally_mismatch
outcome_missing
outcome_conflict
challenge_missing
challenge_resolved
challenge_conflict
capability_authority_missing
capability_scope_exceeded
execution_receipt_orphaned
continuity_unsupported
```

Only `accept_authority_within_scope` may change projected decision state.
`accept_without_authority`, `preserve_pending_evidence` and
`preserve_conflict` retain exact evidence without applying it.

## 15. Implementation hold and review plan

This document deliberately has no CDDL or code. Implementation begins only
after:

1. ADR 0029 receives an attributable human decision and the Core
   dependencies it names are settled, including the executed outcomes of the
   four frozen D-series proposals;
2. `ion.civic-membership@0.1` is reconciled so the electorate consumption in
   section 7 has one defined closed interpretation over its final bytes;
3. ADR 0002 (Core/Civic membership boundary) and ADR 0003 (democratic
   profile naming) are reconciled against these bytes;
4. an exact CDDL and deterministic signing summaries are reviewed;
5. the exact decision-state digest/preimage is fixed and valid, invalid,
   conflicting, unsupported, migration and downgrade fixtures cover every
   state above, including vote-spend, freeze-race, tally-mismatch,
   electorate-frontier and void-and-reattest paths;
6. the confirmation/revocation and capability-activation models receive
   formal attenuation review against the Core capability algebra;
7. the public-attribution privacy boundary receives privacy review covering
   coerced and surveilled voters, since this profile deliberately provides
   no secrecy; and
8. accessibility reviewers can assess the actual voter-facing flow.

Until then, interfaces may use synthetic mock states only and must not sign
events under this profile ID.
