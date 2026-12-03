---
document_status: proposed
profile_id: ion.civic-offices@0.1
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

# Ion Civic offices profile 0.1

This semantic proposal defines the third Ion Civic vertical: offices,
constrained delegation and attributable succession in one community namespace.
It is the C-family slice of the Civic construction order
([ADR 0029](../../decisions/architecture-decision-records/0029-civic-suite-construction-order.md))
and is **not implemented, ratified, Gate evidence, employment, legal
representation, personhood transfer, or identity authority**. Implementations
MUST NOT emit or accept these event kinds until the implementation hold in
section 14 is lifted.

Every client projection MUST display:

> Community office in one Ion namespace. A duty record, not employment or
> representation, and never an identity.

## 1. Permanent distinctions

The following remain separate and MUST NOT imply one another:

| Fact | Meaning |
| --- | --- |
| Membership | The `ion.civic-membership@0.1` community relationship |
| Office definition | A recorded duty with bounded action codes and a term bound |
| Appointment | An attributed offer of one office under one authorizing decision |
| Acceptance | The officer's own countersignature of that appointment |
| Delegation | An attenuation of one office holder's action codes to another identity |
| Recusal | An office holder's self-authored refusal to act in one scope |
| Recall | A community act ending one appointment |
| Succession | Transfer of one office, never of a person's identity or keys |

An office never confers membership, standing, assurance or a capability
outside its recorded action codes. No successor inherits a person's
identity; succession transfers the duty record only. Holding an office is
public affiliation metadata wherever published.

## 2. Profile and bounds

The profile tuple is `['ion.civic-offices', 0, 1]` on the permanent Ion
event envelope, wire version `[0, 0]`. Every event has a non-null IdentityId
issuer and signing KeyId, per-key sequence/predecessor continuity with null
predecessor exactly at sequence zero, signed scope equal to one exact
`ion.dev-namespace@0.3` NamespaceId, empty blob references, extensions and
transport hints, and a canonical CBOR body of at most 8 KiB inside an event of
at most 64 KiB. All profile text is non-empty printable ASCII within the
field-specific bound. All times are descriptive safe integers that MUST NOT
end a term, settle a conflict, establish eligibility or order evidence.

The proposed reducer limit is 256 office events and 2 MiB aggregate, with at
most 16 defined offices, 8 concurrent holders per office, 32 live delegations
and 8 recorded recusals per holder in one namespace.

The closed event set is:

```text
office.authority.grant
office.authority.revoke
office.define
office.appoint
office.accept
office.recuse
office.recall
office.delegation.grant
office.delegation.revoke
office.key.rotate
office.acting.appoint
office.succeed
```

## 3. Officer administrative authority

The current authoritative `ion.dev-namespace@0.3` controller may issue a
direct administrative grant to one IdentityId and one distinct
Core-delegated device key. The exact action codes are `define=0`
(`office.define`), `appoint=1` (`office.appoint`, `office.acting.appoint`,
`office.succeed`), `recall=2` (`office.recall`) and `delegate=3`
(`office.delegation.grant`, `office.delegation.revoke`). Actions are a
non-empty sorted subset; scope is the exact NamespaceId; `expires_at_ms`
MUST be null in authoritative 0.1 evidence; and the grant carries its own
nonce and the exact current namespace controller-state EventId.

The grantee key is Core-delegated for exactly the event kinds corresponding
to its action set and may not be a user root, namespace bootstrap/controller,
provider, release, directory, bootstrap-distribution or TLS key. Reuse
across roles makes the grant non-authoritative. The controller may revoke a
grant; revocation does not rewrite a previous controller-confirmed state
transition or vacate an office by implication.

## 4. Causal confirmation

Every administrative action (`authority.grant`, `authority.revoke`,
`office.define`, `office.appoint`, `office.recall`,
`office.delegation.grant`, `office.delegation.revoke`,
`office.acting.appoint` and `office.succeed`) carries the exact expected
office-state digest. A direct controller action applies only against that
state. A delegated action remains a proposal until confirmed.

An action signed directly by the exact current namespace controller is
self-confirming on its settled controller signer chain. An action signed by
an administrative grantee is only a proposal until a settled
controller-confirmed action references:

```text
action_EventId
administrative_grant_EventId
expected_controller_state_EventId
expected_rules_digest
expected_office_state_digest
resulting_office_state_digest
confirmation_nonce
```

The confirmation is the effect point. The state digest is over the
deterministic projection preimage and selected effective-event frontier; its
exact encoding is an implementation-hold dependency in section 14. A stale
or conflicting controller/office state, missing confirmation, incorrect
result digest, conflicting successors or confirmation after revocation
preserves evidence without changing state. Two non-identical successors from
one expected state preserve a conflict; authored time, provider receipt
time, local time and EventId order never choose between them or substitute
for confirmation.

## 5. Office definition

An `office.define` action contains exactly:

```text
office_id_text_1_to_96
version                # 1..65535; a version in use by a live appointment is immutable
duty_description_digest  # {sha256, byte_length}
action_codes           # sorted non-empty subset of the community's recorded office action vocabulary
term_bound_ms          # descriptive maximum term; never time-computed authority
recall_procedure_digest # {sha256, byte_length} of the authorizing recall rule
vacancy_rule           # acting_permitted=0 or succession_required=1
appeal_route           # {sha256, byte_length} byte-matching one route in the community descriptor
```

An office definition binds its action vocabulary as disclosure of bounded
duty. It grants no authority by itself; every authority event still requires
its own Core capability or delegation proof. `vacancy_rule` fixes what may
happen when the office becomes vacant: an acting appointment, or an
immediate succession requirement.

## 6. Appointment and acceptance

An `office.appoint` action names one office definition and version, one
candidate IdentityId, one authorizing settled passed
`ion.civic-open-decisions@0.1` outcome EventId, a descriptive term end and
an appointment nonce. The authorizing outcome MUST name this appointment as
its subject; a founder-mode appointment without a B-family outcome is not
permitted — the initial namespace controller's authority derives from
`ion.dev-namespace@0.3` genesis, not from this profile.

The appointment is an offer only. The candidate becomes holder only after
signing `office.accept` with a distinct Core-delegated office-device key for
exactly this event kind. The body contains:

```text
appointment_EventId
officer_IdentityId
office_device_KeyId
office_id_and_version
acceptance_nonce_bstr32
```

The outer Ion signature is the acceptance. **No one may be forced into
office; an appointment without a matching settled acceptance never takes
effect.** One settled acceptance spends the appointment; a second
non-identical acceptance is `appointment_spend_conflict`. A defined office
holds at most its `concurrency` bound of settled accepted holders.

## 7. Recusal, recall and appeal

`office.recuse` is signed by the office holder's current device key and
names the appointment and an explicit recusal scope digest
`{sha256, byte_length}`. One settled recusal takes effect without
confirmation. It cannot be reversed by a third party; a later holder-signed
event may narrow its recorded scope prospectively. Recusal never removes
the holder from office.

`office.recall` requires the `recall` action code, names the appointment,
the settled B-family outcome authorizing the recall, a reason reference
`{sha256, byte_length, visibility}` and the appeal route from the office
definition. Recall ends the appointment, never the identity, membership or
authored history. An appeal of a recall is a `membership.appeal`-style
member-signed challenge routed through the B-family challenge procedure on
the authorizing outcome; this profile adds no separate appeal event kind.

## 8. Constrained delegation

An office holder with `delegate` authority or the controller may issue
`office.delegation.grant` naming the holder's appointment, a delegatee
IdentityId, and a **subset of the holder's own effective action codes at that
state**. Delegated authority may only remain equal or attenuate; a delegation
that names an action code the delegator does not currently hold is
`delegation_scope_exceeded` and never applies. A delegation carries its own
descriptive expiry and MUST be null in authoritative 0.1 evidence.

`office.delegation.revoke` by the delegator or a later recall of the
delegator's chain ends the delegation. Delegations do not chain: a delegate
may not further delegate in 0.1. Confirmation of delegated administrative
actions follows section 4.

## 9. Key rotation

`office.key.rotate` is signed by the holder's current office-device key and
names the appointment, the new device KeyId and a rotation nonce. The new key
must be a distinct Core-delegated key for the same IdentityId and exactly
the office event kinds of that appointment. The rotation takes effect at its
settled state; later events signed by the retired key are
`office_key_retired`. Rotation never transfers the office to another
IdentityId — that requires succession.

## 10. Acting appointments and succession

`office.acting.appoint` fills a vacancy under a definition whose
`vacancy_rule` permits it. It names the office, the acting candidate
IdentityId, the emergency grounds digest `{sha256, byte_length}`, a bounded
descriptive term and the same acceptance requirement as section 6. An acting
holder's action codes are a subset of the office's vocabulary and the acting
appointment ends automatically at the state where a settled regular
appointment for that office exists.

`office.succeed` records succession: it names the departing appointment
(which must be ended by recall, resignation-style settled recusal of duty,
or recorded unavailability), the successor appointment and its acceptance.
The successor holds the same office definition and version; **no successor
inherits a person's identity, device keys or unrelated capabilities**. A
departing holder's delegations end at the succession state.

Founder departure and total controller loss additionally require the
`ion.dev-namespace@0.3` controller-succession machinery; this profile records
the office-continuity half of that proof. The full Gate C pass condition —
every original controller removable, unavailable or deceased while the
community identity continues under a valid lineage — remains an explicitly
open closure obligation of this candidate, not a claim.

## 11. Privacy, correlation and service boundary

Office events are public affiliation metadata wherever published. Clients
must disclose this before acceptance. Duty descriptions, reasons and grounds
are digests, not raw prose. No provider, directory or first-party service is
a dependency of office reconstruction. A provider may not project service
refusal as recall. Recovery material, bearer secrets and private appeal
evidence are never embedded or logged.

## 12. Continuity

Portable reconstruction requires exact Core identity/delegation evidence,
`ion.dev-namespace@0.3` genesis/constitution/controller evidence, the
complete membership and open-decisions closures named by authorizing
outcomes, every selected office event and signer predecessor, administrative
grant/revocation and confirmation, and the exact office-definition digests.
The Catastrophic Exit Test applies unchanged: all of it is reconstructible
from public bytes without project infrastructure. No current continuity
version carries this complete closure; until an additive carrier and
independent replay exist, profile events are not eligible for implementation
or a portability claim.

## 13. Closed result boundary

Structural or cryptographic failures reject. Missing dependencies preserve
pending evidence; competing signer/controller/appointment frontiers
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
office_state_stale
office_state_conflict
administrative_grant_missing
administrative_grant_revoked
action_confirmation_missing
action_confirmation_conflict
result_digest_mismatch
office_definition_missing
office_definition_version_mismatch
office_vacancy_rule_violated
authorizing_outcome_missing
authorizing_outcome_conflict
appointment_missing
appointment_spent
appointment_spend_conflict
acceptance_missing
acceptance_conflict
holder_capacity_exceeded
office_key_retired
delegation_scope_exceeded
delegation_revoked
delegation_chain_unsupported
recusal_scope_active
acting_term_superseded
succession_dependency_missing
continuity_unsupported
```

Only `accept_authority_within_scope` may change projected office state.
`accept_without_authority`, `preserve_pending_evidence` and
`preserve_conflict` retain exact evidence without applying it.

## 14. Implementation hold and review plan

This document deliberately has no CDDL or code. Implementation begins only
after:

1. ADR 0029 receives an attributable human decision and the Core
   dependencies it names are settled, including the executed outcomes of the
   four frozen D-series proposals;
2. `ion.civic-membership@0.1` and `ion.civic-open-decisions@0.1` are
   reconciled so the authorizing-outcome consumption in sections 6, 7 and 10
   has one defined closed interpretation over their final bytes;
3. ADR 0002 (Core/Civic membership boundary) and ADR 0003 (democratic
   profile naming) are reconciled against these bytes;
4. an exact CDDL and deterministic signing summaries are reviewed;
5. the exact office-state digest/preimage is fixed and valid, invalid,
   conflicting, unsupported, migration and downgrade fixtures cover every
   state above, including rotation, succession and vacancy paths;
6. the delegation model receives formal attenuation review proving
   delegated authority can only remain equal or attenuate across every path;
7. the controller-loss succession closure receives independent review
   together with the namespace profile's succession machinery; and
8. privacy, accessibility and security reviewers can assess the actual
   office-facing flow.

Until then, interfaces may use synthetic mock states only and must not sign
events under this profile ID.
