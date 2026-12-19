---
document_status: proposed
profile_id: ion.civic-membership@0.1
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

# Ion Civic membership profile 0.1

This semantic proposal defines the first Ion Civic vertical: attributable
membership and standing records inside one community namespace. It is the
A-family slice of the Civic construction order
([ADR 0029](../../decisions/architecture-decision-records/0029-civic-suite-construction-order.md))
and is **not implemented, ratified, Gate evidence, assurance of a person,
democratic standing, office, capability, provider admission, or identity
authority**. Implementations MUST NOT emit or accept these event kinds until
the implementation hold in section 13 is lifted.

Every client projection MUST display:

> Community membership in one Ion namespace. Not verified personhood,
> assurance, democratic standing, or office.

## 1. Permanent distinctions

The following remain separate and MUST NOT imply one another:

| Fact | Meaning |
| --- | --- |
| Ion identity | User-controlled signed identity history |
| Provider admission | One provider's bounded permission to consume its write service |
| Core namespace participation | The `ion.dev-namespace@0.3` capability relationship |
| Preview participation | The `ion.preview-participation@0.1` founder-controlled relationship |
| Civic membership | The community relationship defined by this profile |
| Standing epoch | A recorded validity period of one membership fact |
| Assurance | A future witnessed community-presence procedure; deliberately absent here |
| Office | An accepted duty under a separately specified Civic procedure |
| Capability | Exact signed action authority within its own recorded scope |

Leaving or being removed from Civic membership changes none of the other
facts unless a separate valid event under its own profile does so. Membership
grants no capability; a capability named at admission is disclosure only and
remains authority solely under its own profile.

## 2. Profile and bounds

The profile tuple is `['ion.civic-membership', 0, 1]` on the permanent Ion
event envelope, wire version `[0, 0]`. Every event has a non-null IdentityId
issuer and signing KeyId, per-key sequence/predecessor continuity with null
predecessor exactly at sequence zero, signed scope equal to one exact
`ion.dev-namespace@0.3` NamespaceId, empty blob references, extensions and
transport hints, and a canonical CBOR body of at most 8 KiB inside an event
of at most 64 KiB. All profile text is non-empty printable ASCII within the
field-specific bound. All times are descriptive safe integers that MUST NOT
select a rule, settle a conflict, establish eligibility, expire authority,
or order evidence.

The namespace container is `ion.dev-namespace@0.3` because it is the only
current namespace mechanism. If a later namespace profile replaces it, this
profile requires a new version; it never silently rebinds scope.

The proposed reducer limit is 256 membership events and 2 MiB aggregate,
with at most 64 live admissions, 64 active memberships, 32 administrative
grants, and 16 recorded standing epochs per member in one namespace.

The closed event set is:

```text
membership.authority.grant
membership.authority.revoke
membership.admit
membership.join
membership.leave
membership.remove
membership.appeal
membership.review
standing.publish
standing.renew
```

## 3. Officer administrative authority

The current authoritative `ion.dev-namespace@0.3` controller may issue a
direct administrative grant to one IdentityId and one distinct
Core-delegated device key. The exact action codes are `admit=0`, `remove=1`,
`review=2` and `standing=3`. Actions are a non-empty sorted subset; scope is
the exact NamespaceId; `expires_at_ms` MUST be null in authoritative 0.1
evidence; and the grant carries its own nonce and the exact current
namespace controller-state EventId.

The grantee key is Core-delegated for exactly the event kinds corresponding
to its action set and may not be a user root, namespace bootstrap/controller,
provider, release, directory, bootstrap-distribution or TLS key. Reuse
across roles makes the grant non-authoritative.

The current controller may revoke an administrative grant. A revoked grant
cannot authorise an unconfirmed or later action. Revocation does not rewrite
a previous controller-confirmed state transition or remove a member by
implication.

## 4. Causal confirmation

Every administrative action (`authority.grant`, `authority.revoke`,
`membership.admit`, `membership.remove`, `membership.review`,
`standing.publish` and `standing.renew`) carries the exact expected
membership-state digest. A direct controller action applies only against that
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
expected_membership_state_digest
resulting_membership_state_digest
confirmation_nonce
```

The confirmation is the effect point. The state digest is over the
deterministic projection preimage and selected effective-event frontier; its
exact encoding is an implementation-hold dependency in section 13. A stale
or conflicting controller/membership state, missing confirmation, incorrect
result digest, conflicting successors or confirmation after revocation
preserves evidence without changing state. Two non-identical successors from
one expected state preserve a conflict; authored time, provider receipt time,
local time and EventId order never choose between them or substitute for
confirmation.

## 5. Admission and exact member countersignature

A `membership.admit` action contains exactly:

```text
admission_nonce_bstr32
administrative_grant_EventId_or_null
target_IdentityId
membership_rules_sha256_bstr32
community_descriptor_sha256_bstr32
offered_role_text_1_to_64
offered_capability_EventIds_sorted_0_to_16
maximum_uses            # exactly 1
expires_at_ms_or_null   # authoritative 0.1 requires null
```

Admission is an offer only. It names one target identity; this profile has
no bearer admission. The offered capability list is disclosure, not
authority or duty. A changed role label or capability list is a new offer and
requires a new admission and acceptance. The admission may be revoked like an
invitation; revocation after a settled join does not remove the member.

The invited person uses a distinct Core-delegated membership-device key,
never a copied key from another installation, to sign `membership.join` over:

```text
admission_EventId
member_IdentityId
membership_device_KeyId
membership_rules_sha256_bstr32
community_descriptor_sha256_bstr32
join_nonce_bstr32
```

The outer Ion signature is the countersignature. Target mode requires the
issuer IdentityId to equal the admission target. The join event proves the
member signed the exact admission, rules, community descriptor and device
binding. **No one may become a member without this countersignature; a
controller, officer, provider, default setting or terms hyperlink cannot
consent on a person's behalf.**

## 6. Membership activation and spend conflict

Membership is active only after one uniquely settled, unrevoked admission and
one matching settled join that repeat each other's IdentityId, device KeyId,
rules and community-descriptor digests byte-for-byte. A role or capability
substitution is `admission_terms_mismatch` and cannot activate membership.

The authoritative admission or its controller confirmation spends the offer.
A second non-identical join for the same admission, or joins of competing
admissions for one person, is `admission_spend_conflict`; no arrival order or
EventId ordering selects a member. Repeating byte-identical evidence is a
duplicate. Rejoining after leaving requires a new admission and join.

The active membership projects the accepted rules/community-descriptor
digests, device key, descriptive role, referenced capabilities and complete
admission-to-join lineage.

## 7. Leave, removal and appeal

`membership.leave` is signed by the member's current membership-device key
and names the settled join. One settled leave ends the relationship without
officer confirmation. It cannot revoke identity, authored history or
unrelated capabilities; any separately granted Civic capability cleanup is
reported separately.

`membership.remove` requires the exact `remove` authority, names the settled
join, a reason reference `{sha256, byte_length, visibility}` and a human
appeal-route reference `{sha256, byte_length}` that byte-matches one exact
route in the accepted community descriptor. The action becomes effective only
under section 4 and ends only Civic membership. Referenced capabilities remain
authority until explicit revocation under their own profile; until then the
projection reports `capability_cleanup_pending`.

The removed or refused person may sign `membership.appeal` with the
membership-device key or any other current Core-delegated key of that same
IdentityId authorised for this event kind. It names the removal (or the
admission refusal boundary), statement digest and requested remedy. Loss or
revocation of every usable device key does not remove the human appeal
route: a community instrument may receive an out-of-band human appeal, and
the review then binds its exact digest and length while reporting
`appeal_attribution_external`, never a member signature.

## 8. Review

A `membership.review` requires separate `review` authority, names the
contested removal and exactly one of a signed appeal EventId or an external
appeal-record reference, and has one outcome. `uphold=0` leaves the removal
effective and closes that review. `remand=1` leaves the removal effective,
records the remand reason, and permits only a new review that references the
remand; it does not silently restore. `restore=2` reactivates the same
membership but does not restore separately revoked capabilities. Every
review preserves earlier events. A community governance instrument requires a
human reviewer distinct from the human whose action is appealed; software
cannot infer human identity or independence from a key.

## 9. Standing epochs, expiry and observation

`standing.publish` is an administrative action under the `standing` code
binding one member IdentityId, an epoch nonce, a standing-kind label of at
most 64 printable ASCII bytes, a descriptive `expires_at_ms`, and at most
eight sorted unique evidence digests. `standing.renew` names the immediately
prior settled epoch EventId for the same member and carries a new epoch nonce
and descriptive expiry.

Standing epochs are recorded facts, not time-computed authority. This profile
defines no observation or effective-time procedure: a recorded expiry is
descriptive, the reducer never expires, activates or ranks standing from
elapsed time, and no event in this profile gains or loses authority from a
wall clock, provider clock or authored time. A consumer asserting that
standing is current does so under its own separately stated rule; profile
authority never derives from that assertion. A lapsed epoch never
auto-revokes membership; membership ends only by leave or remove.

The per-member epoch chain is the linear sequence of uniquely settled
`standing.publish`/`standing.renew` events. Two settled successors naming one
prior epoch preserve a conflict; neither becomes the recorded current epoch
until a later settled renew resolves the fork explicitly. Renewal across a
membership gap is `membership_inactive` and preserves evidence without
applying.

## 10. Privacy, correlation and service boundary

Membership evidence is public affiliation metadata wherever published.
Clients must disclose this before signing. Rules and community descriptors
must state audience, retention, providers, funding and appeal. Standing
bodies carry bounded digests only; raw assurance evidence, contact details,
identity keys, recovery material and private appeal statements are never
embedded or logged.

This profile asserts nothing outside its one namespace scope and creates no
universal registry, no cross-community identifier and no global member
enumeration. Plain IdentityIds remain linkable across communities by an
observer who collects both communities' public evidence; correlation
resistance of credentials is a future assurance-epoch property (ADR 0029
slice 2) and is explicitly not claimed here.

Provider admission may be issued after activation but is neither proof nor a
dependency of membership. Provider revocation may stop writes at that
provider only. A provider must not project service refusal as removal from
the community.

## 11. Continuity

Portable reconstruction requires exact Core identity/delegation evidence,
`ion.dev-namespace@0.3` genesis/constitution/controller evidence, every
selected membership event and signer predecessor, administrative
grant/revocation and confirmation, and the exact rules/community-descriptor
digest and referenced bootstrap artifact. The Catastrophic Exit Test applies
unchanged: all of it is reconstructible from public bytes without project
infrastructure. No current continuity version carries this complete closure;
until an additive carrier and independent replay exist, profile events are
not eligible for implementation or a portability claim.

## 12. Closed result boundary

Structural or cryptographic failures reject. Missing dependencies preserve
pending evidence; competing signer/controller/admission-spend frontiers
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
membership_state_stale
membership_state_conflict
administrative_grant_missing
administrative_grant_revoked
action_confirmation_missing
action_confirmation_conflict
result_digest_mismatch
admission_missing
admission_revoked
admission_target_mismatch
admission_spent
admission_spend_conflict
admission_terms_mismatch
join_missing
join_conflict
membership_inactive
capability_cleanup_pending
appeal_missing
appeal_route_mismatch
appeal_attribution_external
review_conflict
standing_epoch_missing
standing_epoch_conflict
expiry_unverified
continuity_unsupported
```

Only `accept_authority_within_scope` may change projected membership state.
`accept_without_authority`, `preserve_pending_evidence` and
`preserve_conflict` retain exact evidence without applying it.

## 13. Implementation hold and review plan

This document deliberately has no CDDL or code. Implementation begins only
after:

1. ADR 0029 receives an attributable human decision and the Core
   dependencies it names are settled, including the executed outcomes of the
   four frozen D-series proposals;
2. ADR 0002 (Core/Civic membership boundary) and ADR 0003 (democratic
   profile naming) are reconciled against these bytes;
3. an exact CDDL and deterministic signing summaries are reviewed;
4. the exact membership-state digest/preimage is fixed and valid, invalid,
   conflicting, unsupported, migration and downgrade fixtures cover every
   state above;
5. the confirmation/revocation model receives formal attenuation review
   against the Core capability algebra;
6. the B-family electorate consumption is specified so the projected
   membership set has one defined closed interpretation; and
7. privacy, accessibility, security and legal reviewers can assess the actual
   member-facing flow.

Until then, interfaces may use synthetic mock states only and must not sign
events under this profile ID.
