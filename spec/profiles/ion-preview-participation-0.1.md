---
document_status: proposed
profile_id: ion.preview-participation@0.1
status: proposed-unratified-semantics-only
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
owners: [unassigned]
last_reviewed: null
security_review: missing
specification_role: ion-core-profile
normativity: candidate
conformance_subjects: []
---

# Preview namespace participation profile 0.1

This semantic proposal defines an invitation-based relationship for the bounded
founder-controlled Preview namespace. It is **not implemented**, ratified, Gate
evidence, provider admission, Civic membership, standing, office, assurance or
identity authority. Implementations MUST NOT emit or accept these event kinds
until the implementation hold in section 13 is lifted.

Every client projection MUST display:

> Preview namespace participation in a development or founder-controlled
> namespace. Not verified Civic membership or democratic standing.

## 1. Permanent distinctions

The following remain separate and MUST NOT imply one another:

| Fact | Meaning |
| --- | --- |
| Ion identity | User-controlled signed identity history |
| Provider admission | One provider's bounded permission to consume its write service |
| Preview participation | The relationship defined by this profile in one namespace |
| Civic membership/standing | Future constitutionally governed Civic facts |
| Display role | Human-readable description with no authority by itself |
| Capability | Exact signed action authority within its recorded scope |
| Office | Accepted duty under a separately specified procedure |

Leaving or being removed from Preview participation changes none of the other
facts unless a separate valid event under its own profile does so.

## 2. Profile and bounds

The profile tuple is `['ion.preview-participation', 0, 1]` on the permanent Ion
event envelope. Every event has a non-null issuer and signing-key reference,
empty relationships and extensions, and signed scope equal to one exact
`ion.dev-namespace@0.3` NamespaceId. The namespace's raw Core and profile
evidence is reconstructed inside the verifier.

The proposed reducer limit is 256 participation events and 2 MiB aggregate,
with at most 64 KiB per event, 8 KiB decoded body, 64 live invitations, 64
active participations and 32 administrative grants per namespace. Text is
printable ASCII and byte-bounded until a later normalisation profile exists.

The closed event set is:

```text
participation.authority.grant
participation.authority.revoke
participation.action.confirm
invitation.issue
invitation.revoke
invitation.accept
bootstrap.receipt
participation.approve
participation.leave
participation.departure.assist
participation.remove
participation.appeal
participation.review
```

## 3. Device-specific administrative authority

The current authoritative `ion.dev-namespace@0.3` controller may issue a direct
administrative grant to one IdentityId and one distinct Core-delegated device
key. The exact action codes are `invite=0`, `approve=1`, `remove=2` and
`review=3`. Actions are a non-empty sorted subset; scope is the exact
NamespaceId; `expires_at_ms` MUST be null in authoritative 0.1 evidence; and the
grant carries its own nonce and the exact current namespace controller-state
EventId.

The grantee key is Core-delegated for exactly the event kinds corresponding to
its action set and may not be a user root, namespace bootstrap/controller,
provider, release, directory, bootstrap-distribution or TLS key. Reuse across
roles makes the grant non-authoritative.

The current controller may revoke an administrative grant. A revoked grant
cannot authorise an unconfirmed or later action. Revocation does not rewrite a
previous controller-confirmed state transition or remove a participant by
implication.

## 4. Causal confirmation

Every administrative action (`authority.grant`, `authority.revoke`,
`invitation.issue`, `invitation.revoke`, `participation.approve`,
`participation.remove` and `participation.review`) carries the exact expected
participation-state digest. A direct controller action applies only against that
state. A delegated action remains a proposal until confirmed.

An action signed directly by the exact current namespace controller is
self-confirming on its settled controller signer chain. An action signed by an
administrative grantee is only a proposal until a settled
`participation.action.confirm` from the current controller references:

```text
action_EventId
administrative_grant_EventId
expected_controller_state_EventId
expected_rules_digest
expected_participation_state_digest
resulting_participation_state_digest
confirmation_nonce
```

The confirmation is the effect point. The state digest is over the deterministic
projection preimage and selected effective-event frontier; its exact encoding is
an implementation-hold dependency in section 13. A stale or conflicting
controller/participation state, missing confirmation, incorrect result digest,
conflicting successors or confirmation after the grant is revoked preserves
evidence without changing state. Two non-identical successors from one expected
state preserve a conflict; authored time, provider receipt time, local time and
EventId order never choose between them or substitute for confirmation.

## 5. Invitation issuance and revocation

An `invitation.issue` action contains exactly:

```text
invitation_nonce_bstr32
administrative_grant_EventId_or_null
rules_sha256_bstr32
community_descriptor_sha256_bstr32
mode                    # target_identity=0 or bearer_commitment=1
target_IdentityId_or_null
bearer_secret_sha256_or_null
offered_role_text_1_to_64
offered_capability_EventIds_sorted_0_to_16
maximum_uses            # exactly 1
expires_at_ms_or_null   # authoritative 0.1 requires null
```

Target mode requires one target IdentityId and no bearer commitment. Bearer mode
requires `SHA-256('ion:preview-invitation:bearer:v0\0' || secret_bstr32)` and no
target. Bearer mode additionally requires an **empty offered capability list**:
a capability that must already be bound to a particular identity would
indirectly prebind or reveal one identity before acceptance, so no capability
may be offered in bearer mode. Capability grants follow a settled acceptance
and approval, under each capability's own profile, and may only remain equal
or attenuate. A bearer invitation with a non-empty offered capability list is
`bearer_capabilities_present` and never authorises an approval.

The 32-byte secret is transferred privately and never enters an Ion
event, public bootstrap artifact, URL log, diagnostic, repository or provider
application log.

The invitation is an offer only. `invitation.revoke` names one invitation. A
revocation on the settled state chain prevents approval on its successors. A
competing revocation and approval from one state is conflict, not time-ordered.
Revocation after a settled approval does not remove the participant; removal is
a distinct action.

The offered capability list is disclosure, not authority or duty. Every entry
must independently reconstruct as a capability for the invited identity and
declared namespace before approval. A changed role label or capability list is
a new offer and requires a new invitation and acceptance.

## 6. Exact participant countersignature

The invitee uses a distinct Core-delegated participation-device key, never a
copied key from another installation, to sign `invitation.accept` over:

```text
invitation_EventId
participant_IdentityId
participation_device_KeyId
rules_sha256_bstr32
community_descriptor_sha256_bstr32
acceptance_nonce_bstr32
bearer_redemption_commitment_or_null
```

The outer Ion signature is the countersignature. Target mode requires the issuer
IdentityId to equal the invitation target and a null redemption commitment.
Bearer mode requires:

```text
SHA-256(
  'ion:preview-invitation:redemption:v0\0' ||
  secret_bstr32 || invitation_EventId || participant_IdentityId ||
  participation_device_KeyId || acceptance_nonce_bstr32
)
```

The accept event proves the participant signed the exact invitation, rules,
community descriptor and device binding. The descriptor is the non-circular
preimage defined by `ion.community-bootstrap@0.1`; it excludes invitations and
the bootstrap envelope. Acceptance does not prove the private bearer preimage
to a public verifier and does not activate participation.

**Bootstrap package receipt (non-circular identification).** Acceptance pins
the exact invitation, rules and community-descriptor digests; it deliberately
does not bind a `BootstrapId`, because the bootstrap artifact may contain the
invitation and the invitation must not contain the bootstrap. The exact
inspected bootstrap package is identified instead by a separate receipt:
`bootstrap.receipt`, signed by the participant's participation-device key,
binding exactly:

```text
BootstrapId_32
bootstrap_sha256
bootstrap_byte_length
community_descriptor_sha256
receipt_nonce_bstr32
```

At most one settled receipt per participant is the recorded inspected package;
a later receipt on the same settled signer chain supersedes it, and
competing non-identical receipts preserve conflict as
`bootstrap_receipt_conflict`. The receipt grants no authority, changes no
participation state, and does not prove the package was trusted — only that
these exact bytes identify what was inspected. When several artifacts carry
the same community descriptor, the receipt's `BootstrapId` and digest
disambiguate; supersession and forks of the package itself follow
`ion.community-bootstrap@0.1` section 9 and never resolve within this
profile.

## 7. Approval, one-use redemption and replay

`participation.approve` references one unrevoked invitation and one matching
settled acceptance, repeats their IdentityId, device KeyId, rules and community-
descriptor digests, records whether a bearer preimage was checked privately,
and byte-matches the invitation's non-authorising display-role label and exact
sorted capability EventIds. A role or capability substitution is
`approval_terms_mismatch` and cannot activate participation. Acceptance of a
capability offer grants no office, duty, contract or representation; each
capability remains authority only under its own profile.

The authoritative approval or its controller confirmation spends the
invitation. A second non-identical approval for the same invitation, or approvals
of competing acceptances, is `invitation_spend_conflict`; no arrival order or ID
ordering selects a participant. Repeating byte-identical evidence is a duplicate.
An approval cannot manufacture a publication/moderation capability: every
referenced capability is independently reconstructed under its own profile.

Current participation is active only after one uniquely settled approval. It
projects the accepted rules/community-descriptor digests, device key,
descriptive role, referenced capabilities and complete invitation-to-
acceptance-to-approval lineage.

## 8. Leave, removal and appeal

`participation.leave` is signed by the approved participant's current
participation-device key and names the approval. One settled leave ends the
relationship without administrator confirmation. It cannot revoke identity,
authored history or unrelated capabilities; any community capability cleanup is
reported separately.

`participation.remove` requires the exact `remove` authority, names the approval,
a reason reference `{sha256, byte_length, visibility}` and a human appeal-route
reference `{sha256, byte_length}` that byte-matches one exact route in the
accepted community descriptor. Retrieval hints for that route are
unauthoritative but must remain available through the bootstrap package. The
action becomes effective only under section 4 and ends only Preview
participation. Referenced publication or moderation capabilities remain
authority until explicit revocation under their own profile; until then the
projection reports `capability_cleanup_pending`.

The removed identity may sign `participation.appeal` with the approved device
key or any other current Core-delegated key of that same IdentityId authorised
for this event kind. It names the removal, statement digest and requested
remedy. Loss or revocation of every usable device key does not remove the human
appeal route: the pilot instrument may receive an out-of-band human appeal, and
the review then binds its exact digest and length while reporting
`appeal_attribution_external`, never a participant signature.

**Lost-key departure assistance.** A person who has lost every usable device
key and wants to leave has the same human-assistance guarantee without any
fabricated signature. `participation.departure.assist` is an administrative
action under the exact `remove` action code and the section 4 confirmation
rules. It binds the settled approval EventId, the departing person's
IdentityId, an assistance-request evidence reference `{sha256, byte_length,
visibility}`, and the human appeal route byte-matching the accepted community
descriptor. The action is signed by the administrator's own authorised key and
records **the administrator's attributable action** with reason
`assistance_attribution_external`; it MUST NOT embed, simulate or derive any
signature of the departing person, and the departing person's consent lives in
the out-of-band assistance request, not in the Ion evidence. One settled
assisted departure ends participation exactly as a leave does: it cannot
revoke identity, authored history or unrelated capabilities, and it preserves
the same appeal route and out-of-band appeal machinery as a removal. An
assisted departure is distinct from `participation.remove` and is displayed as
such; it carries no fault implication about the departing person.

A `participation.review` requires separate `review` authority, names the
removal and exactly one of a signed appeal EventId or an external appeal-record
reference, and has one outcome. `uphold=0` leaves the removal effective and
closes that review. `remand=1` leaves the removal effective, records the remand
reason, and permits only a new review that references the remand; it does not
silently restore. `restore=2` reactivates the same approval but does not restore
separately revoked capabilities. Every review preserves earlier events. The
pilot governance instrument additionally requires a human reviewer distinct
from the human whose action is appealed; software cannot infer human identity or
independence from a key.

## 9. Expiry and observation

Version 0.1 defines no effective-time observation event. An administrative grant
or invitation with non-null expiry is structurally attributable but uses
`accept_without_authority` and reason `expiry_unverified`. It cannot authorise an
action or approval. Authored time, a provider clock, receipt time or verifier
wall clock cannot activate or expire authority.

A future observed-expiry design requires a new profile version. It MUST NOT
silently activate existing 0.1 bytes.

## 10. Privacy and service boundary

Participation evidence is public affiliation metadata wherever published.
Clients must disclose this before signing. Rules and bootstrap artifacts must
state audience, retention, providers, funding and appeal. Bearer secrets,
provider admissions, recovery material, private contact routes and private
appeal evidence are never embedded or logged.

Provider admission may be issued after approval but is neither proof nor a
dependency of participation. Provider revocation may stop writes at that
provider only. A provider must not project service refusal as removal from the
namespace.

## 11. Continuity

Portable reconstruction requires exact Core identity/delegation evidence,
`ion.dev-namespace@0.3` genesis/constitution/controller evidence, every selected
participation event and signer predecessor, administrative grant/revocation and
confirmation, the settled bootstrap receipt, plus the exact
rules/community-descriptor digest, bootstrap artifact and referenced
capability events. Invitation bearer secrets and provider admissions are
excluded.

No current continuity version carries this complete closure. Until an additive
carrier and independent replay exist, profile events are not eligible for
implementation or a portability claim.

## 12. Closed result boundary

Structural or cryptographic failures reject. Missing dependencies preserve
pending evidence; competing signer/controller/invitation-spend frontiers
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
participation_state_stale
participation_state_conflict
administrative_grant_missing
administrative_grant_revoked
action_confirmation_missing
action_confirmation_conflict
result_digest_mismatch
invitation_missing
invitation_revoked
invitation_target_mismatch
invitation_spent
invitation_spend_conflict
bearer_capabilities_present
acceptance_missing
acceptance_conflict
approval_terms_mismatch
bootstrap_receipt_conflict
rules_digest_mismatch
community_descriptor_digest_mismatch
bearer_preimage_unverified
expiry_unverified
participation_inactive
capability_cleanup_pending
assistance_attribution_external
appeal_missing
appeal_route_mismatch
appeal_attribution_external
review_conflict
continuity_unsupported
```

Only `accept_authority_within_scope` may change projected participation state.
`accept_without_authority`, `preserve_pending_evidence` and
`preserve_conflict` retain exact evidence without applying it.

## 13. Implementation hold and review plan

This document deliberately has no CDDL or code. Implementation begins only
after:

1. ADR 0022 and all foundational dependencies receive attributable human
   decisions;
2. an exact CDDL and deterministic signing summaries are reviewed;
3. the exact participation-state digest/preimage is fixed and valid, invalid,
   conflicting, unsupported, migration and downgrade fixtures cover every state
   above;
4. the confirmation/revocation model receives formal attenuation review;
5. an additive continuity carrier is specified; and
6. privacy, accessibility, security and legal reviewers can assess the actual
   participant-facing flow.

Until then, interfaces may use synthetic mock states only and must not sign
events under this profile ID.
