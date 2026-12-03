---
document_status: proposed
profile_id: ion.dev-namespace@0.3
status: proposed-unratified-local-same-project-candidate
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
owners: [unassigned]
last_reviewed: 2026-08-20
security_review: missing
specification_role: ion-core-profile
normativity: candidate
conformance_subjects: [rust-core, wasm-binding, typescript-sdk, rust-provider-role, node-provider-role]
requirements:
  - ION-CON-002
  - ION-CON-004
  - ION-CON-008
  - ION-CON-012
  - ION-CON-013
  - ION-CON-014
  - ION-CON-015
  - ION-CON-016
  - ION-CON-028
  - ION-CON-053
  - ION-CON-055
  - ION-ENG-003
  - ION-ENG-004
  - ION-ENG-011
  - ION-ENG-017
  - ION-ENG-036
  - ION-ENG-039
review_requirements:
  - ION-REV-FM-002
---

# Attenuating founder-controlled namespace profile 0.3

This is a **Proposed / Unratified** Gate 6 successor with one local Rust Core
signer/reducer authority proof and a bounded same-project WASM/SDK/provider
preservation slice. It closes one finite authority language for review and
implementation. It is not Gate passage, authority parity, independent
interoperability, democratic governance, Civic authority, or production
authority.

Every projection and client surface MUST display exactly:

> Development or founder-controlled namespace. Not Ion Democratic Community
> Profile conformant.

It encodes no voting, Civic membership or standing, money movement, coercive
power, irreversible external action, threshold control, emergency recovery, or
authority inferred from payment.

## 1. Version and migration boundary

The profile tuple is exactly `['ion.dev-namespace', 0, 3]`. Version 0.3 uses
wire `[0,0]`, the signed envelope in `spec/events.md`, Ion EventIds, Core
IdentityIds and identity-scoped KeyIds.

No 0.1 component or 0.2 event is a 0.3 event, grant, controller state,
predecessor, or capability proof. Implementations MUST NOT relabel, rehash,
re-sign, or reinterpret earlier bytes. Migration issues a new 0.3 genesis and
new grants. Earlier evidence may be preserved or referenced outside this
profile, but it grants no 0.3 authority. There is no automatic state migration
or downgrade path.

## 2. Closed wire surface and bounds

The complete event set is:

```text
namespace.genesis
namespace.amend
namespace.controller-succeed
capability.grant
capability.revoke
capability.exercise
```

Every event has non-null `issuer_identity` and `signing_key_ref`, relationships
`[]`, critical extensions `[]`, and optional extensions `[]`. Signed `scope` is
null only for genesis; every other event names the exact NamespaceId. Proof IDs
are sorted and unique. Each kind has exactly the proof dependencies stated in
section 5; extra or omitted proofs invalidate the event. The wire array is the
sorted unique set-union of those dependencies, so one EventId that serves two
roles (for example genesis as both initial constitution and controller state)
appears once.

The verifier accepts at most 256 profile events, 2 MiB aggregate profile-event
bytes, 65,536 bytes per event, and 8,192 decoded body bytes. A capability
lineage contains at most five grants: one root plus at most four children. Text
lengths are UTF-8 byte lengths.

NamespaceId is:

```text
SHA-256('ion:namespace:id:v0.3\0' || namespace_genesis_EventId)
```

Input order, authored time, provider arrival, local wall time, labels, and
EventId lexical order never select authority or a winner.

## 3. Dedicated Core signer keys

Every profile signer is an exact direct Core `key.delegate` key. Its delegation
MUST be uniquely authoritative under internally reconstructed `ion.core@0.1`,
settled, unrevoked, and have `expires_at_ms = null`. The reducer consumes exact
raw Core bytes; a caller-made Core projection is not authority.

Keys are role-dedicated:

| Role | Exact permitted-kind set | Core scope |
| --- | --- | --- |
| bootstrap | `namespace.genesis` | null |
| controller | `capability.grant`, `capability.revoke`, `namespace.amend`, `namespace.controller-succeed` | NamespaceId |
| grantee delegation | `capability.grant` | NamespaceId |
| grantee exercise | `capability.exercise` | NamespaceId |

No role key may have an additional permitted kind. A KeyId MUST NOT occupy more
than one role in the namespace. Every controller KeyId occurs in exactly one
controller state. Every grantee delegation or exercise KeyId occurs in exactly
one otherwise-valid grant, and the two keys in a grant MUST differ. Reuse makes
every affected state or grant non-authoritative; EventId order never chooses
one.

The bootstrap signer begins at sequence zero with null predecessor. Each
controller, grantee-delegation, and exercise key independently begins its
profile signer chain at sequence zero with null predecessor. Later events use
the permanent signer-chain rules. Missing predecessors remain pending. An event
is settled only when it is an ancestor of every known head for that signer key.
It remains settled if a later fork occurs above it; branch-only events preserve
conflict and do not erase their common causal prefix.

## 4. Constitution and controller state

Genesis is the first constitution record and initial controller-state record.
It fixes the founder IdentityId, initial controller IdentityId and KeyId,
controller attribution, and mandatory warning. In this founder-controlled
profile the initial controller IdentityId MUST equal the founder issuer.

`namespace.amend` is a compare-and-swap transition over one exact settled
constitution record. All otherwise-valid transitions naming that same expected
record form one frontier group. Exactly one candidate advances the state; two
or more conflict and none advances. Their signer order does not select a winner.
A grant or succession may name genesis or any amendment on the unique settled
constitution chain. A later amendment does not rewrite the historical meaning
of an earlier grant or succession.

`namespace.controller-succeed` is a compare-and-swap transition over one exact
settled controller-state record. Its outer Ion signature is made by the current
controller, and a separate pure-Ed25519 acceptance is made by the successor
controller key. The acceptance signs deterministic CBOR for:

```text
[
  "ion:dev-namespace:controller-accept:v0.3",
  NamespaceId,
  expected_controller_state_EventId,
  constitution_EventId,
  current_controller_IdentityId,
  current_controller_KeyId,
  successor_controller_IdentityId,
  successor_controller_KeyId,
  succession_nonce_bstr32,
  successor_attribution_text
]
```

The successor public key is taken from its exact Core delegation proof. A key
claim in the body cannot substitute for that proof. All otherwise-valid
successions naming the same expected controller state form one frontier group.
Exactly one candidate advances the state; two or more conflict and none
advances. Signer sequence, EventId order, input order, and causal ordering among
the candidates do not select a winner. A later frontier is considered only
after the preceding frontier has resolved to exactly one successor.

The successor acceptance is a proof, not an Ion event, and consumes no profile
signer sequence. The successor's first controller event therefore begins at
sequence zero with null predecessor.

The effect point is the authoritative succession EventId itself. It reads no
clock. The old controller's earlier controller events remain authoritative only
when they are ancestors of that succession on the old controller signer chain.
An old-key descendant is non-authoritative, and an old-key sibling preserves
the signer conflict. A new controller event MUST name the succession EventId as
its controller state. This exact dependency is the only cross-key ordering edge.

Succession replaces the operational controller without changing NamespaceId,
founder attribution, prior grants, constitution history, or the mandatory
warning. It is controlled handover, not total-controller-loss recovery,
threshold approval, or democratic ratification.

## 5. Exact bodies and proof sets

All maps below have exactly the shown integer members. Paths contain 1--8
lowercase ASCII segments, each 1--64 bytes and matching `[a-z0-9._-]+`.
Actions are sorted unique non-empty arrays drawn from participate=0, publish=1,
moderate=2, and sponsor=3.

### Genesis

Genesis has null scope and exactly the bootstrap Core delegation proof:

```text
{0: nonce_bstr32, 1: constitution_digest_bstr32,
 2: initial_controller_identity_id, 3: initial_controller_key_id,
 4: controller_attribution_text_1_to_128, 5: exact_mandatory_label}
```

The named initial controller key is checked when controller authority is first
used; its NamespaceId-scoped Core delegation cannot be a genesis proof because
NamespaceId depends on the genesis EventId.

### Constitution amendment

Amendment has exactly the controller Core delegation, expected constitution,
and controller-state proofs:

```text
{0: expected_previous_constitution_event_id,
 1: constitution_digest_bstr32,
 2: controller_state_event_id}
```

The signer MUST be the controller named by that state and satisfy section 4's
causal rule.

### Controller succession

Succession has exactly the current-controller Core delegation,
successor-controller Core delegation, expected controller-state, and
constitution proofs:

```text
{0: expected_controller_state_event_id, 1: constitution_event_id,
 2: successor_controller_identity_id, 3: successor_controller_key_id,
 4: succession_nonce_bstr32, 5: successor_attribution_text_1_to_128,
 6: successor_acceptance_signature_bstr64}
```

The current identity, key and attribution come from the expected state. The
successor identity/key and every other displayed field are bound by both
signatures through the acceptance statement above and the outer event body.

### Capability grant

A root grant has exactly the controller Core delegation, both grantee Core
delegations, constitution, and controller-state proofs:

```text
{0: grant_nonce_bstr32, 1: grantee_identity_id,
 2: grantee_delegation_key_id, 3: grantee_exercise_key_id,
 4: actions, 5: scope_path, 6: remaining_delegation_depth_uint_0_to_4,
 7: expires_at_ms_or_null, 8: constitution_event_id,
 9: controller_state_event_id, 10: controller_attribution_text_1_to_128}
```

Its signer is the exact controller; attribution byte-matches that controller
state. The constitution is on the settled constitution chain.

A child grant has exactly the parent grantee-delegation Core proof, parent grant
proof, and both child-grantee Core delegation proofs:

```text
{0: grant_nonce_bstr32, 1: parent_grant_event_id,
 2: grantee_identity_id, 3: grantee_delegation_key_id,
 4: grantee_exercise_key_id, 5: actions, 6: scope_path,
 7: remaining_delegation_depth_uint_0_to_4, 8: expires_at_ms_or_null}
```

Its issuer and signer MUST equal the parent grantee IdentityId and exact
delegation KeyId. The child is valid only when:

1. every parent and ancestor is present, settled, valid, and unrevoked;
2. the parent remaining depth is at least one;
3. child remaining depth is at most `parent_remaining_depth - 1`;
4. the child action set is a subset of the parent action set;
5. the parent scope is an exact whole-segment prefix of the child scope; and
6. expiry structurally narrows as defined in section 6.

Equal actions or scope are permitted; authority may remain equal on one axis
only while it strictly consumes delegation depth and never expands another.

### Revocation

Revocation has exactly the controller Core delegation, target grant, and
controller-state proofs:

```text
{0: grant_event_id, 1: controller_state_event_id}
```

The current controller may revoke a root or child grant. In the complete
supplied view, a settled revocation removes current authority from the target,
every descendant, and every exercise through that subtree. Multiple valid
revocations have the same effect.

### Exercise

Exercise has exactly the grantee-exercise Core delegation and leaf grant proofs:

```text
{0: grant_event_id, 1: action_uint, 2: scope_path,
 3: subject_digest_bstr32}
```

Issuer and signer MUST match the leaf grantee IdentityId and exact exercise
KeyId. Action MUST be in the leaf action set, and the grant scope MUST be the
exercise path's whole-segment prefix. Subject is opaque; this profile assigns
it no content, execution, truth, office, membership, or payment meaning.

## 6. Acceptance, expiry, revocation, and offline evidence

### Grant acceptance

A grant is an attributable offer of bounded authority, not a claim that the
grantee accepted an office, duty, membership, sponsorship, contract, or
representation. The grantee does not countersign the grant. A child grant
signed by the grantee's dedicated delegation key is one explicit use of the
parent grant; an exercise signed by the exercise key is one explicit use of the
leaf grant. Neither act retroactively manufactures broader consent. A future
profile that projects accepted duties or relationships MUST add an exact
countersignature or acceptance event under a new version.

### Expiry

`expires_at_ms` is null or an exclusive Unix-millisecond claim in
`0..9,007,199,254,740,991`. Structural attenuation is:

```text
parent null, child null       -> permitted
parent null, child finite     -> permitted narrowing
parent finite, child finite   -> permitted iff child <= parent
parent finite, child null     -> invalid expansion
```

Version 0.3 defines no signed observation event or effective-time procedure.
Therefore a lineage containing any non-null expiry is attributable but
`expiry_unverified`: the affected grant is non-authoritative and MUST NOT
authorize a child grant or exercise. Authored time, provider receipt time, and
the verifier's wall clock cannot establish that it is unexpired. A later
observation design cannot silently activate 0.3 bytes; authority-sensitive
expiry requires a versioned successor and migration.

An all-null lineage is non-expiring within this profile; it is not a claim of
permanent legitimacy, democratic consent, or immunity from revocation.

### Conservative revocation and offline descendants

Version 0.3 has no accepted-descendant-head or offline checkpoint field. Once a
settled revocation is present, the complete supplied projection treats the
entire target subtree as non-authoritative without an authored-time exception.
An unheard child grant or exercise revealed later remains attributable but
cannot cross that revocation. The profile evaluates current capability
authority and does not certify that an opaque external action was historically
legitimate at an earlier instant.

This deliberately sacrifices offline descendants rather than accepting stolen
key backdating. Supporting pre-revocation descendants would require an exact
signed observation/checkpoint procedure, completeness limits, and a new profile
version. Absence of a revocation in one evidence view never proves global
absence of hidden events or forks.

## 7. Reconstruction result and disposition

The reducer consumes exact raw Core plus 0.3 event bytes and exposes NamespaceId,
founder, mandatory label, settled constitution chain, full controller-state
lineage, grants, revocations, exercises, and one input-order-aligned event result.
Every accepted grant or exercise projects the complete genesis-to-controller-
state-to-constitution-to-root-to-leaf lineage and any applicable revocation.

Each event result exposes identity, signer chain, namespace, kind, status,
`authoritative`, the shared closed `Disposition`, a closed profile reason, and
exact missing dependency EventIds. The closed profile reasons are:

```text
applied
duplicate_bytes
invalid_event
core_authority_missing
core_authority_revoked
signer_predecessor_missing
signer_chain_conflict
foreign_namespace
dedicated_key_reused
controller_mismatch
controller_state_missing
controller_state_stale
controller_state_conflict
controller_acceptance_invalid
constitution_missing
constitution_conflict
capability_missing
capability_mismatch
attenuation_action_expanded
attenuation_scope_expanded
attenuation_depth_expanded
attenuation_expiry_expanded
expiry_unverified
capability_revoked
```

`accept_authority_within_scope` alone may project current authority.
`accept_without_authority`, `preserve_conflict`, and
`preserve_pending_evidence` retain exact valid evidence without applying it;
`reject` excludes invalid bytes. Unknown profiles or extensions never activate
authority. Providers and SDKs consume machine fields, never prose details.

Continuity must carry exact 0.3 bytes and every Core, constitution, controller,
parent-grant, and revocation dependency required for the claimed result. A
relay receipt proves transport, not authority or evidence-view completeness.

## 8. Implementability and remaining blockers

This candidate closes exact child attenuation, role-dedicated keys, controller
handover, expiry refusal, and conservative revocation semantics sufficiently
for two implementations and a bounded formal model to be written without
inventing a clock or winner rule.

One local Rust Core signer/reducer now verifies raw Core evidence internally and
proves root-to-child attenuation, exercise, action escalation refusal,
dual-approved succession, non-authoritative expiry, and conservative ancestor
revocation. Generated WASM and the private TypeScript SDK register the closed
sign/reconstruct boundary. Both same-project hosts negotiate, classify, store
and replay exact 0.3 bytes through the unchanged v0 continuity format, separating
records by `(profile, NamespaceId)`. The exercised cross-host fixture remains
non-authoritative or pending because its supplied Core proof grants no 0.3 role
authority. Continuity v1 is unchanged and excludes development namespace
profiles; implemented 0.2 surfaces and meanings remain unchanged and grant no
0.3 authority. This is same-project preservation evidence, not authority parity
or independent review. Gate 6 remains blocked on a broader adversarial
attenuation corpus and runtime comparison, `ION-REV-FM-002`, independent
reconstruction, ratification, and unrelated-provider operation. Threshold or
multi-controller approval, total-controller-loss recovery, observed expiry,
offline descendant checkpoints, accepted duties, and Civic authority require
separate versioned designs; none may be inferred from this profile.
