---
document_status: proposed
profile_id: ion.dev-namespace@0.2
status: proposed-unratified
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
owners: [unassigned]
last_reviewed: 2026-08-13
security_review: missing
specification_role: ion-core-profile
normativity: candidate
conformance_subjects: [rust-core, wasm-binding, typescript-sdk, provider-continuity]
requirements:
  - ION-CON-002
  - ION-CON-004
  - ION-CON-007
  - ION-CON-008
  - ION-CON-016
  - ION-CON-018
  - ION-CON-028
  - ION-CON-036
  - ION-CON-047
  - ION-CON-053
  - ION-CON-055
  - ION-ENG-003
  - ION-ENG-011
  - ION-ENG-017
  - ION-ENG-036
  - ION-ENG-039
---

# Founder-controlled namespace profile 0.2

This is a **Proposed / Unratified** Gate 6 profile increment. It is a bounded
shared-Core-envelope proof, not Gate passage, democratic governance, production
authority, or a Civic profile.

Every projection and client surface MUST display exactly:

> Development or founder-controlled namespace. Not Ion Democratic Community
> Profile conformant.

It encodes no voting, Civic membership or standing, money movement, coercive
power, irreversible external action, or authority inferred from payment.

## 1. Migration and identity of bytes

Profile 0.2 uses wire `[0,0]`, the exact signed envelope in `spec/events.md`, Ion
EventIds, issuer IdentityIds and identity-scoped KeyIds. Its profile tuple is
exactly `['ion.dev-namespace', 0, 2]`.

The prior `ion.dev-namespace@0.1` component format has a private component
envelope, identifier domain and signer model. Its bytes are **not** 0.2 events
and MUST NOT be relabelled, rehashed or replayed as historical Ion events. They
may be retained as attributable development evidence or referenced by a newly
issued 0.2 event or blob. This profile defines no automatic state migration.

## 2. Closed event set and envelope rules

The complete 0.2 registry is `namespace.genesis`, `namespace.amend`,
`capability.grant`, `capability.revoke`, and `capability.exercise`.

Every event has non-null `issuer_identity` and `signing_key_ref`, relationships
`[]`, critical extensions `[]` and optional extensions `[]`. Signed `scope` is
null only for genesis; every other kind names the exact NamespaceId. Proof arrays
are sorted and unique. NamespaceId is:

```text
SHA-256('ion:namespace:id:v0.2\0' || namespace_genesis_EventId)
```

The profile accepts at most 256 events, 2 MiB aggregate event bytes, 65,536
bytes per event, and 8,192 body bytes. Text lengths are UTF-8 byte lengths.

## 3. Core signer authority

Every event is signed by a direct Core 0.0 delegated device key under the event
issuer's IdentityId. The referenced delegation MUST be uniquely authoritative
in the internally computed Core 0.1 reconstruction, settled, unrevoked,
non-expiring, and have exactly the event NamespaceId as scope (or null only for
genesis). Its permitted-kind set MUST contain the exact event kind.

Version 0.2 requires profile-dedicated signer keys. A bootstrap key delegated
only for `namespace.genesis` signs genesis. A namespace-scoped controller key
delegated for exactly `capability.grant`, `capability.revoke` and
`namespace.amend` signs controller events. A namespace-scoped exercise key
delegated only for `capability.exercise` signs exercises. This finite limitation
prevents a profile reducer from inventing unseen cross-profile signer
predecessors. Future shared profile dispatch may remove it only in a versioned
successor.

The first event signed by each dedicated key has sequence zero and null
predecessor. Later events use permanent signer-chain rules. Missing predecessors
remain pending. Sibling successors preserve conflict; input order, authored
time, provider arrival and EventId order select no winner.

## 4. Exact bodies

Genesis has one null-scope Core delegation proof and body:

```text
{0: nonce_bstr32, 1: constitution_digest_bstr32,
 2: controller_key_id, 3: controller_attribution_text_1_to_128,
 4: exact_mandatory_label}
```

Its issuer is the founder identity. It fixes the founder identity, exact
operational controller key and warning; it does not claim democratic consent.
Every amend, grant and revoke signer MUST match that signed controller KeyId.
Grant controller attribution MUST byte-match the genesis attribution; display
text cannot silently rename the controlling office.

Amendment has the NamespaceId, one controller Core proof, and body
`{0: expected_previous_constitution_event_id, 1: constitution_digest_bstr32}`.
Genesis is the initial constitution event. Amendments are compare-and-swap;
siblings conflict and neither wins.

A direct grant has the NamespaceId, one controller Core proof, and body:

```text
{0: grant_nonce_bstr32, 1: grantee_identity_id, 2: grantee_key_id,
 3: action_uint, 4: scope_path, 5: controller_attribution_text_1_to_128,
 6: constitution_event_id}
```

The named constitution event MUST be genesis or a settled amendment on the
accepted compare-and-swap chain. A later amendment does not rewrite the grant's
lineage or historical meaning.

Action is participate=0, publish=1, moderate=2, or sponsor=3. This finite
vertical permits direct grants only: no parent grant, attenuation depth, expiry,
threshold controller, succession or collective ratification is represented.

`scope_path` is 1–8 lowercase ASCII path segments, each 1–64 bytes using
`[a-z0-9._-]`. An exercise scope is within a grant only when the grant path is
its whole-segment prefix.

Revocation has the NamespaceId, one controller Core proof, and body
`{0: grant_event_id}`. A settled revocation is conservative over the complete
supplied view: the grant and every exercise under it are non-authoritative.
Authored time and input order create no before-revocation exception.

Exercise has the NamespaceId, exactly two proofs (the exercise key's Core
delegation EventId and named grant EventId), and body:

```text
{0: grant_event_id, 1: action_uint, 2: scope_path, 3: subject_digest_bstr32}
```

It is authoritative only when issuer IdentityId and signer KeyId match the
grant, action matches, scope is within the grant, both signer chains are
settled, and no revocation exists. Subject is opaque; this profile assigns it
no content or execution meaning.

## 5. Public result and storage disposition

The provisional TypeScript public operations are:

```text
sdk.profile.sign({
  operation: 'profile.sign',
  profile: 'ion.dev-namespace@0.2',
  draft,
  signingSeed
}) -> { profile, event_id, bytes, review }

sdk.profile.reconstruct({
  operation: 'profile.reconstruct',
  profile: 'ion.dev-namespace@0.2',
  coreInputs: EventInput[],
  inputs: EventInput[]
}) -> DevNamespace02ReconstructionResult
```

Both cross one closed profile-dispatch WASM registry. Unknown profile IDs fail
closed. Signing returns exact event bytes and the Rust-produced impact, body,
payload, signature-structure and summary review values; clients do not recreate
those security-sensitive bytes.

The public reducer accepts exact raw Core authority event bytes and runs Core
0.1 reconstruction inside its trust boundary. It MUST NOT accept a caller-made
`Core01ReconstructionResult` as authority. A host-language projection is data,
not proof that the Core verifier produced it.

The result exposes profile, status, NamespaceId, founder IdentityId, attributed
controller KeyId/text, mandatory label, constitution, direct grants, exercises,
and one input-order-aligned event result per input. Each event result exposes
identity, signer chain, namespace, kind, status, `authoritative`, the shared
closed `Disposition`, a closed profile reason, and missing dependency EventIds.
Providers and SDKs MUST consume machine fields, never prose details.

Closed profile reasons are `applied`, `duplicate_bytes`, `invalid_event`,
`core_authority_missing`, `core_authority_revoked`, `signer_predecessor_missing`,
`signer_chain_conflict`, `foreign_namespace`, `controller_mismatch`,
`constitution_conflict`, `capability_missing`, `capability_mismatch`, and
`capability_revoked`.

Provider behavior follows shared dispositions. `accept_authority_within_scope`
may be projected as current authority; `accept_without_authority`,
`preserve_conflict` and `preserve_pending_evidence` retain exact bytes without
applying authority; `reject` never enters the verified event store. Continuity
must carry exact 0.2 bytes and every Core genesis/delegation dependency needed
to reconstruct signer authority. Relay receipts prove transport, not authority.

## 6. Focused evidence and limitations

The reference vertical proves founder genesis with a signed controller KeyId,
one compare-and-swap constitution amendment, a direct scoped publication grant
bound to that exact settled constitution EventId, an in-scope exercise with
visible genesis-to-constitution-to-grant-to-exercise lineage, and shuffled-input
revocation making earlier and later exercises non-authoritative. Both the legacy
0.1 component schema and permanent-envelope 0.2 profile schema compile in the
Gate 6 check.

The local generic WASM and TypeScript SDK boundary signs/reviews 0.2 drafts and
reconstructs from exact raw Core plus namespace evidence. One local vertical
proves this boundary and rejects hostile result vocabulary; this is same-project
implementation evidence, not an independent implementation or published SDK.

The two same-project local reference hosts now ingest this profile through the
closed Core/profile disposition boundary and carry exact Core plus namespace
evidence through signed Node-to-Rust and Rust-to-Node continuity. That proves a
bounded local provider path; it does not prove unrelated or independently
implemented interoperability.

It does not prove Gate 6 passage, formal analysis, independent reviews, child
delegation, expiry, controller rotation/succession, threshold control, or Civic
authority. Those remain blockers rather than inferred behavior.

## 7. No-reinterpretation successor boundary

The proposed `ion.dev-namespace@0.3` successor gives new bytes to child
attenuation and controller succession and explicitly refuses wall-clock expiry
authority. One focused Rust Core proof implements those rules; generated WASM,
the private SDK and both same-project hosts add bounded non-authoritative v0
preservation evidence without changing this profile. A 0.2 direct
grant cannot become a 0.3 parent; a 0.2 controller event cannot become a 0.3
controller state; and a 0.2 NamespaceId is not silently retained. Migration
requires a new 0.3 genesis and newly issued grants while preserving 0.2 bytes as
historical proposed evidence.
