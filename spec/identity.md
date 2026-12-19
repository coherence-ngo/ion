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
  - ION-CON-001
  - ION-CON-002
  - ION-CON-004
  - ION-CON-006
  - ION-CON-007
  - ION-CON-010
  - ION-CON-011
  - ION-CON-016
  - ION-CON-018
  - ION-CON-028
  - ION-CON-029
  - ION-CON-047
  - ION-CON-052
  - ION-CON-053
  - ION-CON-055
  - ION-CON-051
  - ION-ENG-001
  - ION-ENG-002
  - ION-ENG-003
  - ION-ENG-004
  - ION-ENG-005
  - ION-ENG-007
  - ION-ENG-008
  - ION-ENG-011
  - ION-ENG-012
  - ION-ENG-013
  - ION-ENG-017
  - ION-ENG-023
  - ION-ENG-030
  - ION-ENG-033
  - ION-ENG-034
  - ION-ENG-037
  - ION-ENG-039
  - ION-G1-WRITE-004
  - ION-G1-IMPLEMENT-002
  - ION-G1-IMPLEMENT-004
  - ION-G1-IMPLEMENT-005
  - ION-G1-IMPLEMENT-008
  - ION-G1-PASS-001
  - ION-G1-PASS-002
  - ION-G1-PASS-003
  - ION-G1-PASS-004
security_controls:
  - ION-SEC-P0-003
  - ION-SEC-P0-004
  - ION-SEC-P0-005
  - ION-SEC-P0-007
  - ION-SEC-P0-008
  - ION-SEC-P0-009
  - ION-SEC-P0-010
review_requirements:
  - ION-REV-CR-002
  - ION-REV-FM-001
provisional_mechanisms:
  - preview0-domain-separated-genesis-derived-identity
  - preview0-exact-ed25519-cose-key-descriptor
  - preview0-identity-scoped-key-identifiers
  - preview0-direct-root-device-delegation
  - preview0-exact-genesis-and-delegation-bodies
  - future-revocation-rotation-observation-unimplemented
---

# Ion Core identity and reconstruction — Preview 0 draft

This is a **Draft / Unratified** Gate 1 specification. It defines candidate exact
Preview 0 identity bytes and semantics; it does not claim implementation,
ratification, or Gate 1 conformance.

Normative words in sections labelled **Normative** use the canonical meanings of
MUST, MUST NOT, SHOULD, and MAY. Examples and rationale are informative.

## Scope and constitutional boundary — Normative

This document specifies:

- genesis without an identifier self-reference;
- identity and signing-key identifiers;
- initial root authority and direct device delegation;
- per-key signer chains, duplicates, missing predecessors, and forks;
- deterministic reconstruction that exposes unresolved conflict;
- safe non-implementation boundaries for key revocation, root rotation,
  observations, and delayed public events.

It does not establish unique humanity, legal identity, assurance, Civic
membership, standing, franchise, office, reputation, or inheritance of a
person's authority. A valid Ion identity proves only the cryptographic lineage
described here. This preserves `ION-CON-001`, `ION-CON-029`, and
`ION-ENG-023`.

Exact envelope maps, tags, protected headers, signature container, event-ID
domain, and signature suite belong to ADR 0005 and the event specification. This
document fixes the identity-specific COSE_Key descriptor, genesis and delegation
bodies, and identity/key identifier domains. It uses **canonical payload bytes**
and **complete signed-event bytes** with exactly ADR 0005's meanings.

## Terms — Normative

| Term | Meaning |
|---|---|
| Genesis event | The unique `identity.genesis` event whose complete signed-event bytes derive one Ion identity |
| Event identifier | The typed, algorithm-identifiable identifier derived from complete signed-event bytes by ADR 0005 |
| Identity identifier | A separately domain-separated 32-byte digest derived only from the genesis event identifier |
| Key descriptor | The exact public-only Ed25519 COSE_Key map defined below |
| Key fingerprint | A domain-separated identifier derived from a key descriptor; it contains no secret material |
| Key identifier | An identity-scoped identifier derived from the identity identifier and key fingerprint |
| Root key | The key descriptor established by genesis as initial identity authority |
| Device key | An operational signing key authorised by a valid direct root delegation |
| Signer slot | The pair `(key_identifier, signer_sequence)` within one identity |
| Evidence view | The exact set of events, observations, supported semantics, and evaluation policy supplied to reconstruction |
| Settled | Exactly one supported, valid, authoritative result exists within the evidence view and no known conflict blocks it |

“Settled” never means that an unseen fork cannot exist. Diagnostics MUST state
that absence of a known conflict is not proof of global completeness.

## Identifier dependency graph — Normative

The Preview 0 dependency order is:

```text
root key descriptor + genesis nonce + genesis claims
  → canonical genesis payload bytes
  → root signature
  → complete signed genesis-event bytes
  → genesis event identifier
  → identity identifier
  → root key identifier

identity identifier + delegated key descriptor
  → delegated key identifier
```

No arrow may point backwards.

### Identity identifier

Let `G` be structurally deterministic, schema-valid complete signed-event bytes
for an `identity.genesis` event and let `EventId(G)` be ADR 0005's
event-identifier function.

```text
IDENTITY_ID_DOMAIN = h'696f6e3a6964656e746974793a69643a763000'
IdentityId(G) = SHA-256(IDENTITY_ID_DOMAIN || EventId(G))
```

`IDENTITY_ID_DOMAIN` is ASCII `ion:identity:id:v0` followed by one `0x00` byte.
`EventId(G)` is exactly 32 bytes, so `IdentityId(G)` is exactly 32 bytes. The
separate domain makes event and identity references non-substitutable even when
an API loses schema context. Any external textual encoding remains unresolved.
An identity identifier MUST NOT depend on a provider, directory, application,
current key, subscription, name, or database row.

The logical issuer and root-key identifiers of genesis are **derived outputs**.
Their eventual values MUST NOT be embedded as self-references in the canonical
genesis payload. The candidate ADR 0005 event profile represents both reference
fields as `null` genesis placeholders; their exact CBOR layout remains owned by
that ADR. An implementation MUST derive the same result without fixpoint
iteration.

### Key fingerprint and key identifier

The only Preview 0 identity signing-key descriptor is this public-only COSE_Key
map:

```text
{
   1:  1,       # kty = OKP
   3: -8,       # alg = EdDSA
  -1:  6,       # crv = Ed25519
  -2: bstr32    # x = public key bytes
}
```

It has exactly those four pairs. Extra fields, private key material, another
curve, another algorithm, or an `x` value of any other length are invalid. Its
RFC 8949 Core Deterministic Encoding is exactly
`h'a4010103272006215820' || x`, a 42-byte value called
`canonical_descriptor_bytes` below.

For a valid descriptor `K` belonging to identity `I`:

```text
KEY_FINGERPRINT_DOMAIN = h'696f6e3a6b65793a66696e6765727072696e743a763000'
KEY_ID_DOMAIN          = h'696f6e3a6b65793a69643a763000'

KeyFingerprint(K) = SHA-256(
  KEY_FINGERPRINT_DOMAIN || canonical_descriptor_bytes(K)
)

KeyId(I, K) = SHA-256(
  KEY_ID_DOMAIN || I || KeyFingerprint(K)
)
```

The domains are respectively ASCII `ion:key:fingerprint:v0` and `ion:key:id:v0`,
each followed by one `0x00` byte. `I` and the fingerprint are each exactly 32
bytes. Both outputs are exactly 32 bytes. A key identifier contains no provider
locator or secret.

The root key identifier is computed only after the identity identifier exists.
Genesis therefore carries sufficient root key material to verify itself, not its
eventual root key identifier. Later events reference the derived key identifier;
where they also carry a descriptor, a mismatch is invalid.

Clients MUST generate distinct root and device keys for distinct identities.
Observed reuse of public-key material across identities is linkable and SHOULD
produce a privacy warning, but an isolated verifier MUST NOT make identity
validity depend on proving that no unseen identity reused the key.

## Genesis — Normative

A valid Preview 0 genesis event MUST satisfy all of the following:

1. its kind is exactly the supported `identity.genesis` kind;
2. its protocol/profile version is supported and no unknown semantics grant
   authority;
3. its `issuer_identity` and `signing_key_ref` are `null`, not claimed
   pre-existing identifiers;
4. its body is exactly the deterministic Ion map `{0: root_cose_key, 1: nonce}`,
   with no other pair, where `root_cose_key` is the exact descriptor above and
   `nonce` is a 32-byte value generated independently for this identity by a
   cryptographically secure random source;
5. it is signed by the private key corresponding to that root key descriptor;
6. every meaning-bearing genesis field is inside the signed canonical payload;
7. the root signer sequence is `0` and signer previous is logically null;
8. `scope` is `null` and `capability_proofs` is the empty array;
9. its canonical and complete signed-event bytes satisfy ADR 0005 exactly.

The genesis nonce separates two intentionally distinct identities that otherwise
begin with identical claims. It is public entropy, not a password, identity
claim, timestamp, or source of authority.

Identity-producing clients MUST obtain it from a cryptographically secure random
source and MUST NOT reuse it deliberately. A verifier can check only that the
signed value is exactly 32 bytes; it cannot prove how those public bytes were
generated, so apparent low entropy is a diagnostic rather than a retroactive
validity oracle. Deterministic conformance fixtures use conspicuously published
test nonces and prove byte semantics only, not production identity-generation
security.

The verifier extracts `x` from body key `0` and uses that exact Ed25519 public key
for bootstrap signature verification. ADR 0005 permits the event identifier to
be computed after structural,
deterministic, and schema validation even when signature verification fails or
the key is unavailable. That identifier alone grants no authority. A verifier
creates identity state only after the genesis signature succeeds, then derives
or confirms, in order:

1. genesis event identifier;
2. identity identifier;
3. root key fingerprint and identity-scoped root key identifier;
4. the initial root-authority state.

Arbitrary actor labels in genesis are attributed claims only. `person`,
`organisation`, `service`, `community`, or similar labels MUST NOT create
personhood, membership, standing, or Civic authority.

Byte-identical genesis input is one idempotent event and one identity. Different
complete signed-event bytes produce a different genesis event identifier and
therefore a different identity, even if their human-readable fields match.

## Signer chains — Normative

Each identity-scoped signing key has its own chain. Its first signed event uses:

```text
signer_sequence = 0
signer_previous = null
```

Every later event signed by that key MUST use sequence `n + 1` and MUST identify
the event at sequence `n` as `signer_previous`. A previous event is eligible as a
signer-chain node only when it is wire-valid, strictly signature-valid under the
same derived identity-scoped key, and its own base sequence/previous link is
valid. An understood invalid body or unsupported profile may therefore remain an
attributable chain node while contributing no state or authority. A malformed,
non-canonical, unsigned, wrong-key, or chain-invalid record cannot advance the
chain.
`signer_sequence` is restricted to the inclusive range `0` through
`9,007,199,254,740,991`; overflow is invalid and cannot wrap.

The root genesis event is sequence `0` of the initial root key. A device
delegation is an event on the authorising root key's chain; it is not an event on
the device key's chain. The first event actually signed by a device starts that
device's chain at `0`.

### Duplicate, gap, and fork classification

| Condition | Result |
|---|---|
| Same event identifier and byte-identical complete signed-event bytes arrives again | Idempotent duplicate; no new state |
| Same identifier is presented with different complete bytes | Critical identifier collision/implementation fault; both byte sequences retained for evidence and affected state halted |
| Sequence `0` has a non-null previous reference | Invalid chain link |
| Sequence greater than `0` has no previous reference | Invalid chain link |
| Previous event is not present in the evidence view | Unverified missing predecessor; preserve event and do not apply its state transition |
| Previous event is present but belongs to another identity/key or sequence is not exactly one less | Invalid chain link |
| Two different valid events occupy the same signer slot | Unresolved signer fork; preserve all branches |
| Two different valid children reference the same parent | Unresolved signer fork; preserve all branches |
| An event extends one known fork branch | That branch advances; other branch heads and the historical fork remain visible |

File order, database insertion order, provider arrival order, authored timestamp,
observed timestamp from another observer, lexicographic identifier order, and
“highest sequence wins” MUST NOT select a branch.

A later signed event may explicitly relate to and semantically supersede several
competing records. It may resolve a subject-level choice under an understood
profile, but it does not erase the historical signer fork or turn a singular
`signer_previous` into an implicit multi-parent chain.

## Delegation and key authority — Normative

Preview 0 permits **direct root-to-device delegation only**. A valid delegation
MUST use profile `ion.core` version `0.0`, event kind `key.delegate`, and be
signed by the settled current root authority. Its envelope supplies the identity,
root signing-key reference, root signer sequence/previous, scope, and signed
`authored_at_ms` issue-time claim. Its body is exactly:

```text
{
  0: device_cose_key,
  1: permitted_event_kinds,
  2: expires_at_ms_or_null
}
```

`device_cose_key` is the exact descriptor above. `permitted_event_kinds` is a
non-empty array of at most 128 unique, syntactically valid ordinary event-kind
strings in strictly increasing ASCII byte order. An entry need not yet have implemented
semantics: the array records a bounded grant, but listing an unsupported kind
never makes a matching event supported or authoritative. The array MUST NOT
contain `identity.genesis`, `key.delegate`, or a kind reserved for root authority.
Core 0.0 reserves `key.revoke`, `key.rotate`, and `identity.retire` for that
purpose. A listed `profile.update` remains unsupported in Gate 1 but is not
silently classified as root authority. `expires_at_ms` is either `null` or an
integer in the inclusive range `0` through `9,007,199,254,740,991`. No other
body pair is allowed. The
device key identifier is derived, not encoded in the body. Delegation depth is
implicitly zero; no device key may delegate. The root key's signer chain orders
delegations, so there is no separate delegation sequence or winner rule.

The delegation event identifier is the stable identifier of the grant. A future
revocation design MUST target that event identifier, not merely the reusable key
identifier. Whether another event kind cites the grant in `capability_proofs`
belongs to that event kind's accepted schema and MUST NOT be guessed here.

### Future delegated-event consumption — Normative guardrail, not Gate 1

Gate 1 reconstructs the delegated key, permitted-kind set, exact scope, and
expiry claim. It does not validate or grant authority to a first device-authored
event. For a delegation, `scope = null` means no external namespace scope beyond
the issuing identity and listed event kinds; it is not a wildcard for every
namespace, resource, or capability. A non-null scope must match the exact
32-byte reference under the future supported event-kind rules.

A future supported device event can be authoritative within scope only when:

1. the event signature and signer chain are valid;
2. the referenced identity and key identifiers derive correctly;
3. exactly one supported direct delegation is settled in the evidence view;
4. the event kind occurs in `permitted_event_kinds`;
5. its scope exactly equals the delegation envelope scope; a future understood
   namespace profile may define attenuation, but Core 0.0 does not guess it;
6. a non-null expiry is definitely unexpired under a supported explicit
   effective-time procedure; otherwise the authority result is unverified;
7. no unsupported revocation, rotation, observation, extension, or profile
   supplies required authority.

A cryptographically valid event that fails authority checks remains attributable
but MUST be reported as invalid, unverified, conflicting, unsupported, or valid
but non-authoritative as appropriate. It MUST NOT be indexed or acted on as an
authoritative identity event.

Device keys MUST NOT delegate identity signing authority in Preview 0
(`ION-CON-016`).

## Revocation, rotation, observation, and delayed publication — Normative guardrail

Preview 0 does **not** define an implementable `key.revoke`, root-rotation,
observation-event, or delayed-publication authority procedure. Their exact body
schemas, event-kind registry entries, proof dependencies, and effective-time
procedures remain future work. An implementation MUST preserve structurally valid
events with such unknown semantics under the conformance registry's applicable
unsupported result and MUST NOT grant authority. This document does not create a
private reason-code namespace.

Any future device revocation design must at minimum:

- be signed by the settled current root authority;
- identify the same identity and target the exact delegation event identifier;
- be an event on the root key's valid signer chain;
- use an explicit observation/effective-time policy;
- never rely on the revocation's authored timestamp as its effective boundary.

Any future revocation must specify whether a new grant may reuse key material;
Preview 0 makes no reactivation rule. Any future root rotation must preserve the
identity identifier and old bytes, prove successor-key control, define its chain
start and effective boundary, and preserve concurrent rotations as conflict
rather than selecting by timestamp, provider, or directory.

Offline authored time never substitutes for observation. The abstract safety
model and unresolved questions are recorded in the time specification and ADR
0008, but neither makes an observation event authoritative in Core 0.0.

Threshold/social/institutional recovery and total-root-loss recovery are outside
this draft. They require independent review under `ION-REV-CR-002` and cannot
allow a provider, sponsor, directory, payment service, or default guardian to
seize the identity.

## Deterministic reconstruction — Normative

Reconstruction is a pure function of an explicit evidence view:

```text
reconstruct(
  supported_specification_and_profiles,
  exact_event_set,
  supported_future_evidence_and_policy_if_any,
  evaluation_point_if_required
) -> reconstruction_result
```

It MUST NOT depend on arrival order, database state, provider preference, local
cache order, or an unstated wall clock.

The Gate 1 operation is additionally bounded to 1,024 input objects and
16,777,216 aggregate input bytes as defined by the conformance contract. It MUST
reject an over-limit request before per-object allocation or cryptography and
MUST NOT emit a partial state projection as though the truncated view were the
requested view.

The reconstructor MUST:

1. bound and decode every input under ADR 0005;
2. derive identifiers and deduplicate byte-identical events;
3. classify malformed, invalid-signature, unsupported, and missing-dependency
   inputs without granting partial authority;
4. verify genesis before creating an identity state;
5. build every per-key signer graph and retain all heads;
6. derive candidate root and direct-delegation transitions;
7. preserve rotation, revocation, and observation semantics as unsupported until
   accepted schemas and procedures exist;
8. apply only settled, supported, valid, authoritative transitions;
9. emit all unresolved conflicts, missing dependencies, unsupported semantics,
   invalid inputs, and residual heads; emit observation gaps only for a supported
   future procedure that requires them.

At minimum, an identity reconstruction result exposes:

```text
identity identifier and genesis event identifier
root authority: settled | conflicting | unverified | unsupported
delegation projections with derived device key, scope, kinds, expiry claim, and
device-event authority not evaluated
all known signer heads per key
all detected competing heads and transitions
missing predecessor/dependency identifiers
invalid inputs and stable reason classes
unsupported preserved events
supported future policy and evaluation point, if one was requested
evidence-view identifier or exact sorted input identifiers
completeness: not globally provable
```

If one field is conflicted, the reconstructor MAY still return unrelated settled
fields, but it MUST carry conflict taint to every transition whose authority
depends on the conflicted field. A provider snapshot is a cache of this result,
never its authority (`ION-CON-004`).

## Required verification states — Normative

The identity verifier uses the canonical diagnostic distinctions:

- `invalid` — bytes, identifier, signature, schema, chain, or authority rule fails;
- `conflicting` — two or more valid supported histories remain unresolved;
- `unsupported` — required version/profile/extension semantics are not implemented;
- `unobserved` — required eligible observation evidence is absent;
- `unverified` — a predecessor, delegation, proof, time basis, or other dependency
  is missing or unchecked;
- `valid_non_authoritative` — authorship is authentic but the claimed action
  lacks current authority;
- `valid_authoritative_within_scope` — every required lineage check succeeds
  for the declared scope and evidence view.

These names follow the candidate machine taxonomy in
[`spec/conformance/verification-results.md`](conformance/verification-results.md)
and Proposed ADR 0009. Exact result encoding remains unratified.

These states are not interchangeable. In particular, unknown semantics, missing
observations, and conflicts MUST NOT be treated as invalid merely for UI
convenience, and none may silently grant authority (`ION-ENG-034`).

## Trust, privacy, dependencies, and residual risk — Informative

- Trust assumptions: algorithm and envelope rules in ADR 0005 are sound and the
  caller declares supported semantics honestly; future procedures add their own
  observer assumptions.
- Privacy limits: identity and key material are public and linkable wherever
  events are public. Separate pseudonyms need separately generated keys and
  genesis events. Provider observation metadata may reveal activity patterns.
- External dependencies: ADR 0005, the event/extension specifications, and the
  time-and-observation specification.
- Residual risks: endpoint compromise can produce valid malicious signatures;
  unseen forks remain possible; all recovery material can be lost; observer
  collusion and clock failure remain; a canonical-specification defect may be
  reproduced by every implementation.

This draft directly addresses `ION-SEC-P0-003`, `ION-SEC-P0-004`,
`ION-SEC-P0-005`, `ION-SEC-P0-007`, `ION-SEC-P0-008`, `ION-SEC-P0-009`, and
`ION-SEC-P0-010` in the [threat register](../docs/security/THREAT_REGISTER.md).
All mitigation evidence remains planned.

## Fixture obligations — Normative

| Class | Required cases |
|---|---|
| Valid | Exact genesis/identifier derivation; root chain; exact direct device delegation; exact projected device key, permitted-kind set, scope, and expiry claim |
| Invalid | Genesis self-reference; wrong bootstrap signature; malformed/extra/private COSE_Key field; wrong domain input; derived key-ID mismatch; sequence/previous mismatch; empty/unsorted/duplicate kind set; reserved root-authority kind; unsafe integer; device-signed delegation |
| Conflicting | Two distinct `key.delegate` events in one root-key slot; two delegation children of one root parent; branch extension that preserves both heads |
| Unsupported | Unknown critical/profile authority; revocation, rotation, observation, or delayed-publication semantics used for authority before their schemas/procedures are accepted |
| Migration | Algorithm-identifiable old/new identifiers and a continuity transition without rewriting genesis or prior events |
| Downgrade | A weaker envelope/profile cannot be represented as satisfying this identity model; old meanings remain fixed |
| Delayed/missing | Orphan predecessor; expiry requiring a missing effective-time basis; preserved future observation with no accepted semantics |
| Future-model only | Device-event signer forks and subject resolution; these are not Gate 1 pass evidence |

All four Gate 1 roles MUST derive identical identifiers, state categories, known
heads, conflict sets, and reason classes from the same corpus before any Gate 1
pass claim (`ION-G1-PASS-001` through `ION-G1-PASS-004`).

## Unresolved decisions — Informative

- external textual encodings for event, identity, and key references;
- exact key-revocation, root-rotation, and observation event schemas;
- reactivation/key-reuse policy after future revocation;
- formal model and bounds for revocation/delayed synchronisation
  (`ION-REV-FM-001`);
- recovery and total-root-loss procedure;
- observation trust sets and stronger thresholds for high-impact actions;
- long-term cryptographic and semantic migration.

Implementations MUST return an explicit unsupported/unverified result for an
unresolved mechanism. They must not guess.
