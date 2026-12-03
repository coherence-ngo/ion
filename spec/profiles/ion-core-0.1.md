---
document_status: draft
protocol_version: "ion.core@0.1"
status: proposed-unratified
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
specification_role: ion-core-profile
profile_id: ion.core@0.1
requirements: [ION-CON-002, ION-CON-004, ION-CON-006, ION-CON-007, ION-CON-016, ION-CON-018, ION-CON-047, ION-CON-053, ION-CON-055, ION-ENG-011, ION-ENG-034, ION-REV-FM-001, ION-REV-CR-002]
provisional_parameters: [ION-G2-REVOCATION-CHECKPOINT-01, ION-G2-NONEXPIRING-DELEGATION-01, ION-G2-BLOB-LIMIT-01, ION-G2-ARGON2ID-FLOOR-01, ION-G2-CREDENTIAL-BYTES-01, ION-G2-RELEASE-TRUST-01]
---

# Ion Core personal records profile 0.1

This is a **Proposed / Unratified** Gate 2 profile, not a production-security or
ratification claim. Capitalised normative words describe an implementable
candidate. Exact structural grammar is in
schemas/core/v0/ion-core-0.1.cddl; this prose controls cross-event rules.

## 1. Boundary and compatibility

This Ion Core/client profile adds one personal-record vertical slice: public
profile, text and image manifests, supersession, retraction, direct-device
revocation, root rotation, signing review, signed releases, and portable local
secrets. It adds no provider, ranking, moderation, private messaging, Civic
authority, social recovery, or compulsory directory.

Events retain wire [0,0] and the exact envelope from spec/events.md, but use
profile ["ion.core",0,1]. No ion.core@0.0 byte or meaning changes. A 0.0 genesis
or delegation may supply evidence only where this profile explicitly consumes
it. Unsupported 0.1 is preserved as unsupported, never downgraded to 0.0.

The complete 0.1 kind registry is:

    profile.update
    content.text.publish
    content.image.manifest
    content.supersede
    content.retract
    key.revoke
    key.rotate
    software.release

identity.genesis and key.delegate remain 0.0 events. Every 0.1 event has non-null
issuer_identity and signing_key_ref, scope = null, relationships = [], and no
critical extension.

## 2. Authority, device state, and time

key.revoke, key.rotate, and software.release are root-only and have
capability_proofs = []. The other five kinds are device actions and MUST carry
exactly one proof: the EventId of a settled direct 0.0 key.delegate for the same
issuer/key whose permitted kinds contains the exact action and whose scope is
null. Listing a kind alone never grants authority.

A device KeyId MUST occur in exactly one settled direct grant and MUST NOT equal
any current or historical root KeyId for the identity. Multiple otherwise-valid
grants of the same device key, or reuse across root/device roles, make every such
grant non-authoritative and preserve identity conflict; EventId order never
selects one grant.

Provisional ION-G2-NONEXPIRING-DELEGATION-01 permits only delegations with
expires_at_ms = null to grant 0.1 authority. A non-null expiry is attributable
but unverified because this profile will not pretend local time is observation.

authored_at_ms remains a signed author claim and never selects state. Each
per-event result MUST expose the exact signed `authored_at_ms` for every
successfully parsed input, including a deduplicated copy, and `null` when the
input cannot be parsed. Observation is not required. Effective state is derived
under the named causal procedure ION-G2-REVOCATION-CHECKPOINT-01. Results expose
authored time, observation=not_required, effective_procedure, and effective
state separately.
Per-event reconstruction also exposes the closed Core `disposition` vocabulary:
`accept_authority_within_scope` applies state; `accept_without_authority`
preserves valid history; `preserve_conflict` retains competing valid evidence;
`preserve_pending_evidence` defers incomplete or deduplicated input and names
exact missing dependencies when present; `reject` excludes invalid evidence;
unsupported semantics remain `preserve_without_semantic_claim`.
Storage admission MUST use this field with `authoritative`, never diagnostic
detail text. For a successfully parsed event, `identity_id` is the signed issuer
claim even while evidence is pending; it becomes effective authority only when
the separate authority and disposition fields say so.

### Device revocation

The exact key.revoke body is:

    {0: delegation_event_id, 1: device_key_id, 2: accepted_device_head_or_null}

The target is the exact grant, and the key ID MUST derive from it. A non-null
head MUST be a valid event signed by that device under that grant. Once the
revocation is settled on the current root chain, only the named head and its
complete same-key ancestors can remain authoritative; null permits none. Other
branches and descendants are non-authoritative. A missing head/predecessor is
unverified and a root fork is conflicting. This safely sacrifices unheard
offline events instead of accepting stolen-device backdating. Revoked Ed25519
key material MUST NOT be delegated again within the identity.

### Root rotation

The exact key.rotate body is:

    {0: new_root_cose_key, 1: rotation_nonce_bstr32, 2: successor_proof_bstr64}

The descriptor is the unchanged 0.0 public Ed25519 COSE_Key and must be new to
the identity. The current root signs the event. The successor proof is pure
Ed25519 by the new key over deterministic CBOR bytes of:

    ["ion:key-rotation:accept:v0.1", issuer_identity,
     current_root_key_id, new_root_cose_key, rotation_nonce_bstr32]

After a settled rotation the new root starts at signer sequence 0 with null
previous; the rotation EventId is its authority edge. The old root becomes
non-authoritative. Concurrent rotations conflict without timestamp/provider
selection. Any same-root successor fork, including a root-only action sibling of
a rotation, preserves only the common causal prefix as authoritative; neither
branch silently wins. A root-only event causally after its root's settled
rotation is validly signed history but non-authoritative. Identity and history
do not change. Total-root-loss, social,
threshold, guardian, and institutional recovery remain outside 0.1.

## 3. Exact personal-record bodies

Lengths are UTF-8 byte lengths; text is not normalised.

profile.update is a full public snapshot:

    {0: expected_previous_profile_event_id_or_null,
     1: display_name_or_null, 2: biography_or_null,
     3: avatar_manifest_event_id_or_null}

Name is 1..128 bytes; biography 0..2048. Its state key is
(issuer_identity,"profile"). The first snapshot names null; later snapshots name
the current event. Competing same-predecessor updates conflict. The avatar must
resolve to an authoritative same-issuer image manifest or the projection is
unverified. Null clears a field; all-null means an empty public profile.

content.text.publish is:

    {0: record_nonce_bstr32, 1: public_text,
     2: image_manifest_event_ids}

Text is 1..16384 bytes; manifests are 0..8 unique EventIds in byte order. The
stable key is SHA-256(
  h'696f6e3a7265636f72643a6b65793a76302e3100' ||
  issuer_identity || record_nonce
). A referenced manifest must be authoritative and same-issuer. A missing
manifest makes publication unverified; a missing blob does not.

content.image.manifest is:

    {0: [1, sha256_digest_bstr32], 1: blob_length, 2: media_type,
     3: pixel_width, 4: pixel_height, 5: alt_text}

Code 1 is SHA-256 of exact blob bytes. Provisional ION-G2-BLOB-LIMIT-01 sets
length 1..10485760 (the Preview 0 10 MiB ceiling), dimensions 1..16384, alt text 0..2048, and media type to one
of image/avif, image/gif, image/jpeg, image/png, image/webp. Clients verify
digest, length, type, and dimensions before rendering. Blob status is available,
missing, or mismatch; mismatch is never rendered. No provider locator enters
the event.

content.supersede is:

    {0: record_key, 1: expected_current_publication_event_id,
     2: replacement_publication_event_id}

Both publications must be authoritative, same-issuer text events deriving the
same record key. It is exactly one target and replacement. Competing transitions,
cycles, replacement reuse, or multiple initial roots conflict. History remains;
only projected current content changes.

content.retract is:

    {0: record_key, 1: expected_current_publication_event_id}

The target must be current. Settled state becomes only
{record_key,retraction_event_id}. History is not invalidated or deleted, and no
provider deletion is claimed. Retraction is terminal in 0.1.

## 4. Reconstruction and conflicts

Reconstruction is a pure function of implemented 0.0/0.1 specifications and the
exact evidence set, retaining the 0.0 bound of 1,024 events and 16,777,216 event
bytes. It validates/deduplicates bytes, builds every signer graph, settles
genesis/root transitions, settles delegations/revocations, evaluates device
actions, then projects profile, publication, retraction, and release state.
Arrival order, provider rows, authored/local time, caches, and EventId sorting
never choose a winner.

Each subject reports settled, conflicting, unverified, unsupported, retracted,
or absent, with contributing EventIds, residual heads, missing dependencies,
blob availability, invalid inputs, and sorted evidence-view EventIds. Conflict
taint propagates only through dependencies.

## 5. Deterministic signing review

Before signing, the client constructs canonical payload bytes and exact 0.0 COSE
Sig_structure bytes. Preparation returns both exact byte strings, their SHA-256
digests, and the review described below without accepting a signing seed. A
separate confirmation/signing operation accepts the immutable preparation, a
signing seed, and the exact displayed SummaryId; a mismatch fails before any
signature is created. The closed CDDL ion-signing-summary-input contains version,
impact, kind, issuer, signer, scope, authored claim, exact body bytes,
relationships, capability proofs, full payload, and full Sig_structure.

Impact 1 (high) applies to key.delegate, key.revoke, key.rotate,
software.release, and content.retract; other 0.1 kinds use 0. High impact needs
explicit confirmation after displaying semantic fields, authority/targets,
canonical payload and Sig_structure hex, and:

    SummaryId = SHA-256(
      h'696f6e3a7369676e696e672d73756d6d6172793a69643a76302e3100' ||
      deterministic_cbor(ion-signing-summary-input))

Every duplicated field is rederived and byte-compared. The signature is over the
displayed Sig_structure, not prose. After signing, the client assembles,
displays, and self-verifies complete event bytes before release. Summary and
confirmation aid consent but grant no authority.

The compatibility one-call 0.0 delegation builder is not a conforming
interactive-consent path. Client device pairing MUST use the separate
prepare/review/confirm/sign operations. This clarification is proposed and
unratified; it does not promote Gate 2.

## 6. Signed release metadata

software.release has:

    {0: project_id, 1: release_label, 2: [1, source_tree_sha256],
     3: artifacts, 4: previous_release_event_id_or_null,
     5: advisory_ids}

    artifact = {0: artifact_name, 1: target_id, 2: byte_length,
                3: [1, artifact_sha256]}

Project ID is 3..64 lowercase ASCII; label is 1..64 printable ASCII. There are
1..32 sorted unique artifacts: name 1..128 printable ASCII, target 1..96
lowercase ASCII token, length 1..9007199254740991. Advisory IDs are 0..32 sorted
unique ASCII values of 1..96 bytes. The root-signed Ion event and root history
are the release signature/chain; previous_release supplies update history.
Labels do not order releases. Same-previous releases conflict. URLs, providers,
and app stores are excluded.

ION-G2-RELEASE-TRUST-01 is an explicit finite client mapping from project ID to
trusted release identity IDs. An untrusted issuer is attributable, not an
authorised update. Distribution of that mapping remains unresolved.

## 7. Portable encrypted local secrets

The local/export container is not an Ion event. Exact CDDL types are
ion-local-secret-container and ion-local-secret-plaintext.

- KDF is RFC 9106 Argon2id v19, 32-byte output, random 16-byte salt.
- ION-G2-ARGON2ID-FLOOR-01 fixes m=65536 KiB, t=3, p=1; encoded accepted bounds
  are m 65536..1048576, t 3..10, p 1..4. Below-floor values are downgrade.
- ION-G2-CREDENTIAL-BYTES-01 defines an opaque 1..1024-byte KDF input with no
  Unicode processing. Phrase-to-byte portability needs a later named profile.
- AEAD is XChaCha20-Poly1305-IETF, 32-byte key, random 24-byte nonce, 16-byte
  tag, from a reviewed interoperable library such as libsodium—not home-grown
  crypto.
- AAD is domain
  h'696f6e3a6c6f63616c2d736563726574733a6161643a76302e3100'
  followed by deterministic CBOR of container header keys 0..2.
- Ciphertext covers deterministic plaintext and is at most 8388608 bytes; the
  encoded plaintext plus the 16-byte tag MUST fit that bound even though the
  structural array permits up to 256 individually bounded continuity events. Salt
  and nonce are independent CSPRNG outputs and never reused with one credential.

Plaintext binds identity, 1..32 Ed25519 seeds/roles/key IDs, and 1..256 complete
continuity-event byte strings. A container may be a root-bearing recovery and
operation copy, or a device-only operational copy. Every included root seed MUST
exactly match the root in the included valid genesis. Every included device seed
MUST exactly match an included direct delegation established by bounded full-Core
reconstruction, including when that delegation follows another supported
root-signed Core event. Device-only copies contain no root seed, grant no root
authority, and do not provide root-loss recovery. Storage authentication does not
make a retained revoked or conflicting grant currently authoritative;
authoring separately requires settled, authoritative, unrevoked state.
IDs/public keys are rederived after decryption.
Authentication, CBOR, identity, and every key check all succeed before any seed
is released. Failure is generic with no partial plaintext. Secrets are never
logged, are memory-locked where supported, and zeroised on every path; platform
copies remain residual risk.

The proposed client pairing exchange and its separately versioned encrypted
pending-device container are non-Ion local transport mechanisms specified by
ADR 0024. They do not add protocol authority or alter the above public-event and
vault validation requirements. Approval advances A's private vault separately
from a vault-free public response under a cooperative per-vault lock and final
byte comparison. Response version 2 omits any unauthenticated signing-review
copy; B derives authority from the exact signed delegation and reconstructed
continuity. These transaction details remain proposed client behavior, not Core
semantics or a Gate claim.

## 8. Exactly six Gate 2 cases

This is the complete finite case set; no general harness is implied.

1. **ION-G2-CASE-01-VALID-PERSONAL-PUBLICATION:** one settled profile, text, and
   referenced manifest under an authorised device with a matching available blob.
2. **ION-G2-CASE-02-SUPERSEDE-THEN-RETRACT:** authorised replacement then
   retraction; old records remain and current state is the marker.
3. **ION-G2-CASE-03-SCOPE-AND-SUBJECT-CONFLICT:** one proof/scope/kind mismatch is
   non-authoritative while two same-predecessor profile updates remain conflict.
4. **ION-G2-CASE-04-MISSING-MATERIAL:** missing manifest yields unverified
   publication; present manifest plus absent blob yields authoritative metadata
   and blob_status=missing.
5. **ION-G2-CASE-05-HIGH-IMPACT-REVIEW:** rotation summary binds semantic fields,
   version, payload, and Sig_structure; a one-byte change changes SummaryId.
6. **ION-G2-CASE-06-SHUFFLED-FRESH-RECONSTRUCTION:** shuffled genesis,
   delegation, lifecycle, records, retraction, and release evidence reconstructs
   identical state/conflicts without a provider database.

## 9. Review, privacy, exit, and continuity

Valid events require exact bytes/schema/signature/chain/authority/dependencies.
Invalid includes bounds, wrong keys, bad successor proof, or key reuse.
Conflicts preserve forks and compare-and-swap races. Unsupported semantics grant
nothing. Migration preserves 0.0 meaning. Downgrade includes relabelling 0.1,
dropping semantics, weak KDF parameters, or unsigned releases.

Unresolved before ratification: independent crypto review of the container and
successor proof; phrase mapping and total-root-loss recovery; possible future
relay observations supplementing the strict checkpoint; release-trust
distribution; review of the image limit/allowlist; and integrated machine reason
codes in the sole conformance registry.

Trust is limited to user-held roots, explicit direct delegations, reviewed
libraries, and caller-declared release identities. Public records and retraction
markers are durable/correlatable; retraction is not erasure. Endpoint compromise,
lost credentials, unseen forks, missing blobs, excluded offline events, and
imperfect zeroisation remain risks.

Catastrophic exit improves because exact events plus the encrypted portable
container reconstruct identity and state without a provider row. Century
continuity requires preserving schemas, domain bytes, algorithm identifiers,
events, and migrations—not one host, database, URL, app store, or directory.
