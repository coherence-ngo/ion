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
  - ION-CON-003
  - ION-CON-004
  - ION-CON-005
  - ION-CON-006
  - ION-CON-007
  - ION-CON-008
  - ION-CON-012
  - ION-CON-013
  - ION-CON-014
  - ION-CON-018
  - ION-CON-022
  - ION-CON-023
  - ION-CON-025
  - ION-CON-027
  - ION-CON-028
  - ION-CON-029
  - ION-CON-051
  - ION-ENG-003
  - ION-ENG-004
  - ION-ENG-005
  - ION-ENG-007
  - ION-ENG-008
  - ION-ENG-009
  - ION-ENG-010
  - ION-ENG-011
  - ION-ENG-012
  - ION-ENG-013
  - ION-ENG-015
  - ION-ENG-016
  - ION-ENG-017
  - ION-ENG-018
  - ION-ENG-028
  - ION-ENG-030
  - ION-ENG-034
  - ION-ENG-037
  - ION-G1-WRITE-003
  - ION-G1-IMPLEMENT-001
  - ION-G1-IMPLEMENT-002
  - ION-G1-IMPLEMENT-003
  - ION-G1-IMPLEMENT-004
  - ION-G1-IMPLEMENT-008
  - ION-G1-PASS-001
  - ION-G1-PASS-002
provisional_mechanisms:
  - preview-0-cbor-cose-envelope
  - preview-0-hash-and-signature-suite
  - identity-genesis-bootstrap
---

# Ion Core ontology — Preview 0 draft

This document gives Gate 1 a small, testable ontology. It is subordinate to the
Canonical Foundation Context v0.3 and the stable requirement ledger. The exact
wire and cryptographic mechanisms are a **draft Preview 0 profile**, not a claim
that the provisional choices in canonical §66.1 have become permanent.

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are normative only
when capitalised. Every normative statement carries one or more stable requirement
IDs from `requirements/ion-core-v0.3.yaml`.

## 1. Fundamental objects

Ion Core has exactly two fundamental physical objects:

1. an immutable signed event; and
2. a content-addressed blob.

Profiles, identities, keys, posts, relationships, namespaces, capabilities,
policies, receipts, indexes, and current state are interpretations or derived
views over those objects. An implementation **MUST NOT** introduce a provider
database row, directory entry, mutable account, payment record, or application
identifier as a third source of protocol truth. (`ION-CON-004`, `ION-CON-008`,
`ION-CON-025`, `ION-CON-027`, `ION-ENG-005`)

### 1.1 Signed event

A signed event is one complete, byte-preserved, tagged COSE_Sign1 object whose
payload is an Ion event map. The complete signed bytes are the immutable authored
record. A later correction, supersession, retraction, review, or remedy **MUST**
be another event and **MUST NOT** mutate those bytes. (`ION-CON-002`,
`ION-ENG-003`, `ION-ENG-004`)

An event contains an attributable claim. A valid signature proves control of a
verification key for the exact signed bytes; it does not by itself prove truth,
personhood, membership, standing, authority, observation time, or effective time.
Consumers **MUST** keep cryptographic validity distinct from semantic authority.
(`ION-CON-006`, `ION-CON-013`, `ION-CON-018`, `ION-CON-029`, `ION-ENG-011`,
`ION-ENG-034`)

An `EventId` is available once one complete tagged envelope and payload are
structurally decoded under supported wire `[0,0]` and proven core-deterministic,
even if later signature, profile/event-kind semantic, evidence, or authority
verification fails. Input that is malformed, non-canonical, trailing, incomplete,
uses an unsupported wire version, or contains duplicate map keys or
required-unique wire-array members has no Ion `EventId`. A diagnostic digest of preserved
opaque input is not an `EventId`. (`ION-CON-003`, `ION-CON-018`, `ION-CON-028`,
`ION-ENG-003`, `ION-ENG-034`, `ION-G1-PASS-001`)

### 1.2 Blob

A blob is an uninterpreted byte string addressed by a cryptographic digest.
Changing any blob byte changes the digest with overwhelming probability. An event
may refer to a blob, but storage, custody, serving, indexing, recommendation, and
archival preservation of that blob remain separate actions and claims.
(`ION-CON-003`, `ION-CON-008`, `ION-CON-023`)

The Preview 0 blob-manifest and blob-identifier profiles are outside this Gate 1A
wire draft. An implementation **MUST NOT** infer blob availability or custody from
the presence of a blob reference alone. (`ION-CON-022`, `ION-CON-023`)

## 2. Event layers

The event has four exact layers:

```text
complete event bytes
└── CBOR tag 18
    └── COSE_Sign1 array
        ├── protected header bytes: { 1: -8 }
        ├── unprotected header map: {}
        ├── payload bytes
        │   └── Ion event map
        └── 64-byte Ed25519 signature
```

Only the protected header and payload participate in the COSE Sig_structure; the
fixed Ion external authenticated data supplies explicit signature-domain
separation. The unprotected map is empty so no meaning-bearing or transport field
can float outside the signature. A conforming encoder **MUST** produce these exact
layers, and a Preview 0 verifier **MUST** reject a different tag, detached payload,
nonconforming protected map, or non-empty unprotected map. A structurally valid
canonical one-pair protected map `{1: integer_alg}` crosses the EventId threshold;
an integer other than `-8` then returns `semantic_invalid` with
`ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN` without signature evaluation.
Missing/extra protected members, wrong algorithm
type, or non-canonical protected bytes have no EventId. (`ION-CON-002`,
`ION-ENG-003`, `ION-ENG-008`, `ION-ENG-009`, `ION-ENG-011`, `ION-ENG-034`,
`ION-G1-IMPLEMENT-001`,
`ION-G1-IMPLEMENT-003`, `ION-G1-PASS-001`, `ION-G1-PASS-002`)

For an accepted event, the protected map content is exactly the three bytes
`a1 01 27`; its enclosing CBOR bstr is therefore `43 a1 01 27`, never
`44 a1 01 27`. (`ION-ENG-003`,
`ION-G1-IMPLEMENT-003`, `ION-G1-PASS-001`)

`spec/events.md` defines the bytes, identifiers, bounds, and validation sequence.
`schemas/core/v0/ion-event.cddl` defines the structural data model. Where CDDL
cannot express deterministic serialization, aggregate resource limits, sorting,
or cross-field rules, the normative prose controls. (`ION-ENG-007`,
`ION-ENG-010`, `ION-ENG-037`)

## 3. Event meaning

The signed payload identifies:

- the wire version;
- the semantic profile and version;
- the event kind;
- the issuer identity, or the genesis placeholder;
- the signing-key reference, or the genesis placeholder;
- per-signer sequence and previous-event reference;
- an optional scope or namespace;
- an authored-time claim;
- a profile-defined deterministic body;
- typed relationships;
- capability-proof references;
- critical extensions; and
- optional extensions.

Every meaning-bearing member **MUST** be inside the signed payload or protected
header. Transport metadata, receipt time, provider policy, payment state, and
index state **MUST** be represented outside the authored event as separate signed
events or local non-authoritative observations. (`ION-CON-006`, `ION-CON-008`,
`ION-CON-012`, `ION-CON-014`, `ION-CON-027`, `ION-ENG-004`)

## 4. Histories and current state

Each signing key has a local sequence and previous-event reference. A sequence
does not create a global clock. Two distinct, signature-valid events from one key
at the same sequence position are competing signer heads; an implementation
**MUST** preserve both and **MUST NOT** select a winner from authored timestamps,
provider arrival order, lexical event identifier, or local database order.
(`ION-CON-005`, `ION-CON-006`, `ION-CON-007`, `ION-ENG-012`,
`ION-ENG-013`)

Current state is the output of a named profile's deterministic reconstruction
rules over attributable event history. Caches and indexes **MAY** accelerate that
calculation, but a conformance claim **MUST** be reproducible without trusting
their mutable state. (`ION-CON-004`, `ION-CON-028`)

An unresolved branch is a state, not a parsing failure. Verifiers **MUST** preserve
the distinct primary verdicts defined by the sole registry in
`spec/conformance/verification-results.md`, including `invalid`, `conflicting`,
`unsupported`, `unobserved`, `unverified`, `valid_non_authoritative`, and
`valid_authoritative_within_scope`. (`ION-ENG-034`,
`ION-G1-IMPLEMENT-008`)

## 5. Profiles and extensions

The wire version controls how bytes are decoded. The profile reference controls
how an otherwise valid payload is interpreted. These are independent version
axes and **MUST NOT** be substituted for one another. (`ION-CON-018`,
`ION-CON-028`, `ION-ENG-017`, `ION-ENG-028`)

An implementation **MAY** preserve a structurally valid event using an unknown
profile or extension, but **MUST NOT** claim to have verified its unknown semantics
or derive authority from them. Unknown critical extensions prevent semantic
acceptance; unknown optional extensions do not change known base semantics and
must survive forwarding byte-for-byte. (`ION-CON-018`, `ION-ENG-015`,
`ION-ENG-016`, `ION-ENG-017`, `ION-ENG-018`)

The complete rules are in `spec/extensions-and-profiles.md`.

## 6. Genesis boundary

The canonical foundation requires an identity identifier derived from a signed
genesis event, while the conceptual envelope also names the issuer identity and
signing key. That creates a bootstrap boundary: neither an identity identifier nor
a final key identifier can be assumed before their defining genesis material has
been processed.

This wire draft reserves `null` in `issuer_identity` and `signing_key_ref` only for
`identity.genesis`, requires sequence zero, a null previous reference, a null
scope, and no capability proofs. (`ION-CON-001`, `ION-CON-004`,
`ION-ENG-037`, `ION-G1-IMPLEMENT-004`)

Proposed ADR 0006 resolves the candidate bootstrap without self-reference. The
genesis body is exactly `{0: root_key, 1: nonce32}`: `root_key` is the public-only
deterministic COSE_Key `{1:1, 3:-8, -1:6, -2:bstr32}`, and the public nonce is 32
CSPRNG bytes. The descriptor's exact encoding is
`h'a4010103272006215820' || x`. The contained Ed25519 public key strictly verifies
the genesis signature before identifiers or authority are derived. (`ION-CON-001`,
`ION-CON-003`, `ION-ENG-003`, `ION-ENG-008`, `ION-G1-IMPLEMENT-004`)

The acyclic candidate derivation is:

```text
EventId(G)       = SHA-256(event-id-domain || complete genesis bytes)
IdentityId(G)    = SHA-256(identity-id-domain || EventId(G))
KeyFingerprint(K)= SHA-256(key-fingerprint-domain || deterministic_cbor(K))
KeyId(I,K)       = SHA-256(key-id-domain || I || KeyFingerprint(K))
```

Here `I` is the already-derived 32-byte `IdentityId`.

The identity, fingerprint, and key domains are respectively
`696f6e3a6964656e746974793a69643a763000`,
`696f6e3a6b65793a66696e6765727072696e743a763000`, and
`696f6e3a6b65793a69643a763000`. Each includes its terminal zero byte.
`IdentityId` and the root `KeyId` are derived outputs and are not placed back into
genesis. (`ION-CON-001`, `ION-CON-003`, `ION-CON-004`, `ION-ENG-003`,
`ION-G1-IMPLEMENT-002`, `ION-G1-IMPLEMENT-004`)

ADR 0006 remains **Proposed** and its deciders remain **Unratified**. A verifier
that has not implemented its exact candidate semantics returns
`ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED`; a supporting verifier rejects a
bad candidate body with `ION.VERIFY.SEMANTICS.SCHEMA_INVALID`. These codes come
only from `spec/conformance/verification-results.md`. No implementation may mint
private bootstrap bytes, identifiers, or authority as a fallback. (`ION-CON-001`,
`ION-CON-018`, `ION-ENG-011`, `ION-ENG-034`, `ION-ENG-037`)

## 7. Trust and privacy boundaries

- Deterministic bytes make alteration detectable; they do not make the claim true.
- SHA-256 event identifiers are integrity references, not signatures or authority.
- Authored time is a claim and **MUST NOT** be used as universal order or
  authority-sensitive expiry without separate procedure evidence.
  (`ION-CON-006`, `ION-ENG-012`, `ION-ENG-013`)
- Issuer, scope, relationships, and capability references are durable metadata.
  Profiles **SHOULD** minimise them and avoid unnecessary cross-context linkage.
  (`ION-CON-051`, `ION-ENG-030`)
- Provider observations and custody promises **MUST** be separate attributable
  records; an authored event cannot silently assert that a provider observed or
  retained it. (`ION-CON-008`, `ION-CON-022`, `ION-ENG-004`)

## 8. Normative sources

- [RFC 8949 — CBOR](https://www.rfc-editor.org/rfc/rfc8949.html), especially
  §§3, 4.2.1, 5.3, and 5.6.
- [RFC 8610 — CDDL](https://www.rfc-editor.org/rfc/rfc8610.html).
- [RFC 9052 — COSE structures and process](https://www.rfc-editor.org/rfc/rfc9052.html),
  especially §§3, 4.2–4.4, and 9.
- [RFC 9053 — COSE algorithms](https://www.rfc-editor.org/rfc/rfc9053.html), §2.2.
- [RFC 8032 — Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html), §5.1.
- [FIPS 180-4 — Secure Hash Standard](https://doi.org/10.6028/NIST.FIPS.180-4),
  §6.2 for SHA-256.
