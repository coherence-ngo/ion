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
normativity: normative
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
  - ION-CON-016
  - ION-CON-017
  - ION-CON-018
  - ION-CON-023
  - ION-CON-025
  - ION-CON-027
  - ION-CON-028
  - ION-CON-035
  - ION-CON-047
  - ION-CON-051
  - ION-CON-053
  - ION-CON-055
  - ION-METHOD-005
  - ION-ENG-003
  - ION-ENG-004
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
  - ION-ENG-025
  - ION-ENG-027
  - ION-ENG-028
  - ION-ENG-030
  - ION-ENG-034
  - ION-ENG-036
  - ION-ENG-037
  - ION-ENG-039
  - ION-G1-IMPLEMENT-001
  - ION-G1-IMPLEMENT-002
  - ION-G1-IMPLEMENT-003
  - ION-G1-IMPLEMENT-004
  - ION-G1-IMPLEMENT-006
  - ION-G1-IMPLEMENT-007
  - ION-G1-IMPLEMENT-008
  - ION-G1-IMPLEMENT-009
  - ION-G1-PASS-001
  - ION-G1-PASS-002
  - ION-G1-PASS-003
  - ION-G1-PASS-004
provisional_mechanisms:
  - rfc8949-core-deterministic-cbor
  - tagged-cose-sign1
  - pure-ed25519
  - sha-256-event-id
  - preview-0-resource-bounds
  - identity-genesis-bootstrap
---

# Ion signed events — Preview 0 wire draft

This specification fixes one deterministic candidate wire format so Gate 1 can
produce interoperable fixtures. It is **DRAFT** and the choices remain provisional
under canonical §66.1 and proposed ADR 0005. It does not ratify a permanent wire
standard.

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are normative only
when capitalised. Requirement IDs refer to
`requirements/ion-core-v0.3.yaml`.

## 1. Profile constants

The Preview 0 wire profile uses these exact values:

| Name | Exact value | Requirement IDs |
|---|---:|---|
| Wire version | `[0, 0]` | `ION-CON-028`, `ION-ENG-028` |
| Core semantic profile | `["ion.core", 0, 0]` | `ION-CON-018`, `ION-ENG-017` |
| Outer object | CBOR tag 18 containing COSE_Sign1 | `ION-CON-002`, `ION-G1-IMPLEMENT-003` |
| Protected header bytes | `h'a10127'`, the deterministic encoding of `{1: -8}` | `ION-ENG-003`, `ION-ENG-008` |
| Unprotected header | empty map `{}` | `ION-CON-002`, `ION-ENG-004` |
| COSE algorithm | `-8` (`EdDSA`), restricted here to pure Ed25519 | `ION-ENG-008`, `ION-G1-IMPLEMENT-003` |
| Signature length | 64 bytes | `ION-ENG-010`, `ION-G1-IMPLEMENT-003` |
| Event-ID hash | SHA-256 | `ION-CON-003`, `ION-G1-IMPLEMENT-002` |
| Signature external AAD | `h'696f6e3a6576656e743a7369676e61747572653a763000'` | `ION-ENG-003`, `ION-G1-IMPLEMENT-003` |
| Event-ID domain | `h'696f6e3a6576656e743a69643a763000'` | `ION-CON-003`, `ION-G1-IMPLEMENT-002` |

The two domain byte strings are respectively ASCII
`ion:event:signature:v0` plus a terminal zero byte and ASCII
`ion:event:id:v0` plus a terminal zero byte. Encoders and verifiers **MUST** use
the bytes above, not a locale string, a Unicode-normalised form, or a string with
the zero byte omitted. (`ION-ENG-003`, `ION-G1-PASS-001`,
`ION-G1-PASS-002`)

## 2. Version-neutral dispatch frame and complete signed event

Every Ion event wire version uses one permanent discovery frame so a verifier can
find the version without first pretending to understand that version. A bounded
generic CBOR reader **MUST** see exactly one complete top-level item, CBOR tag 18
around a four-element array, and an inline bstr in array position 2. That bstr
**MUST** contain exactly one complete CBOR map whose first pair has integer key
`0` exactly once and value `[major, minor]`, with each component an unsigned
integer from 0 through 65,535. The generic reader safely skips the remaining
outer and payload values and rejects truncation, trailing bytes, an ambiguous or
missing key `0`, and violations of the 65,536-byte, 2,048-decoded-item, or
16-level nesting bounds. (`ION-CON-002`, `ION-CON-003`, `ION-CON-028`,
`ION-ENG-009`, `ION-ENG-010`, `ION-ENG-018`, `ION-ENG-028`)

The discovery reader accepts any well-formed RFC 8949 representation of that
semantic frame, including indefinite arrays/maps, a chunked indefinite bstr, and
non-shortest encodings. Those bytes are neither canonical nor noncanonical until
the selected version's rules run. The v0-specific 61,440-byte payload limit is
applied only after `[0,0]` is selected; before selection, the permanent complete
object/item/depth bounds above are the limits.

This discovery pass establishes only `syntax: dispatchable`. It does not require
or claim v0 deterministic encoding, protected-header contents, an empty
unprotected map, signature shape, the 14-field payload, an identifier domain, or
cryptographic validity. An in-range tuple other than `[0,0]` therefore stops as
`unsupported_protocol_version` after the complete generic frame is safely read.
Tuple `[0,0]` selects the full Preview 0 checks below, which re-parse the retained
exact bytes. Wire versions may change version-specific rules but cannot move or
remove this discovery frame; a different outer discovery mechanism would be a
different protocol family, not a silently guessed Ion wire version.

An incomplete permanent frame discloses no wire or profile tuple in a
verification result, even if a byte sequence resembling one appears inside the
truncation. When a complete `[0,0]` frame has been dispatched and a different
enclosing deterministic-encoding check later fails, a verifier may disclose a
locally bounded and unambiguous payload profile as a declared value. That
disclosure is not semantic evaluation: `semantics.profile` remains null and no
profile state or authority may be derived. Proposed ADR 0010 fixes this
declared-versus-evaluated boundary for conformance comparison.

### Preview 0 complete event

A complete event **MUST** be exactly one RFC 8949 core-deterministically encoded
CBOR item with this shape: (`ION-CON-002`, `ION-ENG-003`,
`ION-G1-IMPLEMENT-001`)

```cddl
#6.18([
  protected: h'a10127',
  unprotected: {},
  payload: bstr,
  signature: bstr .size 64
])
```

The outer tag 18 **MUST** be present; the untagged COSE_Sign1 form is not an Ion
Preview 0 event. The payload **MUST** be carried inline and **MUST NOT** be `null`
or detached. The unprotected header **MUST** contain zero pairs. No countersignature,
content-type, `kid`, transport hint, receipt, or application field is permitted in
either COSE header bucket in wire version 0.0. (`ION-CON-002`, `ION-CON-008`,
`ION-CON-027`, `ION-ENG-004`, `ION-G1-IMPLEMENT-003`)

The first bytes of every complete event are consequently:

```text
d2                                      # tag 18
84                                      # four-element COSE_Sign1 array
43 a1 01 27                            # 3-byte bstr containing {1: -8}
a0                                      # empty unprotected map
...                                     # definite-length payload bstr
58 40 ...64 signature bytes...          # signature bstr
```

An implementation **MUST** retain the original complete event bytes. Decoding and
re-encoding is not forwarding, because a changed byte changes the identifier and
usually invalidates the signature. (`ION-CON-002`, `ION-CON-003`,
`ION-ENG-004`, `ION-ENG-016`)

The accepted-event header above is stricter than the generic v0 threshold for
EventId availability. A tag-18, four-item, core-deterministic envelope whose
protected bstr decodes to exactly the one-pair map `{1: integer_alg}`, whose
unprotected map is empty, whose generic v0 payload is wire-structurally complete,
whose payload is inline, and whose signature is 64 bytes crosses that threshold. If
`integer_alg != -8`, the candidate receives its EventId and then returns primary
verdict `semantic_invalid` with `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN`; its
signature is not evaluated. A missing
or extra protected member, non-integer algorithm, non-canonical protected bytes,
wrong container, or other structural failure has no Ion EventId. Encoders and
accepted events still **MUST** use only exact `h'a10127'`. (`ION-CON-003`,
`ION-ENG-003`, `ION-ENG-008`, `ION-ENG-009`, `ION-ENG-034`,
`ION-G1-PASS-001`, `ION-G1-PASS-002`)

## 3. Signed payload map

After unwrapping the payload bstr, a verifier **MUST** find one deterministic CBOR
map containing exactly the 14 required integer keys below and no other key.
(`ION-ENG-009`, `ION-ENG-010`, `ION-G1-IMPLEMENT-006`)

| Key | Field | Exact data model | Preview 0 constraint | Requirement IDs |
|---:|---|---|---|---|
| 0 | `wire_version` | two-element array of uint16 | each component 0–65,535; exactly `[0, 0]` for supported events | `ION-CON-028`, `ION-ENG-028` |
| 1 | `profile` | `[profile_id, major, minor]` | ID 3–96 ASCII bytes; components 0–65535 | `ION-CON-018`, `ION-ENG-017` |
| 2 | `event_kind` | text string | 3–64 ASCII bytes; grammar below | `ION-ENG-009`, `ION-ENG-010` |
| 3 | `issuer_identity` | 32-byte bstr or `null` | `null` only for `identity.genesis` | `ION-CON-001`, `ION-CON-004` |
| 4 | `signing_key_ref` | 32-byte bstr or `null` | `null` only for `identity.genesis` | `ION-CON-001`, `ION-ENG-011` |
| 5 | `signer_sequence` | uint | 0–9,007,199,254,740,991 | `ION-CON-007`, `ION-ENG-010` |
| 6 | `signer_previous` | 32-byte bstr or `null` | null iff sequence is zero | `ION-CON-007`, `ION-ENG-010` |
| 7 | `scope` | 32-byte bstr or `null` | null means no namespace scope | `ION-CON-008`, `ION-CON-035` |
| 8 | `authored_at_ms` | uint | 0–9,007,199,254,740,991 Unix milliseconds | `ION-CON-006`, `ION-ENG-012`, `ION-ENG-013` |
| 9 | `body` | bstr containing one Ion value | 1–32,768 bytes | `ION-CON-002`, `ION-ENG-010` |
| 10 | `relationships` | array of relationship tuples | 0–32 entries | `ION-CON-017`, `ION-ENG-010` |
| 11 | `capability_proofs` | array of 32-byte event IDs | 0–16 entries | `ION-CON-016`, `ION-ENG-010` |
| 12 | `critical_extensions` | array of extension tuples | 0–16 entries | `ION-CON-018`, `ION-ENG-015` |
| 13 | `optional_extensions` | array of extension tuples | 0–32 entries | `ION-CON-018`, `ION-ENG-016` |

A non-null `scope` is an exact opaque 32-byte scope/namespace reference whose
meaning comes only from supported event-kind/profile rules. `scope = null` means
that the event asserts no external namespace scope; it never means universal
authority. For `key.delegate`, null is limited to the issuing identity and the
listed event kinds. (`ION-CON-016`, `ION-CON-018`, `ION-CON-035`)

`profile_id` and `event_kind` **MUST** be lowercase ASCII and match respectively:
(`ION-CON-018`, `ION-ENG-009`, `ION-ENG-010`)

```text
profile_id  = ^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+$
event_kind  = ^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+$
```

No Unicode normalisation is performed on general body text. Identifier fields use
ASCII precisely to avoid visually equivalent but byte-distinct protocol labels.
An invalid UTF-8 text string is rejected under RFC 8949 validity rules.
(`ION-ENG-009`, `ION-G1-PASS-004`)

### 3.1 Ion value

The body and each extension value are bstr-wrapped, core-deterministic encodings
of exactly one `ion-value`. An `ion-value` can contain only basic CBOR integers,
byte strings, UTF-8 text strings, booleans, null, arrays, and maps. Floating-point
values, other simple values, `undefined`, bignum tags, date tags, self-described
CBOR, and every other CBOR tag **MUST NOT** occur inside an Ion value in wire
version 0.0. (`ION-ENG-009`, `ION-ENG-010`, `ION-G1-IMPLEMENT-001`)

Map keys inside an Ion value **MUST** be basic CBOR integers, byte strings, or text
strings. Duplicate keys under the RFC 8949 basic data model are invalid.
(`ION-ENG-009`, `ION-G1-PASS-004`)

Known event profiles **MUST** validate the decoded body against the body schema for
that exact profile version and event kind before deriving state or authority. An
unknown body schema can be preserved but **MUST NOT** be treated as verified
semantics. (`ION-CON-018`, `ION-ENG-011`, `ION-ENG-017`,
`ION-ENG-018`)

### 3.2 Relationship tuple

A relationship is exactly:

```text
[relationship_kind, target_type, target_digest]
```

`relationship_kind` uses the `event_kind` grammar and bound. `target_type` is
`0` for event, `1` for blob, `2` for identity, or `3` for namespace.
`target_digest` is exactly 32 bytes. Relationship entries **MUST** be sorted by
the bytewise lexicographic order of each tuple's deterministic CBOR encoding, and
exact duplicate tuples **MUST** be rejected. (`ION-CON-017`, `ION-ENG-003`,
`ION-ENG-010`, `ION-G1-PASS-004`)

The existence of a relationship tuple does not create another actor's consent or
authority. A profile that assigns authority must separately verify the relevant
capability, countersignature, or commitment. (`ION-CON-016`, `ION-CON-017`,
`ION-ENG-011`)

### 3.3 Capability-proof references

Each capability proof is a 32-byte event identifier. The array **MUST** be sorted
in ascending bytewise order and **MUST NOT** contain duplicates. A reference does
not establish authority until the exact capability lineage, attenuation, scope,
expiry, and revocation rules have been verified. (`ION-CON-016`,
`ION-ENG-011`, `ION-ENG-025`)

### 3.4 Extension tuple

An extension is exactly:

```text
[extension_id, major, minor, value]
```

The identifier is 3–96 lowercase ASCII bytes matching the `profile_id` grammar;
major and minor are each 0–65535; value is a bstr containing one deterministic
Ion value and is 1–8,192 bytes. (`ION-CON-018`, `ION-ENG-009`,
`ION-ENG-010`)

Within each extension array, entries **MUST** be sorted by the bytewise
lexicographic order of the deterministic CBOR encoding of
`[extension_id, major, minor]`; duplicate extension keys **MUST** be rejected. The
same extension key **MUST NOT** appear in both critical and optional arrays.
(`ION-CON-018`, `ION-ENG-003`, `ION-G1-PASS-003`,
`ION-G1-PASS-004`)

Criticality and preservation semantics are normative in
`spec/extensions-and-profiles.md`.

## 4. Resource bounds

Bounds are checked against declared lengths and parser state before allocation.
A verifier **MUST** stop with
`ION.VERIFY.SYNTAX.BOUND_EXCEEDED`, from the sole reason-code registry in
`spec/conformance/verification-results.md`, rather than partially accepting an
event that crosses a bound. (`ION-ENG-009`,
`ION-ENG-010`, `ION-G1-IMPLEMENT-006`, `ION-G1-PASS-004`)

| Resource | Maximum | Requirement IDs |
|---|---:|---|
| Complete encoded event | 65,536 bytes | `ION-ENG-010`, `ION-G1-IMPLEMENT-006` |
| Payload bstr contents after `[0,0]` dispatch | 61,440 bytes | `ION-ENG-010`, `ION-G1-IMPLEMENT-006` |
| Body bstr contents | 32,768 bytes | `ION-ENG-010` |
| One extension value | 8,192 bytes | `ION-ENG-010` |
| One byte/text string inside Ion value | 16,384 bytes | `ION-ENG-010` |
| One Ion-value array | 128 members | `ION-ENG-010` |
| One Ion-value map | 64 pairs | `ION-ENG-010` |
| Aggregate decoded items, including embedded values | 2,048 | `ION-ENG-010` |
| Aggregate nesting depth, including embedded values | 16 | `ION-ENG-010` |

Nesting depth starts at one for the outer CBOR tag and increments for every tag,
array, or map entered, including structures decoded from payload, body, and
extension bstrs. A bstr wrapper does not reset the count. (`ION-ENG-009`,
`ION-ENG-010`)

Compression is not part of the event envelope. A verifier **MUST NOT** decompress
body or extension bytes during wire validation. Media compression belongs in
content-addressed blobs and their future manifest profile. (`ION-CON-023`,
`ION-ENG-010`)

## 5. Deterministic encoding

Every CBOR layer **MUST** satisfy RFC 8949 §4.2.1 core deterministic encoding:
preferred/shortest serialization, definite-length items, and bytewise lexical map
key ordering by deterministic key encoding. The alternative length-first ordering
in RFC 8949 §4.2.3 is not used. (`ION-ENG-003`,
`ION-G1-IMPLEMENT-001`, `ION-G1-PASS-001`)

The restriction applies independently to:

- the tagged COSE_Sign1 object;
- the protected header map encoded inside its bstr;
- the COSE Sig_structure used as signature input;
- the payload map encoded inside its bstr;
- the body Ion value encoded inside its bstr; and
- every extension Ion value encoded inside its bstr.

A verifier **MUST** inspect the received bytes for deterministic conformance and
**MUST NOT** accept a non-deterministic encoding merely because decoding and
re-encoding produces a permitted abstract value. Re-encode-and-compare is safe
only after the parser has independently retained and rejected duplicate keys,
trailing data, invalid UTF-8, forbidden types, and resource-limit violations.
(`ION-ENG-009`, `ION-ENG-010`, `ION-G1-PASS-004`)

Each bstr claimed to contain CBOR **MUST** contain exactly one complete item and no
trailing octet. The complete event input likewise **MUST** contain one item and no
trailing octet. (`ION-ENG-009`, `ION-G1-IMPLEMENT-006`,
`ION-G1-PASS-004`)

Every map **MUST** have unique keys and every duplicate **MUST** be rejected before
conversion into a host-language map that might discard an occurrence. This applies
to the COSE headers, payload map, and all embedded maps. (`ION-ENG-009`,
`ION-G1-IMPLEMENT-006`, `ION-G1-PASS-004`)

## 6. Signature input and verification

For a candidate that passes the algorithm allow-list, the protected header bytes
are exactly `h'a10127'`; decoded, that is the one-pair
map `{1: -8}`. The algorithm field is protected as required by COSE. The fixed
external AAD is the 23-byte signature-domain value from §1. (`ION-ENG-003`,
`ION-ENG-008`, `ION-G1-IMPLEMENT-003`)

For payload bytes `P`, the signature input is exactly the RFC 9052 COSE_Sign1
Sig_structure:

```text
Sig_structure = [
  "Signature1",
  h'a10127',
  h'696f6e3a6576656e743a7369676e61747572653a763000',
  P
]

ToBeSigned = RFC8949_core_deterministic_encode(Sig_structure)
signature  = Ed25519.Sign(private_key, ToBeSigned)
```

Signers and verifiers **MUST** use pure Ed25519, not Ed25519ctx, Ed25519ph, Ed448,
or an implementation-specific prehash. COSE algorithm `-8` is insufficient by
itself to identify the curve, so key resolution **MUST** also establish an Ed25519
verification key under the exact identity/key specification. (`ION-ENG-008`,
`ION-ENG-011`, `ION-G1-PASS-002`)

The signature **MUST** be exactly 64 bytes. Verification **MUST** be strict: it
**MUST** reject non-canonical public-key or `R` point encodings, non-canonical or
out-of-range scalars including `S >= L`, weak or small-order public keys, weak or
small-order `R`, and point-encoding malleability accepted only by permissive
ZIP-215-style verification. In particular, the sign bit for an `x = 0` point is
not an alternative encoding. The required behaviour is equivalent to
`ed25519-dalek::verify_strict` and Noble Ed25519 verification with `zip215: false`;
those library names are informative compatibility landmarks, not normative
dependencies. (`ION-ENG-008`, `ION-ENG-011`, `ION-G1-PASS-002`,
`ION-G1-PASS-004`)

Batch verification, if ever used, **MUST** satisfy RFC 8032's randomisation
requirement and **MUST** return the same per-event result as strict individual
verification. A strict-input rejection uses
`ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID`; a well-formed signature that does not
verify uses `ION.VERIFY.CRYPTO.SIGNATURE_INVALID`. The registry, not this document,
owns those codes. (`ION-ENG-008`, `ION-ENG-034`, `ION-G1-PASS-002`,
`ION-G1-PASS-004`)

A signature result **MUST NOT** be reported as valid until the exact protected
bytes, external AAD, payload bytes, resolved verification key, and signature have
all been checked. No authored claim may be indexed as valid or acted upon before
that check. (`ION-CON-002`, `ION-ENG-011`, `ION-G1-PASS-002`)

## 7. Event identifier

Let `E` be the exact complete, tagged, signed event bytes as received once the
envelope and payload have decoded as one structurally complete Preview 0 wire
event with supported `wire_version = [0,0]` and every byte has passed the selected
v0 core-deterministic encoding checks. The binary event identifier is exactly:

```text
event_id = SHA-256(
  h'696f6e3a6576656e743a69643a763000' || E
)
```

The digest is 32 bytes. The outer tag, protected bytes, empty unprotected map,
payload bstr encoding, signature bstr encoding, and signature bytes all contribute
to `E`. (`ION-CON-002`, `ION-CON-003`, `ION-G1-IMPLEMENT-002`,
`ION-G1-PASS-001`)

Once that wire-level threshold is met, an implementation **MUST** derive the same
event identifier irrespective of the later signature, profile-semantic,
event-kind, signer-history, evidence, or authority verdict. An invalid signature,
unknown key, unsupported profile, or understood-but-invalid event body therefore
does not erase an available ID, and the ID never creates authority.

An implementation **MUST NOT** assign an Ion event identifier to an incomplete or
malformed envelope/payload, a wrong or missing tag, non-canonical CBOR, trailing
data, a duplicate map key, a structurally forbidden wire type/shape, or a wire
field that cannot be decoded under the
supported Preview 0 schema. The integer algorithm allow-list is the explicit later
semantic exception described above. An implementation **MAY** expose a separately
labelled diagnostic SHA-256 for such forensic input, but that value is not an
`event_id`. (`ION-CON-003`, `ION-ENG-034`,
`ION-G1-PASS-001`, `ION-G1-PASS-002`)

An unknown `wire_version` likewise has no Ion `event_id`: the version selects the
canonicality, COSE/header, signature, domain, and hash rules, so applying v0's
identifier to another tuple would silently reinterpret it. A bounded dispatcher
**MAY** preserve the opaque input and expose a clearly non-protocol diagnostic
digest. By contrast, supported wire `[0,0]` with an unknown profile or event kind,
or with a later-invalid profile body, receives the v0 ID once the generic v0
structural/canonical threshold above is met. (`ION-CON-003`, `ION-CON-018`,
`ION-CON-028`, `ION-ENG-018`, `ION-ENG-028`, `ION-G1-PASS-001`)

No text form for event identifiers is defined here. A UI or transport encoding
**MUST NOT** feed its Base32, Base64, hexadecimal, URI, or prefix representation
back into the binary identifier calculation. (`ION-CON-003`,
`ION-G1-PASS-001`)

## 8. Sequence and conflict rules

For every non-genesis event, sequence zero **MUST** use `signer_previous = null`;
every sequence greater than zero **MUST** name one previous event signed by the
same signing key and **MUST** equal that predecessor's sequence plus one.
(`ION-CON-007`, `ION-ENG-011`)

Replaying the identical bytes yields the same event identifier and is idempotent.
Two distinct valid event IDs for the same signing-key reference and sequence are
an equivocation conflict. A reconstructor **MUST** preserve both branches and
**MUST NOT** choose by authored time, receipt time, provider preference, lexical
identifier, or database insertion order. (`ION-CON-005`, `ION-CON-006`,
`ION-CON-007`, `ION-ENG-012`, `ION-G1-IMPLEMENT-008`)

Missing predecessor material is `unverified`, not proof of invalidity or absence.
A broken reference to a known event signed by another key is `invalid` with
`ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID`. (`ION-CON-007`,
`ION-ENG-034`, `ION-G1-PASS-004`)

## 9. Wire, profile, and event-kind versions

The decoder **MUST** apply the version-neutral discovery pass in §2 before the
v0.0 payload schema. The generic version value is exactly a two-element array
whose unsigned components are each 0–65,535. A wrong type or shape, or a
component above 65,535, is malformed with
`ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID` or `ION.VERIFY.SYNTAX.BOUND_EXCEEDED` as
applicable and has no Ion EventId. Version `[0,0]` selects this document. Any
other in-range wire major or minor version is `unsupported` with
`ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED`; it **MUST NOT** be treated as
v0.0, heuristically downgraded, re-encoded, assigned an Ion event ID, or evaluated
under v0 cryptographic/profile semantics. The raw complete bytes **MAY** be
retained as opaque data within resource limits. (`ION-CON-018`, `ION-CON-028`,
`ION-ENG-018`, `ION-ENG-028`)

After wire validation and signature verification, profile `["ion.core",0,0]`
selects the Preview 0 Core semantic rules. An unknown profile ID or profile
version is `ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED`; an unknown event kind is
`ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED`. There is no independent event-schema
version field in Preview 0. No unsupported event can grant capability or authority.
(`ION-CON-018`, `ION-ENG-017`, `ION-ENG-018`, `ION-ENG-028`)

Changing wire, profile, event-kind, signature, or identifier semantics requires a
new version and migration fixtures. An application update **MUST NOT** reinterpret
old version tuples in place. (`ION-CON-047`, `ION-CON-053`,
`ION-ENG-027`, `ION-ENG-036`)

The broader event-kind registry and remaining kind-specific body schemas are
separate Gate 1 work. This draft includes the exact `identity.genesis` and
`key.delegate` Preview 0 body shapes selected by proposed ADR 0006, while
revocation, rotation, observation, and other event kinds remain unsupported until
their exact schemas exist. Recognising a kind never supplies authority without
its full verification rules. (`ION-ENG-007`, `ION-ENG-011`, `ION-ENG-037`)

## 10. Identity genesis and first delegation

For `event_kind = "identity.genesis"`, the envelope **MUST** use:
(`ION-CON-001`, `ION-CON-004`, `ION-ENG-037`)

```text
profile               = ["ion.core", 0, 0]
issuer_identity       = null
signing_key_ref       = null
signer_sequence       = 0
signer_previous       = null
scope                  = null
capability_proofs      = []
```

For every other event kind, `issuer_identity` and `signing_key_ref` **MUST** each
be 32-byte values. A null in either field is `invalid` with
`ION.VERIFY.SEMANTICS.SCHEMA_INVALID`. (`ION-CON-001`, `ION-ENG-009`,
`ION-G1-PASS-004`)

Proposed ADR 0006 fixes the candidate genesis body to the exact map
`{0: root_key, 1: nonce}`, with no additional members. `root_key` is the
deterministic COSE_Key map `{1:1, 3:-8, -1:6, -2:bstr32}` and contains public
Ed25519 material only. Its exact encoding is
`h'a4010103272006215820' || x`, where `x` is 32 bytes; `nonce` is exactly 32
public bytes from a CSPRNG. The contained `-2` public key bootstraps strict
verification of the genesis signature
before any identity authority is derived. (`ION-CON-001`, `ION-ENG-003`,
`ION-ENG-008`, `ION-ENG-037`, `ION-G1-IMPLEMENT-004`)

For a wire-valid and strictly signature-valid genesis `G`, ADR 0006 defines:

```text
IdentityId = SHA-256(
  h'696f6e3a6964656e746974793a69643a763000' || EventId(G)
)

KeyFingerprint = SHA-256(
  h'696f6e3a6b65793a66696e6765727072696e743a763000' ||
  deterministic_cbor(root_key)
)

KeyId = SHA-256(
  h'696f6e3a6b65793a69643a763000' || IdentityId || KeyFingerprint
)
```

Each result is 32 bytes. `IdentityId` and `KeyId` are derived outputs and are not
inserted into genesis, so the derivation is acyclic. (`ION-CON-001`,
`ION-CON-003`, `ION-CON-004`, `ION-ENG-003`, `ION-G1-IMPLEMENT-002`,
`ION-G1-IMPLEMENT-004`)

The exact `key.delegate` body is `{0: device_key, 1: permitted_kinds,
2: expires_at_ms_or_null}`, with no additional members. `device_key` uses the
same public-only COSE_Key shape; `permitted_kinds` contains 1 through 128 unique,
syntactically valid ordinary event-kind strings in strictly increasing ASCII-byte
order; expiry is `null` or an
unsigned integer no greater than 9,007,199,254,740,991. The array **MUST NOT**
contain `identity.genesis`, `key.delegate`, or the root-authority-reserved kinds
`key.revoke`, `key.rotate`, and `identity.retire`. A listed kind
need not yet be supported: the listing records a bounded grant, but never makes a
matching event supported or authoritative. (`ION-CON-001`, `ION-CON-016`,
`ION-CON-018`, `ION-ENG-011`, `ION-ENG-037`)

Identity, signing key, scope, signer sequence, and previous-event lineage remain
in the envelope. Delegation depth is zero: a root may delegate directly to a device
key, but a device delegation cannot delegate again. A later revocation event will
refer to the delegation EventId; no exact revocation schema is implied here.
(`ION-CON-001`, `ION-CON-016`, `ION-ENG-011`, `ION-ENG-037`)

ADR 0006 remains **Proposed** with unratified deciders. Implementations may create
candidate fixtures, but **MUST NOT** present this identity profile as accepted or
derive authority when its exact semantics are not implemented. Such an
implementation returns `ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED`; an
implementation that supports the candidate but receives a bad genesis or
delegation shape returns `ION.VERIFY.SEMANTICS.SCHEMA_INVALID` or, for a failed
delegation relation, `ION.VERIFY.SEMANTICS.DELEGATION_INVALID`. No private
fallback or extra genesis result code is permitted. (`ION-CON-001`,
`ION-CON-018`, `ION-ENG-011`, `ION-ENG-034`, `ION-ENG-037`)

## 11. Verification pipeline and stable results

A Preview 0 verifier **MUST** perform these stages in order and **MUST** stop before
state indexing or authority evaluation whenever a stage does not succeed:
(`ION-ENG-009`, `ION-ENG-010`, `ION-ENG-011`,
`ION-G1-IMPLEMENT-008`)

1. Enforce the complete-input byte limit before allocation.
2. Validate the permanent generic dispatch frame and its leading two-uint16
   `wire_version`; reject an invalid or incomplete frame as malformed, or for an
   in-range unsupported tuple return the protocol-version result with no Ion
   event ID and do not apply v0 cryptographic/profile rules.
3. For `[0,0]`, parse exactly one bounded CBOR item while retaining duplicate-key
   visibility, enforce core deterministic encoding, and reject trailing data.
4. Enforce tag 18, the four-member COSE shape, a protected bstr containing exactly
   `{1: integer_alg}`, an empty unprotected map, inline payload, and a 64-byte
   signature.
5. Parse and structurally validate one deterministic v0 payload map, embedded
   body, and extension values within aggregate limits; retain protocol-set array
   ordering, duplicate, and cross-array-disjointness findings for the later
   semantic stage.
6. Once the complete tagged envelope and payload are structurally valid and
   core-deterministic, derive the binary event identifier without treating it as
   validity.
7. Enforce the algorithm allow-list: anything other than `-8` is forbidden and
   stops without key resolution or signature evaluation.
8. For `-8`, resolve the verification key without trusting a provider database
   (using the exact contained public key for genesis), construct the exact
   Sig_structure, and perform strict pure-Ed25519 verification.
9. Evaluate profile, event-kind, extension, protocol-set ordering/uniqueness,
   cross-field, and signer-chain semantics.
10. Evaluate evidence and authority without changing event-ID availability.

All implementations **MUST** emit the same verdict and stable reason code for the
same fixture. `spec/conformance/verification-results.md` is the **sole** registry
of those codes; this document does not create aliases or a second taxonomy.
Additional human-readable detail is permitted but is not part of the conformance
result. (`ION-CON-028`, `ION-G1-PASS-001`, `ION-G1-PASS-002`,
`ION-G1-PASS-003`, `ION-G1-PASS-004`)

### 11.1 Wire-to-registry mapping

| Wire condition | Registry reason code |
|---|---|
| Declared or aggregate bound exceeded | `ION.VERIFY.SYNTAX.BOUND_EXCEEDED` |
| CBOR/top-level/COSE decode failure | `ION.VERIFY.SYNTAX.DECODE_FAILED` |
| Duplicate CBOR map member before host-map conversion | `ION.VERIFY.SYNTAX.DUPLICATE_FIELD` |
| Duplicate, misordered, or cross-array repeated member in a protocol set represented as an array | `ION.VERIFY.SEMANTICS.SCHEMA_INVALID`; the EventId remains available after the generic wire threshold |
| Required envelope or payload field missing | `ION.VERIFY.SYNTAX.REQUIRED_FIELD_MISSING` |
| Wire field, tag, header, or embedded value has a forbidden type or shape | `ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID` |
| Bytes remain after the complete event or a bstr-wrapped CBOR item | `ION.VERIFY.SYNTAX.TRAILING_DATA` |
| Non-shortest, indefinite-length, misordered, or otherwise non-canonical encoding | `ION.VERIFY.SYNTAX.NONCANONICAL_ENCODING` |
| Understood profile/event body violates its schema or Core cross-field rules | `ION.VERIFY.SEMANTICS.SCHEMA_INVALID` |
| Unsupported wire version | `ION.VERIFY.SEMANTICS.PROTOCOL_VERSION_UNSUPPORTED` |
| Unsupported profile ID or version | `ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED` |
| Unsupported event kind | `ION.VERIFY.SEMANTICS.EVENT_KIND_UNSUPPORTED` |
| Unsupported critical extension ID or version | `ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED` |
| Unknown optional extension preserved without semantic acceptance | `ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED` |
| Sequence or previous-event rule fails | `ION.VERIFY.SEMANTICS.SIGNER_SEQUENCE_INVALID` or `ION.VERIFY.SEMANTICS.SIGNER_PREVIOUS_INVALID` |
| Delegation relation fails | `ION.VERIFY.SEMANTICS.DELEGATION_INVALID` |
| Protected algorithm is anything other than `-8` | `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN` |
| Strict signature input is malformed, or verification fails | `ION.VERIFY.CRYPTO.SIGNATURE_INPUT_INVALID` or `ION.VERIFY.CRYPTO.SIGNATURE_INVALID` |
| Signing key or referenced material is missing/unverified | `ION.VERIFY.EVIDENCE.REFERENCE_MISSING`, `ION.VERIFY.EVIDENCE.REFERENCE_UNVERIFIED`, or `ION.VERIFY.STATE.INCOMPLETE` |
| Valid competing signer heads exist | `ION.VERIFY.STATE.COMPETING_HEADS` |

The verifier reports the most specific code owned by the stage that failed; it
does not concatenate private subcodes. Syntax failures listed in §7 do not acquire
an `event_id`. Later cryptographic, semantic, evidence, conflict, and authority
results retain the wire-derived ID. (`ION-ENG-034`, `ION-G1-IMPLEMENT-008`,
`ION-G1-PASS-004`)

Because Preview 0 permits exactly algorithm `-8`, every other algorithm is
forbidden, not permitted-but-unimplemented, and has primary verdict
`semantic_invalid`. (`ION-ENG-008`, `ION-ENG-034`, `ION-G1-PASS-002`)

## 12. Conformance evidence required before promotion

Fixtures **MUST** cover at least: one valid event; every applicable registry
reason above; unsupported wire/profile/extension cases; a signer conflict; a
missing predecessor; non-shortest integers and lengths; indefinite strings,
arrays, and maps; map-key
misordering; every duplicate-map location; forbidden tags and floats; trailing
bytes at every bstr boundary; maximum and over-maximum resources; signature
mutation; domain mutation; event-ID domain mutation; extension reorder/duplicate;
genesis/delegation bodies; and genesis placeholders. Strict-Ed25519 fixtures
**MUST** include a non-canonical public key, non-canonical `R`, an `x = 0` point
with its sign bit set, `S = L`, `S > L`, weak/small-order public-key and `R`
encodings, and vectors accepted only under permissive ZIP-215 point handling.
Each must produce the same strict result across Rust, WASM, TypeScript, and the
independent checker. (`ION-METHOD-005`, `ION-ENG-007`, `ION-ENG-008`,
`ION-ENG-009`, `ION-ENG-010`, `ION-G1-PASS-002`, `ION-G1-PASS-004`)

Algorithm fixtures **MUST** show that a structurally valid canonical protected map
`{1: integer_alg}` with `integer_alg != -8` receives an EventId, returns
`semantic_invalid` with `ION.VERIFY.CRYPTO.ALGORITHM_FORBIDDEN`, and does not
evaluate the signature.
Missing/extra protected fields, a non-integer algorithm, and non-canonical
protected-map bytes **MUST** have no EventId. (`ION-ENG-003`, `ION-ENG-008`,
`ION-ENG-009`, `ION-G1-PASS-001`, `ION-G1-PASS-002`,
`ION-G1-PASS-004`)

Gate 1 does not pass until Rust, WASM, TypeScript, and a separately developed
fixture checker produce identical event IDs, signature results, extension handling,
and rejection reasons from those exact bytes. (`ION-CON-028`,
`ION-G1-PASS-001`, `ION-G1-PASS-002`, `ION-G1-PASS-003`,
`ION-G1-PASS-004`)

Gate 1 delegation fixtures project only the delegated key, permitted-kind set,
scope, and expiry. A first device-authored event and a resulting
`valid_authoritative_within_scope` decision are Gate 2 work, not a Gate 1 pass claim.
(`ION-CON-016`, `ION-ENG-011`, `ION-G1-PASS-004`)

## 13. Security, privacy, and residual risk

- This profile makes signed bytes reproducible; it does not prove the truth or
  legality of a claim.
- Event IDs include signatures, so a future cryptographic migration needs explicit
  continuity events rather than silent re-signing.
- Fixed 64 KiB events limit parser and pure-Ed25519 memory exposure but do not
  replace CPU, rate, or aggregate-storage quotas.
- Durable issuer, scope, relationship, and capability references can enable graph
  correlation. Profile authors **SHOULD** minimise them and keep private activity
  out of public envelopes. (`ION-CON-051`, `ION-ENG-030`)
- Genesis nulls are bootstrap fields whose candidate semantics are fixed jointly
  with proposed ADR 0006. Their presence never bypasses strict signature,
  semantic, evidence, or authority verification. (`ION-CON-001`, `ION-ENG-037`,
  `ION-ENG-039`)
- SHA-256, Ed25519, CBOR, CDDL, and COSE remain replaceable suite components through
  explicit versioned migration; no implementation **MUST** treat these Preview 0
  choices as timeless protocol identity. (`ION-CON-047`, `ION-CON-055`,
  `ION-ENG-039`)

## 14. Normative sources

- [RFC 8949 — Concise Binary Object Representation](https://www.rfc-editor.org/rfc/rfc8949.html),
  §§3, 4.2.1, 5.3, and 5.6.
- [RFC 8610 — Concise Data Definition Language](https://www.rfc-editor.org/rfc/rfc8610.html).
- [RFC 9052 — COSE: Structures and Process](https://www.rfc-editor.org/rfc/rfc9052.html),
  §§3, 4.2–4.4, 9, and 10.
- [RFC 9053 — COSE: Initial Algorithms](https://www.rfc-editor.org/rfc/rfc9053.html),
  §2.2.
- [RFC 8032 — EdDSA: Ed25519 and Ed448](https://www.rfc-editor.org/rfc/rfc8032.html),
  §5.1.
- [FIPS 180-4 — Secure Hash Standard](https://doi.org/10.6028/NIST.FIPS.180-4),
  §6.2.
