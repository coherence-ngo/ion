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
  - ION-CON-002
  - ION-CON-003
  - ION-CON-006
  - ION-CON-016
  - ION-CON-018
  - ION-CON-025
  - ION-CON-027
  - ION-CON-028
  - ION-CON-047
  - ION-CON-051
  - ION-CON-052
  - ION-CON-053
  - ION-CON-055
  - ION-ENG-003
  - ION-ENG-004
  - ION-ENG-005
  - ION-ENG-007
  - ION-ENG-009
  - ION-ENG-010
  - ION-ENG-011
  - ION-ENG-015
  - ION-ENG-016
  - ION-ENG-017
  - ION-ENG-018
  - ION-ENG-027
  - ION-ENG-028
  - ION-ENG-030
  - ION-ENG-034
  - ION-ENG-036
  - ION-ENG-037
  - ION-ENG-039
  - ION-G1-IMPLEMENT-007
  - ION-G1-PASS-003
  - ION-G1-PASS-004
provisional_mechanisms:
  - profile-identifier-allocation
  - extension-identifier-allocation
  - preview-0-version-policy
---

# Ion extensions and profiles — Preview 0 draft

This document defines how a Core verifier treats versioned semantics it may not
understand. The objective is graceful preservation without accidental authority.
It is a DRAFT companion to `spec/events.md` and proposed ADR 0005.

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are normative only
when capitalised. Every normative rule cites stable requirement IDs from the Phase
0 ledger.

`spec/conformance/verification-results.md` is the sole registry for verification
verdicts and `ION.VERIFY.*` reason codes. This document defines no aliases or
second result-code namespace. (`ION-ENG-034`, `ION-G1-PASS-003`,
`ION-G1-PASS-004`)

## 1. Three independent axes

Ion events expose three independent compatibility axes:

1. `wire_version` selects byte-level envelope and decoding rules;
2. `profile = [profile_id, major, minor]` selects the semantic contract for the
   event kind and body; and
3. extension tuples select additional semantics inside that profile.

An implementation **MUST NOT** use support for one axis as evidence of support for
another. In particular, parsing an envelope or displaying a body is not profile
conformance, and recognising a profile does not imply understanding every critical
extension. (`ION-CON-018`, `ION-CON-028`, `ION-ENG-017`,
`ION-ENG-018`)

The signed version values **MUST** be the sole version inputs used to interpret a
stored event. Negotiated transport versions, application build versions, directory
defaults, or provider hints **MUST NOT** rewrite or override them. (`ION-CON-025`,
`ION-CON-053`, `ION-ENG-027`, `ION-ENG-028`)

## 2. Identifier and version form

Profile and extension identifiers **MUST** be 3–96 bytes of lowercase ASCII and
match: (`ION-ENG-009`, `ION-ENG-010`)

```text
^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+$
```

The `ion.` prefix is reserved for versioned specifications stewarded as Ion
Protocol artifacts. A local product, provider, or database **MUST NOT** mint an
`ion.` identifier merely because it controls a deployment. (`ION-CON-025`,
`ION-CON-027`, `ION-ENG-005`)

Allocation for identifiers outside `ion.` is unresolved. Conformance **MUST NOT**
depend on one compulsory online registry or directory while that mechanism is
designed; a byte string remains interpretable from the referenced specification
and fixtures, not from current domain ownership. (`ION-CON-025`, `ION-CON-052`,
`ION-CON-055`)

Both profile and extension versions are `[major, minor]`, with each component an
unsigned integer from 0 through 65535. A major change denotes incompatible
semantics. A minor change may be declared backward-compatible only by the profile
or extension specification and its public fixtures; an implementation **MUST NOT**
infer compatibility from a greater or lesser number alone. (`ION-CON-028`,
`ION-ENG-007`, `ION-ENG-028`, `ION-ENG-036`)

Preview 0 understands exactly wire `[0,0]` and profile `["ion.core",0,0]`. Every
other version is unsupported unless another installed, versioned specification
explicitly claims it. (`ION-CON-018`, `ION-ENG-018`,
`ION-ENG-028`)

Profile `ion.core@0.0` currently registers no extension ID or version. A non-empty
extension array therefore exercises unknown-extension handling; it does not imply
that a supported extension registry entry exists. (`ION-CON-018`, `ION-ENG-015`,
`ION-ENG-017`)

## 3. Profile handling

After structural validation and signature verification, a verifier **MUST** look
up the exact profile ID and version. An exact implemented profile proceeds to its
semantic result. An unknown ID or unsupported version returns verdict
`unsupported_profile` with `ION.VERIFY.SEMANTICS.PROFILE_UNSUPPORTED`; a malformed
tuple is rejected by its applicable syntax code or
`ION.VERIFY.SEMANTICS.SCHEMA_INVALID`. (`ION-ENG-011`, `ION-ENG-034`)

For an unsupported profile, an implementation **MAY** verify the Core envelope
signature and preserve or relay the original event bytes, but it **MUST NOT**:
(`ION-CON-018`, `ION-ENG-017`, `ION-ENG-018`)

- validate its body meaning;
- infer membership, standing, office, capability, consent, finality, or execution
  authority;
- translate it into a known event kind;
- claim profile conformance; or
- present the event as more than cryptographically attributable opaque data.

Unknown profiles are never a fallback route around Core restrictions. An event
claiming unknown profile semantics **MUST NOT** modify Core identity, key,
capability, signer-chain, or extension rules unless a supported migration profile
explicitly authorises that transition. (`ION-CON-018`, `ION-CON-047`,
`ION-ENG-017`, `ION-ENG-027`)

## 4. Extension representation

The payload has separate `critical_extensions` and `optional_extensions` arrays.
Each entry is exactly: (`ION-CON-018`, `ION-G1-IMPLEMENT-007`)

```text
[extension_id, major, minor, value]
```

The value is a bstr containing exactly one core-deterministic Ion value and no
trailing byte. It is opaque until the exact extension specification is supported.
Size, type, ordering, and duplicate constraints are defined in `spec/events.md`
and the CDDL schema. (`ION-ENG-009`, `ION-ENG-010`,
`ION-G1-PASS-003`)

The extension key is `[extension_id, major, minor]`. The same key **MUST NOT** be
repeated or appear in both arrays. Criticality is therefore unambiguous for one
event. (`ION-CON-018`, `ION-G1-PASS-003`, `ION-G1-PASS-004`)

### 4.1 Critical extension

An extension is critical when ignoring it could change validation, interpretation,
security, privacy expectations, state reconstruction, or authority. A sender
**MUST** place such an extension in `critical_extensions` and **MUST NOT** mislabel
it optional merely to reach older clients. (`ION-CON-018`, `ION-ENG-015`,
`ION-ENG-017`, `ION-ENG-028`)

If a verifier does not support the exact critical extension ID and version, the
event is cryptographically attributable but semantically `unsupported` with
`ION.VERIFY.SEMANTICS.CRITICAL_EXTENSION_UNSUPPORTED`. The verifier **MUST**
reject it from profile acceptance, state reconstruction, indexing as a valid
authored claim, and authority evaluation. It **MAY** preserve the complete raw
bytes for forwarding or later verification within resource limits. (`ION-CON-018`,
`ION-ENG-011`, `ION-ENG-015`, `ION-ENG-034`)

### 4.2 Optional extension

An optional extension may add display hints or semantics whose absence cannot
change base-profile validity, security, privacy interpretation, state, or authority.
An optional extension **MUST NOT** grant capability, broaden scope, alter signer
history, replace a required field, weaken a rejection, or change effective time.
(`ION-CON-006`, `ION-CON-016`, `ION-CON-018`, `ION-ENG-017`)

A verifier that does not support an optional extension **MUST** evaluate the known
base profile exactly as though the optional semantic value were unavailable, and
**MUST** report `ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED`. It **MUST NOT**
report the extension's asserted meaning as verified. (`ION-CON-018`, `ION-ENG-017`,
`ION-ENG-018`, `ION-ENG-034`)

When storing, relaying, exporting, or placing the event in a continuity bundle, a
forwarder **MUST** preserve the complete signed event bytes exactly. If an API also
exposes the unknown optional value separately, it **MUST** expose the original
value bstr without decode/re-encode substitution. (`ION-CON-002`,
`ION-ENG-004`, `ION-ENG-016`)

## 5. COSE `crit` is not the Ion extension mechanism

COSE header label 2 (`crit`) applies only to protected COSE header parameters.
Preview 0 permits exactly the protected header `{1: -8}` and no unprotected
parameters, so the COSE `crit` parameter **MUST NOT** appear. Ion payload
criticality is represented only by payload key 12. (`ION-CON-002`,
`ION-ENG-003`, `ION-G1-IMPLEMENT-007`)

A verifier **MUST** reject a COSE `crit` header, custom COSE header, or non-empty
unprotected map with `ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID`, rather than
interpreting it as an Ion extension.
(`ION-ENG-009`, `ION-G1-PASS-003`, `ION-G1-PASS-004`)

This restriction prevents an unregistered or unauthenticated header convention
from silently changing event meaning. A later wire version may profile additional
COSE headers through a specification and fixtures, not an implementation default.
(`ION-CON-018`, `ION-CON-028`, `ION-ENG-036`,
`ION-ENG-037`)

## 6. Preservation and forwarding matrix

| Condition | Verify signature | Evaluate base semantics | Act on extension/profile | Preserve raw bytes | Result | Requirement IDs |
|---|---:|---:|---:|---:|---|---|
| Supported profile, no unknown critical extension | yes | yes | only supported semantics | yes | profile-defined | `ION-ENG-011`, `ION-ENG-016` |
| Unknown optional extension | yes | yes | no | yes | `ION.VERIFY.SEMANTICS.OPTIONAL_EXTENSION_PRESERVED` | `ION-CON-018`, `ION-ENG-016`, `ION-ENG-018` |
| Unknown critical extension | yes | no | no | may | unsupported | `ION-CON-018`, `ION-ENG-015`, `ION-ENG-034` |
| Unknown profile/version | where Core key resolution permits | no | no | may | unsupported | `ION-CON-018`, `ION-ENG-018` |
| Unknown wire version | not under v0 rules | no | no | may, bounded and opaque | unsupported | `ION-ENG-018`, `ION-ENG-028` |
| Invalid encoding/signature | no successful result | no | no | diagnostic policy only | invalid | `ION-ENG-009`, `ION-ENG-034` |

“Preserve” always means preserving received bytes, not producing a semantically
equivalent re-encoding. Preservation **MUST NOT** be presented as validation.
(`ION-CON-002`, `ION-CON-018`, `ION-ENG-016`,
`ION-ENG-018`)

An unknown wire version has no Ion EventId and is not signature- or
profile-evaluated under v0; the version would select those rules. Any bounded
diagnostic digest is explicitly non-protocol. A supported `[0,0]` event with an
unknown profile or kind does retain its v0 EventId after v0 structural/canonical
validation. (`ION-CON-003`, `ION-CON-018`, `ION-CON-028`, `ION-ENG-018`,
`ION-ENG-028`)

## 7. Downgrade and migration

An endpoint **MUST NOT** change a signed profile or extension version to one it
supports, remove a critical extension, move it to the optional array, or substitute
an understood body. Such changes create different authored bytes and require a new
authorised event. (`ION-CON-002`, `ION-CON-018`, `ION-CON-047`,
`ION-ENG-028`)

Transport negotiation is outside this event schema. When it is specified, it
**MUST** be authenticated and **MUST NOT** cause a receiver to interpret one
signed version tuple under another version's semantics. (`ION-CON-053`,
`ION-ENG-027`, `ION-ENG-028`)

An incompatible profile or extension change **MUST** increment its major version.
A compatible minor-version claim **MUST** include fixtures proving that older
implementations retain the same base validity, authority, and rejection outcomes.
Cryptographic or semantic migration **MUST** create attributable continuity events
instead of silently redefining historical bytes. (`ION-CON-028`,
`ION-CON-047`, `ION-CON-053`, `ION-CON-055`, `ION-ENG-007`)

## 8. Conformance fixtures

The extension/profile fixture corpus **MUST** include: (`ION-ENG-007`,
`ION-G1-PASS-003`, `ION-G1-PASS-004`)

- supported, unknown, malformed, and version-unsupported profiles;
- empty extension arrays for the supported Core profile;
- unknown critical and optional extensions;
- duplicate extension keys within each array and across both arrays;
- non-deterministic order;
- malformed and over-limit extension values;
- a critical semantic change falsely marked optional;
- raw forwarding equality for unknown optional values;
- an attempted critical-to-optional downgrade;
- unexpected COSE `crit` and unprotected headers; and
- a newer wire version preserved without v0 interpretation.

Rust, WASM, TypeScript, and the independent fixture checker **MUST** return
identical extension handling and stable result codes for every fixture.
(`ION-CON-028`, `ION-G1-PASS-003`, `ION-G1-PASS-004`)

Criticality clarification (executed `ION-PROTO-2026-0003`, 2026-09-11): the
attempted critical-to-optional downgrade row is reclassified deferred and
generates no bytes, because the `ion.core@0.0` extension registry is exactly
empty and no supported critical extension exists to downgrade from. The row
activates only when a registered critical extension and its downgrade
semantics exist; deferral is never counted as implemented functionality.

## 9. Security, privacy, and residual risk

- Preserving unknown bytes can retain harmful or privacy-sensitive data. Storage
  policy may refuse custody, but refusal does not change authored validity.
- Extension identifiers can become tracking surfaces. Authors **SHOULD** include
  only extensions required for the declared purpose. (`ION-CON-051`,
  `ION-ENG-030`)
- Optional extensions are deliberately powerless. Features requiring authority
  must use a supported profile or critical extension and explicit capability
  lineage.
- Identifier allocation, registry governance, minor-version compatibility rules,
  and long-term interpretation bundles remain unresolved and **MUST NOT** harden
  into a compulsory first-party directory through Preview convenience.
  (`ION-CON-025`, `ION-CON-052`, `ION-CON-055`, `ION-ENG-039`)

## 10. Normative sources

- [RFC 8949 — CBOR](https://www.rfc-editor.org/rfc/rfc8949.html), especially
  §§4.2 and 5.6.
- [RFC 8610 — CDDL](https://www.rfc-editor.org/rfc/rfc8610.html).
- [RFC 9052 — COSE structures and process](https://www.rfc-editor.org/rfc/rfc9052.html),
  especially §§3.1, 4.3, and 10.
