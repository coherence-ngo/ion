---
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
  - ION-EVID-THREAT-MODEL
document_status: draft
specification_role: security-analysis
profile_id: null
normativity: mixed
conformance_subjects:
  - rust-core
  - wasm-binding
  - typescript-sdk
  - independent-fixture-checker
requirements:
  - ION-G1-WRITE-008
  - ION-G1-IMPLEMENT-001
  - ION-G1-IMPLEMENT-002
  - ION-G1-IMPLEMENT-003
  - ION-G1-IMPLEMENT-004
  - ION-G1-IMPLEMENT-005
  - ION-G1-IMPLEMENT-006
  - ION-G1-IMPLEMENT-007
  - ION-G1-IMPLEMENT-008
  - ION-G1-PASS-001
  - ION-G1-PASS-002
  - ION-G1-PASS-003
  - ION-G1-PASS-004
  - ION-CON-002
  - ION-CON-004
  - ION-CON-006
  - ION-CON-007
  - ION-CON-016
  - ION-CON-018
  - ION-CON-025
  - ION-CON-027
  - ION-CON-028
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
  - ION-ENG-034
  - ION-ENG-037
provisional_mechanisms:
  - preview-0-wire-profile
  - preview-0-parser-resource-ceilings
  - preview-0-observation-policy
---

# Gate 1 Threat Model

This document defines the security objectives and adversarial obligations for Ion
Core Gate 1. Sections labelled **Normative** constrain Gate 1 conformance.
Sections labelled **Informative** explain risk and do not grant protocol authority.

The complete project threat register remains
[`docs/security/THREAT_REGISTER.md`](../docs/security/THREAT_REGISTER.md). Its
statuses are evidence state, not aspiration: every relevant mitigation is still
open or planned until linked implementation, test, and review evidence exists.

## Scope and claim boundary — Normative

Gate 1 accepts only synthetic public fixture data and published test keys. It
defines deterministic event parsing, signing, identifiers, identity genesis,
device delegation, extension handling, verification results, and signer-history
reconstruction needed by its fixtures.

Gate 1 does **not** establish that a claim is true, observed, current,
non-conflicting, authoritative, durable, private, safe, democratically legitimate,
provider-independent, or production-ready. A cryptographically valid record may
still fail every one of those properties.

Private keys belonging to real people, real user content, production credentials,
network traffic, hosted inference, analytics, and live provider databases are
outside Gate 1 and MUST NOT enter its fixtures or CI flows.

## Protected assets — Informative

| Asset | Required property |
|---|---|
| Signed meaning | The same accepted bytes have one specified meaning in every conforming role. |
| Event identifier | The same complete signed event yields the same identifier; altered bytes do not retain it. |
| Signing authority | Verification uses the declared, allowed algorithm and the correct key; valid signature is not broader authority. |
| Identity continuity | Genesis and delegation do not depend on a provider identifier or circular, unverifiable self-reference. |
| Signer history | Duplicate records are idempotent and unresolved branches remain visible. |
| Extension boundary | Unknown semantics cannot smuggle authority; required forwarding does not rewrite accepted bytes. |
| Availability | Hostile input cannot cause unbounded allocation, recursion, decompression, or cryptographic work. |
| Verdict integrity | Failure, uncertainty, conflict, unsupported semantics, and scoped authority are not collapsed. |
| Evidence integrity | All named roles consume the same corpus; the independent checker does not wrap the reference semantics. |

## Trust boundaries and attackers — Informative

Gate 1 assumes every event byte, file, fixture, schema, extension, profile claim,
key identifier, timestamp, and reconstructed history may be adversarial. An
attacker may:

- choose every input byte and send truncated, trailing, duplicate, non-canonical,
  oversized, deeply nested, or type-confused CBOR;
- substitute algorithms, protected headers, keys, signatures, identifiers,
  profile versions, event kinds, chain predecessors, or extensions;
- replay events, duplicate them, omit predecessors, produce competing successors,
  backdate claims, or present different histories to different verifiers;
- exploit language, integer, Unicode, map-order, library, error-precedence, or
  resource-accounting differences between Rust, WASM, TypeScript, and the
  checker; and
- offer payment, provider state, directory state, or deployment identifiers as
  false evidence of protocol validity or authority.

No provider, transport, database, directory, wall clock, Ion Commons service,
Experience service, or payment system is trusted or required for Gate 1 validity.
The selected cryptographic libraries and language runtimes remain trusted
dependencies within their reviewed versions; Gate 1 tests cannot prove them free
of defects.

## Security properties — Normative

### TM-G1-001: one accepted representation

A conforming verifier MUST reject malformed, trailing, duplicate-key,
non-deterministic, out-of-schema, and out-of-limit representations before
returning cryptographic or semantic validity. It MUST NOT decode and silently
re-encode hostile bytes into an accepted event.

### TM-G1-002: exact authenticated meaning

Every meaning-bearing event field and required algorithm identifier MUST be
authenticated by the specified signature construction. No unprotected or
transport field may change event meaning, event identity, signer-chain state, or
authority.

### TM-G1-003: closed cryptographic profile

The Preview 0 profile MUST use an explicit algorithm allow-list and domain
separation. Unknown, missing, mismatched, or disallowed algorithms MUST fail
closed. A key for one algorithm or purpose MUST NOT be silently reused for
another.

### TM-G1-004: bounded work before trust

The wire specification MUST declare limits for the complete input size, nesting,
collection size, field count, string/byte lengths, extension count, and any
recursive traversal. Implementations MUST enforce applicable limits before the
corresponding allocation or work. Gate 1 introduces no compression or executable
extension language.

The candidate wire profile fixes a 65,536-byte complete event, 61,440-byte
payload, 32,768-byte body, 8,192-byte extension value, depth 16, 2,048 decoded
items, and the collection ceilings in `spec/events.md`. A Gate 1 reconstruction
request is separately limited to 1,024 objects and 16,777,216 aggregate bytes
before allocation or cryptography. These numbers remain
Proposed mechanisms until ADR 0005 is ratified, but an experimental Gate 1
implementation MUST use the documented values rather than private defaults.

### TM-G1-005: explicit genesis and delegation

Identity genesis, identity identifier derivation, key identifier derivation, the
genesis issuer rule, device delegation, and their signed byte dependencies MUST
be non-circular and fixture-testable. A provider, account, database row, payment,
display name, or directory entry MUST NOT create or control Core identity.

### TM-G1-006: no invented conflict winner

Reconstruction MUST retain all cryptographically and semantically valid competing
heads. Timestamp order, arrival order, provider preference, lexical identifier
order, array order, or local database order MUST NOT silently select an
authoritative winner. “No conflict observed” is not “no conflict exists.”

### TM-G1-007: extension and profile quarantine

Unknown critical semantics MUST be rejected. Unknown optional semantics may be
preserved only as the forwarding profile specifies, and MUST NOT grant authority
or broaden a known event. Unsupported profiles MUST NOT be reported as valid
under a profile the verifier does not implement.

### TM-G1-008: layered, stable verdicts

The verifier MUST distinguish parsing/canonicality, schema, algorithm, signature,
identifier, semantic, history/conflict, observation, and authority outcomes. It
MUST return a stable result class and reason code without leaking secrets or
partially applying rejected state.

### TM-G1-009: parity is semantic evidence, not security proof

Rust Core, WASM binding, TypeScript SDK, and the independently written checker
MUST consume the same exact fixture bytes and agree on event identifier, signature
result, extension treatment, and rejection reason. Shared agreement does not
prove the specification or cryptographic composition is secure; the independent
review requirements remain separate.

### TM-G1-010: synthetic, non-secret evidence

Fixtures MUST use conspicuously published test secrets and MUST NOT be reused as
real identities. Logs and reports MUST contain only fixture IDs, public event IDs,
component/spec versions, result codes, bounded resource measurements, and timing
buckets. They MUST NOT contain secret material, environment dumps, auth headers,
or unrelated input bodies.

## Required adversarial corpus — Normative

At minimum, Gate 1 evidence MUST include deterministic fixtures for:

| Family | Required cases |
|---|---|
| CBOR shape | Empty/truncated input; trailing bytes; indefinite lengths; non-shortest integers/lengths; duplicate keys; wrong order; forbidden types/tags; unknown fields; maximum and one-over-limit values. |
| COSE/signature | Missing or changed protected algorithm; non-empty forbidden unprotected map; wrong signature length; altered protected bytes/payload/signature; wrong key; algorithm/curve mismatch; non-canonical public key or `R`; `S = L` and `S > L`; weak/small-order public key or `R`; point-malleability vectors accepted by permissive ZIP-215 handling but rejected by the strict profile. |
| Identifier | Altered payload, signature, and every exact domain; declared/derived event, identity, fingerprint, and key-ID mismatch; cross-type substitution; genesis circularity regression. |
| Identity/delegation | Valid genesis; provider-tainted or self-referential genesis; malformed/extra/private COSE_Key fields; nonce boundary; valid direct delegation projection; wrong root/controller; device-signed delegation; empty, duplicate, misordered, or reserved kind grants; scope escalation; missing predecessor. Revocation/rotation/device-event authority cases remain future because Gate 1 defines no such accepted event schema. |
| Signer history | Exact replay; sequence gap; wrong previous ID; two successors to one predecessor; duplicate sequence with different bytes; partial/split history; deterministic preservation of all heads. |
| Time | Implausible authored claim; authored-time backdating; equal timestamps; an explicit operation requiring observation with none supplied; missing procedure evidence; no authored/latest-timestamp-wins path. Accepted observation and delayed-publication fixtures wait for an accepted observation-event schema. |
| Extension/profile | Empty supported-extension registry; unknown optional with exact byte preservation; unknown critical; unknown profile; downgrade attempt; optional material tries to grant authority. No fixture invents a supported extension ID. |
| Resource limits | Every declared byte/count/depth ceiling at the boundary and one over; repeated hostile inputs; no partial state mutation after rejection. |
| Verdict parity | One fixture for every result class and stable reason code, including unsupported, unobserved, unverified, conflicting, non-authoritative, and authoritative-within-scope where Gate 1 has enough evidence. |

Fixture expectations MUST declare error precedence so a record violating multiple
rules produces the same primary reason across roles. Secondary diagnostics may be
reported only in a deterministic order and cannot replace the primary result.

## Threat-to-evidence map — Informative

| Threat | Gate 1 evidence required | Current state |
|---|---|---|
| `ION-SEC-P0-001` ambiguous or differential encoding | Exact wire spec, valid/invalid corpus, four-role parity | Missing / in construction |
| `ION-SEC-P0-002` parser exhaustion or confusion | Declared ceilings, boundary corpus, fuzzing, resource measurements | Missing / planned |
| `ION-SEC-P0-004` revocation/time disagreement | Time ADR, delayed/conflicting fixtures, later formal model | Missing / in construction |
| `ION-SEC-P0-005` capability/profile authority smuggling | Unknown-critical/optional/profile fixtures; no unknown authority | Missing / planned |
| `ION-SEC-P0-007` hidden signer forks | Competing-head fixtures and reconstruction parity | Missing / planned |
| `ION-SEC-P0-010` false semantic-conformance claim | Public spec, independent checker, later clean-room reconstructor | Missing / planned |
| `ION-SEC-P1-012` evidence/log leakage | Synthetic corpus, allow-listed result logs, secret scan | Missing / planned |

## Residual risk and review boundary — Informative

Even a complete local Gate 1 suite can share one mistaken interpretation, omit an
attack, or depend on a vulnerable library/compiler. `ION-REV-RT-001` is required
for Gate 1 promotion. `ION-REV-CR-001` is required before the frozen suite is used
beyond controlled development. `ION-REV-FM-001` applies before Gate 2 relies on
revocation and authority behaviour. None of those reviews is currently evidenced.

Gate 1 must therefore be described as draft, implemented, or locally tested only
when the matching evidence exists. It must not be called secure, audited,
independently reviewed, production-ready, or Preview 0.
