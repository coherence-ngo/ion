---
protocol_version: "ion.core@0.0"
status: draft-unratified
canonical_source: "ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md"
owners:
  - unassigned
last_reviewed: 2026-08-05
review_due: 2026-08-12
security_review: missing
evidence:
  - ION-EVID-G1-SPECS
  - ION-EVID-G1-PARITY
  - ION-EVID-G1-INDEPENDENCE
document_status: draft
specification_role: ion-core
profile_id: null
normativity: normative
conformance_subjects:
  - rust-core
  - wasm-binding
  - typescript-sdk
  - independent-fixture-checker
requirements:
  - ION-CON-018
  - ION-CON-028
  - ION-ECON-014
  - ION-METHOD-002
  - ION-METHOD-003
  - ION-METHOD-004
  - ION-METHOD-005
  - ION-ENG-007
  - ION-ENG-017
  - ION-ENG-018
  - ION-ENG-034
  - ION-ENG-035
  - ION-ENG-036
  - ION-ENG-037
  - ION-G1-IMPLEMENT-009
  - ION-G1-PASS-001
  - ION-G1-PASS-002
  - ION-G1-PASS-003
  - ION-G1-PASS-004
provisional_mechanisms:
  - ION-PROV-CONFORMANCE-CLAIM-RECORD-001
---

# Gate 1 conformance roles and claims

This document defines the subjects that may make a role-scoped Ion Core Gate 1
claim. It does not assert that any role exists, has passed, is secure, or has
received independent review.

The role separation is normative for Gate 1 evidence. The claim-record encoding
is provisional until ADRs 0009–0010 are ratified and the experimental machine
schemas are adopted.

## Why claims are role-scoped

Ion Core conformance is modular. Displaying, preserving, transporting, or wrapping
a record does not prove that the subject independently understands its semantics.
The canonical source requires explicit profile claims (§6.4–6.5, lines 491–515),
semantic rather than merely byte-level interoperability (§54.2, lines 3712–3723),
and four named Gate 1 parity roles (§59.1, lines 4281–4309).

A Gate 1 role claim answers only:

> Did this named subject, at this source/build revision, process the exact Gate 1
> corpus and produce the required role result?

It does not answer whether Ion Core as a whole, Preview 0, a provider, a client,
or an optional profile conforms.

## Stable role identifiers

### `rust-core`

The native reference semantic implementation.

It must:

- consume the fixture bytes directly rather than a pre-interpreted fixture;
- perform the applicable bounded parse, canonicality, identifier, signature,
  extension/profile, verification, and Gate 1 state operations;
- emit the complete result defined by
  [`verification-results.md`](verification-results.md);
- identify the exact source, build, feature set, target, and dependency lock used;
- avoid provider, database, application, and transport state in Core verdicts.

Passing `rust-core` is reference-implementation evidence. It is not independent
semantic evidence.

### `wasm-binding`

The public WebAssembly build and exported binding surface for the Rust Core.

It must:

- execute the fixture through the exported WASM boundary used by consumers;
- prove that byte transfer, optional values, integer handling, errors, reason
  codes, typed lowercase 64-hex identifiers, and state projections survive that
  boundary;
- emit the same complete semantic result as `rust-core`;
- identify the WASM artifact digest and JavaScript host/runtime version.

The WASM role may share Rust semantic code. Its pass proves build and binding
parity, not an independently implemented interpretation.

### `typescript-sdk`

The supported TypeScript SDK surface presented to application code.

It must:

- run fixtures through the documented TypeScript API, not by importing an
  internal test helper;
- preserve the exact input bytes, typed 32-byte identifier fields, and all
  verdict dimensions;
- expose unsupported, unobserved, unverified, non-authoritative, and conflicting
  states without converting them to booleans or generic exceptions;
- emit the same complete semantic result as the other Gate 1 roles;
- identify the package/build digest, runtime, and whether it used WASM.

The SDK may call the WASM binding. If it does, its pass proves API and data-shape
parity only. It must not be described as an independent semantic implementation.

### `independent-fixture-checker`

A separately written, specification-only Gate 1 checker.

It must:

- be implemented from the public normative specifications and public fixture
  inputs;
- not import, wrap, translate, generate from, or copy semantic logic from the
  Rust Core, its WASM output, TypeScript SDK, or private implementation notes;
- receive fixture inputs without the expected result being available to its
  semantic execution path;
- calculate identifiers, verdict dimensions, reason codes, and the Gate 1 state
  projection itself;
- use ordinary independently selected encoding and cryptographic libraries only
  behind a documented dependency boundary;
- publish a source-isolation statement, dependency tree, source/build digest,
  fixture report, and disagreement ledger.

The comparison harness may read expected results after each role has produced its
actual report. It may compare data; it must not supply answers to the checker.

For JSON fixture and report artifacts, every protocol value whose wire type is
`bstr .size 32` is a schema-typed string of exactly 64 lowercase hexadecimal
characters without a prefix. A polymorphic protocol reference carries both its
normative `type` and its 64-character `hex`; an untyped generic ID is not a valid
role result. This representation exists only for deterministic local comparison.
It does not choose Ion's unresolved human/public identifier encoding.

“Independent” in this role name means independent from the reference semantic
implementation. A checker written by the same project or same-team agents is
still local implementation evidence. It is not an independent review under
`ION-REV-CR-001`, `ION-REV-CI-001`, `ION-REV-CI-002`, or the independence rule in
`docs/security/REVIEW_REQUIREMENTS.md`.

## Role matrix

| Property | `rust-core` | `wasm-binding` | `typescript-sdk` | `independent-fixture-checker` |
| --- | --- | --- | --- | --- |
| Reads exact fixture bytes | Required | Required through export boundary | Required through public API | Required |
| Computes or exposes typed event ID | Computes 32 bytes and reports lowercase 64-hex | Exposes same typed value | Exposes same typed value | Computes independently |
| Signature result parity | Required | Required | Required | Required independently |
| Extension/profile result parity | Required | Required | Required | Required independently |
| Complete verdict dimensions | Required | Required | Required | Required independently |
| Gate 1 state projection | Computes | Exposes without loss | Exposes without loss | Computes independently |
| May share Rust semantics | Yes | Yes | Yes, if disclosed | No |
| Counts as independent review | No | No | No | No, unless a separate recorded review also satisfies the applicable review gate |

## Claim record

Every observed role result must carry at least:

```text
claim_schema_version
claim_id
gate_id = ION-G1
role_id
run_id
protocol_and_profile_versions
source_revision
source_tree_digest
build_or_artifact_digest
dependency_lock_digest
fixture_set_id
fixture_manifest_digest
verdict_taxonomy_version
execution_environment
started_at
finished_at
result_report_digest
fixture_counts_by_primary_verdict
observed_status
known_disagreements
limitations
```

Every claim references the one immutable corpus at `tests/fixtures/gate-1/`.
Role reports and cross-role comparison/disagreement artifacts live under
`tests/conformance/gate-1/`; they never create a second fixture corpus.

`run_id` is the exact opaque identifier in the bound role result report. It is
non-null for `observed-pass` and `observed-fail`, null for `not-run`, and may be
null for `blocked` only when the claim cites no result report. A blocked claim
that cites report bytes binds their exact non-null `run_id` like any other
reported run.

Schema validation and each document's standalone runtime invariants remain
mandatory, but they cannot bind two independently supplied artifacts. Before a
claim may cite a report, the cross-artifact validator MUST receive either the
exact strict-JSON report bytes or both a parsed report and those exact bytes. It
MUST verify `result_report_digest`, require the parsed value to equal the value
in those bytes, and bind the claim's gate, role, run, fixture-set, fixture-manifest,
and taxonomy identities to the report. It MUST derive every primary-verdict
count from the report result rows, bind the report's coverage/execution fields
and failure sets to claim evidence, and reject any contradiction. For contract
version `0.0.1-dev`, the derived `unsupported_algorithm` count is always zero:
Preview 0 `event.verify` has no permitted-but-unimplemented algorithm.

That cross-artifact check does not prove fixture membership, answer isolation,
expected-result parity, custody timing, source/build identity, independent
review, or the truth of timestamps and free-form limitations. Those require the
corpus-bound report validator, captured boundary artifacts, neutral comparison,
and the separately named evidence records; standalone validation is never
weakened or replaced by a digest match.

Allowed `observed_status` values are:

- `not-run`;
- `observed-pass`;
- `observed-fail`;
- `blocked`.

`implemented`, `compiled`, `planned`, and “works locally” are not pass statuses.
Omitted fixtures, filtered failures, changed expected outputs, or a mismatch in any
normative field produce `observed-fail` unless the gate is explicitly `blocked`
by a specification defect. A blocked specification defect remains gate-blocking.

## Permitted wording

After reproducible evidence exists against ratified semantics, a narrow claim may
say:

> Ion Core v0.3 Gate 1 `typescript-sdk` fixture parity observed at source revision
> X against fixture-set digest Y. This is local Gate 1 evidence, not full Ion Core
> conformance, independent semantic review, Preview 0, or production security.

While a governing ADR remains Proposed, explicitly experimental `0.0.1-dev`
roles may emit local fixture and disagreement reports, but they cannot make the
promotion/parity claim above or any stability, compatibility, or conformance
claim.

The following claims are prohibited on Gate 1 evidence alone:

- `Ion Core Conformant` without the complete named Core version and scope;
- `Ion Civic Conformant` or support for any unnamed optional profile;
- `independently reviewed`, `audited`, `secure`, or `production-ready`;
- `four independent implementations`;
- `No Home Server` or provider portability;
- semantic independence based only on Rust, WASM, and TypeScript agreement.

Technical conformance and financial contribution, certification, directory
placement, sponsorship, and trademark permission are separate statuses
(`ION-ECON-014`). None may alter a role result.

## Profile and product boundaries

- A role must name every profile version it semantically evaluates.
- Preserving or displaying an unsupported profile never yields profile
  conformance and cannot activate authority.
- A provider or client containing a passing Gate 1 component may cite that
  component's report, but it cannot inherit a broader product claim.
- Failure of one role cannot be hidden behind success of another.
- An unknown role identifier is not silently treated as one of the four Gate 1
  roles.

## Local evidence and independent review

Gate 1 local evidence consists of reproducible fixture runs, parity comparison,
source-isolation evidence for the specification-only checker, hostile-input
results, and an explicit disagreement ledger. It is necessary but insufficient.

The project security controls additionally require:

- `ION-REV-RT-001` for Gate 1 hostile encoding, resource, parser-differential,
  signature/algorithm-confusion, extension, authority-smuggling, and conflict work;
- a formal-methods work plan opened for later identity/revocation and capability
  obligations (`ION-REV-FM-001`, `ION-REV-FM-002`);
- `ION-REV-CR-001` before the Gate 1 cryptographic suite is frozen for use beyond
  controlled development;
- `ION-REV-CI-001` for the early clean-room verifier claim at public Preview 0;
- `ION-REV-CI-002` for the independent verifier and state reconstructor required
  before Ion 1.0.

No review evidence is currently recorded. A passing local corpus must continue to
say so plainly.
