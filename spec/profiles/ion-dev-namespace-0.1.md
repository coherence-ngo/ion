# Gate 6 founder-controlled namespace component format 0.1

- Status: Non-normative development component contract; proposed / unratified
- Component format: `ion.dev-namespace@0.1`
- Ion profile: none; Core event integration is missing
- Gate evidence: component-algorithm evidence only; not Gate 6 conformance
- Governing ADR: ADR 0013
- Requirements: `ION-CON-002`, `ION-CON-004`, `ION-CON-016`, `ION-CON-018`,
  `ION-CON-028`, `ION-CON-036`, `ION-CON-047`, `ION-CON-053`, `ION-CON-055`,
  `ION-ENG-003`, `ION-ENG-011`, `ION-ENG-017`, `ION-ENG-036`, `ION-ENG-039`

This component format explores only the canonical Gate 6 development namespace
semantics. It is not an Ion event profile: its records do not pass through the
shared Core envelope, IdentityId/device authority, profile dispatch, result
taxonomy, SDK, or continuity path. Every experimental projection and client
surface MUST display:

> Development or founder-controlled namespace. Not Ion Democratic Community
> Profile conformant.

It defines no Civic membership, vote, elected office, money movement, coercive
power, or irreversible external action.

## Exact component envelope

Every document is canonical CBOR `[_ payload_bstr, signature_bstr64]`. The
payload is a canonical map:

```text
{
  0: ["ion.dev-namespace", 0, 1],
  1: kind_uint,
  2: namespace_id_bstr32_or_null,
  3: signer_ed25519_public_key_bstr32,
  4: signer_sequence_uint,
  5: signer_previous_event_id_bstr32_or_null,
  6: body
}
```

The Ed25519 signature input is the UTF-8 component domain
`ion:dev-namespace:signature:v0`, one zero byte, then the exact payload bytes.
The component RecordId—historically named `EventId` by the experimental
implementation—is SHA-256 over `ion:dev-namespace:event-id:v0`, one zero byte,
then the complete envelope. It is not an Ion Core EventId and MUST NOT share an
identifier namespace with one. The component namespace ID is SHA-256 over
`ion:dev-namespace:id:v0`, one zero byte, then the genesis component RecordId
bytes. This terminology clarification does not alter the existing bytes.

Kinds are genesis=0, constitution.amend=1, capability.grant=2,
capability.revoke=3, capability.exercise=4. The companion CDDL fixes exact body
shapes and bounds.

## Component authority experiment and state

Genesis is sequence zero with null namespace and previous fields, signed by its
embedded controller key. It carries a random nonce, constitution digest, and
the exact mandatory label. All later component records carry the derived
namespace ID.

Signer chains use consecutive sequence numbers and exact previous component
RecordIds.
Competing signer successors remain a conflict; neither arrival order nor a
component RecordId comparison selects authority.

A root grant is signed by the controller and has no parent. A child grant is
signed by its parent grant's grantee. Its action set MUST be a subset, its scope
MUST extend the parent scope by whole segments, and its remaining depth MUST be
strictly smaller. Actions are participate=0, publish=1, moderate=2, sponsor=3.
The office/controller attribution is durable explanatory text, not extra power.

An exercise is authoritative only when signed by the referenced leaf grantee,
its action is present, its scope is within the leaf scope, every ancestor grant
is valid, and no ancestor has been revoked by the controller. The projection
contains the full root-to-leaf lineage. Revocation applies to the complete
evidence view and authorises no authored-time exception.

Constitution amendments are controller-signed compare-and-swap transitions over
the current component constitution record. Competing amendments are conflicting.

## Core integration blocker

No implementation may advertise `ion.dev-namespace@0.1` as a supported Ion
profile or accept these component records as interoperable Ion authority. A
Gate 6 profile increment must define the same bounded semantics as Ion events
using the shared Core envelope, an issuer IdentityId and verified delegated
signer, profile/extension handling, per-signer conflicts, stable failure states,
SDK interfaces, and continuity import/export.

Existing component records remain attributable development evidence. They may
be preserved byte-for-byte or referenced as blobs, but they MUST NOT be relabelled
as old Ion events. Any future migration issues new events under a new version and
records its relationship to the old evidence explicitly.

## Bounds and limitations

At most 256 documents and 2 MiB aggregate bytes are admitted. Individual
documents are at most 8 KiB. Action sets contain 1–4 sorted unique actions;
scope paths contain 1–8 non-empty segments of at most 64 UTF-8 bytes; controller
attribution is 1–128 bytes. Delegation depth is at most four.

This is same-project component semantics awaiting Core-event integration,
ratification, formal attenuation analysis, hostile vectors, independent
implementation, security review, privacy/accessibility review, and a client
diagnostics surface. It proves neither Gate 6 authority nor interoperability.
