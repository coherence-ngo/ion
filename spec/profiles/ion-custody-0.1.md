# Gate 8 custody-and-repair component format 0.1

- Status: Non-normative development component contract; proposed / unratified
- Component format: `ion.custody@0.1`
- Ion profile: none; Core event and provider integration are missing
- Gate evidence: in-memory algorithm evidence only; not Gate 8 conformance
- Governing ADR: ADR 0015
- Requirements: `ION-CON-002`, `ION-CON-003`, `ION-CON-004`, `ION-CON-008`,
  `ION-CON-022`, `ION-CON-023`, `ION-CON-026`, `ION-CON-028`, `ION-CON-047`,
  `ION-CON-053`, `ION-CON-055`, `ION-ENG-003`, `ION-ENG-004`, `ION-ENG-011`,
  `ION-ENG-017`, `ION-ENG-021`, `ION-ENG-036`, `ION-ENG-039`

This component format explores how to distinguish a signed custody commitment
from relay receipt or mere local presence. It is not an Ion event profile or a
provider custody interface. It cannot prove operator service, organisational
independence, or future storage by cryptography alone.

## Signed component-record envelope

Every record is canonical CBOR:

```text
[
  payload_bstr,
  signature_bstr64
]

payload = ["ion.custody", 0, 1, kind_uint,
           issuer_ed25519_public_key_bstr32, body]
```

The signature input is UTF-8 `ion:custody:signature:v0`, one zero byte, then the
exact payload. The component RecordId is SHA-256 over UTF-8
`ion:custody:record-id:v0`, one zero byte, then the complete envelope. Records
are at most 8 KiB; object bytes are admitted separately up to 10 MiB. A
component RecordId is not an Ion Core EventId.

The object identifier is raw SHA-256 over the exact object bytes, matching the
Gate 2 blob digest. It MUST remain unchanged through repair.

## Record kinds

AvailabilityRequest=0 binds object ID and length, retention start/end, replica
target, operator-diversity target, delivery class, maximum resource units,
funding kind, and optional funding/sponsor/contract reference. Times are safe
non-negative integers and the end MUST exceed the start.

CustodyReceipt=1 binds the exact request, object, length, term, service class,
audit method, custodian's operator and upstream disclosures, and funding
reference. The custodian signing the receipt MUST hold and digest-check the
exact bytes before issue. The initial service and audit values are `durable`
and `full-retrieval-sha256`.

AuditChallenge=2 binds a custody receipt, random nonce, and requested time.
AuditAttestation=3 is separately signed by the auditor and binds the challenge,
receipt, expected object, observed object and length or explicit absence,
result, verification time, and auditor identifier. Challenge and attestation
signing keys MUST match in this version.

RepairAttestation=4 binds a failed audit, failed receipt, surviving source
receipt, replacement receipt, unchanged object ID, coordinator identifier, and
repair time. Repair requires exact surviving bytes and a replacement signing
key/operator disclosure distinct from both failed and surviving custodians.

## Assessment and honest diversity

A request's target is met only by the required number of unique receipt IDs,
custodian signing keys, and declared operator identifiers whose exact object,
length, term, service, audit, and funding fields match the request. Upstream
dependencies remain visible.

Every assessment MUST say:

> distinct signed operator disclosures; organisational independence is not
> cryptographically proven

Manual verification, transparent disclosures, a static directory, and
unrelated deployments are still required for a real independence claim.

## Core and provider integration blocker

No implementation may advertise `ion.custody@0.1` as a supported Ion profile,
publish its component records as interoperable infrastructure events, or infer
that the in-memory signers supplied an operated custody service. Gate 8
integration must carry availability, custody, audit, failure, and repair claims
as versioned Ion events through the shared Core envelope, issuer/device
authority, profile/extension handling, stable result taxonomy, SDK, and
continuity path. Actual storage, retrieval audits, repair work, scheduling, and
funding remain distinct provider actions bound to visible manifests.

Existing component bytes remain attributable development evidence. They may be
preserved byte-for-byte or referenced as blobs, but MUST NOT be relabelled as old
Ion events or retrospective custody. A future migration issues new events under
a new version and records the relationship explicitly.

## Limitations

This in-memory component exercises one full-object retrieval/repair algorithm.
It does not schedule audits, enforce retention, prove possession between audits,
validate operators or sponsors, transfer payment, integrate provider APIs,
protect private object bytes, or establish deployment independence. This 0.1
component is not the separate proposed `ion.custody@0.2` Core profile, provider
integration, Gate promotion, production durability, or an archival guarantee.
