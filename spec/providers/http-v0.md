# Provisional Ion provider HTTP surface v0

- **Status:** Experimental implementation contract; unratified and not an Ion
  Core validity dependency
- **Scope:** Relay, blob, serving, continuity, authenticated negotiation,
  proposed custody operations, and the separately specified
  provider-operations extension for Core Gates 3–4 and the Gate 8–10
  candidates
- **Canonical source:** §§20, 22, 27, 53.3, 54.4, 56, and 59.1
- **Requirements:** `ION-CON-001`, `ION-CON-003`, `ION-CON-004`,
  `ION-CON-006`–`ION-CON-011`, `ION-CON-022`–`ION-CON-027`,
  `ION-CON-055`, `ION-ECON-004`–`ION-ECON-006`, `ION-ECON-009`, and
  `ION-ECON-017`

This document closes only enough transport detail to build and compare two
replaceable development providers. It does not amend event semantics, turn a
provider receipt into authority, or claim that Gates 3 or 4 have passed. A
future ratified transport specification may replace every endpoint below.

## 1. Locked boundaries

1. Event and blob identifiers derive from their exact bytes. A provider never
   allocates a protocol identifier.
2. A provider may accept, reject, preserve, index, or serve bytes. It cannot
   rewrite an authored event, revoke an identity, or make its database row
   canonical state.
3. Provider IDs, storage paths, receipt IDs, deployment IDs, and subscription
   cursors are service metadata and never enter authored event bytes.
4. Relay, blob, serving, indexing, and custody are distinct capabilities even
   when one process supplies several of them.
5. Authored time remains inside signed event bytes. `observed_at_ms` is a
   provider claim signed in a relay receipt. Neither is silently treated as an
   effective-time ruling.
6. A receipt proves only that the named provider claims to have observed the
   identified bytes at a stated time. It is not durability, authority,
   completeness, or independent verification evidence.
7. Events and blobs remain retrievable as their original bytes. Continuity
   import re-verifies those bytes locally; it does not trust an exported
   provider index.

## 2. Trust, privacy, and operational limits

The development host trusts its operator for availability, its configured
Ed25519 provider key for attribution, and its local filesystem for persistence.
Clients do not trust it for authored validity or current identity state. The
host stores public/provisionally public event and blob bytes; private messaging,
assurance evidence, ballots, recovery secrets, and root/device private keys are
out of scope. Request bodies are never written to application logs.

The default implementation limits one event to the Core parser bound, one blob
to 10 MiB, a continuity import to 1,024 events and 16 MiB of event bytes, and
total service use to fixed manifest-disclosed quotas. Operators may lower, but
not silently raise, advertised limits while a signed manifest is current.

Residual risks include filesystem loss, operator deletion, dishonest observed
time, omitted signer heads, traffic analysis, denial of service, and endpoint
compromise. Filesystem storage is development evidence, not a custody promise.

## 3. Signed service documents

The host exposes an explicit provider manifest and signs every relay receipt
and continuity bundle with its provider key. Each signed JSON envelope contains:

```json
{
  "body": {},
  "signed_payload_hex": "exact UTF-8 JSON serialization of body",
  "signature_hex": "Ed25519 signature"
}
```

The signed message is the document-specific ASCII domain, one zero byte, then
the decoded `signed_payload_hex`. A verifier must confirm that the payload
decodes to exactly the returned `body` before accepting the signature.

The development domains are:

- `ion:provider-manifest:v0`;
- `ion:relay-receipt:v0`;
- `ion:continuity-bundle:v0`;
- `ion:protocol-negotiation:v0`.

The proposed Gate 10 extension in
[`preview-ops-v0.md`](preview-ops-v0.md) adds the distinct
`ion:provider-admission:v0` and `ion:provider-status:v0` domains. Admission is
provider-local service policy, never Core identity or capability authority.

`provider_id` is lowercase hex SHA-256 over
`"ion:provider-id:v0\0" || provider_public_key`. It identifies the service
signer only and has no identity or protocol authority.

The manifest body discloses the operator identity, endpoints, provider public
key, implemented roles, protocol/profile support, jurisdiction, policies,
storage and retention, fixed quotas and price, sponsorship, billing principal,
bounded itemised intermediary identities and fees, policy/custody/audit
references, dependencies, and exit/export route. Empty claims stay visibly
empty. A deployment must not describe a same-process capability as independent.

A relay receipt body binds provider ID, EventId, exact byte length, observed
time, and a statement that the receipt is non-authoritative and makes no
durability promise.

## 4. Development HTTP API

All identifiers in paths are exactly 64 lowercase hexadecimal characters.
Unknown fields in JSON requests reject during this provisional version.

| Method and path | Meaning |
| --- | --- |
| `GET /healthz` | Process liveness only. |
| `GET /readyz` | Read-serving readiness and local safety mode; not liveness or an availability proof. |
| `GET /v0/manifest` | Signed explicit provider manifest. |
| `GET /v0/status` | Short-lived signed, manifest-bound, low-cardinality provider status. |
| `GET /v0/index/chronological` | Unsigned provider-observed `content.text.publish` candidate page, ordered only by verified relay-receipt observation metadata. |
| `POST /v0/negotiate` | Exact JSON request; signed manifest-bound version/profile response. |
| `POST /v0/events` | Submit exact `application/ion-event+cbor` bytes. |
| `GET /v0/events/{event_id}` | Retrieve the exact stored event bytes. |
| `GET /v0/events/{event_id}/receipt` | Retrieve this host's signed observation receipt. |
| `GET /v0/identities/{identity_id}/events` | Provider-observed event index; not canonical state. |
| `GET /v0/identities/{identity_id}/heads` | Provider-observed candidate heads, preserving multiples. |
| `GET /v0/subscribe` | Bounded SSE-shaped long-poll notifications containing EventIds only. |
| `PUT /v0/blobs/{sha256}` | Store bytes only when length and SHA-256 agree. |
| `HEAD /v0/blobs/{sha256}` | Report local presence and exact length. |
| `GET /v0/blobs/{sha256}` | Retrieve the exact stored blob bytes. |
| `GET /v0/continuity/{identity_id}` | Export a signed portable event bundle. |
| `POST /v0/continuity/import` | Re-verify and store a portable bundle. |
| `GET /v0/custody/service` | Return the signed provider manifest plus the exact deterministic service-identity genesis used by `ion.custody@0.2`. |
| `POST /v0/custody/receipts` | Verify an authoritative availability request against raw Core evidence and current local EVENT or BLOB bytes, then return an exact provider-signed custody receipt event. |
| `POST /v0/custody/audits` | Retrieve and hash the complete object from the receipt provider's manifest endpoint, then return a provider-signed pass/fail audit event. |
| `POST /v0/custody/releases` | Release this provider's exact receipt lineage and return a provider-signed release event; it does not erase earlier evidence. |
| `POST /v0/custody/repairs` | For BLOB only, after a failed audit retrieve exact bytes from a surviving receipt provider, store them locally, and return replacement-receipt plus repair events. EVENT repair is unsupported in v0.2. |

`POST /v0/events` may carry `Ion-Predecessor-Event-Id`. The header is only a
bounded local selector for supplied evidence. The Core verifier must confirm
the predecessor relationship and signer chain from the event bytes; the header
cannot create or broaden authority. Genesis rejects a predecessor selector.

When Preview admission is configured as required, the three write routes use
the exact `Authorization: Ion-Admission BASE64URL` form in
[`preview-ops-v0.md`](preview-ops-v0.md). Public exact reads, signed status,
manifest inspection, and continuity export remain credential-free. Local
`read_only` and `draining` modes reject writes without turning provider refusal
into protocol invalidity or disabling exit.

An event is stored only after the current Core verifier returns an accepting
disposition and a computed EventId. Duplicate submission is idempotent. A
rejection returns the structured Core verification result and stores no event
or receipt.

The identity and head endpoints are explicitly provider-observed indexes.
Clients reconstruct from retrieved events and preserve missing, unsupported,
and competing heads. Empty results do not prove global absence.

`GET /v0/identities/{identity_id}/events` uses the closed keys
`{identity_id,event_ids,evidence,transport_status,limitation}`. `event_ids` is
sorted, unique and bounded; `evidence` has the same order and carries only
`{event_id,profile,namespace_id,disposition,authoritative}` provider claims.
The exact limitation string is `selected-provider fetch selectors only;
omitted identity events remain unknown; every absence-sensitive reconstruction
state is relative to the exact events supplied by this provider; identity_id is
the signed issuer/derived Core identity selector; only authoritative=true with
accept_authority_within_scope may be applied as authority`. Clients must treat
the identifiers only as fetch selectors and decide displayed semantics from
the retrieved exact event bytes.

Blob upload computes SHA-256 before persistence and rejects a mismatch. Blob
presence alone is not custody. The optional custody routes operate only on the
separately specified, proposed `ion.custody@0.2` events and never turn a relay
receipt, provider row, or HTTP response into protocol authority.

### 4.1 Proposed custody operation requests

Custody write requests use strict JSON, reject unknown members, and are bounded
by the 2 MiB custody evidence aggregate plus the object-kind bound: 64 KiB for
an EVENT and 10 MiB for a BLOB. JSON
property order is insignificant because no request identifier or signature is
derived from the service wrapper; every embedded signed payload and CBOR event
remains exact. Event bytes are lowercase hexadecimal. `core_evidence_cbor_hex` and
`custody_evidence_cbor_hex` are sorted by the EventId derived from each decoded
value and contain no duplicate EventIds. A `provider_evidence` item is the
exact object returned by `GET /v0/custody/service`:

```json
{
  "schema": "ion.custody-service-evidence@0.2",
  "provider_id": "64 lowercase hex",
  "manifest": {
    "body": {},
    "signed_payload_hex": "lowercase hex",
    "signature_hex": "128 lowercase hex"
  },
  "identity_genesis_cbor_hex": "lowercase hex"
}
```

Receipt input is
`{schema,request_event_cbor_hex,core_evidence_cbor_hex}`. Audit input is
`{schema,request_event_cbor_hex,receipt_event_cbor_hex,core_evidence_cbor_hex,
custodian_provider_evidence,challenge_nonce_hex}`. Release input is
`{schema,request_event_cbor_hex,receipt_event_cbor_hex,core_evidence_cbor_hex,
reason}` where the closed reasons are `requested`, `term_ended`, and
`provider_policy`. Repair input is
`{schema,request_event_cbor_hex,failed_receipt_event_cbor_hex,
surviving_receipt_event_cbor_hex,failed_audit_event_cbor_hex,
core_evidence_cbor_hex,failed_provider_evidence,
surviving_provider_evidence,auditor_provider_evidence}`.

Receipt, audit, and release admit both object kinds already defined by
`ion.custody@0.2`. For EVENT, the receipt provider requires the exact object to
exist in its ordinary event store, rederives
`SHA-256("ion:event:id:v0\\0" || complete_event_bytes)`, and binds that EventId
and exact byte length. For BLOB it requires the ordinary blob store and rederives
plain SHA-256. Neither path treats local presence or a relay receipt as custody.

The auditor obtains the remote object route only from verified signed provider
evidence: `GET /v0/events/{EventId}` for EVENT and
`GET /v0/blobs/{sha256}` for BLOB. Preview implementations admit
`http://127.0.0.1` and `http://[::1]` endpoints only; production transport, TLS
policy, redirects and DNS rebinding remain unspecified. Retrieval is bounded
before allocation by the signed exact length and the object-kind maximum. A
failed audit is still a signed observation when the endpoint is unavailable,
returns a non-200 response, exceeds the bound, or supplies bytes whose length
or identifier differs.

EVENT repair is explicitly unsupported in v0.2 and returns a client-visible
failure before retrieval or persistence. The existing repair wrapper names
custody lineage but does not carry the event's dependency closure and exact
provider metadata needed to install an ordinary verified event without
inventing authority. BLOB repair remains unchanged and fails closed on any
retrieval mismatch, writing no receipt or repair event.

Every successful operation returns exact event bytes and the closed Core
reconstruction result used to accept them. Generated custody events are also
stored through the ordinary exact-event store with machine disposition and
issuer IdentityId. Provider signer sequence and the exact manifest/service
identity evidence required to replay it are persistent and fork-intolerant;
the first event follows the deterministic service genesis. Preview operation
wrappers have no idempotency key: a client MUST retain a successful response
and MUST NOT blindly retry after an ambiguous transport failure, because a
retry creates a later immutable provider event.

These routes demonstrate present exact retrieval, signed intent, EVENT
receipt/audit/release, and one BLOB-only local repair path. They do not prove
elapsed retention, scheduled auditing,
organisational independence, legal identity, payment, public availability or
future service. Signed retention dates are attributable promises, not a local
clock deciding Ion authority.

This finite service slice accepts only non-sponsor funding requests, whose
signed `sponsor_or_contract` and receipt `funding_reference` are both null.
Sponsor/contract verification and settlement are not implemented; those
requests fail before a receipt is persisted.

Negotiation requests are at most 8 KiB and bind one nonce plus sorted acceptable
transport versions, required profiles, and required properties. The signed
response binds the exact request and current manifest payload digests. Clients
reject an accepted response that omits or weakens any requirement; providers
may instead return a signed rejection.

### 4.2 Chronological publication-candidate index

`GET /v0/index/chronological` is an unsigned provider-local discovery aid. It
does not select current content, establish membership, create authority, or add
anything to Ion Core validity. The raw request target has exactly one of these
forms, in this property order:

```text
/v0/index/chronological?limit=LIMIT
/v0/index/chronological?limit=LIMIT&before_observed_at_ms=TIME&before_event_id=EVENT_ID
```

`LIMIT` is a canonical ASCII decimal integer from 1 through 20. `TIME` is a
canonical ASCII decimal integer from 0 through 9,007,199,254,740,991. Canonical
decimal is `0` or a non-zero digit followed by digits; signs, whitespace, empty
values, and leading zeroes reject. `EVENT_ID` is exactly 64 lowercase
hexadecimal characters. The cursor is optional only as the complete ordered
pair shown above. Missing, duplicate, unknown, reordered, empty, partially
supplied, or percent-encoded query members reject; the provider performs no URL
decoding before this grammar check.

The response is the following closed JSON object and is at most the existing
64 KiB provider service-document bound:

```json
{
  "schema": "ion.provider-chronological-index@0.1",
  "provider_id": "64 lowercase hex",
  "provider_manifest_id": "64 lowercase hex",
  "order": "provider_receipt_observed_at_desc_event_id_desc",
  "items": [
    {
      "event_id": "64 lowercase hex",
      "receipt": {
        "body": {},
        "signed_payload_hex": "lowercase hex",
        "signature_hex": "128 lowercase hex"
      }
    }
  ],
  "next_before": null,
  "transport_status": "provisional",
  "limitations": [
    "selected_provider_view_not_globally_complete",
    "receipt_observed_time_is_provider_claim_not_effective_time",
    "event_id_tie_break_is_pagination_only_not_chronology_or_authority",
    "page_membership_and_cursor_are_unsigned_service_metadata",
    "provider_index_does_not_prove_community_membership"
  ]
}
```

`provider_manifest_id` is SHA-256 over
`"ion:provider-manifest:id:v0\0" || decoded signed_payload_hex || decoded
signature_hex` for the manifest returned by this provider. Each item embeds the
existing signed relay-receipt envelope; the page and cursor receive no new
signature.

The candidate set is every committed exact event whose verified v3 provider
metadata re-inspects as `ion.core@0.1` `content.text.publish`, regardless of its
current reconstruction disposition or whether it is settled, competing,
superseded, retracted, or otherwise no longer current. The provider verifies
the exact event bytes against the EventId and verifies the persisted receipt's
provider ID, provider key signature, EventId, byte length, closed statement,
and safe `observed_at_ms`. Missing, malformed, substituted, or inconsistent
event bytes, v3 metadata, or receipt fail the request instead of silently
omitting the affected committed record.

To bound amplification on this unauthenticated discovery route, an
implementation may retain a provider-local verified candidate snapshot for at
most 30 seconds. Snapshot construction first checks the exact committed
event/metadata/receipt set. Every process-observed event-store mutation must
invalidate the snapshot, a mutation racing construction must reject that
construction, and a cache hit must re-read and re-verify every exact event,
metadata value and receipt selected for the returned page. Startup must
preserve and fail closed on an event sidecar whose exact event bytes are
missing; it must not erase the remaining evidence and convert corruption into
absence. Providers may reject excess concurrent or fixed-window index reads
with HTTP `429` instead of queuing unbounded full-store work. The snapshot, generation,
freshness interval and refusal remain provider-local unsigned service behavior
and cannot affect authored bytes or Core reconstruction.

Items sort newest first by `(receipt.body.observed_at_ms, event_id)`, both
descending. The EventId order is an exact deterministic tie break only. A
cursor excludes its exact pair and every newer pair. `next_before` is always
present: it is `null` when no further candidate exists, or
`{"observed_at_ms":TIME,"event_id":EVENT_ID}` equal to the last returned item
when another candidate exists. Clients fetch `/v0/events/{event_id}` and run
their own exact-byte Core reconstruction; neither provider order nor page
membership is a semantic-state projection.

## 5. Continuity and catastrophic exit

A continuity bundle contains exact event bytes, predecessor selectors, original
relay receipts, the source provider's signed manifest, and all provider-observed
heads for one identity. It contains no secret keys and currently contains no
blob unless a ratified event-to-blob schema identifies which blobs belong to the
identity.

Import verifies the source manifest and bundle signatures as attribution, then
independently replays every event through the local Core verifier in dependency
order. Source receipts and indexes never bypass verification. The importing
host issues its own observation receipts and preserves all branches. This makes
the bundle useful for early provider-loss rehearsal without claiming the full
Gate 5 recovery proof.

The API has no compulsory directory, Cloudflare account, database format,
domain name, or first-party coordinator. A bundle and user-chosen endpoint are
sufficient to attempt import into another implementation.

## 6. Evidence budget

One end-to-end test is sufficient for this provisional slice: start two fresh
filesystem hosts, verify both signed manifests and authenticated strongest
negotiations, submit and retrieve a valid event, export from the first host,
import into the second, and byte-compare the result. Additional tests are earned
only by a new security boundary or a ratified semantic requirement.

Passing that test demonstrates local functional portability only. It does not
establish independent implementation, production operation, custody,
catastrophic exit, build provenance, or Gate 3/4/9 promotion.

## 7. Proposed typed profile-evidence continuity v1

ADR 0018 defines the smallest successor capable of replaying moderation and
custody evidence across several signer identities. It is additive. Nothing in
this section changes the existing `GET /v0/continuity/{identity_id}`,
`POST /v0/continuity/import`, `ion:continuity-bundle:v0` signature domain, or
`application/vnd.ion.continuity-bundle+json` bytes or meaning.

### 7.1 Routes and exact request

| Method and path | Meaning |
| --- | --- |
| `POST /v1/continuity/export` | Build one bounded, typed, complete evidence closure from explicit seeds. |
| `POST /v1/continuity/import` | Independently inspect and replay one exact v1 bundle. |

Export accepts exact deterministic UTF-8 JSON:

```json
{
  "schema": "ion.continuity-export-request@1",
  "anchor_identity_id": "64 lowercase hex",
  "seed_event_ids": [],
  "reverse_lineage_event_ids": [],
  "selected_profiles": [],
  "inline_blob_ids": []
}
```

The arrays contain respectively 1–32 unique EventIds, 0–64 unique EventIds, a
non-empty unique subset of `ion.custody@0.2` and `ion.moderation@0.2`, and 0–16
unique SHA-256 blob IDs. Identifier arrays use decoded-byte order; profiles use
ASCII order. Unknown/duplicate/out-of-order members reject. The anchor is an
export/admission selector, not authority and not a completeness claim.

Every seed is semantic evidence. A named reverse-lineage event joins the set
only when its inspected, profile-specified semantic EventId relation points to
an event already in the set. The provider adds named candidates in repeated
EventId-ordered passes until stable. An unconnected candidate rejects with
`reverse_lineage_unconnected`. The provider does not search for or add every
incoming reference: that would create an involuntary spam, correlation, and
retention interface.

### 7.2 Reference inspection and closure

Export and import use the same service-free Core/WASM/public-SDK operation. Its
names are Core `inspect_profile_references(input_label, event_bytes)`, WASM
`inspectProfileReferencesJson(inputLabel, eventBytes)`, and SDK
`sdk.profile.inspectReferences({operation:"profile.inspect-references",
input:{label,bytes}})`. It consumes one exact complete event, applies the
ordinary 64 KiB bound and deterministic wire plus supported closed-body parser,
and returns the exact `profile.inspect-references@1` shape in ADR 0018. The
closed registry is `ion.core@0.0`, `ion.core@0.1`, `ion.moderation@0.2`, and
`ion.custody@0.2`; development namespace remains on unchanged v0 continuity.
The closed relation tables live in ADR 0018 and the moderation/custody specs.

The inspector reports EventId, wire/profile/kind, issuer IdentityId, signing
KeyId, signer sequence/predecessor, capability proofs, typed semantic EventId
references, typed event/blob/dependency-typed object references, provider and
manifest references, and opaque digests. It grants no authority and performs no
policy, eligibility, truth, retention, or provider-adoption evaluation.
`missing_dependencies` from profile reconstruction MUST NOT substitute for this
index. Provider metadata may cache only inspector output derived from the exact
event bytes. Exact metadata schema `ion.provider-event-metadata@3` stores
`event_id`, `profile`, `kind`, `issuer_identity_id`, `signing_key_id`,
`signer_sequence`, `signer_predecessor_event_id`, and complete
`reference_index`. Those fields permit bounded indexing of all locally observed
same-profile signer heads/forks without trusting a canonical head. Old v2 or
malformed/mismatching v3 metadata is re-inspected from exact bytes or fails
`metadata_upgrade_required`; it never means “no references.”

The exporter computes one fixed point:

1. recurse over semantic EventId dependencies of seeds and connected reverse
   events;
2. for every semantic signer, include all locally observed same-profile heads
   and each full predecessor path to sequence zero as `chain_witness` evidence;
3. do not recurse through unrelated semantic/object/blob references found only
   in a chain witness;
4. include all provider-observed Core authority events, heads, conflicts,
   capability proofs, and predecessors for every involved IdentityId; and
5. for custody, include exact signed manifest payload/signature and exact
   deterministic identity-genesis bytes for every referenced
   `(ProviderId, ManifestId)` pair, then repeat if those add identities.

The deterministic custody service genesis satisfies its first provider event's
sequence-zero predecessor. It is supplied through provider evidence and is not
duplicated as an ordinary profile event. Known forks are included; no branch is
selected. If a reducer cannot verify a chain witness without following that
witness's unrelated semantic dependencies, the operation fails
`checkpoint_required`; it does not truncate or invent a checkpoint.

### 7.3 Exact response container

A successful export returns exact
`application/vnd.ion.continuity-bundle.v1+json` with top-level fields:

```text
body
source_manifest
signed_payload_hex
signature_hex
```

The exact body schema is `ion.continuity-bundle@1` and its ordered fields are:

```text
schema
export_request
events
provider_bindings
blobs
sections
source_manifest_id
completeness
limitations
```

`export_request` is the exact canonical object accepted by the export route,
including anchor, seeds, reverse candidates, selected profiles, and inline-blob
IDs. None is duplicated elsewhere in the body. Import validates that object and
recomputes the closure from it; a client compares it with its retained request
before forwarding when it needs assurance of user selection. The provider
signature attributes the embedded request but is not independent proof of user
consent.

`events` contains exact lowercase `event_cbor_hex`, derived EventId, one role
(`semantic`, `chain_witness`, `core_authority`, or `referenced_subject`), and
the exact `profile.inspect-references@1` result for every event. A referenced
subject is a target/object leaf in the closed inspector registry; its own
references do not recurse and it grants no semantic or authority claim. One
event appears once; semantic outranks chain witness, which outranks Core
authority, which outranks referenced subject for deterministic deduplication.
Event order is EventId byte order.

`provider_bindings` is ordered by ProviderId then ManifestId and contains the
exact signed manifest payload, signature, and deterministic identity-genesis
bytes. One pair occurs at most once; unequal evidence for the same pair fails
`provider_evidence_invalid_or_conflicting`, never last-write-wins. `sections`
is ordered by profile, exactly matches `export_request.selected_profiles`, and identifies sorted semantic,
chain-witness, and Core EventIds, involved IdentityIds, provider pairs, and
typed object references. Moderation has no provider pairs. `completeness` is
exactly `complete`. Limitations are the two exact sorted strings
`chain_witnesses_may_correlate_unrelated_public_claims` and
`not_globally_complete`.

The source provider signs the exact deterministic body under ASCII
`ion:continuity-bundle:v1`, one zero byte, then payload. Its exact current
signed manifest is attribution only. Import rederives every identifier, reruns
the reference inspector, verifies closure membership and provider evidence,
recomputes roots, reverse admission, inline eligibility and section membership
from `export_request`, reconstructs Core for every involved identity,
reconstructs each selected profile from raw evidence, and preserves
conflicts/pending evidence. No
exporter result or caller projection grants authority.

### 7.4 Blob and resource policy

Only semantic evidence contributes blob references. Each blob record binds
SHA-256 digest, exact expected length, mode, and nullable exact bytes:
`referenced_only`, `inline_exact`, or `unavailable_at_export`. Only a digest
named in `export_request.inline_blob_ids` may be inline. Import verifies exact length and hash
before optional local storage; storage is not custody. At most 256 blobs, 16
inline blobs, 10 MiB aggregate inline bytes, and 10 MiB per blob are admitted.

The full v1 bounds are 256 non-Core events/2 MiB raw bytes, 1,024 Core
events/16 MiB, 32 provider bindings with 64 KiB manifest payload each, and 64
MiB total container bytes. Checked arithmetic and identifier deduplication are
mandatory. These are operation limits, not a declaration that longer histories
are invalid. No private key, admission bearer, recovery secret, private
plaintext, IP address, or provider-local path is permitted. This public
candidate is not a private recovery container.

### 7.5 Closed failure and downgrade behaviour

Failure returns no partial bundle. The exact error envelope is
`{"schema":"ion.continuity-error@1","code":"CODE"}` and `CODE` is one of:

```text
request_invalid
event_unavailable
reverse_lineage_unconnected
reference_inspection_failed
metadata_upgrade_required
evidence_incomplete
closure_bound_exceeded
checkpoint_required
provider_evidence_invalid_or_conflicting
blob_invalid_or_unavailable
source_attribution_invalid
bundle_noncanonical
bundle_version_unsupported
profile_version_unsupported
downgrade_refused
reconstruction_mismatch
persistence_failed
```

An existing v0 container at the v1 import route is `downgrade_refused`; an
unknown container version is `bundle_version_unsupported`; an unknown selected
profile is `profile_version_unsupported`. Unknown required profiles, unknown
wire dependencies, omitted evidence, and over-bound closure never become a
weaker successful import. An event outside the closed inspector registry cannot
be a seed, reverse event, referenced subject, signer witness, authority input,
or source of traversed references. Unknown wire bytes have no v0 EventId and
cannot satisfy a typed EventId relation.

This proposed surface is implemented by the same-project Node and Rust
reference hosts for the closed custody/moderation registry, including bounded
mixed dispatch and one direct-plus-cross-host exact moderation proof. It is not
ratified or independently reproduced. Implementation does not establish
provider adoption, reviewer eligibility, retention truth, provider
independence, private-data safety, or Gate passage.
