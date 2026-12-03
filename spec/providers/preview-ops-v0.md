# Ion Preview provider operations v0

- Status: Proposed / unratified
- Scope: Provider-service operations for Core Gate 10
- Governing ADR: ADR 0017
- Requirements: `ION-CON-001`, `ION-CON-003`, `ION-CON-004`, `ION-CON-010`,
  `ION-CON-025`, `ION-CON-051`, `ION-CON-055`, `ION-ECON-003`,
  `ION-ECON-005`, `ION-ECON-006`, `ION-ECON-009`, `ION-ECON-016`,
  `ION-ENG-038`

This profile adds the smallest operational boundary needed for an invite-only
Preview host. It does not add an Ion event, identity credential, membership,
standing, capability, assurance, or conformance status. A provider admission
controls only that provider's scarce write service. Losing, revoking, or
exhausting it never invalidates an identity or authored event.

## 1. Locked boundaries

1. Provider admission, quota, rate, mode, usage, and incident identifiers are
   service metadata and never enter authored event bytes or Core reconstruction.
2. The host verifies authored bytes through Ion Core exactly as before. A valid
   admission cannot make invalid bytes valid or grant signing authority.
3. Admission rejection is a refusal by one provider, not universal exclusion.
4. Exact public retrieval, manifest/status inspection, local verification, and
   continuity export are not conditioned on admission or payment.
5. Safety modes must preserve exit: a read-only or draining host rejects new
   writes but continues exact retrieval and continuity export while available.
6. The admission IdentityId is checked only after Core reconstruction (or after
   a continuity bundle is independently replayed). An HTTP header cannot assert
   identity.
7. Raw bearer secrets, authorisation headers, IP addresses, root/device keys,
   vaults, continuity bundles, and request bodies are never logged.

## 2. Signed admission credential

The client sends exactly one header:

```text
Authorization: Ion-Admission BASE64URL
```

`BASE64URL` is unpadded base64url of deterministic UTF-8 JSON with exact keys:

```json
{
  "admission": {
    "body": {},
    "signed_payload_hex": "lowercase hex",
    "signature_hex": "128 lowercase hex characters"
  },
  "bearer_secret_hex": "64 lowercase hex characters"
}
```

The provider signs the exact payload under ASCII
`ion:provider-admission:v0`, one zero byte, then payload. The body is ordered and
encoded as:

```text
schema
provider_id
identity_id
bearer_secret_sha256
not_before_ms
expires_at_ms
allowed_routes
quota
statement
```

The fixed schema is `ion.provider-admission@0.1`. ProviderId and IdentityId are
32-byte lowercase hex. The bearer secret is 32 random bytes; the signed body
contains only its raw SHA-256 digest. Times are safe non-negative Unix
milliseconds with expiry strictly after not-before. Preview credentials live
for at most 30 days.

`allowed_routes` is a unique sorted subset of:

- `blob.put`;
- `continuity.import`;
- `event.submit`.

The quota object has exact fields:

```text
max_requests_per_window
window_seconds
max_events
max_blobs
max_write_bytes
```

All are positive safe integers. `window_seconds` is 1 through 3,600;
`max_requests_per_window` is at most 10,000; event/blob/write maxima cannot
exceed the provider's signed global manifest limits. The mandatory statement is
exactly:

```text
provider-local/no identity membership capability validity authority
```

AdmissionId is SHA-256 over ASCII `ion:provider-admission:id:v0`, one zero byte,
the signed payload bytes, and signature bytes. Each provider issues its own
credential. A credential signed by provider A is invalid at provider B even
when both name the same IdentityId.

The host verifies shape, deterministic payload/body equality, Ed25519
signature, ProviderId, bearer-secret digest using constant-time comparison,
time window, revocation, route, rate, and quota before reading a write body or
performing Core work. After semantic verification it compares the derived
IdentityId and commits both object and usage accounting under one mutation
boundary. Blob use is attributed to the admission principal; this version does
not claim a blob belongs to an identity merely from the token.

## 3. Local operator control

There is no remote administration endpoint. The operator atomically replaces
`ops/control.json` below the provider's data root:

```json
{
  "schema": "ion.provider-ops-control/1",
  "mode": "normal",
  "revoked_admission_ids": []
}
```

Mode is exactly `normal`, `read_only`, or `draining`; revocations are unique,
sorted AdmissionIds with a maximum of 512 entries. A missing file means normal
mode with no revocations. A
present malformed file fails closed for writes. Local filesystem access is an
operator trust boundary, not protocol authority.

Usage records contain AdmissionId plus aggregate event/blob/write counters and
must be atomically replaced. They contain no bearer secret, IP address, or raw
IdentityId. Rate entries expire and the in-memory table has a hard bound so the
limiter cannot itself become unbounded state.

## 4. Signed provider status

`GET /v0/status` returns the ordinary signed JSON envelope under domain
`ion:provider-status:v0`. `ion.provider-status@0.1` binds:

- ProviderId and the current signed manifest payload SHA-256;
- observed and expiry time (maximum five-minute validity);
- operator mode, read readiness, and whether writes are accepted;
- whether Preview admission is required;
- coarse event/data/connection capacity only;
- retention enforcement state;
- last recorded catastrophic-exit drill, if any; and
- explicit limitations.

Status never lists identities, admissions, IP/network buckets, event IDs, or
other high-cardinality participant activity. Signatures attribute the status;
they do not prove its truth. `GET /readyz` reports read-serving readiness only;
draining returns unavailable while exact reads/exit routes remain attempted.

## 5. Diagnostics and safety

Public diagnostics combine verified manifest, authenticated negotiation,
signed status, exact Core results, provider receipts, known heads, continuity
availability, and limitations. They are portable structured data for any
client, including a CLI, Ion Lab, or a separately developed interface. They do
not contain the bearer token.

Operator diagnostics are aggregate and allow-listed. A public Preview needs
documented responses for invite abuse, quota exhaustion, provider-key
compromise, storage pressure, corrupt control state, outage/draining, rollback,
retention truth, log exposure, and catastrophic exit. A local passing script is
development evidence, not operated monitoring or an incident drill.

## 6. Limitations and promotion boundary

The reference implementation may default admission to open for earlier local
gate proofs. A process presented as Preview 0 must explicitly configure
`required` admission and fail startup on an unknown setting.

This profile does not define authority-bearing community invitations, payments,
accounts, remote console access, proxy trust, TLS, legal terms, moderation
enforcement, retention deletion, backup policy, or production observability. It
does not make same-machine hosts unrelated operators and cannot pass Gate 10
without an operated pilot, repeated real exit drills, external clean-room
verifier, and required security, accessibility, privacy, and legal review.
