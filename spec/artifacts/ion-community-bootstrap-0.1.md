# Ion community bootstrap artifact 0.1

- **Status:** Proposed / unratified; semantics-only, implementation prohibited
- **Artifact:** `ion.community-bootstrap@0.1`
- **Governing ADR:** ADR 0023
- **Scope:** Community Pilot Release distribution and handover evidence; not Ion
  Core, provider admission, protocol authority or pilot authorisation

## 1. Claim boundary

The artifact answers: "Which exact materials did this distributor package
together?" It does not answer: "Are the materials true, authoritative, current,
safe, independently operated or authorised for real participants?"

The bootstrap signature MUST NOT:

- create identity, participation, Civic membership, standing, office or consent;
- grant/revoke namespace, provider, moderation, custody or release authority;
- make a provider manifest or status assertion true;
- adopt rules, a protocol ADR, release, Gate or pilot instrument;
- prove operator independence, availability, retention, backup deletion or
  destruction of an outgoing secret; or
- make a website, Memory/Experience or any other client compulsory.

Every referenced signed object is verified under its own profile from exact
bytes. A bootstrap artifact preserves, but cannot repair, an invalid,
conflicting, unsupported, pending or non-authoritative dependency.

## 2. Signed envelope, identifier and bounds

The artifact uses the existing bounded deterministic-JSON envelope:

```json
{
  "body": {},
  "signed_payload_hex": "exact deterministic UTF-8 JSON body bytes",
  "signature_hex": "64-byte Ed25519 signature in lowercase hex"
}
```

The signature input is ASCII `ion:community-bootstrap:v0`, one zero byte, then
the exact payload. `BootstrapId` is SHA-256 over ASCII
`ion:community-bootstrap:id:v0`, one zero byte, exact payload and signature.

The complete document is at most 4 MiB. It contains at most 16 provider
manifests, 64 invitation references, 128 documentation/checksum entries and one
handover record. Every embedded byte field is length-bound before decoding;
unknown keys reject in 0.1.

A `BoundMaterial` object used below has exactly:

```text
media_type                 # 1--96 printable ASCII bytes
byte_length                # 1..1048576 unless a narrower bound is stated
sha256                     # 32-byte lowercase hex
bytes_base64url_or_null     # unpadded exact bytes when present
retrieval_hints             # 0--4 unauthoritative HTTPS hints, each <= 512 bytes
```

Decoded inline bytes MUST match both length and digest before use. A retrieval
hint grants no authority and every retrieved object receives the same checks.
Missing inline and retrievable bytes produce `referenced_bytes_missing`, never a
verified dependency. Materials a person must read before accepting an invitation
-- rules, pilot profile, funding/cost, retention/incident, limitations, appeal
route and the presented invitation -- are inline in a Release 0.1 participant
package. Optional additional references may remain external.

## 3. Exact body

The deterministic JSON body has exactly these ordered keys:

```text
schema
release_id
artifact_version
bootstrap_nonce_hex
previous_bootstrap_id
created_at_ms
community_descriptor_sha256
distributor
pilot_profile
community_rules
namespace
provider_manifests
invitation_references
documentation
release_artifacts
funding_and_cost_reference
retention_and_incident_reference
limitations
handover
```

Fixed values are:

```text
schema           = "ion.community-bootstrap@0.1"
artifact_version = [0, 1]
```

`release_id` is 1--96 printable ASCII bytes. `bootstrap_nonce_hex` is 32 random
bytes in lowercase hex. `created_at_ms` is descriptive only and selects no
authority, current version or expiry. `previous_bootstrap_id` is null for the
first artifact or one exact 32-byte lowercase-hex BootstrapId.

`community_descriptor_sha256` is the lowercase-hex digest defined in section 5.
It lets invitations commit to the community materials without referring to an
artifact that itself contains those invitation references.

## 4. Distributor and explicit trust

`distributor` has exact fields:

```text
public_key_hex
public_identifier
role = "bootstrap-distributor"
trust_policy_reference_sha256
```

The public key is 32-byte Ed25519. The public identifier is attribution only.
Client trust is an explicit local mapping from release/community identifier to
allowed bootstrap-distribution keys. A valid unknown-key artifact is
`attributable_untrusted`; it is never silently trusted through a provider,
directory, download origin or TLS certificate.

**Exact initial-trust and successor policy (implementable client semantics).**
The local trust map is a deterministic, versioned artifact with entries
exactly:

```text
selection_version          # 1..65535
release_id_or_namespace    # the exact release_id or namespace_id being trusted
allowed_distributor_keys  # 1..8 sorted unique 32-byte lowercase-hex public keys
selected_by                # 1--96 printable ASCII bytes: the accountable local selector label
selection_nonce_hex        # 32 bytes
```

1. **Initial trust is explicitly selected.** An artifact is distributor-trusted
   in a namespace only when its distributor public key appears in a trust-map
   entry for that exact release_id or namespace_id. Nothing — a provider, a
   directory, a download origin, a TLS chain, another community, or a prior
   artifact by the same distributor for a different namespace — extends that
   selection. Trust-map entries change only through the local selector's own
   recorded procedure with a new `selection_version`; older versions remain
   preserved history.
2. **Successors require verifiable continuity.** Artifact `B2` is a trusted
   successor of trusted artifact `B1` in the same release/community if and
   only if: `B2.previous_bootstrap_id` equals `B1`'s exact `BootstrapId`;
   `B2`'s distributor key is in the same trust-map entry (or a strictly later
   `selection_version` that names the rotation explicitly); and `B1` itself
   was verified current or superseded under this policy. A successor by a
   previously unknown key requires a new explicit selection, not inference.
3. **Competing successors are visible conflict.** Two non-identical valid
   successors naming the same `previous_bootstrap_id` are `successor_conflict`
   and preserve both, exactly as in section 9. No timestamp, lexical ID order,
   arrival order or key preference selects a winner; the client reports the
   fork to its user and continues verification only along the local update
   policy the selector recorded.

The bootstrap-distribution key is distinct from every user root/device,
namespace bootstrap/controller/administrator, provider, directory/mirror,
Core-release/distributor, TLS, backup-encryption and monitoring key. A byte-equal
public key in prohibited roles is `key_role_collision`.

## 5. Rules, pilot profile and documentation

The community descriptor is deterministic JSON with exactly these ordered
keys, using the byte-identical values from the artifact body:

```text
descriptor_version = [0, 1]
release_id
pilot_profile
community_rules
namespace
provider_manifests
documentation
release_artifacts
funding_and_cost_reference
retention_and_incident_reference
limitations
```

`CommunityDescriptorDigest` is SHA-256 over ASCII
`ion:community-descriptor:v0`, one zero byte, then those exact deterministic
JSON bytes. The body field `community_descriptor_sha256` MUST equal that digest.
The descriptor deliberately excludes invitation references, bootstrap nonce,
creation time, prior-bootstrap link, distributor, handover, enclosing envelope
and signatures. It also MUST exclude the current bootstrap body, BootstrapId,
envelope/package checksum and any checksum or release manifest that directly or
transitively binds one of those values. The bootstrap checksum belongs in a
separate outer release manifest created after the BootstrapId. An invitation can
therefore bind stable community materials before the final artifact includes
that invitation, without a direct or indirect digest cycle.

**Bounded explicit dependency verification (cycle rejection).** The
descriptor exclusion above is verified by an explicit, bounded algorithm, not
by prose:

1. the verifier builds a dependency graph only over the **closed field
   vocabulary** of this artifact — every field that either embeds bytes
   (`BoundMaterial`, evidence objects, embedded manifests, invitation
   references) or names a digest/identifier of another section. Unlisted or
   unknown fields are unknown optional semantics and never become graph
   nodes;
2. each such field is one node, keyed by its canonical field path; each
   embedded-or-referenced digest inside another section's bytes is one
   directed edge to the node carrying those exact bytes. The graph therefore
   has at most 128 nodes and 512 edges, and construction rejects the artifact
   as `resource_bound_exceeded` before verification if any section exceeds
   its declared bound;
3. cycle detection is an iterative depth-first search from every node with
   an explicit visit stack, marking each node at most twice (open, closed);
   the total work is bounded by nodes plus edges and terminates on hostile
   bytes; and
4. any cycle, including transitive closure of the current BootstrapId,
   bootstrap body or envelope/package checksum through any path, is
   `dependency_cycle_rejected` — the artifact is rejected, never repaired,
   and the reason names the exact canonical field path of the first cycle
   found.

A verifier MAY additionally compute the transitive closure of all embedded
bytes to confirm no undocumented digest path exists, but the closed field
vocabulary above is the normative boundary: an unlisted path is a spec gap to
report, not a cycle to forgive.

`pilot_profile` and `community_rules` are `BoundMaterial`; their inline bytes are
required in a participant package. The rules must include the exact mandatory
development-namespace warning.

`documentation` is a unique sorted array of `{path, material}`, where `path` is
1--240 portable UTF-8 bytes and `material` is `BoundMaterial`. The member guide,
funding/cost disclosure, retention/incident disclosure, limitations and human
appeal route are inline. `release_artifacts` binds the exact release EventId or
distribution attestation when available plus artifact name, target, length and
SHA-256. It is subject to the current-bootstrap exclusion above. A checksum does
not prove build provenance.

`funding_and_cost_reference`, `retention_and_incident_reference` and
`limitations` are `BoundMaterial` objects and byte-match their corresponding
documentation entries. An empty or `unassigned` funding role remains a blocking
disclosure; packaging must not replace it with an implication.

## 6. Namespace evidence

`namespace` binds exactly:

```text
profile_id
namespace_id
genesis_EventId
constitution_EventId
controller_state_EventId
mandatory_warning
evidence_objects
```

`evidence_objects` carries exact event bytes or exact digest/length references
needed to reconstruct those identifiers. The verifier reconstructs raw Core and
the named namespace profile. Caller-supplied labels or IDs are not authority.
Missing or conflicting controller/constitution evidence makes the artifact
non-current and non-authorising; it does not invalidate otherwise intact bytes.

## 7. Provider manifests and endpoints

`provider_manifests` is unique and sorted by ProviderId, then ManifestId. Every
entry has:

```text
provider_id
manifest_id
service_roles
public_endpoint
signed_manifest
operator_independence_claim
```

The exact signed `ion.provider-manifest@0.2` is embedded and independently
verified. Provider ID, manifest ID, endpoint, roles, operator, funding,
retention, quotas, upstreams and exit disclosures must match it. The
independence field is one of `same_operator`, `independence_unverified` or
`independently_operated_with_evidence_reference`; the bootstrap signature cannot
upgrade it.

TLS authenticates transport only. A TLS certificate/key is never embedded and
does not become the provider-signing key.

## 8. Invitation references and private handoff material

Each public invitation reference is unique and sorted by invitation EventId and
binds:

```text
profile_id = "ion.preview-participation@0.1"
invitation_EventId
invitation_event_sha256
invitation_event_byte_length
invitation_event_bytes_base64url_or_null
retrieval_hints
mode
target_identity_or_null
rules_sha256
community_descriptor_sha256
```

The verifier bounds, obtains and reconstructs the exact invitation under its own
profile. A participant package MUST inline the invitation being presented; an
additional referenced invitation may use unauthoritative retrieval hints but
remains `dependency_pending` until exact bytes are obtained. The
reference's community-descriptor digest MUST equal the body field and the
digest reconstructed in section 5. The bootstrap artifact never contains a
bearer secret, provider admission token, recovery credential, private contact
route or URL carrying such material.

Bearer material is a separate one-recipient handoff envelope, encrypted or
transferred through a reviewed local channel. It is not part of the public
BootstrapId and is deleted or rotated after redemption without claiming that
every copy disappeared.

## 9. Version, supersession and downgrade

Every material change creates new bytes, nonce, signature and BootstrapId. A
successor names exactly one `previous_bootstrap_id`. Competing successors remain
visible; timestamp or lexical ID order chooses no winner. A client follows only
an explicitly trusted release/community update policy and reports a fork.

An `@0.1` verifier rejects unknown schema versions and a signed attempt to
replace required `@0.1` material with an older or weaker schema. A newer version
must specify migration without rewriting existing bytes.

Supersession does not revoke an invitation, capability, provider key, rules or
pilot authorisation. Each requires its own valid procedure. Old artifacts remain
verifiable history and are displayed as superseded only when the trusted chain
supports that conclusion.

## 10. Handover record

`handover` is null for ordinary bootstrap or has exact fields:

```text
statement_version = [0, 1]
handover_nonce_hex
bootstrap_content_sha256
handover_id
outgoing_public_identifier
outgoing_attestation_public_key_hex
incoming_public_identifier
incoming_acceptance_public_key_hex
old_controller_state_EventId
new_controller_state_EventId
authority_inventory
provider_transitions
external_credential_rotations
fresh_recovery_report
continuity_export
outgoing_secret_disposition_declaration
residual_risks
incoming_acceptance_signature
outgoing_attestation_signature
```

`handover_nonce_hex` is 32 random bytes in lowercase hex. `authority_inventory`
contains at most 128 unique entries, sorted by `authority_kind`,
`reference_type`, then `authority_reference_hex`, with exactly:

```text
authority_kind             # namespace_controller | participation_admin |
                           # moderation | appeal_review | provider | directory |
                           # release_distribution | bootstrap_distribution
reference_type             # event_id | public_key
authority_reference_hex    # exact 32-byte EventId or public key
holder_public_identifier   # 1--128 printable ASCII bytes
disposition                # retired | revoked | transferred | retained
disposition_evidence_hex_or_null
retained_scope_or_reason    # 0--256 printable ASCII bytes
```

Every identifier/reference is 32-byte lowercase hex. The disposition evidence
is null only for `retained`; otherwise it is the exact EventId or receipt digest
whose bytes are present in the declared closure. Provider and manifest IDs in
`provider_transitions` are also 32-byte lowercase hex. Handover public keys are
32-byte lowercase hex and both signatures are 64-byte lowercase hex.

The inventory includes every known current authority held by an outgoing human
or their controlled role keys within the declared bootstrap/continuity closure,
including retained authority. For protocol authorities, a verifier compares it
with the complete reconstructed frontier and requires exact succession or
revocation evidence. Missing continuity or an omitted known authority produces
`authority_inventory_incomplete`; no supplied view proves unseen authority does
not exist.

`provider_transitions` contains at most 16 entries, sorted by the before and
after ProviderIds, with exactly:

```text
before_provider_id
before_manifest_id
transition_kind            # reviewed_succession | new_provider
after_provider_id
after_manifest_id
succession_evidence_sha256_or_null
```

`reviewed_succession` requires an adopted provider-succession procedure and
exact evidence under it. Without that procedure, a changed provider key is
`new_provider` even if the operator copied storage.

`external_credential_rotations` contains at most 16 unique entries, sorted by
role, from `tls`, `host_access`, `dns`, `backup_encryption`, `monitoring`, and
`ci_release`. Each entry has exactly `{role, old_principal_sha256,
new_principal_sha256, receipt, verification_status}`, where `receipt` is public
redacted `BoundMaterial` and `verification_status` is `declared_only` or
`recipient_verified_under_declared_policy`. A receipt digest attributes the
record; it is not protocol proof that the external system enforced the change.
The three report/declaration fields are also public redacted `BoundMaterial`.
`residual_risks` is a sorted unique array of 1--32 printable strings, each at
most 256 bytes.

`bootstrap_content_sha256` is SHA-256 over ASCII
`ion:community-bootstrap:handover-content:v0`, one zero byte, and the
deterministic artifact body after replacing `handover` with null. It binds the
rules, providers, invitation references, documents and other packaged content
without depending on either handover signature.

The pre-identifier statement is deterministic JSON over the exact ordered fields
from `statement_version` through `residual_risks`, with `handover_id` replaced by
null and both signature fields excluded. `HandoverId` is SHA-256 over ASCII
`ion:community-bootstrap:handover-id:v0`, one zero byte, then that statement.
The final signed statement uses the computed lowercase-hex HandoverId and still
excludes both signature fields. The incoming key signs ASCII
`ion:community-bootstrap:handover-accept:v0`, one zero byte, then the statement.
The outgoing key signs the corresponding
`ion:community-bootstrap:handover-attest:v0` domain and statement. Both keys are
32-byte Ed25519 public keys, distinct from one another and from controller,
administrator, provider, bootstrap-distribution, release, TLS, backup and
monitoring keys. Their signatures attribute acceptance and declaration; they
are not namespace controller succession. The public identifiers are labels;
binding either key to an accountable human requires the frozen pilot/transfer
instrument or an explicit local trust mapping. A self-named key proves no human
identity or independence. The verifier separately requires:

1. the new controller state to reconstruct authoritatively;
2. the authority inventory to reconcile against the complete supplied closure,
   with every retired/revoked/transferred protocol power carrying exact evidence;
3. post-transfer provider manifests to bind the intended provider keys and any
   claimed succession to verify under an adopted procedure;
4. externally enforced credentials to retain their declared or recipient-
   verified status rather than being promoted by receipt presence; and
5. a fresh recipient-run recovery/continuity report to match its exact bytes.

A statement that outgoing copies were destroyed remains an accountable
declaration with residual risk, never cryptographic proof of absence.

## 11. Verification results

The artifact result uses one of:

```text
verified_current
verified_superseded
attributable_untrusted
dependency_pending
dependency_conflict
rejected
```

Handover is reported on three separate axes and never folded into
`verified_current`:

```text
protocol_authority = not_present | transition_verified | transition_pending | transition_conflict
operational_access = not_present | incomplete | declared_only | recipient_verified_under_declared_policy
secret_disposition = not_present | declared_unprovable
```

`transition_verified` requires exact controller succession, inventory closure,
capability disposition and provider-transition evidence in the supplied view.
`recipient_verified_under_declared_policy` remains operational evidence, not
protocol authority, independent review or proof that no hidden account exists.

Closed reasons include:

```text
applied
invalid_envelope
invalid_signature
body_mismatch
resource_bound_exceeded
unknown_schema
downgrade_rejected
untrusted_distributor
predecessor_missing
successor_conflict
dependency_cycle_rejected
referenced_bytes_missing
referenced_bytes_mismatch
namespace_mismatch
namespace_conflict
provider_manifest_mismatch
provider_independence_unverified
invitation_invalid
invitation_non_authoritative
prohibited_secret_present
key_role_collision
community_descriptor_mismatch
handover_evidence_missing
handover_signature_invalid
handover_id_mismatch
authority_inventory_incomplete
authority_disposition_mismatch
provider_transition_unsupported
external_rotation_declared_only
secret_disposition_unprovable
```

`verified_current` means only that an explicitly trusted distributor signed one
internally consistent artifact whose dependencies verified under their own
profiles. It is not a Gate pass, pilot authorisation, operation or independent
review.

## 12. Implementation hold

No implementation may emit the reserved schema/domain until ADR 0023 and its
dependencies are decided, an exact JSON schema and fixtures are published, a
client trust-map distribution procedure exists, and hostile secret/downgrade/
role-collision cases pass. Synthetic drafts use a clearly different development
schema and create no release claim.
