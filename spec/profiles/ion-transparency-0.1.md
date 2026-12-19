# Ion service transparency 0.1

- Status: Proposed / unratified
- Provider-service profile: `ion.transparency@0.1`
- Scope: Gate 9 provider/directory/distribution transparency; not Core validity
- Gate evidence: current v0.1 implementation is development-only and needs the
  migrations declared below
- Governing ADR: ADR 0016
- Requirements: `ION-CON-025`, `ION-CON-027`, `ION-CON-053`, `ION-CON-055`,
  `ION-ECON-003`, `ION-ECON-005`–`ION-ECON-009`, `ION-ECON-017`,
  `ION-ENG-005`, `ION-ENG-020`–`ION-ENG-022`, `ION-ENG-027`–`ION-ENG-029`,
  `ION-ENG-036`, `ION-ENG-039`

This provider-service profile makes the service boundary inspectable. It does
not turn a provider, directory, sponsor, intermediary, client release key, or
application shell into a root of Ion identity or event validity. Clients may
consume it through any versioned adapter; no product noun is a protocol
dependency.

## Signed JSON envelope

Every document uses the existing provider envelope:

```json
{
  "body": {},
  "signed_payload_hex": "exact deterministic UTF-8 JSON body bytes",
  "signature_hex": "64-byte Ed25519 signature in lowercase hex"
}
```

The signature input is the document's ASCII domain, one zero byte, then the
decoded payload. The payload must parse as bounded strict JSON, reserialize to
the exact bytes, and equal `body`. Numbers are safe integers only. A document
identifier is SHA-256 over the corresponding `...:id:v0` domain, one zero
byte, exact payload, and signature.

| Document | Signature domain |
| --- | --- |
| Provider manifest | `ion:provider-manifest:v0` |
| Directory snapshot | `ion:directory-snapshot:v0` |
| Directory mirror | `ion:directory-mirror:v0` |
| Provider bundle | `ion:provider-bundle:v0` |
| Legacy software-release JSON candidate | `ion:software-release:v0` |
| Distribution attestation successor | `ion:distribution-attestation:v0` |
| Negotiation response | `ion:protocol-negotiation:v0` |

## Provider manifest and bundles

The stable service boundary must expose operator identity; endpoints and
capabilities; protocol/profile support; jurisdiction and content policies;
storage, retention, quota/price, sponsorship, billing principal, generic
itemised intermediary identities and fees; moderation, classifier, appeal,
custody, and audit references; operator and upstream dependencies; fixed
resource quotas; and the exit process. Unknown absence is represented honestly
by an empty reference array or an explicit no-promise statement, never by
implication. The current `ion.provider-manifest@0.2` is signed by the provider
key whose derived `provider_id` it carries and exact-closes a bounded
`intermediary_fees` array. Each entry contains a printable
`intermediary_identity` and `fee_basis_points` in `0..10000`; identities are
unique and lexically sorted. A direct provider uses an empty array.

One manifest may supply several capabilities, but the bundle must show that
co-location. `ion.provider-bundle@0.2` projects exactly `relay`, `blob`,
`serving`, `indexing`, and `continuity`. Every component repeats its provider,
manifest, operator, endpoint, billing principal, sponsorship terms, and
upstream dependencies. Intermediary fees are attributable service facts rather
than Core semantics. A direct provider may declare no intermediary and zero
fee; another provider may disclose a fee without changing identity or event
validity.

The preserved `ion.provider-manifest@0.1` wire shape contains the provisional
field `experience_markup_basis_points`. That product-specific field is
deprecated and MUST NOT be treated as a stable requirement for other clients or
providers. The implemented `@0.2` successor replaces it with the generic,
itemised disclosure above and rejects an `@0.1` input as a downgrade. Existing
v0.1 signatures and bytes remain unchanged; they are preserved as attributed
development records, never silently reinterpreted as the successor schema.

The bundle records whether its selection came from a directory snapshot or a
user-supplied list. Switching the source or any component never changes the
Ion identity identifier.

## Replaceable directory views

`ion.directory-snapshot@0.1` is signed and versioned. Provider entries are
unique and sorted by ProviderId and bind a ManifestId, endpoint, capabilities,
and visible sponsorship display. The snapshot publishes its selection
criteria and appeal route. Inclusion is discovery metadata, never protocol
authority or a conformance claim.

`ion.directory-mirror@0.1` is independently signed and binds the exact snapshot
identifier and payload digest. A client may replace either directory with a
different signed snapshot or use locally supplied signed provider manifests.
This candidate proves one mirror, not split-view detection or a globally
available registry.

## Core release lineage and distribution attestations

Release authority and update history remain the root-signed `software.release`
Ion event and predecessor lineage defined by the proposed `ion.core@0.1`
profile. The implemented proposed successor is
`ion.distribution-attestation@0.2`:

```json
{
  "schema": "ion.distribution-attestation@0.2",
  "distributor_identity": "attributed service identity",
  "distributor_public_key_hex": "32-byte Ed25519 key",
  "previous_attestation_id": null,
  "core_release_event_id": "authoritative software.release EventId",
  "project": "exact Core project_id",
  "release_label": "exact Core release_label",
  "source_tree_sha256": "exact Core source_tree_digest",
  "artifacts": [{
    "artifact_name": "exact Core artifact name",
    "target_id": "exact Core target",
    "byte_length": 1,
    "sha256": "exact Core artifact digest"
  }],
  "previous_core_release_event_id": null,
  "advisory_ids": [],
  "supported_profiles": ["ion.core@0.1"],
  "update_notes": "attributed distribution claim"
}
```

The verifier consumes exact raw Core event bytes, reconstructs them through the
real Ion Core SDK/WASM boundary, and requires the named EventId to be the unique
settled `software.release` result with
`accept_authority_within_scope`. Project, label, source tree, artifacts,
previous Core release EventId, and advisory identifiers must byte-for-byte
mirror that reconstruction. A caller-supplied projection or prose assertion is
not an input. `supported_profiles` and `update_notes` remain attributable
distribution claims because Core does not declare them.

The distributor signature establishes only this distribution statement and
its `previous_attestation_id` continuity. It does not sign or supersede the Core
release, confer client update trust, or prove that an artifact was built from
the declared source. Distributor-key succession is not yet defined, so a
candidate chain must retain one key. The explicit finite client mapping from
Core project ID to trusted release identity remains a separate caller policy;
neither the distributor nor its key can create that trust. No authored or local
clock selects an attestation.

The preserved JSON shape named `ion.software-release@0.1` predates this
boundary and has no Core release EventId field. Its self-contained release-key
predecessor chain is therefore deprecated candidate evidence, not authoritative
Ion release history. The successor rejects that schema as a downgrade; existing
legacy signatures and bytes remain unchanged and are never reinterpreted under
the successor domain. The focused proof now runs the current local Node WASM
build and binds the exact generated `ion_wasm.js`, `ion_wasm_bg.wasm`, and
`artifact-manifest.json` names, targets, lengths, and SHA-256 digests into both
the root-signed Core release and its distribution attestation. Its source-tree
digest is SHA-256 over `ion:source-tree-materialization:v0\0` followed, for
each path in one explicit sorted allowlist, by its four-byte big-endian UTF-8
path length, path bytes, eight-byte big-endian file length, and exact file
bytes. The allowlist contains the workspace manifest and lock, Rust toolchain
declaration, `ion-core` and `ion-wasm` manifests and sources, and the Node WASM
build script. The framing excludes Git state, host paths, file metadata, and
timestamps. This is a deterministic current-tree local materialization, not
evidence that another
machine reproduced the build, that these artifacts were shipped, or that the
build environment and tool binaries have complete provenance.

## Authenticated negotiation

The client sends exact JSON `ion.protocol-negotiation-request@0.1` containing a
nonce, sorted acceptable transport versions, required profiles, and required
security properties. The provider signs a response that binds:

- its ProviderId and current manifest payload digest;
- the SHA-256 digest of the exact request;
- the selected transport version, profiles, and properties; and
- explicit `accepted` or `rejected` status.

The client verifies the response with the current manifest key. It rejects a
validly signed response if the selected version or returned property set is
weaker than requested. Refusal is valid; misrepresenting a weaker interaction
as the stronger profile is not.

## Bounds and limitations

Signed JSON documents are limited to 1 MiB in the verifier, directories to 256
providers, distribution and legacy histories to 64 statements, and negotiation
requests to 8 KiB with at most eight tokens in each closed request set.
Distribution verification accepts at most 1,024 exact Core events, 65,536 bytes
per event, and 16,777,216 aggregate bytes. Textual policy, operator, and
distributor claims are attributed, not proven true.

This candidate has no general client diagnostics surface, deployed TLS endpoint,
real directory, sponsor, billing, reproducible build, release distribution,
split-view monitor,
manifest succession drill, distributor-key succession, trusted-release-map
distribution, unrelated operator, or independent review. It is a local
service-boundary proof and therefore does not pass Gate 9. Generic fee and
Core-release binding now have local candidate evidence; release delivery,
reproducibility, user inspection, and independent supply-chain evidence remain
blocking.

The successor improves catastrophic exit because exact Core release events can
be carried to a different verifier or distributor without importing the old
service's release authority. Century continuity still depends on versioned
algorithm migration, distributor-key succession, durable public release
history, and independent implementations; this candidate establishes none of
those operational facts.
