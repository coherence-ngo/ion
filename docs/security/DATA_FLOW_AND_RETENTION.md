# Ion Protocol Data Flow and Retention

Status: Living control plane; local implementation evidence is partial and no
public-operation or retention/deletion claim is authorised

Scope: Ion Core Gate 1 and Ion Preview 0

Last reviewed: 2026-08-13

This document operationalises the canonical rules for [retention](../../spec/FOUNDATION.md#27-retention-and-availability), [privacy and minimisation](../../spec/FOUNDATION.md#28-privacy-and-data-minimisation), and [public, community, and private lanes](../../spec/FOUNDATION.md#37-public-community-and-private-lanes). Rows distinguish implemented local flows from intended provider, purge, monitoring, and public-operation controls. A component algorithm or signed claim does not prove that an operated service performed or retained anything.

## Data classes

| Class | Examples | Handling rule |
|---|---|---|
| S0 — secret | Root/device private keys, recovery material, local encryption keys, provider credentials, auth headers | Endpoint or responsible service only; encrypt at rest where retained; never log, index, classify, export to analytics, or send to a provider that does not require it |
| S1 — restricted future data | Raw assurance evidence, ballot linkage, private civic submissions, private-message plaintext | Out of Preview 0 scope; reject rather than route through a weaker lane |
| S2 — sensitive metadata | IP address, timing, provider choice, stable abuse identifier, continuity-bundle trust choices, contact graph, support/incident context | Purpose-bound, separated, access-controlled, short-lived, and never combined merely for convenience |
| S3 — future community-scoped | Future Core-integrated namespace events, membership/capability references, community posts and moderation state | No integrated Preview flow exists yet; future capability and namespace rules apply, and the lane is not confidential unless a separately reviewed encryption profile says so |
| S4 — public protocol data | Public signed events/blobs, public receipts, provider manifests, directory snapshots, public policies and reviews | May be copied and indexed under declared terms; integrity and attribution still require verification |
| T — synthetic test data | Published test keys, deterministic fixtures, malformed corpus, generated media | Required for Gate 1 and CI; must not be derived from real user or production data |

Public availability is not permission to collect unrelated metadata. Encryption is not permission to retain indefinitely.

## Gate 1 flows

Gate 1 is a local specification and conformance stage. It must use only class **T** keys and data. Real user keys, content, network traffic, production databases, analytics, and cloud credentials are prohibited.

| Flow ID | Flow | Data | Purpose and output | Retention | Current evidence |
|---|---|---|---|---|---|
| ION-DF-G1-001 | Public specification/schema → fixture generator | Normative field meaning, limits, algorithms and rejection reasons | Produce deterministic valid/invalid fixture inputs | Versioned with the source revision | Partial local evidence — the 81-case closed corpus contains six original recipe-backed fixtures plus 75 same-project-reviewed candidates: eighteen initial, two supporting-evidence, twelve framing/extension, eleven strict-signature/framing/boundary, fourteen parser-bound, five event/request-semantic, four signer/delegation, one missing-observation, four bounded multi-event signer entries, and four request-bound entries. Seven executable cases remain absent: one external ZIP215 differential and six awaiting missing carrier/schema/normative semantics; four other rows are deferred. Human and independent review are missing |
| ION-DF-G1-002 | Synthetic event/body + published test key → canonical encoder/signer | Class T only | Exact signed bytes and event identifier | Public fixture corpus; no secret test key | Partial local evidence — 81 fixture entries (92.05% of 88 executable cases) are bound in one digest-bound `development-partial` corpus. The 75 additions have same-project review but no human, independent, role, or Gate review; persisted Rust/WASM/SDK runtime evidence remains six cases |
| ION-DF-G1-003 | Untrusted fixture bytes → bounded decoder → verifier | Valid, malformed, oversized, conflicting, critical/optional-extension and downgrade cases | Structured result class and stable rejection code; no partial authority side effect | Inputs remain fixtures; transient decoder buffers released after each case | Partial local evidence — bounded Rust/WASM/SDK paths and hostile contract/unit cases run locally. Checker-v9 preflights object count and actual byte lengths of already-transported `Uint8Array` inputs before label indexing, hashing, CBOR decoding, or cryptography; it does not prevent transport allocation. Complete corpus, full extension/conflict/migration parity, fuzz/resource reports and external review remain missing |
| ION-DF-G1-004 | Same fixture → Rust, WASM, TypeScript and specification-only checker | Exact fixture bytes and expected result | Cross-language identifier, signature, extension and rejection parity report | CI artifact tied to commit/spec digest | Partial local evidence — Rust/WASM/TypeScript runtime and persisted role evidence remains six cases. Checker v1–v3 remain immutable history; additive v4 parser bounds, v5 event/request semantics, v6 signer/delegation, v7 missing-observation refusal without invented semantics, v8 bounded three-input graph reduction, and v9 request-bound preflight agree with all 81 active results. The frozen top-level handoff v0.1 separates 49 opaque requests/51 exact inputs/27 governing sources from its reviewer oracle; the pinned v0.2 packet preserves its 77 cases over 102 exact inputs; and the active additive v0.3 preserves that prefix while appending four request-bound cases over 4,199 logical descriptors backed by three exact payload blobs. This is 81/88 same-project checker coverage and preparation, not role/runtime parity, human review, independent authorship, a Gate pass, or public-operation readiness |
| ION-DF-G1-005 | Test process → CI output | Fixture ID, implementation/build version, result code, duration and bounded resource measurement | Reproducible Gate 1 evidence | Retain as public build evidence; no raw secrets or user data | Partial local evidence — portable CI runs the current Gate 1 aggregate and a persisted partial Rust role evidence chain is replayable; complete parity, resource measurements, independent evidence and an operated evidence-retention policy are missing |

Gate 1 implementations may parse unsupported profile material for preservation tests. They must not activate, index as authoritative, or claim to validate semantics they do not implement.

## Preview 0 flows

Preview 0 targets local user state and two provider paths. Implemented portions
and missing integrations are recorded per row; the intended complete flow is:

```text
human intent
  → local client and encrypted key store
  → canonical signed event + content-addressed blob
  → explicit relay/blob/custody provider(s)
  → signed Ion observations, receipts, classifications, policy decisions and reviews
  → client retrieval and independent verification

user-held recovery material + continuity bundle
  → fresh client
  → independently obtained surviving-provider endpoint
  → reconstructed identity, conflicts and authored state
```

| Flow ID | Source → destination | Data and visibility | Permitted purpose | Required controls | Current evidence |
|---|---|---|---|---|---|
| ION-DF-PV0-001 | User → local identity/key store | S0 root/device keys and recovery material; endpoint only | Genesis, delegation, signing, rotation, revocation and recovery | Root key never reaches provider; encrypted storage; explicit export/rotation; no telemetry or crash-log inclusion | Partial — encrypted local vault and conflict/revocation/replacement drill pass locally; UX, audit, rotation, telemetry/crash review and mature recovery remain missing |
| ION-DF-PV0-002 | Client → relay/blob provider | S4 public event/blob, or S3 community event; provider also observes S2 network metadata | Validate, rate-limit, acknowledge, store/serve under manifest | Verify bounded bytes before action; keep transport metadata outside signed meaning; no provider-specific core identifiers | Partial — bounded local Rust/Node providers and public client publication pass; operated abuse/network controls and community data remain missing |
| ION-DF-PV0-003 | Relay/custodian → client/other provider | S4 signed relay/head/custody observations and exact event/blob bytes | Retrieval, custody evidence, head exchange and repair | Verify signatures/digests; distinguish relay from custody; preserve conflicts; no database row or receipt treated as retention truth | Partial — `ion.custody@0.2` crosses Core/WASM/private SDK and both same-project hosts implement exact event/blob receipt, complete loopback audit, and release plus exact blob survivor repair, substitution refusal, persisted signer history, and staged mutation. Event repair fails closed until its dependency/metadata closure has a protocol carrier. Rust blob failure/repair and cross-host Node event/blob restart/release smokes pass. Typed continuity v1 carries custody/moderation closures. The host-stopped tool proves an offline lifecycle drill; both hosts run one pre-listen pass and expose a bounded serialized recurring scheduler with recovery/refusal and unchanged event bytes. Elapsed scheduled operation, backup erasure, alert delivery, external TLS operation, and unrelated operation remain missing |
| ION-DF-PV0-004 | Eligible public/community content → classifier → policy → reviewer | Content visible to the chosen providers plus signed attributed outputs | Host-relative classification, deterministic action, human review and appeal | No private-lane plaintext; versioned inputs/policy; classification is not truth; source event remains unchanged | Partial candidate evidence — `ion.moderation@0.2` carries attributed classification, two deterministic policy results and immutable appeal/review through Core/WASM/private SDK while keeping truth, eligibility and adoption separate. Both same-project hosts now admit and transport bounded moderation closure, but neither adopts or enforces policy. Content service, community lane, retention operation and representative evaluation remain missing |
| ION-DF-PV0-005 | Provider/index → client | Public or future permitted community records, index references and moderation state | Search/browse/direct retrieval and chronological feed | Client re-verifies objects; index omission is not invalidity or deletion; future community capability checked through Core | Partial — both same-project hosts expose a bounded unsigned chronological candidate page containing verified signed receipts, and the graphical native path re-fetches exact events/identity evidence under one 20-second deadline and reconstructs explicitly provider-relative Core state while separating authored, observed and effective time. Unsupplied events remain unknown. Desktop HTTPS coverage is local synthetic only. Android current source is linked into an archive-tested, zipaligned, package/manifest-inspected, v2 debug-signed ARM64 APK, installed and cold-launched on a same-project Android 36 ARM64 emulator, and visibly reaches the unselected Providers route (local evidence (upstream validation record)), but has no controlled public-HTTPS provider read or selected-anchor process-restart/session-loss ceremony. Search, public TLS/second-network provider operation, image-blob feed rendering, multi-provider completeness and Core-integrated moderation/community capability remain missing |
| ION-DF-PV0-006 | Directory/user list → client | S4 signed manifests/snapshots; local trust choices may be S2 | Provider discovery and comparison | Signed/versioned/mirrorable; user lists supported; trust choice stays local unless user exports it | Partial — signed snapshot/mirror and local user-list replacement work in one synthetic proof; no deployed directory, split-view monitoring, trust-choice UX or independent review |
| ION-DF-PV0-007 | Client → user-held continuity bundle → fresh client | Public continuity references plus encrypted S0 recovery material and S2 trust choices | Catastrophic recovery without original provider, directory, installation or cache | Authenticated open format; encrypt secrets; verify contents independently; do not upload by default | Partial — local fresh recovery, explicit conflict checkpoint, revocation/replacement, signed-receipt import and third-host migration pass; trust-choice packaging, unrelated operation and independent attack rerun remain missing |
| ION-DF-PV0-008 | Request path → expiring abuse controls | Minimum S2 network/identity-derived tokens, byte counts and quota state | Invitation enforcement, IP/identity rate limits, hard quota and incident detection | Separate from analytics; rotating keyed tokens; no raw IP in application logs; automatic expiry | Partial — provider-bound expiring bearer credentials, per-admission request windows, persistent event/blob/byte quotas, revocation, and token-free application logs work locally. Proxy-safe IP limits, distributed state, configured expiry/purge evidence, real incident detection, and privacy review remain missing |
| ION-DF-PV0-009 | User/reviewer → appeal/review provider → client | Relevant public/community event references, claim, signed human decision | Review a host policy decision | Reveal only relevant evidence; reviewer and policy attributable; never import an entire unrelated private conversation | Partial candidate evidence — `ion.moderation@0.2` preserves immutable appeal/review Ion events through Core/WASM/private SDK, explicitly pending a reviewer/appellant eligibility procedure. Provider adoption/continuity, disclosure UX and real handling remain missing |
| ION-DF-PV0-010 | Provider/sponsor/intermediary manifest → client | Funding source, itemised fees, quota, user cost, service dependency and provider identity | Honest service attribution | No payment in pilot; every intermediary and fee attributable; sponsorship cannot expose unrelated activity or create identity/authority control | Partial candidate evidence — both local hosts now sign the proposed `ion.provider-manifest@0.2` with exact generic itemised intermediary identity/fee disclosures, quotas, sponsorship, billing, upstreams and operator identity; the proposed `ion.provider-bundle@0.2` repeats those fee facts across five replaceable roles. Legacy v0.1 signed bytes remain historical and are refused rather than silently reinterpreted. No actual payment/sponsor, general client diagnostics, deployed operator independence, ratification or privacy review exists |

## Lane contract

| Lane | Preview 0 state | Who may see content | Provider processing | Retention and claims |
|---|---|---|---|---|
| Public publication | In scope: signed text and images | Anyone who obtains a copy | Relay, custody, serving, indexing and declared classification are permitted | Target default provider term is 30 days unless a separate signed custody commitment says otherwise; the same-project Rust/Node blob-custody slices do not enforce elapsed terms or deletion and make no confidentiality or universal deletion claim |
| Community publication | Not yet an integrated Preview flow; proposed `ion.dev-namespace@0.2` supplies only a founder-controlled authority substrate | No production audience contract exists; future participants/providers must be shown exact visibility | The local Core/private-SDK/provider path can validate namespace authority; no community publication, moderation adoption or access-control service exists | The profile is proposed/unratified and explicitly non-democratic. Community-scoped will **not** mean encrypted or private; do not route sensitive material through this unfinished lane |
| Private communication | Disabled | No supported Preview 0 path | Relays must not receive plaintext or pretend to classify it | Reject or keep entirely local; future work requires established end-to-end/group encryption and separate review |
| Private Civic participation | Disabled | No supported Preview 0 path | Must not be represented as an ordinary signed public post | Deferred until Core, authority lineage and open decisions are stable plus independent cryptographic, privacy, accessibility and adversarial review |

Any experimental namespace display must be labelled: **Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.** The current shared Core/private-SDK/provider path is a proposed same-project vertical, not ratified or independently interoperable authority. Capability-gated community data must never be labelled end-to-end encrypted unless that exact property is implemented and reviewed.

## Retention rules

These are target Preview defaults, not current enforcement evidence. A provider may use a shorter period. Any longer or materially different treatment requires a versioned manifest, an ADR where protocol assumptions change, and a threat/privacy review before data collection begins.

| Data | Default / maximum | Deletion or expiry behaviour |
|---|---|---|
| Gate 1 fixtures and results | Public and versioned; synthetic only | Retained as conformance evidence; revoke and replace any fixture accidentally containing real data |
| Local root/device keys | User-controlled lifetime; device keys expire/revoke according to signed state | Secure local deletion is best-effort; revocation and prior public signatures remain attributable history |
| Recovery material | User-held until superseded or intentionally destroyed | Never provider-retained by default; rotation must identify obsolete material without claiming every copy disappeared |
| Standard Preview public/community event or blob | Target default **30 days** at an accepting provider; not currently enforced | Expire from serving/storage/index according to manifest unless a separate signed custody term, user action, or disclosed legal duty applies; current reference hosts explicitly report no retention enforcement |
| Custodied event or blob | Exactly the proposed `ion.custody@0.2` lineage plus operated provider term, representations and service class | Both same-project hosts can receipt, fully audit, and release exact events/blobs locally; blob custody also supports exact survivor repair, while event repair fails closed without a dependency/metadata-closure carrier. Typed v1 continuity carries bounded custody evidence. The host-stopped tool proves the offline path; each host runs one pre-listen pass and exposes an opt-in serialized recurring scheduler that honours the latest receipt, reconstructs exact bytes, recovers or refuses residue, and removes one eligible local blob copy while preserving events. A receipt, audit, timer, or pass is not proof of elapsed/future durability, alert delivery, or backup erasure. Independent operation and external deployment remain absent |
| Identity continuity and other authority-sensitive records | User continuity bundle plus declared custody targets; no implicit permanence | Stronger replication may be requested, but every retained copy still needs a visible commitment and privacy assessment |
| Derived index/cache/transcode | No longer than the source service term unless separately declared | Purge or de-reference on expiry; a derived representation identifies source, producer, transform and digest |
| Future classification, policy, review and appeal Ion events | Same declared availability basis as the judged record, or a separately declared audit term | Never overwrite the source event; later review is a new event; retained decisions do not justify retaining extra raw evidence. Current moderation component records have no provider retention contract |
| Provider manifests and directory snapshots | Versioned public history; eligible for archival custody, never an unproved permanence claim | Old versions remain distinguishable; no silent replacement |
| Raw IP or equivalent abuse state | Process only when needed; provisional maximum **24 hours** | Keep in an expiring abuse-control store, not application logs; rotate keyed derivation material so old tokens cannot become a durable identity |
| Pseudonymous security events | Provisional maximum **7 days** | Allow-listed fields only; automatically purge; longer incident retention requires a documented case, owner, fields, purpose and deletion date |
| Aggregate operational metrics | Retain only when they cannot reasonably be resolved back to a person/event | Suppress small cohorts and stable identifiers; aggregation does not excuse source-data retention |
| Backups | Must not silently extend the source category's declared term | Provider manifest states a bounded purge grace period; restore procedures must re-apply tombstones/expiry before serving |

Public data may already have been copied by others. A signed retraction changes the author's intended public state; it is not magical erasure. Conversely, a signature or receipt is not a promise of permanent availability.

## Logging prohibitions

Application, provider, CI, support, analytics, and incident logs must not contain:

- root/device private keys, seeds, recovery phrases/files, decrypted key stores, or signing nonces;
- provider credentials, auth headers, bearer invitations, session secrets, encryption keys, or full continuity bundles;
- private plaintext, raw assurance evidence, ballot linkage, private contact graphs, or future private-civic submissions;
- request bodies, full signed events, blobs, media bytes, or decoder memory dumps merely for debugging;
- unredacted raw IP addresses, stable device fingerprints, or an IP-to-Ion-identity mapping;
- directory trust choices, provider history, sponsorship history, or moderation evidence unrelated to the operational event;
- database connection strings, environment dumps, core dumps, or stack traces containing user-controlled bytes/secrets.

Allow-listed operational fields are: random request correlation ID, provider service, build/protocol version, fixture or event identifier where already public, bounded byte count, result/rejection code, duration bucket, quota bucket, and coarse aggregate health. Public objects belong in protocol storage, not copied into logs.

An incident exception must name the specific fields, purpose, authorised readers, collection start, hard deletion date, and threat entry. It must never authorise collection of signing or recovery secrets. The exception and deletion result become review evidence; the sensitive data does not.

## Evidence required before use

Before Gate 1 passes, CI must prove synthetic-only fixtures, bounded decoding, result-only logs, and cross-language parity. Before a Preview provider accepts users, its manifest and configuration must prove actual field collection, TTLs, backup treatment, purge behaviour, and lane rejection. A policy document without runtime/configuration and deletion-test evidence is not a retention control.

Related controls:

- [Threat Register](THREAT_REGISTER.md)
- [Claims and Limitations](CLAIMS_AND_LIMITATIONS.md)
- [Review Requirements](REVIEW_REQUIREMENTS.md)
