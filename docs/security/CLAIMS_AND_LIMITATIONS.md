# Ion Protocol Claims and Limitations

Status: Phase 0 claim policy; implementation and independent-review evidence is missing or planned

Scope: project documentation, UI, provider manifests, releases, demos, funding material and conformance results

Last reviewed: 2026-08-05

Ion's canonical foundation is explicit that it is not yet a completed security specification, final wire standard, legal code, personhood system, or production electronic-voting design. Claims must describe evidence that exists at a named revision, not the project's intention.

## Current allowed baseline

The truthful project-level statement today is:

> Ion Protocol is an architectural foundation under construction from Canonical Foundation Context v0.3. No Ion build gate, conformance profile, independent security or cryptographic review, live provider deployment, private-communication mechanism, Civic decision mechanism, or No Home Server proof is currently evidenced.

The canonical document and Phase 0 controls may be described as **specified** or **planned** within their exact scope. They are not proof of implementation, security, privacy, interoperability, conformance, or deployment.

## Evidence-bound status words

| Status word | May be used only when | Must include |
|---|---|---|
| Specified | A versioned normative document defines behaviour and unresolved choices are visible | Specification/version and profile scope |
| Implemented | Source at a fixed revision performs the named behaviour | Revision, component and known exclusions |
| Locally tested | A reproducible command passed in a named environment at a fixed revision | Command, revision, environment, result and date |
| Gate passed | Every write/implement/pass condition for that canonical gate has direct evidence and no release-blocking threat for the scope remains open | Gate evidence index, revision, approver and residual risks |
| Interoperable | The named implementations/deployments exchange and reconstruct the named semantics without conversion | Participants, independence relationship, fixture/test scope and report |
| Independently reviewed | A reviewer independent for that review class completed a defined scope and findings are resolved or accepted | Reviewer, conflict disclosure, artifact digest, method, report, findings and date |
| Conformant | A named implementation passes the public suite for a named Ion version/profile; certification and payment remain separate | Profile/version, suite/version, implementation revision and reproducible result |
| Preview | The release meets all declared preview gates and operational conditions, while exclusions and provisional mechanisms remain prominent | Release digest, passed gates, provider/retention terms, threat status and exclusions |

Never use **verified**, **audited**, **secure**, **private**, **independent**, **decentralised**, **durable**, or **production-ready** without naming the exact property, scope, evidence and limits.

## Claim gates

All evidence in this table is currently **missing / planned**.

| Proposed claim | Minimum evidence before use | Required limitation |
|---|---|---|
| “Gate 1 passed” | Rust, WASM, TypeScript and independent checker parity for exact event IDs, signature results, extension handling and rejection reasons; bounded hostile-input tests | Exact wire/crypto suite remains version-specific and provisional until stability criteria are met |
| “This event is cryptographically valid” | Exact bytes pass canonical encoding, identifier, signature, schema, delegation and supported-profile checks | Valid does not mean true, current, non-conflicting, observed, authorised, safe, or available |
| “This action is authoritative” | Reconstructed valid capability and complete applicable authority lineage; conflicts and effective-time basis checked | Always add “within [scope]” plus expiry/revocation state |
| “Identity is user-controlled in this client” | Root key generated/held locally, provider cannot retrieve/revoke it, export/rotation works, signing intent is inspectable | Endpoint compromise and loss of all recovery material remain possible |
| “Provider-portable” | Same identity and records work across first and reference hosts without conversion or first-provider contact | Shared Rust Core proves deployment portability, not independent semantic implementation |
| “Two independent operators” | Disclosed ownership, keys, infrastructure, funding and control have been manually checked and are materially unrelated | Organisational independence cannot be proven by provider identifiers or cryptography alone |
| “No Home Server demonstrated” | Canonical Catastrophic Exit Test passes from fresh install with original provider/domain/directory/cache absent, independent surviving endpoint, conflicting head, lost-device revocation and third migration | Applies only to tested data/profile and recovery assumptions; it does not guarantee every record survives |
| “Ion Preview 0” | Core Gates 1–10 pass; invite/quota/safety operations work; repeated exit drills; exact provider/funding/retention status displayed | Explicitly exclude democratic governance, personhood, secret voting, mature recovery, private messaging and permissionless registration |
| “Ion Core Conformant” | Public versioned specification and suite pass for the named scope; unsupported semantics and failures are reported honestly | Does not imply Ion Civic or any unnamed optional profile |
| “Semantically independent implementation” | Clean-room verifier and state reconstructor are developed from the specification, do not wrap/reference the shared semantic core, and agree on authority/state/rejection | Independence of authorship is not a security audit or proof the specification is correct |
| “Independently security reviewed” | Review meets [Review Requirements](REVIEW_REQUIREMENTS.md), has a published scope/digest, and blocking findings are closed or explicitly accepted | State what was not reviewed and when material changes invalidate the result |
| “Ready for public pilot” | Gate 10 evidence, operational red-team, accessibility review, jurisdiction-specific legal/privacy validation, incident and rollback drills | Pilot is not production maturity or 1.0 stability |
| “Ion 1.0” | Every canonical §59.3 condition passes, including clean-room semantic reconstruction, public migration fixtures and catastrophic exit without first-party infrastructure | Does not promise perfect security, storage, deletion, privacy, governance or century-long survival |

## Property limits

| Property | What may be claimed with evidence | What the claim never proves |
|---|---|---|
| Signature | A named key signed exact canonical bytes | Truth, consent of referenced people, moral trustworthiness, personhood, office or current authority |
| Content address | Retrieved bytes match the declared digest | Safety, legality, availability, authorship of a derived representation, or secrecy |
| Identity continuity | A key/delegation/revocation chain derives from genesis under declared rules | Unique humanity, legal identity, recoverability after all user material is lost, or absence of a hidden conflicting head |
| Observation | A named provider/witness signed that it observed an event by a time | Universal chronology, truthful authored time, or effective authority outside a declared procedure |
| Capability | A grantee may perform named actions within constraints | General administrator status, truth of the action, or power beyond scope/term |
| Custody | A named custodian made a signed commitment for named bytes/representations and term | Permanent storage, organisational independence, future retrievability, or legal immunity |
| Retraction/deletion | The author changed intended state and a named provider performed a tested deletion within its control | Deletion from recipients, mirrors, legal archives, backups outside the claim, or the historical fact of publication |
| Community-scoped | Namespace capability/visibility rules were applied | End-to-end encryption, private plaintext from providers, democratic governance, or secret participation |
| Private | A specifically reviewed encryption/profile protects named content from named parties under stated metadata assumptions | Protection from endpoint compromise, traffic analysis, recipient disclosure, coercion, or future cryptographic failure |
| Moderation | A named classifier/policy/reviewer issued an attributable result | Universal truth, neutrality, network-wide invalidity, or safety on every host |
| Conformance | Observable behaviour matches a named public profile/suite | Organisational endorsement, security review, legal compliance, availability, or support for another profile |
| 100-year continuity | The design and tests preserve replaceability and historical interpretation under stated migration assumptions | That present software, cryptography, every record, or every community will survive for 100 years |

## Forbidden overclaims

| Forbidden wording | Use instead |
|---|---|
| “Ion is secure”, “unhackable”, or “non-exploitable” | Name the tested control and residual risk: “The bounded parser rejected corpus X at revision Y; endpoint and library compromise remain.” |
| “Fully decentralised” or “trustless” | Name the current dependencies, controllers, directories, providers and replacement test |
| “Provider-proof” or “censorship-proof” | “Authorship remains independently verifiable and another willing provider can serve it under the tested conditions.” |
| “Permanent storage” | State the signed custodians, representations, retention end and latest audit |
| “Guaranteed deletion” or “right-click erasure” | State which provider stores/indexes/backups were purged and that downloaded public copies may remain |
| “Anonymous” or “metadata-free” | State what identifiers/content are hidden, from whom, and which timing/routing/linkage remains visible |
| “Community-private” when content is plaintext to a provider | “Capability-gated community-scoped content; provider can see plaintext.” |
| “End-to-end encrypted” for Preview 0 | Private messaging is disabled; do not accept the flow |
| “One person, one identity” | Ion identity is cheap; future assurance may prove one scoped exercise of a right under a reviewed procedure |
| “Verified person” as a universal fact | Name assurance scope, issuer/procedure, epoch, expiry, privacy properties and challenge route |
| “Democratic community” for the initial namespace | “Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.” |
| “A vote authorised the action” | Show proposal, electorate, procedure, result, challenge, ratification, bounded capability and execution receipt separately |
| “AI-verified”, “AI-safe”, or “neutral moderation” | Identify the model/human issuer, version, uncertainty, policy, action and appeal route |
| “Independent hosts” based only on different URLs or provider IDs | Describe deployments and disclosed operator/infrastructure relationship; state the remaining uncertainty |
| “Independent implementation” when both wrap the same Rust semantic core | “Independent deployment sharing the reference semantic core” |
| “Audited” for internal tests or agent review | “Internally reviewed/tested”; reserve independent-review wording for the recorded review class |
| “Production-ready” after local checks or a demo | Name exactly which gate/test passed; production readiness needs a separate, evidenced risk acceptance |
| “Legally compliant everywhere” | Name the deployment, jurisdiction, advice date and scope; laws and facts may change |
| “Post-quantum”, “coercion-resistant”, or “receipt-free” without specialist evidence | Do not use the label; publish mechanism-specific guarantees, assumptions and independent review |
| “Ion Civic supported” because records display | “Civic records preserved/displayed; semantics unsupported and no authority activated” where that is true |

## Claim record

Every release, public demo, provider listing, conformance page or research result must record:

```text
claim_id
exact_claim
profile_and_version
artifact_or_release_digest
evidence_links
test_environment_and_date
independence_relationship
known_exclusions
residual_risks
owner
reviewer_or_approver
expiry_or_revalidation_trigger
```

A materially changed specification, cryptographic rule, signing path, parser, capability evaluator, provider boundary, retention configuration, build chain, or review scope invalidates the old claim until revalidated. Marketing wording cannot broaden the evidence.

Related controls:

- [Threat Register](THREAT_REGISTER.md)
- [Data Flow and Retention](DATA_FLOW_AND_RETENTION.md)
- [Review Requirements](REVIEW_REQUIREMENTS.md)
