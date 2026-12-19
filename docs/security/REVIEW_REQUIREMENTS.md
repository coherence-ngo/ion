# Ion Protocol Review Requirements

Status: Phase 0 review gate; every listed review is planned and evidence is currently missing

Scope: Ion Core, Preview 0, Ion 1.0 and staged Ion Civic work

Last reviewed: 2026-08-05

No independent security, cryptographic, privacy, accessibility, clean-room, red-team, formal-methods, or jurisdiction-specific legal review is currently recorded. Internal agent or contributor review may improve the work, but it must not be reported as an independent review.

This document translates the canonical [build sequence](../../spec/FOUNDATION.md#59-build-sequence), [Ion 1.0 conditions](../../spec/FOUNDATION.md#593-conditions-before-ion-10), and [high-caution decisions](../../spec/FOUNDATION.md#68-decisions-requiring-particular-caution) into release gates.

## Review classes are not substitutes

| Class | Question answered | Does not establish |
|---|---|---|
| Formal methods | Do a precisely stated model and properties hold within its assumptions/bounds? | Correct production code, sound cryptography, usable consent, legal compliance or complete threat coverage |
| Independent cryptographic review | Are protocol use, algorithms, key lifecycle, domain separation and privacy/security claims cryptographically sound for the reviewed scope? | Endpoint security, semantic interoperability, accessible UX, coercion freedom or legal validity |
| Clean-room implementation | Is the public specification sufficient for a separately developed verifier/reconstructor to derive the same semantics? | Security, organisational operator independence, production readiness or endorsement |
| Red-team/adversarial review | Can a separate attacker-minded team violate the deployed or implemented security objectives in scope? | Absence of vulnerabilities outside scope or future versions |
| Accessibility review | Can people with varied access needs understand and safely complete the actual high-impact flow? | Cryptographic correctness, democratic legitimacy, privacy or legal compliance |
| Legal validation | Is a named deployment/action defensible under named jurisdictions and facts at a date? | Protocol truth, global compliance, security, morality or constitutional authority |
| Privacy review | Are collection, linkage, disclosure, retention and deletion bounded to declared purposes? | Cryptographic soundness by itself, anonymity from all parties or freedom from traffic analysis |

A single report may cover several classes only when the report names each method, qualified reviewer, scope, evidence and conclusion separately.

## Independence rule

An **independent** reviewer must:

- not be the author or accountable approver of the reviewed mechanism;
- have relevant demonstrated expertise and enough time/access to reproduce the evidence;
- disclose employment, funding, ownership, provider, donor and implementation conflicts;
- review a fixed specification/source/build digest, not a moving branch;
- control the wording of their findings and report unresolved disagreement;
- be free to publish at least the scope, method, conclusion and unresolved severity counts.

Same-team agents, contributors using the same semantic core, and a second deployment controlled by the same operator are valuable internal checks but do not satisfy independence. Payment for review is acceptable and must be disclosed; it does not buy a favourable conclusion.

## Required review records

Every review record must contain:

```text
review_id
review_class
reviewer_identity_and_qualifications
independence_and_conflict_disclosure
scope_and_explicit_exclusions
specification_source_build_and_fixture_digests
threats_or_properties_reviewed
method_tools_and_environment
findings_with_severity
remediation_revision_and_retest
residual_risks_and_assumptions
conclusion
date
revalidation_triggers
evidence_location
accountable_acceptance_owner
```

Critical and High findings block the affected gate until remediated and retested. Medium findings require a dated owner and plan before release; any acceptance that changes protocol risk requires an ADR. A material change to reviewed semantics, cryptography, parser, signing path, capability evaluator, privacy boundary, deployment architecture, retention configuration or build chain invalidates the affected conclusion until delta review.

## Formal-methods gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-FM-001 | Gate 2 authority/revocation behaviour is relied on | Model genesis, delegation, rotation, revocation, authored/observed/effective time and competing heads; state safety properties and counterexample interpretation; fixtures cover every discovered edge | Model source, property list, tool/version, exhaustive bounds, run log, counterexamples and linked fixtures | Planned; evidence missing; owner/reviewer unassigned |
| ION-REV-FM-002 | Gate 6 constrained capabilities pass | Prove or exhaustively check that child authority cannot exceed parent action, resource, scope, term, delegation depth or revocation state; unknown semantics never authorise | Model/checker plus adversarial attenuation corpus and implementation parity | Planned; evidence missing; owner/reviewer unassigned |
| ION-REV-FM-003 | Civic Gates B/C/E activate real authority | Model proposal/electorate freeze, challenge, ratification, capability activation, expiry/recall, execution and succession; no result alone grants authority and no invalid lineage executes | Versioned model, safety/liveness properties, counterexamples, semantic fixtures and review | Planned; evidence missing; deferred until Civic work |
| ION-REV-FM-004 | Ion 1.0 migration/continuity claim | Model version/algorithm transition without retroactive meaning change, authority expansion or loss of visible conflict | Old/new semantics, migration properties, valid/invalid/conflicting fixtures and reproducible run | Planned; evidence missing |

Formal models must state what they omit. A bounded model check is not called a proof of all executions.

## Independent cryptographic-review gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-CR-001 | The Gate 1 suite is frozen for use beyond controlled development | Deterministic encoding/signing envelope, algorithm identifiers, domain separation, event/blob IDs, signature verification, algorithm-confusion and malformed-input behaviour | Independent specialist report on fixed spec/code/fixtures; no unresolved Critical/High | Planned; evidence missing; no reviewer appointed |
| ION-REV-CR-002 | Gate 5 recovery is presented as more than an experimental preview | Root/device key lifecycle, encrypted local storage, recovery/rotation/revocation, continuity-bundle authentication/encryption, rollback and compromise cases | Design/code review, threat analysis, test-vector review and remediation retest | Planned; evidence missing; no reviewer appointed |
| ION-REV-CR-003 | Any post-quantum, threshold, social/institutional recovery or cryptographic migration mechanism is enabled | Exact construction and composition, key/nonce lifecycle, downgrade and failure recovery; no invented primitive | Specialist report plus public vectors and migration/failure fixtures | Planned; mechanism not selected |
| ION-REV-CR-004 | Civic Gate D implementation begins and again before deployment | Eligibility credential, duplicate-use control, ballot/submission secrecy, public result verification, unlinkability, receipt-freeness/coercion limitations, threshold/key failure and future migration | Independent cryptographic and privacy specialists, public guarantees/assumptions, adversarial vectors; no unresolved Critical/High | Planned; Civic D deferred |

Using established libraries does not remove the need to review protocol composition. Review may approve a scoped experiment while refusing a broader privacy or voting claim.

## Clean-room implementation gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-CI-001 | Gate 10 public Preview 0 | An early verifier authored without wrapping the reference semantic core consumes public Gate 1/Preview fixtures and independently reports validity, IDs, signatures, extension treatment and conflicts | Authorship/source-isolation statement, separate source, fixture report and disagreement ledger | Planned; author/evidence missing. Same-project `tools/ion-cleanroom-handoff` prepares opaque requests, exact sources/inputs and bounded comparison only; it is not review evidence |
| ION-REV-CI-002 | Ion 1.0 | A separately developed verifier **and state reconstructor**, built directly from public specification, agrees on validity, identity continuity, capability scope, conflicts, current state, policies, profile handling, migration and Civic authority where implemented | Isolation protocol, complete independent source, reproducible semantic report, resolved specification defects and public fixtures | Planned; evidence missing; 1.0 blocked until complete |

Clean-room authors may use the public specification, registries and fixtures. They must not copy, wrap, translate, or derive semantic logic from reference source or private implementation notes. Disagreement is a specification defect to resolve publicly, not a test to patch around silently.

Two providers sharing the audited Rust Core satisfy neither clean-room gate.

## Red-team and adversarial-review gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-RT-001 | Gate 1 pass | Hostile encodings, resource exhaustion, parser differential, signature/algorithm confusion, extension criticality, capability smuggling and conflicting histories | Reproducible corpus, resource ceilings, findings, fixes and rerun | Planned; evidence missing; internal adversarial work not yet recorded |
| ION-REV-RT-002 | Gate 5 pass | Tampered/stale/leaked continuity bundles, vanished provider/directory/cache, malicious surviving provider, conflicting heads, lost device and third migration | Catastrophic Exit Test attack plan, artifacts and independent rerun | Planned; evidence missing |
| ION-REV-RT-003 | Gate 10 public pilot | Client signing substitution, release/update compromise, downgrade, API/auth/quota bypass, upload/media abuse, receipt forgery, directory split view, log leakage, provider failure and incident response | Independent scoped report against release candidate/deployment; no unresolved Critical/High; retest | Planned; evidence missing; no environment exists |
| ION-REV-RT-004 | Civic A–C external use | Duplicate assurance, witness cartel, electorate/proposal manipulation, dishonest count/ratification, overbroad execution, succession seizure and false democratic labels | Socio-technical attack scenarios, fixture/drill results and procedure changes | Planned; Civic work deferred |
| ION-REV-RT-005 | Civic D/E high-stakes use | Coercion/bribery/receipt attacks, metadata correlation, certifier/key failure, treasury/procurement abuse and external execution beyond capability | Independent multidisciplinary exercise and public limitation report | Planned; high-stakes use prohibited |

A red-team report may be private in exploit detail during remediation, but its scope, release digest, severity outcome and remaining limitations must be public before the related claim.

## Accessibility-review gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-AX-001 | Gate 2 signing/recovery UX pass | Keyboard/switch/screen-reader/low-vision/cognitive and low-resource access to identity creation, recovery, revocation, high-impact summary and exact-byte inspection; no visual-only trust signal | Applicable standard/criteria, expert audit, assistive-tech matrix, participant findings and fixes | Graphical source exists; required expert audit, assistive-tech matrix and participant findings remain missing; no accessibility passage claimed |
| ION-REV-AX-002 | Gate 10 public pilot | Provider/retention/funding/lane choice, conflict states, diagnostics, appeals, continuity export/import and failure recovery are perceivable and understandable without expert assistance | Release-candidate audit and task-based testing with participants with varied access needs | Planned; evidence missing |
| ION-REV-AX-003 | Civic Gate A | Community-presence assurance has accessible remote/plural alternatives and challenge/appeal paths; disability does not become automatic loss of standing | Procedure audit, affected-participant review and exclusion analysis | Planned; Civic A deferred |
| ION-REV-AX-004 | Civic Gate D implementation and deployment | Secret participation is operable with assistive technology without exposing vote/submission, credential or coercion-sensitive state | Independent accessibility plus privacy review on real flow; limitation statement | Planned; Civic D deferred |

Automated checks alone are insufficient for high-impact signing, recovery, assurance, voting or appeal flows.

## Legal-validation gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-LG-001 | Gate 3 provider handles non-synthetic users | Named operator/entity, user/provider relationship, infrastructure and subcontractors, jurisdiction manifest, content/abuse obligations, retention/deletion, privacy notices, incident/lawful-request process and open-source/licensing position | Advice for the actual deployment jurisdictions and facts, dated owner actions and manifest/terms mapping | Planned; evidence missing; no provider deployment authorised |
| ION-REV-LG-002 | Gate 10 public pilot | Public invitation/eligibility, consumer/provider claims, sponsorship/funding disclosure, moderation/appeal process, accessibility duties, data export/exit and cross-border processing | Jurisdiction-specific launch review and claim approval; unresolved obligations have owners | Planned; evidence missing |
| ION-REV-LG-003 | Civic assurance or membership affects real rights | Applicable privacy, anti-discrimination, association, record-retention and procedural obligations; accessible alternatives and challenge route | Jurisdiction/community-specific advice and procedure mapping | Planned; Civic A deferred |
| ION-REV-LG-004 | Civic D/E or irreversible external action | Election/decision recognition, secrecy/data duties, treasury/banking/procurement/tax, contracts, office liability, asset fork/merger and remedies | Qualified local advice for each institution/action; external counterpart acceptance where needed | Planned; high-stakes use prohibited |

Legal validation is per deployment and can expire when law, jurisdiction, operator, provider, data flow or intended use changes. It cannot make an invalid signature or authority lineage valid.

## Privacy-review gates

| ID | Required before | Minimum scope and acceptance | Evidence | Current status |
|---|---|---|---|---|
| ION-REV-PR-001 | Gate 3 non-synthetic data | Actual data inventory and flows; minimisation; public/community lane clarity; abuse metadata; logs/metrics/support; 30-day default; custody; backups; retraction/deletion truth | Config/source inspection, sample logs, retention and purge tests, manifest/notice comparison | Planned; evidence missing |
| ION-REV-PR-002 | Gate 10 public pilot | Multi-provider correlation, directory and sponsorship linkage, moderation evidence, incident access, continuity-bundle leakage and user comprehension | Independent privacy assessment and resolved High findings | Planned; evidence missing |
| ION-REV-PR-003 | Civic A or D | Raw assurance evidence, credential/linkability, witness graphs, electorate/ballot metadata, future compromise, destruction and verifier disclosure | Independent privacy specialist report plus data-deletion/linkability tests | Planned; Civic work deferred |

## Gate summary

| Milestone | Required review evidence |
|---|---|
| Gate 1 | ION-REV-RT-001; formal-methods work plan opened; crypto review scheduled before suite freeze. Current evidence: missing |
| Gates 2–3 | ION-REV-FM-001, ION-REV-CR-001/002 as applicable, ION-REV-AX-001, ION-REV-LG-001 and ION-REV-PR-001. Current evidence: missing |
| Gate 5 | ION-REV-RT-002 plus recovery/continuity crypto review appropriate to the claims. Current evidence: missing |
| Gates 6–9 | ION-REV-FM-002; moderation, directory, build/update and operator-independence adversarial evidence; delta privacy/legal review. Current evidence: missing |
| Gate 10 public pilot | ION-REV-CI-001, ION-REV-RT-003, ION-REV-AX-002, ION-REV-LG-002 and ION-REV-PR-002. Current evidence: missing |
| Ion 1.0 | ION-REV-CI-002, applicable formal/migration and crypto reviews, all §59.3 conditions, and no unresolved release-blocking findings. Current evidence: missing |
| Civic A–C | ION-REV-FM-003, ION-REV-RT-004, ION-REV-AX-003, ION-REV-LG-003 and ION-REV-PR-003 as triggered. Current evidence: deferred/missing |
| Civic D | ION-REV-CR-004, ION-REV-RT-005, ION-REV-AX-004, ION-REV-LG-004 and ION-REV-PR-003 before implementation/deployment as specified. Current evidence: deferred/missing |
| Civic E | Formal authority review, ION-REV-RT-005 and ION-REV-LG-004 for each external system/jurisdiction. Current evidence: deferred/missing |

The release owner must link exact review records in the gate evidence index. Silence, an unavailable report, “reviewed by the team,” or a passing test suite is **missing review evidence**, not an implicit pass.

Related controls:

- [Threat Register](THREAT_REGISTER.md)
- [Data Flow and Retention](DATA_FLOW_AND_RETENTION.md)
- [Claims and Limitations](CLAIMS_AND_LIMITATIONS.md)
