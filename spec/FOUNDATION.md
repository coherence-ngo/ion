---
document_id: ion-foundation-public-reading-edition
upstream_document_id: ion-canonical-foundation-context
title: "Ion Protocol — Foundation, public reading edition"
version: "0.3"
revision: "Collective Agency, Constitutional Continuity, and Failure-Resistant Portability"
date: 2026-08-04
status: "Public reading edition of the v0.3 architectural source"
supersedes: "Canonical Foundation Context v0.2 — Economic and Provider Alignment Revision"
language: en-AU
profiles:
  - Ion Core
  - Ion Civic
---

# Ion Protocol

## Foundation v0.3, public reading edition

The personal name and address in the section 23.1 example have been replaced with fictional examples. The upstream canonical document is identified in the release notes.

**Collective Agency, Constitutional Continuity, and Failure-Resistant Portability Revision — 4 August 2026**

## Status

This document is the canonical architectural source for downstream Ion Protocol specifications, architecture decision records, schemas, fixtures, conformance suites, reference implementations, provider services, the Experience client, and later Ion Civic work.

It supersedes **Canonical Foundation Context v0.2 — Economic and Provider Alignment Revision** in full.

It distinguishes between:

* **constitutional foundations**, which later versions and conformant implementations must preserve;
* **initial implementation choices**, which are strong starting points but remain subject to security, privacy, accessibility, usability, and interoperability testing;
* **future mechanisms**, which should not be frozen prematurely.

This is an architectural foundation. It is not a completed security specification, a final wire standard, a legal code, a finished personhood system, or a production-ready electronic voting design.

Before Ion Protocol 1.0 is declared stable, independently developed implementations must exchange, validate, and reconstruct the same signed records without conversion and must agree on their authority, conflict, state, profile, and migration semantics.

## How downstream work must use this document

Every downstream specification, implementation task, design proposal, and coding-agent brief must:

1. identify the constitutional and economic invariants it touches;
2. state whether it implements Ion Core, an optional profile, a provider service, or a client concern;
3. distinguish locked requirements from provisional mechanisms;
4. make trust assumptions, privacy limits, external dependencies, and residual risks explicit;
5. add valid, invalid, conflicting, unsupported, migration, and downgrade fixtures where relevant;
6. preserve the Catastrophic Exit Test and the 100-year continuity test;
7. raise contradictions through an architecture decision record rather than silently resolving them in code.

Requirements use the following meanings:

* **must** or **must not** — required to preserve the applicable constitutional version or profile;
* **should** or **should not** — the expected design unless a documented architecture decision demonstrates a safer or more interoperable alternative;
* **may** — permitted but not required;
* **provisional** — explicitly replaceable and not a permanent dependency;
* **conformant** — behaviour that passes the applicable public specification and test suite, not merely an organisational endorsement.

Where this document appears internally inconsistent, downstream work applies the following precedence:

1. constitutional invariants;
2. economic invariants;
3. the declared Ion Core or optional-profile boundary;
4. explicit normative requirements in the relevant section;
5. initial implementation profiles, examples, and repository suggestions;
6. provisional and future mechanisms.

An example never overrides an invariant.

## Revision synthesis

v0.3 consolidates five decisive corrections.

**Economic correction**

> Ion Commons maintains the shared foundation. Providers supply and sell their own services. Experience helps users understand and combine those services without becoming the network’s mandatory reseller, billing gatekeeper, or capacity owner.

**Civic correction**

> Cryptographic identity, procedural assurance, membership, standing, office, capability, and reputation are distinct. A result is not authority. Authority is not execution.

**Continuity correction**

> Portability is not an export button. It is the continuously testable ability to continue after the original provider, directory, application installation, and current controllers have disappeared.

**Temporal correction**

> Authored time is a claim, observed time is an attestation, and effective time is determined by a declared scope-specific procedure.

**Institutional correction**

> Ion must make not only content provenance but also collective authority reconstructable: a community action should be traceable from constitution through procedure, standing, result, ratification, bounded capability, execution, and review.

## The 100-year design question

The design centre is not unchanged software in 2126.

It is a community that can replace every founder, officeholder, provider, client, implementation, directory, cryptographic algorithm, and governing procedure while preserving:

* identity;
* attributable history;
* constitutional continuity;
* bounded authority;
* meaningful challenge and remedy;
* privacy appropriate to each procedure;
* practical freedom to leave, migrate, or fork.

Ion freezes the separations that prevent capture, not the mechanisms future communities must remain free to improve.

## Contents

1. [Executive definition](#1-executive-definition)
2. [Mission](#2-mission)
3. [Fundamental design thesis](#3-fundamental-design-thesis)
4. [Economic design thesis](#4-economic-design-thesis)
5. [What Ion is not](#5-what-ion-is-not)
6. [Protocol layers and conformance profiles](#6-protocol-layers-and-conformance-profiles)
7. [The permanent ontology](#7-the-permanent-ontology)
8. [Events and state](#8-events-and-state)
9. [Time, causality, scope-bounded finality, and equivocation](#9-time-causality-scope-bounded-finality-and-equivocation)
10. [Proposed v0 event structure](#10-proposed-v0-event-structure)
11. [Identity](#11-identity)
12. [Procedural assurance, membership, and standing](#12-procedural-assurance-membership-and-standing)
13. [Relationships](#13-relationships)
14. [Capabilities instead of giant permission systems](#14-capabilities-instead-of-giant-permission-systems)
15. [Communities](#15-communities)
16. [Collective agency](#16-collective-agency)
17. [Offices, succession, and constitutional continuity](#17-offices-succession-and-constitutional-continuity)
18. [Collective resources and treasury authority](#18-collective-resources-and-treasury-authority)
19. [Inter-community compacts, federations, and disputes](#19-inter-community-compacts-federations-and-disputes)
20. [Provider decomposition](#20-provider-decomposition)
21. [Institutional roles](#21-institutional-roles)
22. [Provider manifests and service transparency](#22-provider-manifests-and-service-transparency)
23. [Names, directories, registries, and conformance roots](#23-names-directories-registries-and-conformance-roots)
24. [Client integrity, signing UX, and protocol upgrades](#24-client-integrity-signing-ux-and-protocol-upgrades)
25. [The content model](#25-the-content-model)
26. [Resource mass](#26-resource-mass)
27. [Retention and availability](#27-retention-and-availability)
28. [Privacy and data minimisation](#28-privacy-and-data-minimisation)
29. [Moderation architecture](#29-moderation-architecture)
30. [Classification attestations](#30-classification-attestations)
31. [Host policy decisions](#31-host-policy-decisions)
32. [Conversational policy design](#32-conversational-policy-design)
33. [Human review and appeals](#33-human-review-and-appeals)
34. [Moderation layers](#34-moderation-layers)
35. [The narrow network floor](#35-the-narrow-network-floor)
36. [Preventing host autocracy](#36-preventing-host-autocracy)
37. [Public, community, and private lanes](#37-public-community-and-private-lanes)
38. [Spam, Sybil resistance, and attention](#38-spam-sybil-resistance-and-attention)
39. [Discovery and indexing](#39-discovery-and-indexing)
40. [Recommendation and ranking](#40-recommendation-and-ranking)
41. [AI and algorithm viability](#41-ai-and-algorithm-viability)
42. [Economic architecture](#42-economic-architecture)
43. [What is free and what is not](#43-what-is-free-and-what-is-not)
44. [End-user mental model](#44-end-user-mental-model)
45. [Weekly benefits in ordinary life](#45-weekly-benefits-in-ordinary-life)
46. [Publication lifecycle](#46-publication-lifecycle)
47. [Civic decision lifecycle](#47-civic-decision-lifecycle)
48. [Example: investigative video](#48-example-investigative-video)
49. [Example: community accessibility budget](#49-example-community-accessibility-budget)
50. [Ideal designed use cases](#50-ideal-designed-use-cases)
51. [Constitutional invariants](#51-constitutional-invariants)
52. [Economic invariants](#52-economic-invariants)
53. [Initial implementation profile](#53-initial-implementation-profile)
54. [Infrastructure](#54-infrastructure)
55. [Suggested repository structure](#55-suggested-repository-structure)
56. [Core provider and profile interfaces](#56-core-provider-and-profile-interfaces)
57. [Event families](#57-event-families)
58. [Diagnostics interface](#58-diagnostics-interface)
59. [Build sequence](#59-build-sequence)
60. [Threat model](#60-threat-model)
61. [Governance of Ion Protocol itself](#61-governance-of-ion-protocol-itself)
62. [Licensing and openness](#62-licensing-and-openness)
63. [Ion Commons sustainability and value capture](#63-ion-commons-sustainability-and-value-capture)
64. [Engineering rules for downstream agents and contributors](#64-engineering-rules-for-downstream-agents-and-contributors)
65. [What is locked now](#65-what-is-locked-now)
66. [What remains provisional](#66-what-remains-provisional)
67. [Future evolution](#67-future-evolution)
68. [Decisions requiring particular caution](#68-decisions-requiring-particular-caution)
69. [The 100-year continuity acceptance test](#69-the-100-year-continuity-acceptance-test)
70. [The intended beginning](#70-the-intended-beginning)
71. [Canonical summary](#71-canonical-summary)

# 1. Executive definition

Ion Protocol is an open communication and collective-agency substrate built from user-owned cryptographic identities, immutable signed events, content-addressed media, plural hosting, composable moderation, replaceable discovery systems, scoped procedural assurance, inspectable community governance, and direct relationships between users and independent service providers.

It allows people and communities to publish and exchange:

* text;
* audio;
* video;
* images;
* files;
* structured records;
* community proposals and decisions;
* moderation judgements;
* citations and relationships;
* memberships, capabilities, offices, commitments, and execution receipts.

It does so without giving one platform simultaneous ownership over:

* a person’s identity;
* their authored history;
* the stored data;
* the moderation rules;
* the search index;
* the recommendation algorithm;
* their communities;
* their social relationships;
* their procedural eligibility;
* their community’s electorate or decision process;
* their payment relationship with every infrastructure provider;
* the authority by which a community acts.

Ion does not merely federate social-media servers. It federates and decomposes the functions that centralised platforms currently monopolise.

A deployment may combine several functions for convenience, but the protocol treats them as separable capabilities. A person should be able to use:

* one provider for relay;
* another for custody;
* another for moderation;
* another for search;
* another for ranking;
* a community or local procedure for membership and civic assurance;
* independent bodies for tallying, ratification, review, or audit;

without changing identity or surrendering ownership of their records.

For simple onboarding, a provider may offer a bundle containing several functions. The bundle belongs to that provider and must remain transparent. Ion Commons and Experience do not pretend that third-party infrastructure is their own product.

The clearest expression of the design is:

> Hosts choose what services they provide. Communities choose how they govern participation. Users choose whom they trust and contract with. Authors retain control of identity and integrity. Providers remain attributable for the services they supply. Collective actors must show the authority by which they act. No participant alone owns the person, the record, the rules, the feed, the electorate, the treasury, and the economic gateway.

Ion is intended to become a form of:

> **Public memory that can remember how it knows. Public authority that can show why it may act.**

Statements, classifications, relationships, moderation decisions, revisions, custody commitments, assurances, proposals, votes, ratifications, executions, and corrections preserve their issuer, authority, procedure, and history rather than being flattened into anonymous platform state.

# 2. Mission

Ion exists to make digital communication and collective coordination structurally compatible with democratic, decentralised communities.

Its mission is to create infrastructure in which:

* identity is controlled by the person rather than rented from a platform;
* public communication is cryptographically attributable;
* providers cannot silently alter authored material;
* communities can govern participation without acquiring ownership over members;
* cryptographic identity, procedural assurance, membership, franchise, office, and reputation remain distinct;
* communities can deliberate and make binding decisions through signed, versioned, inspectable, and challengeable procedures;
* collective authority remains scoped, attributable, revocable, and time-bounded;
* moderation can be plural, inspectable, contextual, and appealable;
* artificial intelligence assists judgement without becoming an invisible sovereign;
* storage and distribution remain resilient without requiring every operator to host everything;
* recommendation algorithms remain replaceable rather than inseparable from participation;
* people can leave providers without losing identity, audience, relationships, or authored history;
* communities can replace founders, controllers, officeholders, providers, keys, clients, and implementations without fabricating a new history;
* public-interest communication is not dependent on the permanent goodwill of one company;
* users can participate through accessible phone, desktop, web, and low-resource interfaces;
* providers can sustain real infrastructure without becoming hidden rulers of the protocol;
* Ion Commons can maintain the shared standard without imposing a toll on network activity;
* payment for scarce resources remains attributable to the provider actually supplying them;
* free, sponsored, cooperative, commercial, public, and self-hosted services can coexist;
* constitutional disagreement can lead to amendment, succession, remedy, exit, or practical fork rather than permanent captivity.

The protocol must remain usable by communities with modest infrastructure and intermittent connectivity.

Ion cannot require:

* a blockchain;
* a speculative token;
* a permanent GPU fleet;
* government identity;
* a universal personhood registry;
* a hyperscale cloud provider;
* one mandatory payment system;
* one commercial marketplace;
* one first-party application;
* one moderation model;
* one voting algorithm;
* one global clock;
* one global electoral roll;
* one directory or standards body as the root of identity validity.

# 3. Fundamental design thesis

The central design principle is:

> **Do not federate kingdoms. Decompose power.**

Traditional platforms combine identity, publication, storage, moderation, search, ranking, payments, governance, membership administration, and execution authority.

Conventional federation often reproduces the same arrangement at a smaller scale: each server becomes a miniature country that owns its users’ accounts and decides what they may access.

Ion separates those powers.

A host is not a user’s home or sovereign. It is a deployment offering one or more replaceable provider capabilities.

A host may stop serving a user. It must not thereby:

* erase the user’s identity;
* rewrite their signed records;
* confiscate their social graph;
* seize their community memberships;
* invalidate procedurally established standing elsewhere;
* prevent them from continuing through another provider;
* turn a cancelled service contract into exclusion from the protocol itself.

The same decomposition applies to civic power. Proposal formation, membership administration, assurance, eligibility determination, deliberation, participation administration, counting, ratification, execution, auditing, and appeal are distinct functions. A small community may combine several functions, but the protocol must preserve their distinct meanings and make concentration visible.

Competition alone does not prevent host or institutional autocracy. Competition only becomes meaningful when exit is genuinely cheap and authority is reconstructable.

Portable identity, multi-provider operation, transparent policies, direct provider attribution, inspectable decision procedures, bounded capabilities, independent verification, and interoperable data are therefore protocol requirements rather than optional goodwill.

# 4. Economic design thesis

Ion’s technical decomposition of power must extend into its economic structure.
The economic principle is:
Protocol rights are not consumables. Scarce services are supplied, sponsored, donated, cooperatively maintained, or sold by identifiable providers.
Ion Protocol itself does not sell storage, bandwidth, moderation labour, ranking, or compute.
Those services are supplied by providers.
A user may obtain them through:
* a free provider allowance;
* a community sponsor;
* a university;
* a municipality;
* a cooperative membership;
* a business-funded communication channel;
* a public-interest subsidy;
* a direct commercial contract;
* self-hosted infrastructure;
* donated capacity.
Ion Commons must not insert itself into every transaction merely because it maintains the protocol.
Experience must not present an opaque subscription such as “Ion Premium” that appears to sell:
* third-party storage;
* third-party custody;
* independent moderation;
* independent ranking;
* independent AI services;
while quietly deciding how providers are selected or compensated.
That would recreate central control through billing rather than through identity.
The correct relationship is:
User or sponsoring community
        ↓
selects and contracts with provider
        ↓
provider supplies declared service
        ↓
Experience displays and coordinates the service
        ↓
Ion Protocol makes the arrangement portable and verifiable
Ion Commons may separately receive:
* donations;
* grants;
* institutional memberships;
* conformance fees;
* security-audit fees;
* training income;
* implementation contracts;
* funding for open protocol development.
It may also operate its own optional provider, but that provider must compete under the same interfaces, manifests, and conformance requirements as every other provider.

The same rule applies to civic and institutional services. A community may pay people or organisations to administer an election, verify eligibility, translate deliberation, conduct an audit, maintain an archive, or execute an authorised project. Payment compensates declared work. It does not itself make an assurance, tally, audit, policy, or decision constitutionally binding.

A community treasury is not part of Ion’s permanent monetary ontology. Ion records the authority, commitments, receipts, and audits surrounding collective resources while allowing actual settlement to occur through ordinary banks, cash, cooperatives, public systems, future payment networks, or other adapters.

# 5. What Ion is not

Ion is not:

* a blockchain containing every message;
* a cryptocurrency or token economy;
* a single social-media application;
* a universal identity registry;
* a universal personhood oracle;
* a global electoral roll;
* a government real-name system;
* a universal reputation or trust score;
* one mandatory voting or democracy algorithm;
* a system in which every community must use majority voting;
* a token-weighted, wealth-weighted, donor-weighted, or infrastructure-weighted polity;
* one global moderation policy;
* an AI system that determines universal truth or silently defines political eligibility;
* a guarantee that a procedurally valid decision is wise, just, true, or legally effective outside its scope;
* a guarantee against physical coercion, bribery, exclusion, propaganda, or social pressure;
* a promise that all information can be stored forever for free;
* a guarantee that publicly distributed information can later be erased from every machine;
* a system that secretly scans end-to-end encrypted private messages;
* a requirement that every host store, index, or recommend every record;
* a central database operated by Ion Commons;
* a protocol whose correctness depends on Cloudflare;
* a replacement for the laws under which individual operators function;
* a mandatory Ion Commons marketplace;
* a universal Ion subscription;
* a compulsory transaction fee;
* an opaque reseller of independent provider capacity;
* a system in which payment purchases algorithmic reach;
* a system in which commercial contribution purchases favourable moderation, personhood, franchise, counting authority, or office;
* a closed enterprise fork that abandons interoperability;
* a system in which a founder, donor, family, company, provider, or original key receives permanent constitutional privilege;
* a global consensus engine ordering every community decision;
* a system in which a successful vote automatically grants unrestricted execution authority;
* a promise that every person will receive unlimited remote infrastructure without someone funding it.

Ion provides mechanisms for:

* verifiability;
* choice;
* portability;
* contextual moderation;
* availability;
* contestable power;
* scoped procedural assurance;
* reconstructable collective authority;
* direct provider accountability;
* amendment, succession, remedy, exit, and fork.

It cannot abolish:

* physical resource costs;
* legal conflicts;
* malicious users;
* compromised devices;
* political disagreement;
* institutional concentration;
* bad judgement;
* unequal access to funding;
* social hierarchy;
* coercive conditions outside the protocol.

“Non-exploitable” is not a realistic property.

The appropriate target is bounded exploitability:

> No single failure, exploit, model, provider, administrator, government, investor, donor, wealthy participant, directory, client update, or original founder should automatically gain control over identity, integrity, storage, moderation, discovery, economic access, civic eligibility, and governance together.

# 6. Protocol layers and conformance profiles

Ion keeps the permanent core deliberately small while permitting richer interoperable profiles.

### 6.1 Ion Core

Ion Core defines:

* identity genesis and key continuity;
* deterministic signed events;
* content-addressed blobs;
* relationships;
* attenuating capabilities;
* namespaces;
* receipts and attestations;
* provider manifests;
* conflict preservation;
* extension rules;
* verification and state reconstruction.

An implementation claiming Ion Core conformance does not have to administer elections, private groups, archives, or advanced ranking.

### 6.2 Ion Civic Profile

Ion Civic builds on Ion Core and defines interoperable semantics for:

* procedural assurance;
* membership and standing;
* proposals and deliberation;
* decision procedures;
* electorate snapshots;
* participation, ballots, consent, delegation, or sortition;
* outcome attestation and challenge;
* constitutional ratification;
* offices and succession;
* bounded execution;
* collective resources;
* inter-community compacts;
* constitutional migration, fork, merger, and dissolution.

Ion Civic is a profile, not a third fundamental object system and not a mandatory political ideology.

### 6.3 Other profiles

Later profiles may cover:

* private and group messaging;
* archival preservation;
* authenticated institutional workflows;
* low-connectivity mesh operation;
* specialised knowledge and scientific provenance;
* sector-specific safety or professional governance.

### 6.4 Unknown profile semantics

A compatible implementation may preserve and relay a profile it does not understand.

It must not:

* claim to validate semantics it cannot interpret;
* infer authority from an unknown event kind;
* activate a capability whose governing profile is unknown;
* discard unknown optional material when forwarding if preservation is required.

The invariant is:

> **Unknown profile semantics may be preserved, but they can never silently grant authority.**

### 6.5 Conformance claims

Conformance is modular and explicit:

* Ion Core Conformant;
* Ion Civic Profile Conformant;
* Ion Private Messaging Profile Conformant;
* other named, versioned profiles.

A product must not imply support for a profile merely because it can display its records.

### 6.6 Minimum operating profile

A minimum Ion deployment should remain capable of local identity control, text and compact structured events, local verification, portable recovery material, and intermittent synchronisation without AI, global search, payment coordination, or hyperscale infrastructure.

Graceful degradation is a design requirement. Advanced services may disappear while Ion Core identity, records, capabilities, and constitutional continuity remain intelligible.

# 7. The permanent ontology

Ion should have the smallest possible permanent ontology.
The protocol has only two fundamental physical objects:
1. signed events;
2. content-addressed blobs.
Everything else emerges from these.
### 7.1 Signed events
A signed event is an immutable statement issued by an identity, device, community, or provider.
Examples include:
* “I created this identity.”
* “I authorised this device.”
* “I published this.”
* “This version supersedes my earlier version.”
* “I retract this record.”
* “I grant this person moderation authority.”
* “This model classified the record as likely containing a threat.”
* “This host accepted the record under policy version 12.”
* “This reviewer overturned the earlier decision.”
* “This custodian possesses the payload until this date.”
* “This community adopted a new constitution.”
* “This provider offers this service under these declared terms.”
* “This community sponsors this member’s quota.”
Events are never modified in place.
A later event may:
* supersede;
* retract;
* challenge;
* interpret;
* qualify;
* review;
* reference;
* attest to;
an earlier event.
### 7.2 Content-addressed blobs
A blob is raw data identified by a cryptographic digest.
A blob may contain:
* a text body;
* an image;
* an audio recording;
* a video;
* a document;
* an encrypted private message;
* a thumbnail;
* a media segment;
* a chunk manifest;
* a compressed representation;
* an accessibility track.
The address of a blob is derived from its bytes.
Changing one byte produces a different address.
Every larger concept in Ion is constructed from signed events referring to other events or blobs:
* identities;
* profiles;
* posts;
* conversations;
* communities;
* capabilities;
* relationships;
* moderation policies;
* classifications;
* appeals;
* custody receipts;
* indexes;
* feed recipes;
* provider manifests;
* service commitments;
* sponsorship grants;
* assurance credentials;
* membership and standing claims;
* governance procedures;
* proposals, participation records, outcomes, and ratifications;
* offices and succession events;
* execution and audit receipts;
* compacts, forks, mergers, and constitutional continuity attestations.
This keeps the core small while allowing complex systems to emerge through composition. Ion Civic does not introduce a third fundamental physical object.

# 8. Events and state

Ion combines immutable objects with event sourcing:
Events are immutable objects, and current state is derived from their history.
A profile is not a mutable row in one provider’s database.
It is a sequence such as:
Identity created
→ profile name declared
→ profile image changed
→ device added
→ device revoked
→ description superseded
A moderation result is not simply:
status = banned
It is a history:
Classifier issued an attestation
→ host policy quarantined the record
→ human reviewer upheld the decision
→ author appealed
→ independent reviewer overturned it
→ host accepted the record with a label
A service arrangement may also be represented as attributable history:
Provider published service manifest
→ community granted sponsored quota
→ custodian accepted retention request
→ audit failed
→ replacement custodian accepted
Snapshots and indexes may cache current state for performance, but they are not the underlying authority.
A compatible client must be able to reconstruct relevant state from signed event history.
This preserves provenance and allows later clients to determine:
* who made a claim;
* under what authority;
* under which policy;
* based on which evidence;
* what changed;
* why the current state exists.

A collective decision is not simply:

```text
vote_result = passed
```

It is an attributable history such as:

```text
Constitution ratified
→ governance procedure published
→ assurance credential issued
→ membership accepted
→ proposal created
→ proposal amended
→ proposal frozen
→ electorate snapshotted
→ participation opened
→ outcome attested
→ outcome challenged
→ challenge resolved
→ decision ratified
→ bounded spending capability activated
→ expenditure executed
→ auditor issued receipt
```

Community authority is not represented by mutable fields such as `current_leader`, `treasurer = true`, or `vote_result`. Current civic state is reconstructed from constitutions, procedures, credentials, decisions, capabilities, succession events, and execution history.

# 9. Time, causality, scope-bounded finality, and equivocation

Ion does not require one universal ordering of all events.

There is no reason for the entire world to agree whether two unrelated posts created on opposite sides of the planet occurred first. Attempting to impose global consensus would add cost, delay, centralisation pressure, complexity, and unnecessary failure modes.

### 9.1 Per-signer causality

Each authorised signing key maintains its own event sequence:

```text
signer_sequence
signer_previous
```

This creates a per-signer chain. It helps detect:

* missing events;
* replayed events;
* conflicting histories;
* a device signing two different events at the same sequence position.

When events conflict, Ion preserves the conflict rather than silently inventing certainty.

```text
Version B supersedes Version A
Version C also supersedes Version A
```

Both B and C remain competing heads. The issuer may later resolve them:

```text
Version D supersedes both B and C
```

### 9.2 Three meanings of time

Ion distinguishes:

**Authored time**  
The issuer claims that it created the event at a stated time.

**Observed time**  
A provider or witness attests that it had observed an event by a stated time.

**Effective time**  
A declared procedure determines when an event takes effect within a particular scope.

Author timestamps are useful but are not unquestionable truth. A malicious or misconfigured device may falsify its clock. Relay or witness receipts can establish observation but do not establish universal chronology.

The permanent rule is:

> **Authored time is a claim, observed time is an attestation, and effective time is determined by a declared scope-specific procedure. No high-impact authority may rely on an unexplained “latest timestamp wins” rule.**

Authority-sensitive procedures may use:

* several independent observations;
* threshold receipts;
* an epoch number;
* a locally trusted time authority;
* a community-defined coordination event;
* another explicit, reviewable mechanism.

The exact mechanism remains profile-specific and provisional.

### 9.3 Scope-bounded finality

A community decision may require agreement about a limited set of facts:

* which constitution applied;
* which proposal was frozen;
* which electorate or eligible participant set applied;
* which submissions were accepted;
* when participation closed;
* which outcome was attested;
* whether challenges were resolved;
* whether authority became active.

This is **scope-bounded finality**, not global consensus.

A community may establish local finality for one proposal inside one namespace without ordering unrelated events elsewhere in the network.

### 9.4 Equivocation and consistency

Per-signer chains reveal equivocation only once conflicting branches meet. A malicious signer or provider may temporarily show one history to one group and another history to another group.

Ion therefore supports narrow transparency mechanisms without requiring a blockchain:

* clients exchange known signer heads;
* relays issue signed head observations;
* independent witnesses may attest to observed histories;
* high-impact identity and governance events may require stronger cross-provider consistency checks;
* contradictory heads remain visible when discovered;
* an isolated provider cannot authoritatively certify that no competing history exists.

The invariant is:

> **Absence of a visible conflict in one provider’s view is not proof that no conflicting history exists.**

Stronger consistency checks are especially appropriate for:

* root-key rotation and recovery;
* constitutional amendment;
* electorate snapshots;
* outcome and tally attestations;
* office appointments;
* treasury capabilities;
* protocol migration attestations.

# 10. Proposed v0 event structure

The exact wire representation must be tested before it becomes permanent.
A signed event conceptually contains:
protocol_version
event_kind
issuer_identity
signing_key
signer_sequence
signer_previous
scope_or_namespace
authored_at
body
relationships
capability_proofs
critical_extensions
optional_extensions
signature
The important rules are:
* every meaning-bearing field is covered by the signature;
* transport metadata cannot change an event’s interpretation;
* unknown critical extensions cause rejection;
* unknown optional extensions may be ignored but must be preserved when forwarding;
* unknown extensions can never grant authority;
* event sizes, nesting depths, and field counts are bounded before decoding;
* signatures are checked before authored claims are indexed as valid;
* authored timestamps do not establish global order or effective authority;
* provider and witness observations remain separate signed records;
* any effective-time or finality claim identifies its governing procedure and evidence;
* payment metadata cannot alter authorship or content meaning;
* service cancellation cannot invalidate an identity or authored event.
A proposed v0 encoding profile is:
* deterministic CBOR;
* CDDL schemas;
* COSE signing envelopes;
* Ed25519 signatures;
* SHA-256 event and blob identifiers;
* explicit domain separation;
* algorithm identifiers in relevant structures.
The permanent principle is:
Deterministic, signed, algorithm-identifiable records.
The exact cryptographic suite remains a protocol-version choice and should not become permanent until independent implementations agree on test fixtures.
A conceptual event identifier is:
event_id =
SHA-256(
  "ion:event:v1"
  || canonical_complete_signed_event
)

Profiles may require additional signed structures, but profile fields do not alter the permanent ontology. A Civic event may refer to a procedure, electorate commitment, challenge window, or authority lineage through its signed body and relationships.

Canonical encoding must make the exact bytes shown to the signer independently inspectable. High-impact events require a human-readable signing summary in conformant clients, but the signed bytes—not the summary—remain authoritative.

# 11. Identity

### 11.1 Identity genesis
An Ion identity begins with a signed genesis event.
The identity identifier is derived from that genesis event, not from the user’s current device, provider, subscription, or root key.
The identity therefore remains stable across:
* key rotation;
* device replacement;
* provider migration;
* application changes;
* sponsorship changes;
* commercial contract termination.
An identity may represent:
* a person;
* a pseudonym;
* a community;
* an organisation;
* a service;
* a classifier;
* a custodian;
* a moderation provider;
* an indexer;
* a ranking provider.
Different pseudonyms should normally be separate identities.
Ion must not require infrastructure-level linkage between them.
A user may voluntarily prove that two identities are related. The protocol must not silently establish that relationship through one universal account identifier.
### 11.2 Root and device keys
The initial key hierarchy is:
Identity genesis
└── root authority key
    ├── desktop device key
    ├── phone device key
    └── browser or secondary device key
The root key should be used rarely.
It authorises operational device keys.
A device delegation states:
identity
device_public_key
permitted_event_kinds
scope
issue_time
expiry
delegation_sequence
revocation_reference
Ordinary posts are signed by device keys, not the root key.
A verifier checks:
1. Is the event signature valid?
2. Was the device authorised by the identity?
3. Did the delegation permit this event kind and scope?
4. Was the delegation valid when the event was observed?
5. Was the device revoked?
6. Does its signer sequence remain consistent?
### 11.3 Revocation and backdating
Distributed revocation is difficult because a stolen device can falsely backdate malicious events.
For public v0 events, an event from a subsequently revoked key should require a signed relay observation showing that an eligible relay received it before the revocation became effective.
Without such evidence, post-revocation publication may be rejected or treated as unverified.
The exact treatment of:
* offline publication;
* delayed synchronisation;
* conflicting revocations;
* temporarily disconnected communities;
requires formal work before 1.0.
### 11.4 Recovery
Initial recovery should remain manageable:
* encrypted recovery file;
* printed recovery phrase or equivalent offline backup;
* clear device revocation;
* root-key rotation.
Social recovery, threshold recovery, and institutional recovery may be introduced later.
They must never allow a host, payment provider, sponsor, directory, or default guardian to seize an identity.
Recovery creates an attributable continuity event. It never silently replaces history, and it cannot grant authority broader than the identity previously possessed. Sensitive recoveries may require delay, challenge, or several independent approvals.
### 11.5 Identity invariants
* Providers do not issue ownership of user identity.
* Providers never receive the user’s root private key.
* A provider may terminate service but cannot revoke the underlying identity.
* Identity-control events receive especially durable replication.
* Identity portability does not depend on exporting a proprietary provider database.
* Payment status cannot determine identity validity.
* Identity creation remains cheap.
* Access to other people’s attention does not have to remain unconstrained.
* Possessing a cryptographic identity does not establish unique human personhood, membership, franchise, office, or moral trustworthiness.
* Archive stewardship is distinct from authority to issue new statements as the archived identity.
* Personal identity authority is not inheritable as though another person became the same author.
* Organisational and community identities may continue through attributable constitutional succession.

### 11.6 Retirement, death, and continuity

An individual may:

* retire an identity;
* revoke all active device authority;
* designate custodians for public or private archives;
* publish instructions concerning preservation or disclosure;
* create a final signed continuity or retirement statement.

Preserving an archive does not grant anyone authority to speak as the person.

An organisation or community may legitimately outlive every current officeholder. Its continuity depends on its constitution, succession events, and valid capabilities rather than biological continuity or possession of one permanent key.

### 11.7 Actors are not automatically persons

An Ion identity may represent a person, pseudonym, organisation, service, classifier, or autonomous agent.

An AI agent may submit a proposal, perform analysis, issue an attributed classification, operate infrastructure, or execute a bounded administrative capability. It does not thereby acquire human democratic standing.

A Human Democratic Profile may require one current human personhood credential per ballot. Another future community may adopt a different theory of eligible personhood. Ion records the declared procedure and claim; it does not treat computational agency alone as political personhood.

# 12. Procedural assurance, membership, and standing

Ion does not solve civic Sybil resistance by making cryptographic identity scarce, requiring universal legal identification, or assigning one global reputation score.

It separates several claims that centralised systems often collapse.

### 12.1 Distinct civic claims

**Cryptographic identity**  
Which actor issued this event?

**Procedural assurance**  
What declared process supports the claim that this actor represents one distinct eligible participant within this scope and period?

**Membership**  
Has a community admitted this participant under its constitution?

**Standing or franchise**  
May the participant exercise a particular right in this decision or institutional process?

**Office**  
Has the community granted a bounded public duty or authority?

**Contextual reputation**  
What history do particular people or institutions choose to consider for a particular purpose?

No one claim automatically establishes another.

### 12.2 User-facing procedural identity states

Clients may present a comprehensible progression such as:

**Guest**  
No durable continuity or uniqueness claim is required. The person may read, inspect, or participate only where a provider or community permits unauthenticated access.

**Account**  
A stable cryptographic actor with local keys, continuity, recovery options, and attributable records.

**Confirmed Person**  
A scope-specific procedure supports the claim that this is one distinct eligible participant for a declared purpose and validity period. This is not universal legal identity.

**Current Member**  
The participant has been admitted by a particular community and currently satisfies its membership conditions.

**Entrusted Duty**  
The member or organisation holds a particular office, review responsibility, witness capability, technical duty, or other bounded authority.

These labels are a user-interface model, not one global ascending rank.

Internally, each state remains a separate credential or event-derived claim. A client should display the scope, issuer, expiry, challenge route, and authority attached to each rather than compressing them into one score.

A Confirmed Person is not automatically more truthful, more valuable, more expert, or more politically important. A Current Member is not automatically eligible for every decision. An Entrusted Duty grants no authority outside its capability.

### 12.3 Assurance is procedural, scoped, and plural

Ion does not maintain a universal registry of persons.

A community may establish or recognise procedural assurance through declared methods such as:

* witnessed physical or synchronous presence;
* continuity of participation across time;
* reciprocal community attestations;
* several independent attestation paths;
* locally recognised membership procedures;
* institutional credentials;
* residency or affected-party verification;
* accessible alternatives for people unable to attend physically;
* combinations of these methods.

An assurance claim should identify:

```text
subject_or_privacy_preserving_commitment
assurance_scope
assurance_class
procedure_identifier_and_version
issuing_authorities_or_witnesses
validity_epoch
expiry
renewal_rule
challenge_route
revocation_reference
privacy_properties
```

The exact credential and cryptographic mechanisms remain provisional.

The permanent requirements are:

* assurance is scoped rather than universal;
* assurance is purpose-bound;
* assurance expires or requires renewal;
* assurance is attributable and challengeable;
* assurance reveals no more information than necessary;
* unrelated communities cannot automatically correlate credentials;
* assurance cannot silently establish wider political or economic authority.

### 12.4 Community-presence attestations

A community-presence ceremony may be one assurance mechanism. It introduces embodied presence, social witness, time, and reciprocal accountability.

It must not become the only legitimate path to participation.

Its threat model must address:

* colluding groups repeatedly attesting duplicate participants;
* incumbent witness cartels excluding newcomers;
* surveillance created by permanent attendance graphs;
* accessibility barriers for remote, disabled, displaced, imprisoned, caregiving, or endangered participants;
* coercion or social retaliation against witnesses.

A witness who knowingly abuses an attestation capability may lose that specialised capability. This does not automatically erase their identity, authorship, ordinary membership, or unrelated rights.

### 12.5 Procedural standing

Standing describes the right to participate in a particular community process.

Standing may depend on declared factors such as:

* current membership;
* residence;
* affected-party status;
* continuity over a defined period;
* professional responsibility;
* absence of a direct conflict;
* membership in a constituent community;
* selection through a valid sortition procedure.

Standing is not a universal social rank.

A person may have standing in one decision and not another. A resident may have standing on local infrastructure. A professional panel may have standing to review a safety standard. An affected non-member may have standing to submit evidence or challenge a decision without receiving permanent membership.

### 12.6 Legitimate stake

Where Ion uses the language of stake, it means civic exposure and responsibility rather than purchased influence.

Legitimate forms include:

* continuity of presence over time;
* accepting responsibility for attestations;
* completing a declared participation period before holding sensitive office;
* serving under a review or verification duty;
* disclosing conflicts when exercising authority;
* losing a specialised capability after proven abuse.

Money, tokens, donations, infrastructure provision, follower counts, engagement, professional prestige, or years of membership must not multiply a member’s baseline vote in a one-person-one-vote procedure.

### 12.7 Privacy-preserving uniqueness

A future credential may allow a participant to prove:

* that they satisfy one decision’s eligibility rule;
* that they have not exercised the same scarce civic right twice in that decision;

without revealing their legal identity, wider social graph, participation in unrelated communities, or how they voted.

The exact cryptography remains provisional. The invariant is:

> **A community may prevent duplicate exercise of a scarce civic right within its own scope without constructing a universal registry of everyone’s identities.**

# 13. Relationships

Relationships are first-class signed claims.
Ion may represent links such as:
reply_to
references
derived_from
supersedes
retracts
fork_of
member_of
delegates
attests_to
translation_of
supports
contradicts
evidence_for
reviews
The critical ontological rule is:
A relationship is an assertion by an issuer, not universal truth merely because it appears in the graph.
Ion does not record:
Record X contradicts Record Y
It records:
Identity A asserts that Record X contradicts Record Y
Another identity may disagree.
This prevents indexers and AI systems from turning contested interpretation into supposedly objective graph fact.
The initial core vocabulary should remain primarily structural:
* reply;
* reference;
* derivation;
* supersession;
* retraction;
* fork;
* delegation;
* attestation.
Interpretive relationships such as:
* misrepresents;
* supports;
* contradicts;
* proves;
* discredits;
should live in versioned vocabularies.
Relationships that imply authority, consent, office, membership, sponsorship, or contractual commitment require either:
* a valid capability;
* an appropriate countersignature;
* a signed service commitment from the relevant provider.
Anyone may claim to support a community.
They cannot unilaterally create the authoritative fact that they are its treasurer, custodian, sponsor, or official provider.

A unilateral relationship claim must not manufacture another person’s consent. For example, A may assert that B is a colleague, supporter, member, or delegate. That statement remains A’s claim unless the relevant relationship is countersigned or derived from a valid capability and governing procedure.

Mutual membership, office, contract, guardianship, sponsorship, or official representation normally requires countersignature, acceptance, or valid constitutional authority.

# 14. Capabilities instead of giant permission systems

Authority in Ion flows through signed capabilities.
A capability states:
grantor
grantee
resource_or_namespace
permitted_actions
constraints
expiry
delegation_depth
parent_capability
revocation_reference
Examples include:
* may publish in this namespace;
* may invite one member;
* may classify records for this host;
* may label records but not remove membership;
* may review appeals for seven days;
* may replicate this dataset;
* may edit a shared document;
* may consume a community-sponsored quota;
* may issue child capabilities within a limited scope.
The central rule is:
Delegated authority may remain equal or shrink. It may never expand.
A person allowed to label posts cannot delegate the power to expel members.
A seven-day capability cannot become a one-year capability.
Authority over one community cannot become authority over every community.
Initial capability rules:
* capabilities are normally bound to the grantee’s key;
* ordinary capabilities are not unrestricted bearer tokens;
* one-time invitation links may begin as bearer capabilities but should become key-bound when redeemed;
* delegation depth is limited;
* expiry is explicit;
* child capabilities refer to their parent;
* revocation is explicit;
* constraints use a restricted grammar;
* no arbitrary executable code is permitted;
* descriptive relationships never imply authority;
* unknown extensions cannot introduce authority;
* payment alone cannot create moderation, governance, identity, assurance, tally, ratification, execution, or appeal authority;
* an unknown profile or extension cannot activate authority;
* a capability created by a collective decision references the ratification event that authorised it;
* a governance result cannot produce authority broader than the constitution, procedure, and proposal permitted.
A conventional “role” or office is a human-readable bundle of capabilities.

A valid collective capability is narrow enough to explain to an ordinary participant.

```text
Decision:
Approve up to $4,000 for accessibility work before 30 November.

Valid capability:
May authorise payments totalling no more than $4,000
for the declared accessibility project,
under the adopted procurement rule,
before 30 November.

Invalid capability:
May administer the entire treasury indefinitely.
```

A result is not yet authority. Authority is not yet execution. Execution creates a further attributable event or receipt.

# 15. Communities

An Ion community is a cryptographic namespace with a constitution, not an account trapped inside one server.

A community genesis event may define:

```text
community_identity
initial_controllers
constitution
constitutional_version
amendment_procedure
governance_procedure_references
membership_rules
assurance_rules
standing_and_franchise_rules
office_definitions
moderation_policy_references
initial_capabilities
preferred_providers
appeal_process
decision_challenge_process
emergency_authority_rules
succession_rules
fork_merge_and_dissolution_rules
treasury_and_asset_rules
sponsorship_rules
```

Not every small community must use every field. Unused powers should be explicitly absent rather than silently assumed.

A community may be:

* democratic;
* founder-led;
* cooperative;
* temporary;
* private;
* public;
* strict;
* permissive;
* professional;
* local;
* pseudonymous;
* federated;
* mixed in form.

Ion does not force one governance structure onto every community. It requires communities to describe their governance form honestly and keeps authority inspectable.

### 15.1 Membership lifecycle

A complete membership lifecycle may include:

* application;
* invitation;
* assurance;
* admission;
* acceptance;
* current presence;
* renewal;
* inactivity;
* suspension;
* expulsion;
* appeal;
* restoration;
* resignation;
* death or incapacity;
* organisational membership;
* residency;
* diaspora status;
* affected-party standing;
* temporary participation.

Membership and decision-specific standing remain distinct.

An electorate or eligible participant set must be snapshotted before participation begins under the applicable procedure. An administrator cannot silently admit supporters, remove opponents, or alter eligibility during the same decision round.

### 15.2 Structural exit rights

Members retain:

* their identities;
* independently verifiable authorship;
* their keys;
* public evidence and history;
* the practical ability to continue through another provider;
* the right to leave without surrendering unrelated Ion activity.

A community may remove a person’s capability inside its namespace. It cannot erase the person from Ion.

Community rules cannot masquerade as network-wide rules. Ending community sponsorship does not erase identity. A community may fund infrastructure for members without owning their wider activity.

### 15.3 Forks and consent

Public constitutions, software, and public histories may be forked. A fork receives a distinct community identity and an explicit `fork_of` lineage.

A fork may copy:

* public constitutional history;
* public records;
* procedures;
* software;
* public policy vocabularies.

It does not automatically copy:

* private records;
* treasury assets;
* domain names;
* contracts;
* physical property;
* membership consent;
* active private capabilities;
* a person’s agreement to be represented by the new branch.

Members choose whether to join or recognise a fork.

The invariant is:

> **Forkability preserves history and freedom of continuation. It does not clone consent, private data, or material assets.**

### 15.4 Initial controller model

For the first implementation, a development namespace may have one controlling key for manageability.

It must be visibly labelled:

> **Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.**

It should not control significant collective funds or irreversible external actions.

The schema must support threshold approval, multi-controller governance, controller rotation, and succession without redefining the community identity.

# 16. Collective agency

An Ion community is not only a namespace that publishes rules. It may become a persistent constitutional actor capable of establishing participation, making collective decisions, and delegating bounded authority without acquiring ownership over its members’ identities.

Collective authority must remain reconstructable from attributable event history.

### 16.1 Governance procedures

Ion does not prescribe one voting method.

A community constitution may use:

* one-member-one-vote;
* consent or consensus;
* supermajority procedures;
* elected representation;
* revocable delegation;
* sortition;
* civic juries;
* multi-chamber procedures;
* affected-party review;
* professional or safety panels;
* combinations of these.

Every binding decision must reference a signed and versioned governance procedure.

A procedure may declare:

```text
procedure_identifier
constitution_version
decision_scope
proposal_creation_rule
proposal_amendment_rule
proposal_freeze_rule
eligibility_rule
electorate_snapshot_rule
opening_conditions
closing_conditions
local_finality_rule
participation_privacy_mode
delegation_rule
quorum_rule
approval_rule
tie_rule
conflict_and_recusal_rule
challenge_window
outcome_certifiers
ratification_rule
execution_capability_template
review_or_sunset_rule
```

Once participation begins, the proposal, electorate, eligibility rule, decision rule, privacy mode, and challenge route cannot be silently changed.

A valid change creates a new procedure version or a new decision round.

### 16.2 Decision lifecycle

A binding community decision may produce an attributable history such as:

```text
proposal created
→ proposal amended
→ evidence and objections submitted
→ conflicts disclosed
→ proposal frozen
→ electorate snapshotted
→ participation opened
→ ballots, consents, delegations, or panel findings submitted
→ participation closed
→ outcome attested
→ outcome challenged
→ challenge resolved
→ decision ratified
→ bounded capability activated
→ action executed
→ execution audited
→ decision reviewed, renewed, recalled, remedied, or sunset
```

A tally or outcome attestation is not itself constitutional ratification.

Ratification is not itself execution.

Execution must refer to a valid, unexpired capability derived from the ratified result.

### 16.3 Authority lineage

Every binding collective act should expose a reconstructable authority lineage:

```text
community genesis
→ applicable constitution
→ governance procedure
→ membership and assurance rules
→ decision-specific standing
→ electorate snapshot
→ accepted participation
→ outcome
→ challenge resolution
→ ratification
→ capability
→ execution receipt
```

A verifier should be able to determine:

* which constitution applied;
* which procedure was used;
* who or what was eligible;
* whether the procedure changed;
* how the result was produced;
* whether unresolved challenges remained;
* what capability was activated;
* whether the capability permitted the eventual action;
* whether the capability had expired, been recalled, or exceeded.

This is the collective equivalent of provenance.

### 16.4 Separation of civic powers

Ion treats the following as distinct capabilities:

* admitting members;
* issuing assurance;
* defining standing;
* creating proposals;
* freezing proposal text;
* administering participation;
* counting or evaluating submissions;
* certifying an outcome;
* reviewing challenges;
* ratifying constitutional validity;
* activating execution authority;
* executing an authorised action;
* auditing execution;
* hearing appeals.

The same person or body may hold several capabilities where a constitution permits it. Their concentration must remain visible, and no implementation may collapse them into an unexplained administrator status.

### 16.5 Deliberation, dissent, and institutional learning

A decision record should be able to preserve:

* the exact proposal history;
* the problem it claimed to address;
* evidence and citations;
* affected-party submissions;
* expert attestations;
* financial and personal conflicts;
* arguments for and against;
* forecasts and impact assessments;
* translations and accessibility versions;
* majority reasoning;
* minority reports;
* unresolved uncertainties;
* challenges;
* implementation outcomes;
* later reviews.

AI may help summarise, translate, compare prior decisions, identify missing evidence, and generate counterarguments.

An AI output does not become the will of the community unless explicitly adopted through the applicable procedure.

A procedurally valid result does not become an assertion of universal truth.

### 16.6 Open and secret participation

A procedure must declare whether participation is:

* publicly attributable;
* pseudonymous;
* confidential to designated administrators;
* secret but verifiable;
* delegated;
* performed by a selected panel.

The procedure must state which properties it provides and which it does not, including:

* eligibility verification;
* duplicate-participation resistance;
* ballot or submission secrecy;
* public auditability;
* recountability;
* receipt-freeness;
* coercion resistance;
* unlinkability across decisions or communities.

Ion must not describe a mechanism as private, secret, democratic, or coercion-resistant without stating its actual guarantees and assumptions.

Remote cryptography cannot eliminate physical coercion. It can avoid falsely claiming that encryption alone solved it.

### 16.7 Democratic Community Profile

Ion supports communities with different constitutional forms. It does not force every community to call itself democratic.

A community claiming Ion Democratic Community Profile conformance should satisfy at least:

* a public and versioned constitution;
* transparent membership and franchise rules;
* equal baseline vote weight among members of the relevant one-person-one-vote electorate;
* no purchase of baseline political authority through money or infrastructure;
* advance notice of binding decisions;
* immutable proposal text at participation opening;
* a declared quorum and approval rule;
* an auditable count or outcome process;
* a challenge, recount, or review route;
* appeal before loss of fundamental membership rights;
* expiring and recallable offices;
* declared emergency powers with automatic expiry;
* preservation of dissent and minority reports;
* practical exit, export, and constitutional fork rights.

The profile does not require simple majority voting. Consent, sortition, delegation, chambers, and other procedures may conform where their rules remain explicit, accountable, and contestable.

### 16.8 Finality, remedy, and irreversible action

A decision may be challenged:

**Before finality**  
The process can be stayed, recounted, corrected, or prevented from activating authority.

**After finality but before execution**  
The resulting capability can be suspended or revoked under the applicable procedure.

**After execution**  
The protocol cannot pretend the external action never occurred.

Later review may record:

* invalidation;
* removal from office;
* repayment obligation;
* compensation;
* disciplinary action;
* a replacement decision;
* institutional learning.

The invariant is:

> **Later review may change the present constitutional status of a decision, but it must not erase the historical fact that the decision and any resulting execution occurred.**

# 17. Offices, succession, and constitutional continuity

### 17.1 Offices

An office is a named, human-readable bundle of attenuating capabilities.

An office definition should declare:

```text
office_identifier
constitutional_basis
permitted_actions
scope
term
appointment_or_selection_procedure
acceptance_requirement
delegation_limit
conflict_and_recusal_rules
recall_rule
suspension_rule
succession_rule
emergency_replacement_rule
expiry
```

No office remains valid indefinitely by default.

No named founder, donor, family, company, provider, or original key receives permanent exceptional authority merely through historical precedence.

### 17.2 Controller succession

Community identity must survive:

* replacement of all officeholders;
* rotation, compromise, or loss of controller keys;
* departure, incapacity, or death of founders;
* provider failure;
* implementation replacement;
* constitutional amendment.

A community requires a constitutional path for recovering from the loss or compromise of all current controllers. The path must be difficult enough to resist seizure and possible enough to prevent institutional death.

Emergency authority must be narrow, attributable, and self-expiring unless ratified through the ordinary constitutional procedure.

### 17.3 Constitutional continuity

Constitutional amendment, cryptographic migration, namespace fork, merger, succession, and dissolution are represented through new attributable events.

Old records are never silently assigned new meanings.

A community should be able to replace:

* cryptographic suites;
* controllers;
* governance procedures;
* providers;
* clients;
* officeholders;
* implementation languages;

without replacing its identity or fabricating a new history.

### 17.4 Cryptographic and semantic migration

When an algorithm becomes weak, Ion does not rewrite the old event. It adds continuity attestations under a new suite.

A migration package should preserve:

* the original bytes;
* the original schema;
* the old verification rules;
* known-valid fixtures;
* known-invalid fixtures;
* a machine-readable interpretation;
* a plain-language interpretation;
* the new algorithm identifiers;
* independent migration attestations;
* the relationship between old and new authority.

A signature can remain mathematically valid while future implementers have forgotten what its fields meant. Semantic preservation is therefore part of continuity, not merely documentation.

### 17.5 Fork, merger, and dissolution

A community may:

* fork into several descendants;
* merge with another community;
* join or leave a federation;
* dissolve while preserving an archive;
* designate an archival successor.

Where a community forks, both descendants may preserve the shared public lineage. Neither may claim inherited private consent or exclusive succession without the required procedure.

Control over non-copyable assets such as money, property, contractual obligations, private archives, domain names, and physical infrastructure requires declared partition or dispute procedures. Forkability of public records does not duplicate material assets.

### 17.6 The dead hand of founders

A constitution must remain capable of explaining why it binds present members.

Historical authorship deserves attribution. It does not create eternal rule by ancestors.

Founder privileges, vetoes, reserved offices, or guardian powers should expire unless deliberately renewed under a valid procedure available to later members.

# 18. Collective resources and treasury authority

A community that can vote but cannot govern material resources possesses only partial agency.

Ion does not become a universal payment ledger. It represents the authority and accountability surrounding collective resources.

A community may record:

* budgets;
* grants;
* procurement;
* employment;
* community-owned infrastructure;
* donated capacity;
* common archives;
* physical assets;
* expenditure limits;
* contractual commitments;
* receipts;
* audits;
* conflicts of interest.

The actual transfer may occur through ordinary banks, cash, cooperatives, public payment systems, future networks, or other adapters.

Ion should make it possible to determine:

* who authorised the commitment;
* under which budget, constitution, and decision;
* which provider or contractor received it;
* what was promised;
* which capability permitted the action;
* what evidence shows performance;
* who audited the outcome;
* what remedy exists after failure or fraud.

A treasury capability should be bounded by:

```text
resource_or_account_reference
maximum_amount_or_resource_mass
permitted_purpose
eligible_counterparties
procurement_rule
approval_threshold
effective_period
reporting_requirement
audit_route
revocation_reference
parent_authority
```

Election, proposal, and institutional funding may also be disclosed. Preventing token-weighted voting does not prevent wealthy actors from financing campaigns, dominating information channels, or subsidising favourable infrastructure. Ion cannot eliminate influence, but it can make material influence more attributable.

# 19. Inter-community compacts, federations, and disputes

Civil society cannot scale through isolated namespaces alone.

Communities may establish relationships such as:

* mutual recognition of membership or assurance credentials;
* shared infrastructure;
* joint archives;
* resource-sharing agreements;
* federated assemblies;
* delegated representation;
* treaties and compacts;
* shared emergency procedures;
* arbitration;
* sanctions;
* withdrawal;
* dispute appeals.

These remain relationships between sovereign namespaces rather than the automatic creation of one mandatory global government.

A community may accept another community’s assurance for one joint decision without learning members’ legal identities or accepting the other community’s authority in unrelated matters.

A federation may use several chambers, for example:

* one representing individual eligible participants;
* one representing constituent communities.

Delegates hold narrow, time-limited mandates. A federation cannot silently acquire ownership of members’ identities, internal constitutions, or treasuries.

A compact should declare:

```text
participating_communities
purpose
recognised_credentials
delegated_capabilities
resource_commitments
decision_procedure
dispute_process
review_period
withdrawal_rule
asset_and_archive_treatment
expiry_or_renewal
```

Withdrawal creates an attributable event. It does not rewrite the period during which the compact was valid.

# 20. Provider decomposition

Ion defines provider capabilities rather than one monolithic server role.
A deployment may offer several capabilities, but the protocol keeps them conceptually separate. This original functional separation remains foundational.
### 20.1 Relay provider
A relay:
* receives signed events;
* verifies basic protocol validity;
* issues receipt attestations;
* forwards or makes events retrievable;
* supports subscriptions;
* applies rate and quota controls.
A relay does not own the identity.
### 20.2 Blob provider
A blob provider:
* accepts content-addressed bytes;
* verifies digest and length;
* returns retrieval information;
* may support chunking and multipart upload;
* must not alter a blob while claiming the same digest.
### 20.3 Custody provider
A custodian:
* agrees to retain an event or blob for a stated duration;
* issues a signed custody receipt;
* responds to audit challenges;
* may serve directly or merely preserve.
### 20.4 Serving provider
A serving provider delivers records or media on request.
Serving is separate from custody.
A provider may preserve something without making it generally browseable.
### 20.5 Classification provider
A classifier inspects eligible content and issues signed descriptive attestations.
It may be:
* an open model;
* a proprietary model;
* a local model;
* a human reviewer;
* an expert organisation;
* a hybrid system.
### 20.6 Policy provider
A policy evaluator applies a versioned policy to classification attestations and context, producing a signed action decision.
### 20.7 Human review provider
A review provider handles escalations or appeals and issues signed review events.
It may be independent from the original host.
### 20.8 Index provider
An indexer makes eligible public records searchable or browseable.
It constructs a view of the network but does not modify underlying records.
### 20.9 Ranking provider
A ranker orders references into feeds.
It should return ranked references, not acquire ownership of the user’s identity, archive, or social graph.
### 20.10 Placement coordinator
A placement coordinator matches availability requests with eligible custodians and detects replication deficits.
The first version may use a trusted coordinator.
Later versions should permit competing coordinators.
### 20.11 Directory provider
A directory helps clients discover providers and signed manifests.
The initial network may use a manually approved static directory.
Permissionless global registration should not be attempted until Sybil and trust-boundary questions are better understood.
### 20.12 Settlement or payment coordinator
A future payment coordinator may help a user pay several chosen providers through one interface.
This is optional and replaceable.
It is not part of the permanent event ontology and must not become a mandatory economic gateway.
Any coordinator must disclose:
* each provider receiving funds;
* the amount paid to each provider;
* any conversion or payment-processing cost;
* the coordinator’s own fee;
* whether any provider paid for placement;
* whether the coordinator has financial conflicts.
Experience must work without one particular payment coordinator.
### 20.13 Sponsorship provider
A sponsorship provider may fund service allowances for:
* community members;
* students;
* residents;
* customers;
* public-interest publishers;
* people unable to pay.
Sponsorship grants access to a service allowance.
It does not transfer ownership of identity, authorship, private communication, or unrelated activity to the sponsor.
### 20.14 Provider bundles
A provider may offer a simple package containing:
* relay;
* storage;
* moderation;
* indexing;
* support.
This is useful for ordinary users who do not want to assemble every component independently.
The bundle must disclose:
* the provider responsible;
* included functions;
* subcontracted functions;
* pricing or sponsorship;
* retention terms;
* exit process;
* component replacement options.
A convenient bundle must not become a disguised home server.

### 20.15 Civic service providers

Ion Civic may use specialised service providers, including:

* assurance or witness coordinators;
* participation administrators;
* ballot or consent collection services;
* tally or outcome certifiers;
* translation and accessibility services;
* constitutional reviewers;
* execution auditors.

These are replaceable capabilities, not mandatory global offices.

A paid civic provider’s output becomes effective only where the applicable constitution and procedure recognise its capability. Payment alone does not grant constitutional authority.

A community may perform all civic functions locally without contracting a remote provider.

# 21. Institutional roles

### 21.1 Ion Commons
Ion Commons is the named steward of the shared protocol foundation.
Its responsibilities include:
* maintaining specifications;
* governing core registries;
* publishing conformance tests;
* coordinating security review;
* maintaining reference implementations;
* holding trademarks and certification marks;
* documenting protocol decisions;
* supporting independent implementations;
* protecting constitutional, economic, civic, and continuity invariants;
* maintaining signed, versioned, mirrorable, and forkable registries;
* supporting clean-room independent verification and semantic conformance.
Ion Commons does not automatically own:
* user relationships;
* provider relationships;
* provider revenue;
* hosted content;
* moderation services;
* ranking services;
* all network transactions.
Ion Commons should remain financially viable by being paid for work it actually performs.
### 21.2 Experience
Experience is a first-party Ion client and interface.
It helps users:
* create and manage identities;
* communicate;
* understand provider choices;
* inspect policies;
* select simple provider bundles;
* replace individual provider functions;
* see sponsorship and pricing;
* verify records;
* manage communities;
* inspect authority lineages, proposals, standing, and provider relationships;
* view diagnostics.
Experience is not the protocol.
It must not become the compulsory economic intermediary for the protocol.
Experience should remain a complete and usable client for core Ion participation.
It may charge for work specific to Experience, such as:
* specialised organisational workflows;
* advanced administration;
* professional support;
* commissioned integrations;
* deployment assistance;
* custom accessibility work;
* training;
* institution-specific dashboards.
It must not charge users to:
* own their identity;
* verify records;
* export their data;
* change provider;
* use another compatible client;
* escape Experience.
### 21.3 Independent providers
Independent providers supply infrastructure and services under their own identities and terms.
They may be:
* individuals;
* cooperatives;
* communities;
* universities;
* councils;
* nonprofits;
* commercial businesses;
* public institutions;
* informal local networks.
They contract directly with:
* users;
* communities;
* organisations;
* sponsors.
Experience may help users understand the arrangement, but it must not disguise the actual provider.
### 21.4 Ion-operated provider
Ion Commons or a controlled operating entity may run an optional provider.
That provider must:
* publish the same manifest as competitors;
* use the same protocol APIs;
* pass the same conformance tests;
* permit migration;
* maintain separate accounting;
* receive no hidden protocol privilege;
* not be the only provider Experience can use.

### 21.5 Community institutions

A community may establish internal institutions such as membership bodies, review panels, assemblies, councils, auditors, treasurers, or civic juries.

These institutions are not new protocol primitives. They are identities, procedures, and bounded capabilities expressed through signed events.

### 21.6 Protocol governance is not community governance

Ion Commons’ stewardship of the Ion specification is distinct from a community’s use of Ion Civic.

The availability of civic primitives does not make Ion Commons decentralised by declaration. Ion Commons remains the named initial steward until independent implementations, providers, communities, security reviewers, and constituencies exist and can participate meaningfully.

# 22. Provider manifests and service transparency

A provider publishes a signed, versioned manifest describing:

```text
provider_identity
operator_identity
endpoints
offered_capabilities
supported_protocol_versions
supported_profiles
jurisdictions
content_policies
retention_limits
maximum_object_sizes
quota_or_pricing
sponsorship_terms
billing_principal
moderation_policy_references
classifier_references
appeal_routes
custody_guarantees
availability_audit_references
operator_disclosures
upstream_dependencies
exit_and_migration_process
```

Clients should be able to compare providers before using them.

A significant policy or service change creates a new manifest version rather than silently replacing the old one.

Experience may warn users when a provider changes:

* pricing;
* retention;
* jurisdiction;
* moderation rules;
* data use;
* ownership;
* service dependencies;
* supported protocol versions or profiles;
* exit conditions.

A provider’s availability history should be presented through references to signed audit or observation attestations, not merely through the provider’s own unsupported claim.

Financial contribution to Ion Commons is not part of the provider’s core technical manifest. A separate, attributable contribution attestation or sustaining-provider designation may exist, but it must remain visibly distinct from compatibility, security, availability, or conformance.

Provider comparison must not become covert pay-for-placement.

If Experience displays sponsored listings, they must be visibly labelled and separable from compatibility, quality, or independent audit information.

# 23. Names, directories, registries, and conformance roots

Cryptographic identifiers are stable, but humans do not naturally recognise hashes.

Ion therefore distinguishes identity from naming.

### 23.1 Human-readable names

A human-readable name is a contextual, contestable label issued within a naming system.

A person may be known as:

```text
River
within Ion Commons

River Example
under a verified organisational directory

river@example.org
through a domain-linked naming provider
```

Clients should reveal the source of the label rather than flattening every naming claim into one global truth.

There is no mandatory universal `@name` registry.

### 23.2 Directories

A directory helps clients discover providers, communities, names, or signed manifests. It constructs a view; it does not create underlying identity validity.

Permanent rules:

* directories are replaceable views;
* communities and users can carry their own trusted lists;
* several directories may coexist;
* directory inclusion does not create protocol authority;
* exclusion from one directory is not exclusion from Ion;
* directory criteria, conflicts, and appeal routes are inspectable;
* directory data is signed and versioned where it asserts authority-sensitive facts.

### 23.3 Ion Commons registries

Ion Commons may maintain registries for:

* protocol versions;
* event kinds;
* extension identifiers;
* conformance profiles;
* reference fixtures;
* certification marks;
* known security advisories.

These registries should be:

* signed;
* versioned;
* mirrored;
* historically inspectable;
* forkable;
* governed through public criteria.

Use of an Ion Commons trademark or certification mark is not required to perform independent cryptographic verification or implement the royalty-free specification.

### 23.4 Conformance root

Conformance is ultimately testable behaviour, not organisational permission.

A standards body may certify, publish results, or protect a mark. It must not become the protocol’s compulsory app store, identity issuer, provider directory, or update server.

# 24. Client integrity, signing UX, and protocol upgrades

Signatures protect users only if the client shows them what they are actually signing and verifies what it later displays.

A compromised or deceptive client can:

* substitute a proposal;
* grant a broader capability than displayed;
* change a recipient list;
* publish material the user did not approve;
* lie about verification;
* suppress conflicting history;
* silently downgrade protocol protections;
* present one constitution while signing under another.

Ion cannot make endpoint compromise impossible. It can make substitution, capture, and downgrade more detectable.

### 24.1 High-impact signing

Conformant clients should provide a human-readable signing summary for:

* root-key rotation or recovery;
* device delegation with broad scope;
* constitutional amendment;
* assurance issuance or revocation;
* membership expulsion;
* proposal freeze;
* ballots where the mode permits a local review;
* office appointment or recall;
* treasury and irreversible execution capabilities;
* protocol migration attestations.

The client must permit independent inspection of the exact canonical bytes before signing.

The summary helps the person understand the action. It does not replace the signed bytes as authority.

### 24.2 Build and release integrity

The ecosystem should support:

* signed releases;
* reproducible builds where practical;
* attributable update histories;
* public source for security-critical reference components;
* independent verifier tools;
* several compatible clients;
* bounded and auditable native integrations;
* security advisories linked to affected versions.

### 24.3 Protocol negotiation and downgrade resistance

Protocol-version and profile negotiation must be authenticated.

A client should reject silent downgrade to a version that lacks a required security, authority, or privacy property.

A provider may refuse an unsupported version. It must not misrepresent a downgraded interaction as satisfying the stronger profile.

### 24.4 Constitutional change is not an app update

A client release may implement a newly ratified protocol or community constitution. It cannot make a constitutional change binding merely by shipping new software.

Old event meanings are never silently redefined by an application update.

# 25. The content model

Every published item has two layers.
### 25.1 Signed event envelope
The event states:
* who authored it;
* which device signed it;
* where it belongs;
* what it refers to;
* which blobs constitute the content;
* intended audience;
* retention request;
* relationships;
* warnings or declarations;
* relevant capability proofs.
### 25.2 Payload and representations
The payload consists of one or more content-addressed blobs.
Large files may be divided into chunks.
A manifest describes:
media_type_claim
total_byte_length
digest_algorithm
root_digest
chunks
representations
encryption_state
derivation_information
Media may have several representations:
* original source;
* compact delivery version;
* thumbnail;
* preview;
* audio-only version;
* progressively loadable segments;
* accessibility representation.
A host may create a transcode, but it cannot claim that the transcode is the author’s original.
A derived representation must identify:
* its source;
* its producer;
* its transformation;
* its digest.
The author determines:
* which representation is canonical;
* which representations should be preserved under an availability commitment.
Identical blobs may be deduplicated without changing authorship.
Quoting or embedding existing content does not require uploading identical bytes again.

# 26. Resource mass

Ion should not impose a simplistic moral penalty on video, audio, or images.
It should account for actual resource consumption.
A record’s resource mass may be derived from:
stored_bytes
× replication_level
× retention_duration
+ expected_delivery
+ processing
+ transcoding
+ moderation_or_audit_cost
A compressed two-minute video may use fewer resources than a vast uncompressed image archive.
The protocol should measure actual costs rather than declaring one medium intrinsically undesirable.
The user-facing effects remain aligned with the original goal:
* larger material consumes more capacity;
* longer retention consumes more capacity;
* additional replicas consume more capacity;
* inefficient representations are discouraged;
* deduplication is rewarded;
* efficient codecs are rewarded;
* thumbnails reduce unnecessary transfer;
* progressive delivery reduces waste.
Resource mass is a neutral measurement.
It is not an invoice from Ion Commons.
Each provider may use resource mass to:
* enforce a free quota;
* calculate a direct price;
* allocate cooperative capacity;
* honour a community sponsorship;
* apply donated infrastructure;
* decide whether to accept custody.
Experience may calculate and explain resource mass, but it must not falsely represent third-party capacity as its own.
For v0:
* calculate resource mass;
* display it;
* use fixed provider quotas;
* do not build a market.
Potential later settlement methods include:
* free community allowances;
* direct ordinary-currency payments;
* donated capacity;
* cooperative credits;
* institutional subsidies;
* earned storage credits;
* viewer-supported delivery;
* public-interest custody funding.
No speculative cryptocurrency is required.

# 27. Retention and availability

Ion must not promise physical impossibilities.
The honest availability principle is:
Every eligible record with a provider-funded, user-funded, sponsor-funded, donated, or quota-backed availability commitment should receive its declared independent custody target.
A signature alone does not create free permanent storage.
A publication may request:
retention_duration
replica_target
operator_diversity_target
delivery_class
maximum_resource_units
canonical_representations
A record does not become durable merely because one relay acknowledged it.
It becomes durable when enough eligible custodians issue signed receipts.
Suggested retention classes are:
Ephemeral
No long-term guarantee beyond a stated short period.
Durable
A defined number of custodians agree to preserve the material for a defined term.
Archival
The material receives stronger replication, operator diversity, geographic diversity, and longer retention.
These are provider commitments, not metaphysical guarantees.
### 27.1 Direct service relationship
The availability commitment is made by the custodian actually supplying the service.
The user, community, or sponsor should be able to see:
* who accepted custody;
* who funded it;
* what was promised;
* for how long;
* which representations are covered;
* how to migrate.
Ion Commons does not become the hidden counterparty merely because the commitment is expressed using Ion.
### 27.2 Custody receipts
A custody receipt may state:
custodian_identity
event_or_blob_identifier
accepted_representations
retention_start
retention_end
service_class
audit_method
operator_disclosure
sponsor_or_contract_reference
signature
A client can distinguish:
* a record that exists only locally;
* a record accepted by one relay;
* a record held by two independent custodians;
* an archival record with stronger commitments.
### 27.3 Audits and repair
Custodians should periodically demonstrate retrievability.
For v0, an audit may request random blobs and verify:
* correct bytes;
* correct digest;
* acceptable response;
* valid custody term.
If a replica disappears, a placement coordinator seeks a replacement eligible custodian.
Later versions may use:
* stronger proof-of-possession;
* sampling;
* automated deficit markets;
* richer service histories.
### 27.4 Independent operators
Cryptography alone cannot prove that ten servers are controlled by ten independent operators.
One company can generate ten provider identities.
Initially, operator independence should be established through:
* manual verification;
* transparent disclosures;
* a static directory;
* deployment across unrelated infrastructure providers.
Later, competing trust registries and organisational attestations may help.
The protocol must not pretend the Sybil problem has been solved.
### 27.5 Selective hosting
Hosts choose their content mix through published policies.
A host may agree to:
* store and serve;
* store but not index;
* serve only by direct reference;
* index but not recommend;
* preserve only a compact representation;
* reject custody.
These choices must remain distinct.
A refusal to recommend is not deletion.
A refusal to index is not necessarily a refusal to serve.
A refusal by one host is not universal invalidation.
### 27.6 Blind custody
A future mechanism may divide encrypted content into erasure-coded shards so custodians preserve recoverability without holding a complete intelligible object.
This may improve resilience, but it does not automatically remove legal responsibility.
Blind custody is a research direction, not part of v0.
### 27.7 Deletion and retraction
An author may issue a signed retraction.
Compliant providers may:
* stop serving the payload;
* stop indexing it;
* remove their stored copy;
* retain a minimal retraction marker;
* preserve legally required audit information.
Ion must tell users the truth:
Public data already downloaded by another person cannot be guaranteed to disappear from every machine.
Retraction is a signed change in the author’s intended public state, not magical erasure.

Authority-sensitive records such as identity continuity, constitutions, governance procedures, electorate commitments, outcome attestations, ratifications, office succession, and execution receipts may warrant stronger custody targets than ordinary feed material.

Stronger durability does not imply that all underlying personal evidence should be retained. Public accountability and private minimisation are separate design requirements.

# 28. Privacy and data minimisation

Ion treats privacy as minimisation as well as encryption.

The permanent principle is:

> **Durability is not the default moral treatment of every piece of data. Preserve what requires durable accountability; reveal and retain no more than the claimed procedure requires.**

This implies:

* raw personhood-verification evidence should not be permanently public by default;
* ballot-linking material requires explicit retention or destruction rules;
* proof of current membership need not expose an entire membership history;
* proof of uniqueness in one decision should not become a cross-community identifier;
* private relationships should not be reconstructed from a mandatory public social graph;
* public hashes of private material must not accidentally become reusable correlation identifiers;
* routing, assurance, voting, membership, and recovery metadata should be minimised;
* data disclosure should be scoped to the verifier and purpose where practical;
* a retraction, expiry, or deletion event must honestly describe what it can and cannot cause.

### 28.1 Long-term privacy

Encrypted data retained indefinitely may become readable after cryptography weakens. Re-encrypting one surviving copy does not erase earlier copies.

The long-term civic record should preserve enough evidence to verify procedure, eligibility-set commitment, outcome, challenge, and ratification without preserving an eternal public map of who privately supported whom.

### 28.2 Consent and relationship privacy

A statement by A that B is a colleague, member, supporter, guardian, or delegate remains A’s claim unless the relevant relationship is accepted or constitutionally authorised.

Systems should avoid making third-party claims discoverable as if the named person had consented.

### 28.3 Private computation

On-device classification, private credential presentation, encrypted ballots, and selective-disclosure proofs may reduce disclosure. They do not remove the need to disclose assumptions, metadata exposure, coercion limits, or compromise risks.

# 29. Moderation architecture

Moderation is a plural system of signed judgements.
It is not one hidden platform verdict.
The three central moderation records are:
1. classification attestation;
2. policy decision;
3. review or appeal decision.
These remain separate.
Payment to a moderation provider does not make that provider’s judgement universal.
Financial contribution to Ion Commons does not entitle a provider to favourable policy treatment.

# 30. Classification attestations

A classifier describes what it believes is present.
Example:
graphic_injury: likely
personal_address: detected
targeted_threat: uncertain
political_advocacy: present
documentary_context: likely
A classification attestation contains:
classifier_identity
model_or_reviewer_identifier
model_version
classification_schema_version
input_record
evidence_references
category_outputs
uncertainty
inference_settings
created_time
signature
The classifier does not directly decide that a record must be erased.
Different classifiers may disagree.
A host may:
* trust several classifiers;
* require agreement for high-impact actions;
* use a community-specific classifier;
* send uncertainty to human review.
The ontology preserves:
A model output is an attributed claim, not universal truth.

# 31. Host policy decisions

A host, community, or user policy consumes relevant attestations and selects an action.
Possible actions include:
accept
serve_normally
serve_with_label
disable_autoplay
require_deliberate_click
age_restrict
exclude_from_public_search
exclude_from_recommendation
quarantine
send_to_human_review
refuse_custody
refuse_service
report_where_legally_required
A policy decision contains:
decision_issuer
target_event
policy_identifier_and_version
input_attestations
context
action
reason_codes
human_or_automatic_origin
appeal_route
creation_time
signature
The original authored event remains unchanged.

# 32. Conversational policy design

Hosts should be able to describe moderation boundaries conversationally to an AI system.
Natural-language prompts must never become the authoritative policy by themselves.
The safe process is:
Host describes desired boundary
→ AI drafts restricted Policy IR
→ policy is tested against examples
→ host reviews exact compiled rules
→ human signs and activates version
→ decisions reference that immutable version
A policy might express:
WHEN
  personal_address_probability >= 0.85
THEN
  quarantine
  require_human_review

WHEN
  graphic_injury_probability >= 0.70
  AND documentary_context_probability >= 0.60
THEN
  serve_with_warning
  disable_autoplay

WHEN
  credible_targeted_threat_probability >= 0.80
THEN
  urgent_human_escalation
The Policy IR must be:
* declarative;
* deterministic over explicit signed inputs;
* versioned;
* inspectable;
* testable;
* bounded in complexity;
* incapable of arbitrary network calls;
* incapable of executing JavaScript, shell commands, or model tools;
* explicit about thresholds and exceptions.
The AI assists the host.
The host signs and accepts responsibility for the compiled policy.
Probabilistic classifiers may supply signed inputs. Once those inputs and context are fixed, the binding Policy IR evaluation must be deterministic. A genuinely human judgement is represented as a human-signed review event, not hidden nondeterminism inside the rule engine.
Conversational compilation should follow, not precede, a proven deterministic rule engine.

# 33. Human review and appeals

Automatic acceptance is appropriate for low-risk, high-confidence cases.
Automatic high-impact rejection requires greater caution.
Hosts should define thresholds for:
* automatic acceptance;
* automatic labelling;
* temporary quarantine;
* human escalation;
* automatic refusal.
Human reviewers issue signed review events rather than editing classifier outputs.
An appeal may be handled by:
* the original host;
* a community body;
* an independent moderation cooperative;
* a specialist expert;
* a multi-reviewer panel.
A host receiving public-interest support may eventually be required by the relevant funding arrangement to offer an external appeal route.
Provider comparison should focus on measurable process rather than ideological scoring:
* appeal reversal rate;
* decision latency;
* unexplained decision rate;
* policy consistency;
* frequency of unannounced changes;
* human escalation rate;
* disagreement among classifiers;
* export reliability;
* migration reliability;
* availability performance.
There is no protocol-wide ideological fairness score.

# 34. Moderation layers

Ion separates four layers.
### 34.1 Protocol validity
Universal technical checks include:
* valid encoding;
* valid signatures;
* hash matches;
* bounded object sizes;
* valid capability proofs;
* no malformed critical extensions;
* no protocol-level resource attack;
* no cryptographic impersonation;
* no hostile executable behaviour in protocol structures.
This is the narrowest and most objective layer.
### 34.2 Jurisdictional policy
Hosts publish the jurisdictions under which they operate and the legal restrictions they apply.
A record may be available in one jurisdiction and refused in another.
One host’s legal restriction must not silently become global protocol truth.
### 34.3 Host and community policy
Hosts decide which services they provide.
Communities decide what participation they permit within their namespaces.
A community may remove someone’s publishing capability inside that community.
It cannot erase the person’s identity from Ion.
### 34.4 User policy
Users may apply their own moderation lenses.
A user may choose:
* a family-safe lens;
* documentary exceptions;
* anti-harassment classification;
* political-content controls;
* several classifiers whose outputs must agree;
* permissive direct retrieval with strict autoplay controls.
Moderation becomes composable rather than purely territorial.

# 35. The narrow network floor

A global content-exclusion floor is dangerous because it can become a universal censorship mechanism.
For the initial protocol, the universal floor should cover:
* technical invalidity;
* protocol attacks;
* cryptographic impersonation;
* hostile resource exhaustion.
Legal and cultural content rules should remain host- and jurisdiction-relative.
Any future network-wide content floor must require:
* explicit enumeration;
* constitutional amendment;
* public threat analysis;
* adversarial review;
* delayed activation;
* transparent implementation;
* practical forkability.
It must never be expanded by changing an AI prompt.

# 36. Preventing host autocracy

Host competition is useful but insufficient.
Ion constrains host power through structure:
* identity remains user-owned;
* users may publish through several relays;
* records remain signed by authors;
* social relationships remain portable;
* users may switch providers without changing public identity;
* host policies are signed and versioned;
* moderation actions are inspectable;
* independent appeals are possible;
* ranking remains separate from storage;
* public records may have multiple custodians;
* providers cannot block export through proprietary formats;
* clients may compare how different policies treat a record;
* community membership does not transfer identity ownership;
* payment to one provider does not make that provider the user’s permanent home;
* ending a service arrangement does not invalidate authored history.
A host becomes one contractor among several rather than a country.

Ion also constrains hidden infrastructural sovereignty:

* directories are replaceable views rather than compulsory roots;
* clients may verify records without contacting Ion Commons;
* protocol updates cannot silently redefine prior authority;
* unknown profile semantics cannot grant authority;
* catastrophic exit must work without the original provider, app installation, or directory;
* civic power remains traceable beyond provider database roles.

# 37. Public, community, and private lanes

Ion must not force one communication model across fundamentally different privacy conditions.
### 37.1 Public publication
Public records are:
* signed;
* retrievable by reference;
* eligible for indexing;
* eligible for host-side classification;
* available under explicit retention and custody terms.
### 37.2 Community publication
Community records are published inside a namespace and require relevant capabilities.
A community may control:
* membership;
* publishing;
* replies;
* invitations;
* moderation;
* visibility;
* indexing;
* governance;
* sponsorship allowances.
The underlying authorship and integrity remain cryptographic.
### 37.3 Private communication
Private messages require end-to-end encryption.
Relays may see routing metadata and ciphertext, but should not receive plaintext.
Private communication cannot honestly use the same server-side moderation system as public content.
A host cannot classify encrypted plaintext it cannot see.
Private safety instead relies on:
* recipient-controlled permissions;
* invitations and capabilities;
* rate limits for unknown senders;
* blocking and muting;
* optional on-device classification;
* group administration;
* consensual reporting;
* cryptographically verifiable report capsules.
A report capsule allows a recipient to reveal selected messages and verification material without revealing an entire conversation.
Established group-encryption protocols should be integrated later rather than inventing new group cryptography.
Private messaging is deferred until public identity, events, capabilities, and provider portability are stable.

### 37.4 Private civic participation

Secret ballots and confidential civic submissions are not ordinary public posts and must not be forced through public publication semantics.

A Civic procedure may use decision-specific credentials, encrypted submissions, threshold decryption, anonymous eligibility proofs, or another reviewed mechanism. The long-term public record should preserve the procedure and result while minimising permanent participant linkage.

Private civic mechanisms remain deferred until public identity, events, capabilities, provider portability, authority lineage, and open attributable decisions are stable.

# 38. Spam, Sybil resistance, and attention

Generating cryptographic key pairs is cheap.
Ion should not make identity scarce through invasive identification or wealth requirements.
Instead:
Identity is cheap. Consuming other people’s attention is constrained.
Possible mechanisms include:
* rate limits;
* unknown-sender inboxes;
* recipient-granted capabilities;
* community invitations;
* recurring postage allowances;
* limited computation;
* cooperative resource credits;
* direct payments;
* community sponsorship;
* delivery limits based on relationships.
A person followed by the recipient needs little or no attention postage.
A stranger sending the same message to fifty thousand people encounters cost or refusal.
Trust remains contextual.
Someone’s reputation as a custodian does not make them an authority on medicine, politics, or personal disputes.
For v0, use:
* invite-only access;
* per-identity quotas;
* per-IP limits;
* maximum upload sizes;
* bounded publication rates;
* manual provider approval.
Do not begin with a universal reputation system.

Attention control and civic uniqueness are different problems.

The v0 attention model constrains unsolicited consumption of other people’s attention without requiring unique-human identity.

Ion Civic may later require scoped assurance for a scarce right such as one vote in one electorate. Such assurance must not become a prerequisite for ordinary identity creation, public authorship, pseudonymous participation, or private communication.

Identity remains cheap. Attention, office, and decision-specific scarce rights may be constrained through different declared procedures.

# 39. Discovery and indexing

Public records may be observed by several indexers.
An indexer:
* reads valid public events;
* resolves relationships;
* constructs searchable views;
* applies its own inclusion policy;
* exposes references and metadata;
* does not modify authored events.
Different indexers may cover:
* one community;
* one region;
* academic material;
* public-interest journalism;
* art;
* local services;
* broad public communication;
* archival material;
* verified organisational channels.
A record may be durable without appearing in an index.
For v0, use a chronological index.
Global search and large-scale graph traversal come later.

# 40. Recommendation and ranking

Recommendation remains separate from identity, storage, and moderation.
A ranking provider takes eligible references and produces an ordering.
It should not acquire ownership over the user’s:
* identity;
* social graph;
* archive;
* provider contracts.
A future feed recipe might say:
Start with identities I follow
Add local public-interest records
Prefer original sources over reposts
Reduce repeated topics
Do not optimise for session length
Include occasional material outside my existing cluster
Use these moderation lenses
Exclude engagement bait
Feed recipes should be:
* signed;
* versioned;
* inspectable;
* replaceable;
* locally runnable where practical;
* combinable by users.
A user should be able to change rankers without changing identity or moving content.
Providers may charge for ranking services they actually operate.
Payment cannot purchase hidden reach inside another user’s feed.
The initial implementation remains chronological.

# 41. AI and algorithm viability

Different hosts will store and index different subsets of content.
This is intentional.
An AI service may operate on:
* content a host is legally and contractually permitted to inspect;
* public records fetched by reference;
* voluntarily submitted moderation examples;
* community test corpora;
* human-reviewed appeals;
* local on-device data that never leaves the device.
The protocol preserves model provenance through signed attestations.
It should record:
* which model;
* which version;
* which policy;
* which evidence;
* which inference settings;
produced a result.
Ion should not require one central training corpus.
Future model improvement may use:
* open provenance-preserving datasets;
* voluntarily contributed examples;
* federated evaluation;
* distributed inference;
* community-specific models;
* independently audited models;
* human-created counterexamples.
Private communication must not be silently used for training.
Model outputs remain replaceable provider results, not permanent protocol truth.

In civic processes, AI may:

* summarise submissions;
* translate and improve accessibility;
* identify unresolved questions;
* compare a proposal with prior decisions;
* generate counterarguments;
* detect procedural anomalies for human review;
* assist with implementation planning.

AI must not silently:

* define who counts as a person;
* alter an electorate;
* change a frozen proposal;
* cast or multiply a human vote;
* determine a binding result outside the declared procedure;
* ratify constitutional validity;
* acquire execution authority merely by producing an output.

Any AI role remains an attributable service or delegated capability.

# 42. Economic architecture

Ion supports several legitimate economic modes without selecting one as universal.
### 42.1 Self-hosted
A person or community may operate its own services.
No payment to Ion Commons is required.
### 42.2 Free provider allowance
A provider may offer a free quota.
The provider determines and publishes its terms.
### 42.3 Sponsored access
A community, university, business, council, foundation, or public institution may sponsor services for users.
The sponsor funds a defined service allowance.
The sponsor does not acquire:
* the user’s identity;
* unrelated records;
* private plaintext;
* universal moderation authority;
* permanent contact rights.
### 42.4 Cooperative provision
Members may jointly fund and govern infrastructure.
Their economic arrangement sits above the protocol and uses Ion capabilities and records where useful.
### 42.5 Direct commercial service
A user or organisation may pay a provider directly for:
* storage;
* relay;
* custody;
* compute;
* moderation labour;
* indexing;
* ranking;
* support;
* contractual guarantees.
The provider supplying the service remains visible.
### 42.6 Institutional procurement
An institution may procure a managed Ion deployment, data residency, support, compliance work, or integrations.
This must remain the same Ion Protocol.
There is no incompatible “Ion Enterprise Protocol.”
### 42.7 Optional payment coordination
A replaceable payment coordinator may later simplify several provider payments.
The coordinator must:
* itemise recipients;
* disclose its fee;
* avoid compulsory use;
* permit export of service relationships;
* avoid hidden provider selection;
* not acquire identity control.
### 42.8 No mandatory protocol fee
Ion Protocol has no mandatory transaction fee.
Ion Commons receives no automatic percentage merely because a communication used Ion.
This protects:
* permissionless implementation;
* provider independence;
* community self-hosting;
* direct user-provider relationships;
* practical forkability.

### 42.9 Civic and institutional services

Communities may directly fund:

* assurance ceremonies;
* accessibility and translation;
* election or consent administration;
* independent counting;
* constitutional review;
* audits;
* community archives;
* execution of approved projects.

The service provider remains visible. Payment does not establish the constitutional validity of its output.

# 43. What is free and what is not

Ion must distinguish protocol rights from remote resource commitments.
### 43.1 Free at the protocol level
No payment to Ion Commons should be required for:
* creating an identity;
* controlling identity keys;
* signing events;
* verifying signatures;
* verifying content hashes;
* exporting records;
* changing clients;
* changing providers;
* self-hosting;
* implementing the specification;
* using the open SDKs;
* inspecting provider manifests;
* checking moderation attestations;
* checking custody receipts;
* maintaining local data;
* leaving Experience;
* inspecting signed governance procedures;
* independently verifying public authority lineages and public decision records;
* implementing the Ion Civic specification.
These are foundational freedoms.
### 43.2 Not universally guaranteed as free
The following consume physical resources or human labour:
* remote storage;
* bandwidth;
* long-term custody;
* large media delivery;
* transcoding;
* hosted AI inference;
* human moderation;
* human appeals;
* operational support;
* service-level guarantees;
* data residency;
* managed recovery.
A provider may make them:
* free;
* sponsored;
* cooperative;
* donated;
* publicly funded;
* paid.
Ion Commons does not decide that universally.
### 43.3 What Experience may charge for
Experience may charge for services it actually creates and supplies, such as:
* specialised organisational software;
* advanced workflow tools;
* custom integrations;
* training;
* professional support;
* deployment assistance;
* commissioned accessibility work;
* organisational dashboards.
Experience must not charge for user sovereignty.
### 43.4 What providers charge for
Providers charge for their own scarce service commitments.
A user should never see:
Pay Ion $10
when the actual service is supplied by several unnamed third parties.
They should see something like:
Relay: Melbourne Commons — sponsored
Custody: Archive Cooperative — $4/month
Safety lens: local on-device model — no remote charge
Feed: Community Chronological Index — free
Ion Commons support: optional donation

Remote assurance administration, confidential ballot infrastructure, human constitutional review, translation, accessibility labour, treasury audit, and long-term civic custody consume resources or labour. They may be community-provided, sponsored, public, cooperative, donated, or paid.

No person should have to pay Ion Commons merely to verify that a public decision or office was authorised.

# 44. End-user mental model

The user-facing model should be simple:
Your Ion ID is yours. Experience is one app. Providers carry, preserve, filter, or organise communication for you. Communities decide through visible rules, and people acting for a community must be able to show their authority. A community may cover service costs, or you may choose and pay a provider directly.
The ordinary user should not need to understand:
* COSE;
* CBOR;
* custody receipts;
* event graphs;
* attenuating capabilities.
Experience may present:
Ion ID
Who the person is across compatible applications.
App
The interface currently being used.
Communication service
The provider carrying and relaying records.
Memory or custody
The provider preserving remote records.
Safety service
The policy and classification arrangement.
Feed
The index or ranking system organising public records.
Sponsor or cost
Who funds each service and what the user pays.
Switch
A clear path to replace a provider.
There should be two levels of configuration.
Simple mode
The user chooses one transparent provider bundle.
Example:
Melbourne Community Network
Includes:
- relay
- standard storage
- community moderation
- chronological feed

Funded by:
RMIT student community

Cost to you:
$0
Advanced mode
The user may replace individual components.
Example:
Relay: Melbourne Commons
Custody: Independent Archive Cooperative
Moderation: Personal Safety Lens
Index: Local Public Feed
Simple onboarding is necessary.
Opacity and captivity are not.

For civic use, Experience may present a layered status without turning it into one score:

```text
Guest
No durable identity or civic assurance required.

Account
Your stable Ion identity and recovery state.

Confirmed Person
A scope-specific uniqueness or presence assurance, with issuer and expiry.

Current Member
Your membership in this community.

Entrusted Duty
Any office or bounded responsibility you currently hold.
```

These states should appear separately. The interface must not imply that a higher state makes the person generally more trustworthy, valuable, or politically important.

Experience may also present:

```text
Community rules
The constitution and procedure currently in force.

Your standing
Why you may participate in this process, and when that standing expires.

Decision
The frozen proposal, eligible participant set, method, deadline, and challenge route.

Authority
What a successful result may authorise—and what it cannot.

Execution
What was actually done, by whom, under which capability.
```

The ordinary user should not need to understand zero-knowledge proofs, threshold signatures, event graphs, or capability calculus to answer: “What am I agreeing to, who may act, and how can this be challenged?”

# 45. Weekly benefits in ordinary life

The protocol’s value should manifest as recurring convenience, trust, and continuity.
Users should not have to think, “I used decentralisation today.”
They should feel:
I can communicate without one app owning this part of my life.
### 45.1 Communication with people
A person can contact friends through stable Ion identities instead of first asking which proprietary application they use.
A friend may change:
* client;
* provider;
* device;
without disappearing from the user’s contacts.
A person can maintain different pseudonymous identities for:
* personal life;
* work;
* public participation;
* sensitive communities.
These identities need not be silently connected.
Files and messages preserve verifiable authorship.
A relay cannot silently replace an attachment and continue presenting the same identifier.
### 45.2 Interaction with businesses
Businesses may operate authenticated organisational channels.
A user can verify that a message was signed by the recognised organisational identity rather than relying solely on a display name or email address.
A business thread may contain:
Appointment booked
→ time changed
→ customer confirmed
→ service completed
→ receipt issued
Important messages preserve:
* issuer;
* time of observation;
* revision history;
* attachment integrity.
This reduces impersonation and makes official communication easier to verify, although it does not make every business claim truthful or legally binding.
A user may revoke a business’s contact capability without changing their wider identity.
The business may change its software provider without forcing customers to install a new app.
A business pays its chosen providers for:
* high-volume delivery;
* official support workflows;
* storage;
* organisational administration;
* integrations.
The recipient does not pay Ion Commons merely to receive the message.
### 45.3 Community participation
A person may join:
* a university society;
* a housing community;
* a cooperative;
* a local civic group;
* a nonprofit;
* a neighbourhood network;
through one of their chosen Ion identities.
They can inspect:
* current rules;
* past rule versions;
* who had authority to approve changes;
* upcoming events;
* proposals;
* decisions;
* moderation actions;
* appeal routes;
* providers preserving the community’s records.
A moderator may revoke posting permission in that community without erasing the person from the wider protocol.
The community may change hosts without recreating everyone’s identity.
A community may sponsor member infrastructure while retaining no ownership over members’ unrelated Ion activity.
### 45.4 Information control
A person may choose:
* chronological feed;
* friends-first feed;
* local information;
* public-interest sources;
* no autoplay for disturbing media;
* fewer repeated topics;
* original sources over reposts;
* one or more safety lenses.
The user’s feed should not become worse merely to force payment.
Providers may sell ranking services, but they cannot purchase hidden access to users’ attention.
### 45.5 Resilience
A provider outage need not destroy access to records stored elsewhere.
A community host may close without erasing community identity.
A user may lose a phone while retaining recoverable identity authority.
A provider may change policy while users retain the power to leave.
A moderation error may be inspected, appealed, and compared with another provider’s decision.
### 45.6 Cost clarity
A user can see:
* which provider performs each function;
* whether the service is free, sponsored, cooperative, or paid;
* who receives money;
* what service commitment exists;
* how to replace it.
This is an everyday benefit in itself.
The user does not have to discover after years of participation that an apparently free application secretly owned every relationship and dependency.

### 45.7 Collective decisions

A housing community, cooperative, university society, neighbourhood group, or nonprofit can make a decision without relying on an administrator’s private spreadsheet or one company’s poll feature.

A member can see:

* the proposal that was actually decided;
* why they are eligible;
* the applicable rule;
* whether the process is open or secret;
* the result and challenge status;
* the exact authority created;
* whether an office or spending power has expired;
* what was eventually done.

This turns governance from an invisible platform setting into an inspectable community process.

# 46. Publication lifecycle

A public text-and-image publication should flow as follows.
Step 1: Local creation
The user creates content in a compatible client.
The client:
* prepares text;
* compresses or prepares media;
* calculates resource mass;
* creates blob manifests;
* identifies candidate providers;
* displays retention options.
Step 2: Provider and sponsorship resolution
The client determines whether the requested services are:
* covered by a free provider quota;
* sponsored by a community;
* supplied by the user’s existing provider;
* subject to a direct quote.
Experience displays the actual provider.
It does not invent an opaque global Ion charge.
Step 3: Local signing
The client constructs a deterministic event and signs it with an authorised device key.
Root keys never leave user control.
Step 4: Resource reservation
The client requests quota or a service commitment from selected providers.
This prevents unbounded storage work before publication is committed.
Step 5: Blob upload
Content-addressed blobs are uploaded.
Providers verify:
* digest;
* length;
* limits;
* supported representation;
* applicable quota or service commitment.
Step 6: Event submission
The signed publication event is sent to several relays.
Each relay performs technical validation and issues a signed receipt.
Step 7: Classification
Eligible classification providers issue signed attestations.
The same record may receive different assessments.
Step 8: Policy evaluation
Each host applies its own signed policy version.
One host may:
* serve normally.
Another may:
* serve with warning.
Another may:
* provide direct retrieval but exclude it from search.
Another may:
* refuse service.
Step 9: Custody
Selected custodians issue signed retention receipts.
The client shows when the requested target is reached.
Step 10: Indexing
Indexers decide whether to include the record.
Step 11: Ranking
Rankers may order the record according to user-selected recipes.
Step 12: Revision or retraction
The author may issue a signed superseding or retraction event.
Existing records are not silently rewritten.

# 47. Civic decision lifecycle

A binding civic decision should flow as follows.

### 47.1 Procedure selection

The community identifies the applicable constitution and immutable governance procedure version.

The client verifies:

* the procedure issuer and authority;
* supported semantics;
* eligibility rule;
* proposal rules;
* privacy mode;
* opening and closing conditions;
* challenge route;
* possible execution capability.

Unknown critical semantics cause rejection.

### 47.2 Proposal creation and amendment

An authorised proposer creates the proposal. Amendments are new events linked to the proposal history.

Evidence, objections, affected-party submissions, translations, impact assessments, and conflict disclosures remain attributable.

### 47.3 Proposal freeze

Before participation opens, an authorised freeze event identifies the exact proposal bytes and procedure.

A changed proposal requires a new freeze and, where participation has begun, a new decision round.

### 47.4 Electorate or eligible-set snapshot

The procedure determines the applicable membership, assurance, standing, conflicts, and exclusions.

The resulting snapshot or privacy-preserving commitment is signed and challengeable.

### 47.5 Participation opening

An opening event establishes scope-bounded effective time using the procedure’s declared observation or coordination mechanism.

The client shows participants:

* the frozen proposal;
* their standing;
* the method;
* privacy properties;
* deadline;
* challenge route;
* possible authority created.

### 47.6 Participation

Participants submit the applicable record:

* open ballot;
* secret ballot;
* consent or objection;
* delegation;
* panel finding;
* sortition acceptance;
* other declared input.

The system prevents duplicate exercise only within the declared scope and does not create a universal identity registry.

### 47.7 Closure and outcome

Closure occurs under the procedure’s effective-time rule.

Authorised certifiers or deterministic evaluation produce an outcome attestation referencing accepted inputs or commitments.

### 47.8 Challenge and review

Challenges are new signed events. The applicable body may stay the process, order a recount, correct an invalid input set, reject the outcome, or uphold it.

### 47.9 Ratification

Ratification states that the outcome satisfied the applicable constitution and procedure.

It does not create broader authority than the proposal allowed.

### 47.10 Capability activation

A ratified decision activates or authorises a bounded capability with scope, constraints, expiry, delegation limits, and revocation route.

### 47.11 Execution and receipt

The authorised actor executes the decision and issues or obtains an attributable receipt.

External systems may be referenced through adapters. Ion records the authority and evidence without pretending it controls the external world.

### 47.12 Audit, remedy, and sunset

Auditors compare execution with the decision and capability.

A later event may:

* confirm completion;
* identify deviation;
* suspend further authority;
* require remedy;
* trigger recall;
* renew or sunset the decision.

The original history remains intact.

# 48. Example: investigative video

A person publishes a six-minute investigative video containing graphic injury and an accidentally visible home address.
The client performs a local preflight check.
It warns the author about the address.
The author blurs the address but retains the injury because it is relevant evidence.
The client:
* prepares a compact streamable representation;
* retains the requested source representation;
* signs the manifest;
* publishes through several relays;
* requests durable custody.
The user’s journalism cooperative sponsors two months of standard custody.
The author separately contracts with an archive provider for longer preservation.
Independent classifiers issue attestations.
Host A accepts the video with a warning and disabled autoplay.
Host B permits direct retrieval but excludes it from its family-oriented index.
Host C refuses to serve it.
A journalism indexer makes it searchable.
An entertainment ranker ignores it.
Two custodians preserve selected representations.
No host can alter the footage and preserve the same digest.
No single host can erase every contracted copy.
No provider is forced to recommend it.
Ion Commons neither receives nor redistributes the archive payment merely because the content uses Ion.

# 49. Example: community accessibility budget

A housing cooperative proposes spending up to $4,000 to install an accessible entry ramp.

The community’s constitution requires:

* current resident membership;
* one vote per current eligible resident;
* seven days’ notice;
* a frozen proposal before voting;
* simple majority with a minimum quorum;
* disclosure of direct financial conflicts;
* a three-day challenge period;
* two-person approval for expenditure;
* an independent completion receipt.

The lifecycle is:

```text
Proposal created
→ supplier quotes attached
→ affected residents submit accessibility evidence
→ one committee member discloses a family relationship with a bidder
→ proposal amended to exclude that bidder
→ proposal frozen
→ resident electorate snapshotted
→ open attributable ballot held
→ outcome attested
→ no valid challenge remains
→ decision ratified
→ spending capability activated:
   maximum $4,000
   ramp project only
   approved suppliers only
   expires 30 November
   two authorised signers required
→ payment made through the cooperative’s bank
→ contractor completion evidence attached
→ independent accessibility review issued
→ unused authority expires
```

The vote does not make every voter a treasurer. The treasurers cannot spend beyond the capability. The bank transfer is external, but the community can reconstruct why it was authorised and whether the result matched the decision.

If later review finds fraud, Ion can record invalidation, repayment duty, recall, and remedy. It cannot pretend the payment never occurred.

# 50. Ideal designed use cases

Ion is best suited to systems where long-term autonomy, provenance, and verifiability matter.
### 50.1 Decentralised public communities
Local communities, cooperatives, civil-society organisations, and democratic institutions may operate namespaces and policies while remaining interoperable.
### 50.2 Public-interest communication
Journalists, researchers, witnesses, and communities may publish records whose authorship and corrections remain verifiable.
### 50.3 Community archives
Communities may preserve shared records through several custodians without one organisation owning the archive.
### 50.4 Plural social communication
People may communicate through several interfaces and provider arrangements without one frontend owning their identity.
### 50.5 Open knowledge graphs
Claims, evidence, citations, contradictions, and derivations retain attribution.
Knowledge systems can remember why they believe something.
### 50.6 Community-run media
Audio, images, video, and documents may be distributed through providers with different policies while retaining source integrity.
### 50.7 Local-first and intermittent connectivity
Clients may maintain local state, create signed events, and synchronise when infrastructure becomes available.
Delayed publication and revocation rules require further work.
### 50.8 Multiple frontends
Ion is a protocol, not one interface.
Phone, desktop, and web clients may provide different experiences while exchanging the same events.
### 50.9 Authenticated business communication
Businesses may communicate with customers through verifiable organisational identities without forcing customers into a proprietary app.
### 50.10 Public and institutional service channels
Universities, councils, housing providers, clinics, and public institutions may sponsor reliable communication channels while users retain portable identities.

### 50.11 Democratic and cooperative governance

Housing communities, cooperatives, nonprofits, civic associations, unions, mutual-aid networks, and public-interest institutions may use scoped assurance, inspectable procedures, bounded offices, and attributable execution without surrendering identity to one vendor.

### 50.12 Inter-community coordination

Independent communities may form compacts, share infrastructure, recognise limited credentials, delegate representatives, and withdraw without merging into one mandatory sovereign platform.

### 50.13 Constitutional and institutional memory

An institution can preserve not only what it decided, but which constitution, electorate, evidence, dissent, challenge, and authority produced the action.

# 51. Constitutional invariants

The following are constitutional red lines. They override examples, defaults, product convenience, provider policy, and provisional mechanisms.

1. **Identity is user-owned.** A provider cannot confiscate or revoke the underlying identity.
2. **Authored records are immutable and signed.** Edits, corrections, retractions, and remedies are new events.
3. **Content integrity is independently verifiable.** Providers cannot alter a blob while preserving its identifier.
4. **Current state derives from attributable history.** Provider database state is not final authority.
5. **No global blockchain, consensus ledger, clock, or universal timeline is required.**
6. **Authored time, observed time, and effective time are distinct claims.** High-impact authority cannot rely on unexplained timestamp precedence.
7. **Per-signer conflicts are preserved.** Absence of a visible conflict in one provider’s view is not proof that none exists.
8. **Identity, relay, blob storage, custody, moderation, indexing, ranking, settlement, assurance, civic administration, and audit are separable capabilities.**
9. **Users may use several providers simultaneously.**
10. **Changing providers does not require changing identity.**
11. **Portability means recoverability after provider and app disappearance, not merely a proprietary export button.**
12. **Moderation decisions remain separate from the records they judge.**
13. **AI classifications are attributed claims, not universal truth.**
14. **Policies are signed, versioned, inspectable, and deterministic over explicit inputs.**
15. **High-impact moderation may be reviewed and appealed.**
16. **Delegated authority may only remain equal or attenuate.**
17. **Descriptive relationships do not create authority or another person’s consent.**
18. **Unknown extensions and unknown profiles cannot grant authority.**
19. **No mandatory government identity, universal personhood registry, or universal reputation score exists.**
20. **Private plaintext remains at endpoints.**
21. **Private communication is not secretly classified by relays.**
22. **Durability claims require signed custody evidence.**
23. **Storage, serving, indexing, recommendation, and archival preservation remain distinct actions.**
24. **A host’s refusal concerns its own service, not universal erasure or invalidation.**
25. **No cloud vendor, model, payment system, transport, directory, standards body, or cryptocurrency is mandatory to protocol validity.**
26. **Ion never promises permanent storage or permanent deletion where neither can be guaranteed.**
27. **Cloudflare-specific or provider-specific identifiers never appear in core protocol records.**
28. **Every stable core version requires semantic interoperability across independently developed implementations.**
29. **Cryptographic identity, procedural assurance, membership, standing or franchise, office, and reputation are distinct claims.**
30. **Personhood and uniqueness assurance are scoped, purpose-bound, time-bounded, attributable, challengeable, and minimally linkable by default.**
31. **Ordinary Ion identity and communication cannot require entry into a universal personhood registry.**
32. **Procedural standing may reflect presence, continuity, responsibility, affected status, or constitutionally declared eligibility. It cannot be purchased merely through money, tokens, donations, infrastructure, or popularity.**
33. **Ion does not prescribe one universal voting or decision procedure. Binding decisions reference signed and versioned procedures.**
34. **Proposal text, applicable constitution, eligible participant set, decision rule, privacy mode, and challenge route are fixed and identifiable before participation begins.**
35. **Governance procedures may establish scope-bounded finality. They cannot create a universal timeline or authority outside their scope.**
36. **Every binding collective act has a reconstructable authority lineage from constitution through procedure, eligibility, outcome, ratification, capability, and execution.**
37. **Membership administration, assurance, standing determination, proposal control, counting, ratification, execution, auditing, and appeal remain semantically separable capabilities.**
38. **Concentration of civic capabilities in one person, body, provider, or implementation remains visible.**
39. **Collective authority is scoped, attenuating, revocable, and expiring.**
40. **A collective result cannot silently grant authority broader than the proposal and procedure authorised.**
41. **Offices require declared scope, term, appointment process, succession, recusal, recall, emergency replacement, and expiry.**
42. **No founder, donor, provider, family, organisation, or original controller key possesses permanent exceptional authority merely through historical precedence.**
43. **Governance records preserve attributable disagreement, conflicts, challenges, reviews, and minority reports rather than flattening them into one unexplained result.**
44. **AI may assist deliberation and administration but cannot silently define eligibility, alter a frozen proposal, determine a binding result, ratify authority, or acquire execution power.**
45. **Secret or private participation mechanisms declare their actual privacy, verifiability, linkability, and coercion-resistance properties.**
46. **Membership suspension or expulsion cannot erase underlying identity, authorship, evidence, public history, or the practical right to continue elsewhere.**
47. **Constitutional amendments, migrations, forks, mergers, successions, remedies, and dissolutions create new attributable events. They never silently redefine old meanings.**
48. **A community’s declared governance form is inspectable. Democratic conformance depends on observable procedure, not self-description.**
49. **Forkability preserves public history and freedom of continuation but does not clone membership consent, private data, capabilities, contracts, or material assets.**
50. **Personal archives may survive their authors, but authority to speak as a person is not inherited. Organisational and community continuity requires attributable succession.**
51. **Privacy is minimisation as well as encryption. Durable accountability does not justify indefinite retention of unnecessary linkable personal evidence.**
52. **Names and directories are contextual views, not the underlying identity or compulsory root of validity.**
53. **A software update cannot itself amend a constitution or silently redefine historical protocol semantics.**
54. **Later review may change present status and require remedy, but it cannot erase the historical fact of a decision or execution.**
55. **A community must remain capable of replacing every founder, officeholder, controller, provider, client, implementation, directory, and cryptographic suite without surrendering its identity or fabricating its history.**

# 52. Economic invariants

The following economic rules are equally constitutional.

1. Ion Protocol has no mandatory fee or toll.
2. Identity validity cannot depend on payment to Ion Commons.
3. Verification, portability, export, interoperability, and public authority verification cannot be conditioned on payment to Ion Commons.
4. Independent provider capacity cannot be represented as though Ion Commons or Experience supplied it.
5. Providers remain visible as the parties supplying services.
6. Prices, sponsorships, quotas, service commitments, and civic administration fees must be attributable.
7. Experience cannot secretly mark up, bundle, or redirect independent provider services.
8. An optional payment coordinator must disclose recipients and fees and remain replaceable.
9. Providers may bundle their own services, but the bundle cannot confiscate identity, hide dependencies, or prevent export.
10. Ion Commons may operate a provider only under the same protocol rules as competitors.
11. Payment cannot purchase protocol exceptions.
12. Payment cannot purchase favourable moderation outcomes.
13. Payment cannot purchase hidden algorithmic reach into another person’s feed.
14. Technical conformance and financial contribution remain separate statuses.
15. Donors, members, and commercial contributors do not receive governance power proportional to money.
16. A sponsor may fund services but does not own a user’s identity, private communication, unrelated activity, or political standing.
17. Experience remains usable for basic protocol participation without requiring a first-party infrastructure subscription.
18. The protocol steward must be able to survive without becoming the compulsory intermediary for network activity.
19. Payment alone cannot establish personhood assurance, membership, franchise, vote weight, office, tally authority, ratification authority, execution authority, audit authority, or appeal authority.
20. A governance, assurance, counting, translation, accessibility, or audit provider may be paid for declared work, but payment does not make its output constitutionally binding without a valid capability and procedure.
21. Money, tokens, donations, resource contribution, follower count, or service history cannot multiply baseline vote weight in a one-person-one-vote procedure.
22. Collective-resource actions expose the authority, purpose, recipient, constraints, and receipts surrounding expenditure without requiring one universal payment ledger.
23. Funding of proposals, campaigns, civic services, and institutional infrastructure should be attributable where the applicable constitution requires disclosure.
24. A community fork does not automatically acquire the treasury, contracts, private assets, or infrastructure of its predecessor.

# 53. Initial implementation profile

The protocol foundation should support the long-term vision, but the first network must remain deliberately small.

### 53.1 Ion Preview 0 boundaries

Recommended defaults:

```text
Users: invite-only
Content: text and images
Maximum blob: 10 MB
Standard retention: 30 days
Durability target: 2 operators
Providers: manually approved
Communities: 1 development namespace
Governance form: founder-controlled; not Democratic Profile conformant
Feeds: chronological
Private messages: disabled
Ion Civic binding decisions: disabled
Ranking marketplace: disabled
Settlement: fixed provider quotas
Payments: disabled in protocol pilot
Appeals: signed human-review events
```

The initial Cloudflare-backed provider may be sponsored by Ion Commons’ credits.

It should appear explicitly as:

```text
Provider: Ion Commons Preview Host
Funding: development sponsorship
Cost to user: $0
```

It must not appear as an inherent property of Ion Protocol.

### 53.2 The first architectural proof

The first meaningful demonstration is:

> Two independent hosts, one portable identity, signed text and images, different moderation policies, verifiable custody, transparent provider attribution, and one client that can switch hosts without losing identity or records.

A user must be able to:

1. create an identity locally;
2. authorise a device;
3. configure two relay providers;
4. publish signed text and an image;
5. receive relay and custody receipts;
6. retrieve and verify the record through either provider;
7. observe different moderation decisions;
8. see who supplies each service;
9. disable the original provider;
10. continue using the same identity;
11. detect byte-level alteration;
12. publish a correction or retraction.

### 53.3 Catastrophic Exit Test

Simple switching is not enough. The stronger proof begins with:

* the original provider offline;
* the original provider’s domain and directory unavailable;
* a fresh installation of the client;
* no trusted local cache from the old installation;
* only user-held recovery material and a portable continuity bundle;
* the second provider’s endpoint obtained independently;
* a deliberately introduced conflicting signer head.

The user must then be able to:

1. reconstruct identity genesis and valid key history;
2. recover or authorise a new device;
3. discover the surviving provider without contacting the original provider;
4. reconstruct authored records;
5. reconstruct community memberships and active capabilities supported by Preview 0;
6. verify provider and custody receipts;
7. detect the conflicting signer head;
8. revoke the lost device;
9. publish a new event using the same identity;
10. migrate again to a third compatible provider.

A portable continuity bundle may contain:

```text
identity genesis
encrypted recovery material
known key delegations and revocations
trusted specification identifiers
known provider endpoints
community identifiers
constitution heads
membership and capability references
authored-event references
custody receipts
directory trust choices
```

The continuity bundle is not a proprietary database export and does not replace independent verification.

The defining principle is:

> **Portability is the continuously testable ability to recover after the original provider, application installation, and directory have disappeared.**

### 53.4 Preview 0 exclusions

Preview 0 does not claim to prove:

* democratic governance;
* unique-human assurance;
* secret ballots;
* treasury execution;
* private messaging;
* permissionless provider registration;
* long-term constitutional migration.

Those are separate staged proofs.

# 54. Infrastructure

Cloudflare is the first infrastructure provider, not part of Ion’s ontology.

### 54.1 Shared protocol core

Use:

* Rust for cryptography, canonical encoding, verification, capability evaluation, deterministic policy logic, and state reconstruction;
* a TypeScript SDK around Rust/WASM;
* Tauri for the initial Experience desktop client and later mobile client;
* browser WASM once the core is stable.

Production clients should not casually recreate security-critical signing logic in several languages.

### 54.2 Independent implementation requirement

The initial Cloudflare and Docker providers may share the audited Rust core. This proves provider portability and deployment independence, not full semantic implementation independence.

Before Ion 1.0:

* a separately developed clean-room verifier and state reconstructor must be implemented directly from the specification;
* it need not be an end-user signing library;
* it must not merely wrap the same semantic implementation;
* it must agree on validity, identity continuity, capability evaluation, conflict detection, state reconstruction, policy outcomes, Civic procedure evaluation, ratification, and rejection of unknown authority.

Two systems exchanging bytes while disagreeing about who has authority do not constitute interoperability.

### 54.3 Cloudflare host

The first host may use:

* Workers for APIs and validation;
* R2 for event and blob storage;
* D1 for queryable indexes;
* Queues for asynchronous classification and replication;
* Durable Objects and WebSockets for temporary coordination and live subscriptions.

Durable Objects must not become canonical identity, event, time, electorate, or authority state.

Conceptual flow:

```text
Experience client
├── submit signed event → Worker
│   ├── validate
│   ├── write event/index
│   ├── issue relay receipt
│   └── enqueue processing
│
├── upload blob by digest → R2
│
├── retrieve event/blob
│
└── subscribe to accepted event references
    → Durable Object / WebSocket
```

### 54.4 Independent reference host

A second host must exist early to prove Ion is not a Cloudflare application.

Use:

* Rust HTTP service;
* PostgreSQL;
* MinIO or filesystem blob storage;
* Docker Compose;
* ordinary Linux VPS infrastructure.

The reference host exposes the same protocol behaviour. Deploy it across unrelated providers during testing.

### 54.5 Supporting infrastructure

Use:

* GitHub Actions;
* deterministic fixtures;
* build and interoperability tests;
* semantic conformance tests;
* signed releases;
* reproducible builds where practical;
* independent verifier tooling;
* FFmpeg later for media;
* ONNX Runtime or replaceable classifier services;
* structured logs without private secrets;
* separate development, staging, and production;
* budget alerts;
* hard quotas;
* abandoned-upload cleanup;
* fuzzing;
* malformed-input tests;
* downgrade and equivocation tests.

Do not begin with:

* Kubernetes;
* Kafka;
* blockchain infrastructure;
* mandatory IPFS;
* dedicated GPU fleets;
* permissionless host registration;
* a global payment marketplace;
* a large server fleet;
* custom electronic-voting cryptography.

# 55. Suggested repository structure

```text
ion-protocol/
├── AGENTS.md
├── README.md
├── VERSION
├── LICENSES/
├── Cargo.toml
├── package.json
│
├── spec/
│   ├── canonical-foundation-context.md
│   ├── constitution.md
│   ├── economic-constitution.md
│   ├── civic-constitution.md
│   ├── ontology.md
│   ├── profiles.md
│   ├── identity.md
│   ├── recovery-and-continuity.md
│   ├── events.md
│   ├── time-and-finality.md
│   ├── capabilities.md
│   ├── relationships.md
│   ├── communities.md
│   ├── assurance.md
│   ├── membership-and-standing.md
│   ├── governance-procedures.md
│   ├── ballots-and-participation.md
│   ├── offices-and-succession.md
│   ├── collective-resources.md
│   ├── compacts-and-disputes.md
│   ├── constitutional-continuity.md
│   ├── transport.md
│   ├── custody.md
│   ├── privacy-and-minimisation.md
│   ├── moderation.md
│   ├── discovery.md
│   ├── provider-manifests.md
│   ├── names-and-directories.md
│   ├── client-integrity.md
│   ├── service-transparency.md
│   ├── extensions.md
│   ├── conformance.md
│   └── threat-model.md
│
├── decisions/
│   └── architecture-decision-records/
│
├── crates/
│   ├── ion-core/
│   ├── ion-crypto/
│   ├── ion-events/
│   ├── ion-identity/
│   ├── ion-capabilities/
│   ├── ion-policy/
│   ├── ion-providers/
│   ├── ion-civic/
│   ├── ion-continuity/
│   └── ion-conformance/
│
├── packages/
│   ├── sdk-typescript/
│   ├── protocol-fixtures/
│   ├── civic-fixtures/
│   ├── continuity-fixtures/
│   └── client-store/
│
├── services/
│   ├── cloudflare-relay/
│   ├── cloudflare-custodian/
│   ├── cloudflare-indexer/
│   ├── cloudflare-classifier/
│   ├── reference-host/
│   ├── provider-directory/
│   └── placement-coordinator/
│
├── apps/
│   ├── experience-client/
│   ├── host-console/
│   └── independent-verifier/
│
├── tests/
│   ├── conformance/
│   ├── semantic-conformance/
│   ├── interoperability/
│   ├── catastrophic-exit/
│   ├── adversarial/
│   ├── civic/
│   ├── continuity/
│   ├── economic-invariants/
│   ├── privacy/
│   ├── downgrade/
│   ├── fuzz/
│   └── fixtures/
│
└── infra/
    ├── cloudflare/
    ├── docker/
    └── vps/
```

The canonical foundation context governs downstream specifications. Each specialised file should cite the invariants it implements and identify unresolved choices rather than silently redefining the architecture.

# 56. Core provider and profile interfaces

The precise APIs remain provisional.

Conceptual Ion Core provider interfaces include:

```text
RelayProvider
  submit_event
  get_event
  get_events_by_issuer
  get_known_heads
  subscribe
  issue_receipt

BlobProvider
  reserve
  put_blob
  get_blob
  has_blob
  verify_blob

CustodyProvider
  request_custody
  accept_custody
  get_receipt
  audit
  release

ClassificationProvider
  classify
  get_attestation

PolicyProvider
  evaluate
  get_policy
  get_decision

ReviewProvider
  request_review
  submit_review
  appeal

IndexProvider
  search
  stream
  resolve_relationships

RankingProvider
  rank
  explain_recipe

DirectoryProvider
  resolve_provider
  list_manifests
  compare_capabilities
  publish_signed_snapshot
```

A later optional service layer may include:

```text
ServiceOfferProvider
  get_offer
  accept_offer
  cancel_service
  list_commitments

SponsorshipProvider
  check_allowance
  issue_allowance
  revoke_allowance

PaymentCoordinator
  quote
  itemise_recipients
  execute_payment
  disclose_fee
```

Ion Civic profile interfaces may include:

```text
AssuranceProvider
  get_procedure
  request_attestation
  issue_attestation
  challenge_attestation
  review_attestation

MembershipProvider
  apply
  accept
  renew
  suspend
  appeal
  restore

GovernanceProcedureProvider
  get_procedure
  validate_procedure
  simulate_procedure

ParticipationProvider
  open
  submit
  close
  prove_acceptance

OutcomeProvider
  attest_outcome
  verify_outcome
  challenge_outcome

RatificationProvider
  review_authority_lineage
  ratify
  stay

ExecutionAuditProvider
  record_execution
  issue_receipt
  audit
  challenge
```

These interfaces are conceptual roles. A local community may perform them without remote providers. Optional service interfaces never become requirements for Ion Core validity.

# 57. Event families

The first implementation should support a limited Ion Core set.

### 57.1 Initial Ion Core event families

```text
Identity
identity.genesis
key.delegate
key.revoke
key.rotate
profile.update
identity.retire

Content
content.publish
content.supersede
content.retract
relationship.assert

Community and authority
namespace.genesis
namespace.amend
capability.grant
capability.revoke
membership.accept
membership.leave

Moderation
classification.attest
policy.publish
policy.decision
review.request
review.decision
appeal.submit

Infrastructure
relay.receipt
head.observe
custody.offer
custody.receipt
custody.release
custody.audit
provider.manifest
directory.snapshot
```

Possible later service extensions include:

```text
service.offer
service.accept
service.cancel
sponsorship.grant
sponsorship.revoke
contribution.attest
```

These should not be built into Preview 0 unless implementation pressure proves them necessary.

### 57.2 Reserved Ion Civic event families

The semantic separations are foundational. Exact names and cryptography remain provisional.

```text
Assurance
assurance.attest
assurance.renew
assurance.challenge
assurance.review
assurance.revoke
assurance.expire

Membership
membership.apply
membership.accept
membership.renew
membership.suspend
membership.expel
membership.appeal
membership.restore
membership.leave

Governance procedures
governance.procedure.publish
governance.procedure.supersede

Proposals and deliberation
proposal.create
proposal.amend
proposal.freeze
proposal.withdraw
evidence.submit
conflict.disclose
minority.report

Participation and decisions
electorate.snapshot
participation.open
ballot.cast
consent.submit
delegation.grant
delegation.revoke
panel.finding
participation.close
outcome.attest
outcome.challenge
challenge.decision
decision.ratify
decision.stay
decision.review
decision.sunset

Offices and execution
office.define
office.nominate
office.appoint
office.accept
office.recuse
office.delegate
office.suspend
office.recall
office.expire
office.succeed
decision.execute
execution.receipt

Collective resources
budget.propose
budget.authorize
commitment.issue
expenditure.attest
procurement.award
audit.attest
audit.challenge

Inter-community relations
compact.offer
compact.accept
compact.amend
compact.withdraw
dispute.submit
dispute.review
settlement.adopt

Constitutional continuity
constitution.ratify
constitution.amend
constitution.migrate
namespace.fork
namespace.merge
namespace.dissolve
continuity.attest
```

`ballot.cast` does not imply that a public identity signs a publicly linkable vote. It may eventually use a decision-specific credential, encrypted submission, anonymous eligibility proof, or another reviewed mechanism.

# 58. Diagnostics interface

The first client needs an honest diagnostics view.
For each publication it should display:
Event identifier
Issuer identity
Signing device
Device delegation
Signature verification
Signer sequence
Previous event
Payload hashes
Relay receipts
Custody receipts
Retention status
Classifier attestations
Policy decisions
Policy versions
Appeal status
Index inclusion
Provider endpoints
Provider operators
Sponsor or funding source
Service commitment
User cost
Payment coordinator fee, if any
This view supports:
* debugging;
* explaining Ion;
* demonstrating provider separation;
* identifying hidden dependencies;
* detecting failures;
* validating interoperability;
* building user trust.

The diagnostics view must also expose civic, continuity, and client-integrity state when relevant:

```text
Applicable constitution and version
Governance procedure and version
Profile identifier and version
Authored-time claim
Observed-time attestations
Effective-time basis
Known signer heads
Detected competing heads
Assurance class and scope
Assurance issuer or witness set
Assurance validity epoch and expiry
Assurance challenge or review status
Membership state and derivation
Decision-specific standing
Proposal identifier and frozen revision
Electorate snapshot
Participation privacy profile
Outcome and certifier
Open challenges
Ratification status
Authority lineage
Activated capability and constraints
Capability expiry and revocation status
Office and succession state
Execution receipts
Audit, remedy, review, recall, or sunset status
Client build and release provenance
Unsupported critical or optional profile semantics
```

The interface must distinguish at least:

* **invalid** — cryptographic, encoding, schema, or capability requirements fail;
* **conflicting** — valid records produce unresolved competing histories or claims;
* **unsupported** — the client does not implement the referenced profile or semantic version;
* **unobserved** — no acceptable evidence establishes observation within the relevant procedure;
* **unverified** — necessary evidence has not yet been obtained or checked;
* **valid but non-authoritative** — the record is authentic but does not grant the claimed power;
* **valid and authoritative within scope** — the authority lineage succeeds for the declared action and context.

A client must never collapse these conditions into one generic warning or silently treat uncertainty as authority.

For high-impact civic and continuity actions, diagnostics should be exportable as a portable verification bundle containing the exact signed records, schemas, profile versions, referenced evidence, and verification result. The bundle is evidence for independent review; it is not a proprietary provider report.

# 59. Build sequence

The implementation sequence must prove the architecture in layers. Later gates must not be used to conceal failure at an earlier gate.

## 59.1 Ion Core gates

### Gate 1: Constitution, ontology, and event integrity

Write:

* `constitution.md`;
* `economic-constitution.md`;
* `ontology.md`;
* `identity.md`;
* `events.md`;
* `time-and-observation.md`;
* `extensions-and-profiles.md`;
* an initial threat model;
* deterministic valid and invalid fixtures.

Implement:

* deterministic encoding;
* event identifiers;
* signatures;
* identity genesis;
* device delegation;
* bounded parsing;
* critical and optional extension handling;
* verification result classes;
* cross-language fixture consumption.

Pass condition:

> Rust, WASM, TypeScript, and an independent fixture checker derive identical event identifiers, signature results, extension handling, and rejection reasons.

### Gate 2: Local identity, records, and signing integrity

Implement:

* encrypted local key storage;
* root and device keys;
* profile events;
* text;
* image manifests;
* supersession;
* retraction;
* local state reconstruction;
* human-readable signing summaries;
* exact-byte confirmation for high-impact events;
* signed release metadata.

Pass condition:

> A fresh client reconstructs current user state without trusting a provider database, and the user can inspect the exact semantic action and event bytes before a high-impact signature is produced.

### Gate 3: One explicit provider

Implement:

* event submission;
* blob upload;
* queryable indexes;
* relay receipts;
* basic subscriptions;
* fixed quotas;
* an explicit provider manifest;
* authored-time and observed-time separation;
* no provider-specific identifiers in protocol records.

Pass condition:

> A client retrieves and independently verifies a complete publication, sees the provider actually supplying each service, and does not treat provider database state as canonical.

### Gate 4: Independent reference host

Implement:

* the Rust/PostgreSQL/MinIO or filesystem reference host;
* equivalent protocol endpoints;
* Docker deployment;
* cross-provider retrieval;
* signer-head exchange;
* interoperability tests;
* provider-independent continuity bundles.

Pass condition:

> A record created through the first provider is retrieved, verified, and reconstructed through the reference host without conversion or contact with the first provider.

### Gate 5: Catastrophic Exit Test

The original provider, its domain, its directory listing, and the original client installation are treated as unavailable.

Start with:

* a fresh client installation;
* no trusted cache from the former installation;
* only user-held recovery material and a portable continuity bundle;
* a surviving provider endpoint obtained independently;
* at least one deliberately introduced conflicting signer head.

The user must be able to:

1. reconstruct identity genesis and valid key history;
2. verify the continuity bundle without contacting the vanished provider;
3. recover or authorise a new device;
4. discover and verify a surviving provider independently;
5. reconstruct authored records;
6. reconstruct community memberships and active capabilities supported by Ion Core;
7. verify relay and custody receipts;
8. detect the conflicting signer head;
9. revoke a lost device;
10. publish a new event through the same identity;
11. migrate again to a third compatible provider or local host.

The continuity bundle should be open, encrypted where necessary, and contain sufficient references to bootstrap recovery, including:

```text
identity genesis
encrypted recovery material or references
known key delegations and revocations
trusted specification and profile identifiers
known provider endpoints
directory trust choices
community identifiers
known constitution heads
membership and capability references
authored-event references
custody receipts
known signer heads and observations
```

Pass condition:

> Loss of the original provider, original directory, original installation, and local cache does not destroy identity continuity or force use of a proprietary export service.

This is the decisive interpretation of portability:

> Portability is not an export button. It is the continuously testable ability to continue after the original provider, application installation, and directory have disappeared.

### Gate 6: Founder-controlled namespace and constrained capabilities

Implement:

* one development namespace;
* membership capability;
* publication capability;
* moderator capability;
* sponsorship capability;
* revocation;
* constrained delegation;
* constitution and amendment events;
* explicit office or controller attribution;
* visible authority lineage.

The namespace must be labelled:

> Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.

It must not control significant pooled funds, coercive powers, or irreversible external actions during this gate.

Pass condition:

> A moderator, sponsor, controller, or delegate cannot exercise authority outside the exact granted scope, and the client does not describe founder control as democratic governance.

### Gate 7: Plural moderation

Implement:

* signed classifier attestations;
* two host policies;
* deterministic Policy IR evaluation over explicit signed inputs;
* accept, label, quarantine, escalate, and refuse actions;
* separately signed human review;
* appeals;
* versioned test corpora.

Pass condition:

> Two hosts issue different inspectable decisions about the same immutable event, and both implementations derive the same result from the same policy version and signed inputs.

### Gate 8: Custody and repair

Implement:

* availability requests;
* custody receipts;
* a two-operator target;
* retrieval audits;
* failure detection;
* replacement replication;
* third-party audit attestations;
* operator and upstream dependency disclosure.

Pass condition:

> Losing one custodian causes another eligible custodian to acquire a valid copy without changing the content identifier, while the client does not falsely claim that cryptography proves organisational independence.

### Gate 9: Provider, directory, and build transparency

Implement:

* signed provider manifests;
* simple provider bundles;
* sponsorship display;
* operator disclosure;
* signed and mirrored directory snapshots;
* user-supplied provider lists;
* transparent directory criteria and appeal;
* no hidden Experience markup;
* user-visible component switching;
* signed client releases and update history;
* authenticated protocol-version negotiation;
* downgrade rejection.

Pass condition:

> The user can identify who supplies every active service, replace a provider or directory, inspect the client release provenance, and reject a silent downgrade without losing identity.

### Gate 10: Public Preview 0

Implement:

* invitations;
* rate limits;
* quotas;
* host console;
* provider status;
* monitoring;
* safety procedures;
* documentation;
* excellent diagnostics;
* continuity-bundle export and import;
* repeated Catastrophic Exit Test runs;
* an early independently authored verifier prototype.

Pass condition:

> The public pilot demonstrates No Home Server under ordinary use and under catastrophic exit, rather than merely showing two backends behind one application.

Only after these Core gates should the project consider:

* private messaging;
* open provider registration;
* advanced ranking;
* payment coordination;
* resource markets;
* secret electronic ballots;
* material community treasuries.

## 59.2 Ion Civic gates

Ion Civic is a separate profile track. It begins only after Ion Core identity, event, capability, conflict, portability, and client-integrity behaviour are stable.

### Civic Gate A: Assurance and membership

Implement:

* separate identity, assurance, membership, and standing records;
* one witnessed community-presence procedure;
* multiple independent witness or attestation paths;
* validity epochs, expiry, and renewal;
* challenge, review, and appeal;
* accessible and remote alternatives;
* privacy-minimised evidence retention;
* no universal registry or cross-community identifier.

Pass condition:

> Two independent implementations reconstruct the same assurance, membership, and standing state, while unrelated communities cannot automatically correlate the participant’s credentials.

### Civic Gate B: Open decisions and authority lineage

Implement:

* governance-procedure publication;
* proposal creation, amendment, and freeze;
* electorate snapshot;
* open attributable participation;
* outcome attestation;
* challenge and resolution;
* constitutional ratification;
* bounded capability activation;
* execution receipt;
* remedy and review.

Pass condition:

> Two independent implementations reconstruct the same proposal, electorate, accepted participation, result, challenge state, ratification, and execution authority from event history.

Open and attributable procedures come first because they are easier to inspect and debug. A privacy-preserving ballot must not be the first governance implementation proof.

### Civic Gate C: Offices and succession

Implement:

* office definitions;
* appointment or selection;
* acceptance;
* term expiry;
* recusal;
* constrained delegation;
* suspension and recall;
* key rotation;
* acting appointments;
* emergency replacement;
* total controller succession;
* founder departure.

Pass condition:

> Every original controller may be removed, unavailable, or deceased while the same community identity continues under a valid constitutional lineage and no successor inherits a person’s identity.

### Civic Gate D: Secret participation

Implement only after independent cryptographic, privacy, accessibility, and adversarial review:

* decision-specific eligibility credentials;
* duplicate-participation prevention;
* secret or confidential ballots;
* public result verification;
* minimal retained linkage;
* explicit coercion and receipt-freeness limitations;
* migration and failure procedures.

Pass condition:

> An independent verifier can validate the declared eligibility rule, uniqueness within the decision, accepted ballot set, and result without learning how an identified member participated, subject to the mechanism’s explicitly stated assumptions.

### Civic Gate E: Collective resources and inter-community action

Implement:

* budget authority;
* constrained expenditure capabilities;
* procurement and conflicts;
* receipts and audit;
* compacts between communities;
* delegated representation;
* withdrawal;
* dispute procedure;
* fork and material-asset disposition.

Pass condition:

> A material action can be traced from constitution to decision to capability to execution and audit, and no bank, payment processor, provider, sponsor, or coordinator gains political authority merely by processing it.

## 59.3 Conditions before Ion 1.0

Ion 1.0 must not be declared permanent until:

* a clean-room verifier and state reconstructor has been developed from the specification rather than the reference core;
* independent implementations agree on event validity, identity continuity, capability scope, conflict preservation, current-state reconstruction, policy decisions, profile handling, and civic authority where implemented;
* valid, invalid, conflicting, unsupported, migrated, and downgrade fixtures are public;
* Catastrophic Exit Tests pass without first-party infrastructure;
* cryptographic and semantic migration fixtures exist;
* high-impact signing UX has received independent review;
* the directory and conformance system can be mirrored and replaced;
* unresolved security assumptions are stated rather than buried;
* no first-party service is required to verify protocol truth.

# 60. Threat model

Malicious host modifies content
Response:
* signed events;
* content hashes;
* client verification;
* provider changes represented as separate attestations.
Residual risk:
* compromised client may sign malicious content.
Host deletes or withholds content
Response:
* multiple relays;
* multiple custodians;
* signed commitments;
* repair after failed audits;
* portability.
Residual risk:
* unfunded records cannot be guaranteed durable;
* every willing provider may reject a record.
Host becomes ideologically autocratic
Response:
* portable identity;
* multi-provider publication;
* transparent policies;
* separation of storage, indexing, and ranking;
* independent appeals;
* cheap exit.
Residual risk:
* popular providers may retain cultural influence.
AI incorrectly classifies content
Response:
* classification separated from action;
* multiple classifiers;
* model attribution;
* uncertainty;
* human escalation;
* appeals;
* test corpora.
Residual risk:
* correlated model failures.
Policy assistant misunderstands host
Response:
* restricted Policy IR;
* simulation;
* human review;
* signed activation.
Residual risk:
* humans may approve bad rules.
Device key stolen
Response:
* device-specific keys;
* limited capabilities;
* expiry;
* revocation;
* root separation;
* relay observations.
Residual risk:
* malicious events accepted before revocation may remain valid.
Root key lost or compromised
Response:
* encrypted backup;
* offline recovery material;
* rotation;
* future threshold recovery.
Residual risk:
* recovery remains a major area requiring review.
Signer equivocates
Response:
* sequence and previous links;
* competing heads remain visible;
* no silent conflict deletion.
Host pretends to be independent operators
Response:
* manual directory;
* operator disclosures;
* unrelated infrastructure;
* future plural registries.
Residual risk:
* organisational independence cannot be perfectly proven.
Storage griefing
Response:
* quota reservation;
* limits;
* rate controls;
* upload commitment;
* deduplication;
* cleanup.
Malicious media exploits client
Response:
* do not trust media-type claims;
* no automatic execution;
* sandbox decoding;
* bounded decompression;
* hardened libraries;
* size limits.
Spam and mass harassment
Response:
* invitation capabilities;
* unknown-sender controls;
* rate limits;
* attention postage;
* blocking;
* contextual trust.
Provider censors legal content
Response:
* other providers may serve;
* direct retrieval may remain;
* refusal remains provider-relative.
Residual risk:
* no willing legal custodian may exist.
Illegal material creates host liability
Response:
* jurisdiction manifests;
* host policies;
* legal overlays;
* selective custody and serving.
Residual risk:
* decentralisation does not abolish law.
Ion Commons becomes billing gatekeeper
Response:
* no mandatory protocol fee;
* direct provider contracts;
* Experience cannot hide providers;
* optional payment coordinators remain replaceable;
* provider prices and commitments remain visible.
Experience favours Ion-operated provider
Response:
* provider-neutral interfaces;
* user-controlled switching;
* disclosed defaults;
* no exclusive protocol access;
* conformance tests;
* public conflict-of-interest policy.
Pay-to-play directory
Response:
* technical conformance separated from financial contribution;
* sponsored placement clearly labelled;
* user-selectable sorting;
* public directory criteria.
Provider bundle hides dependencies
Response:
* manifests disclose operators and upstream services;
* custody receipts identify actual custodians;
* component replacement remains possible.
Sponsor captures user
Response:
* sponsorship grants service allowance only;
* sponsor does not receive identity control;
* private records remain inaccessible;
* sponsorship expiry does not revoke identity.
Governance capture
Response:
* open specification;
* public decisions;
* independent implementations;
* conformance tests;
* no token-weighted voting;
* forkability.
Economic capture
Response:
* no mandatory toll;
* several economic modes;
* direct provider relationships;
* self-hosting remains possible;
* no donor voting proportional to money;
* funding concentration monitored.
Metadata surveillance
Response:
* encrypted private plaintext;
* several relays;
* minimised routing data.
Residual risk:
* relays still observe some metadata.

The following civic, continuity, registry, and client threats are also explicit.

### Duplicate procedural identity or standing

Threat:

* one person obtains several credentials for the same scarce civic right;
* several fabricated identities attest to one another;
* one credential is reused across several ballots.

Responses may include:

* scoped and expiring credentials;
* several independent attestation paths;
* decision-specific nullifiers or equivalent duplicate-use controls;
* witness accountability;
* challenge and review;
* electorate snapshots;
* privacy-preserving uniqueness proofs where mature.

Residual risks:

* colluding communities or issuers may still create fraudulent credentials;
* preventing duplication without creating surveillance remains technically and socially difficult.

### Witness or membership cartel

Threat:

* incumbent witnesses exclude newcomers;
* a clique controls assurance, membership, or renewal;
* physical-presence requirements exclude disabled, displaced, remote, imprisoned, caregiving, or endangered participants.

Responses:

* plural attestation routes;
* published criteria;
* accessible alternatives;
* challenge and appeal;
* rotating or selected witnesses;
* separation of assurance from admission;
* external or inter-community review where constitutionally accepted.

Residual risk:

* procedural openness cannot eliminate social exclusion or local power imbalance.

### Electorate manipulation

Threat:

* supporters are admitted after a proposal becomes salient;
* opponents are suspended or reclassified;
* eligibility rules change during participation;
* a provider serves different electorate views to different participants.

Responses:

* signed membership history;
* frozen eligibility rule;
* electorate snapshot before opening;
* scope-bounded finality;
* signer-head comparison;
* challenge window;
* independent reconstruction.

### Proposal substitution or mutation

Threat:

* the displayed proposal differs from the signed proposal;
* text changes after participation starts;
* translations omit material terms;
* an application signs a broader decision than the user saw.

Responses:

* immutable proposal revisions;
* explicit freeze event;
* exact proposal digest in every ballot or participation record;
* human-readable signing summary;
* source and translation linkage;
* independent clients and verifiers.

Residual risk:

* compromised endpoints may deceive users despite protocol evidence.

### Dishonest administration, counting, or certification

Threat:

* ballots are excluded;
* duplicates are accepted;
* a tally is fabricated;
* a panel misstates its findings;
* the administrator withholds evidence.

Responses:

* separation of administration, counting, certification, challenge, and ratification;
* public or privacy-preserving proofs;
* reproducible evaluation;
* threshold or plural certifiers;
* challenge periods;
* signed omission and inclusion evidence where practical.

### Invalid ratification

Threat:

* a ratifier approves an outcome that violates the constitution or procedure;
* the ratifier exceeds its own capability;
* an unresolved challenge is ignored.

Responses:

* ratification as a separate event;
* explicit constitutional and procedural references;
* capability verification;
* challenge-status checks;
* independent authority-lineage reconstruction;
* review and remedy.

### Execution exceeds the decision

Threat:

* a narrow result produces a general administrator capability;
* an office spends more than authorised;
* authority is used after expiry, recall, or loss of standing.

Responses:

* attenuating capabilities;
* machine-checkable constraints;
* decision-to-capability templates;
* execution receipts;
* expiry and revocation;
* independent audit;
* post-execution remedy.

Residual risk:

* external institutions may honour an invalid instruction;
* physical actions cannot always be reversed.

### Permanent emergency authority

Threat:

* an emergency capability has no expiry;
* repeated emergency declarations bypass normal governance;
* a controller refuses to relinquish temporary power.

Responses:

* mandatory expiry;
* narrow scope;
* separate renewal;
* retrospective review;
* visible cumulative use;
* recall and succession;
* constitutional limits.

### Delegation monopoly

Threat:

* many members delegate to one actor;
* delegation becomes difficult to inspect or revoke;
* an intermediary accumulates hidden agenda-setting power.

Responses:

* decision- or topic-scoped delegation;
* expiry;
* direct revocation;
* visible concentration;
* no silent transitive expansion;
* optional caps or chamber rules declared by communities.

Residual risk:

* voluntary concentration may remain politically powerful even when visible.

### Coercion, bribery, and vote selling

Threat:

* a participant is forced or paid to act;
* a receipt proves how someone voted;
* remote participation occurs under observation.

Responses may include:

* secret-ballot designs;
* receipt-freeness;
* re-voting or supersession where appropriate;
* in-person protected procedures;
* anti-corruption rules;
* disclosure and investigation.

Residual risk:

* no remote protocol can guarantee freedom from physical coercion, social retaliation, or off-protocol payment.

### Ballot and assurance metadata surveillance

Threat:

* providers correlate decision credentials, timing, network paths, communities, or witness groups;
* future cryptographic failure reveals old participation.

Responses:

* unlinkable scope-specific credentials;
* data minimisation;
* private submission paths;
* limited retention;
* separation of eligibility proof from ballot content;
* cryptographic agility.

Residual risk:

* traffic analysis and retained copies may remain;
* re-encryption cannot erase previously copied ciphertext.

### Wealth domination without formal vote purchase

Threat:

* wealthy actors finance campaigns, providers, research, or attention;
* donors gain agenda-setting power without explicit weighted voting.

Responses:

* funding and conflict disclosure;
* provider and ranker plurality;
* transparent sponsorship;
* no payment-derived standing;
* community campaign or deliberation rules;
* preservation of minority arguments.

Residual risk:

* Ion cannot abolish unequal persuasive power or material resources.

### Officeholder death, incapacity, or disappearance

Responses:

* expiring office capabilities;
* acting appointments;
* declared succession;
* threshold or delayed recovery;
* archive stewardship separated from authority to speak;
* total-controller-loss procedures.

### Founder refuses succession

Threat:

* an original controller treats genesis as permanent ownership;
* a founder withholds keys or registries.

Responses:

* no permanent founder privilege;
* constitutional succession events;
* threshold control;
* forkability;
* independent directories and providers;
* continuity bundles.

Residual risk:

* control of non-copyable assets may still require legal or material remedies.

### Treasury theft or conflicted procurement

Responses:

* bounded budget and expenditure capabilities;
* conflict disclosure and recusal;
* independent execution and audit;
* itemised external receipts;
* post-execution remedies;
* no payment processor authority over franchise.

### Client substitution or malicious update

Threat:

* the client displays one proposal and signs another;
* an update changes capability semantics;
* a verifier suppresses competing heads;
* version negotiation silently downgrades security.

Responses:

* human-readable signing summaries;
* exact-byte inspection;
* signed releases;
* reproducible builds where practical;
* independent clients;
* authenticated version negotiation;
* downgrade rejection;
* public migration and constitutional-change procedures.

Residual risk:

* compromised devices and supply chains remain severe threats.

### Directory or conformance sovereign

Threat:

* one registry becomes the practical permission gate;
* paid placement is confused with compatibility;
* a trademark holder suppresses truthful independent implementations.

Responses:

* signed, versioned, mirrored, and forkable directories;
* user and community trust roots;
* plural registries;
* public conformance fixtures;
* technical conformance separate from certification or contribution;
* truthful compatibility claims not dependent on organisational permission.

### False democratic conformance

Threat:

* a founder-controlled or opaque community labels itself democratic.

Responses:

* declared governance form;
* inspectable procedures;
* optional Democratic Community Profile;
* conformance based on observable properties rather than self-description;
* visible concentration of powers.

### Fork falsely claims consent or assets

Threat:

* a branch claims inherited members, private archives, contracts, treasury, domains, or physical property.

Responses:

* distinct fork identity;
* explicit `fork_of` lineage;
* fresh membership choice;
* no automatic transfer of private capability or consent;
* predeclared asset-partition and dispute rules.

### Cryptographic or semantic obsolescence

Threat:

* an algorithm becomes unsafe;
* old schemas can no longer be interpreted;
* a migration silently changes meaning.

Responses:

* algorithm identifiers;
* original-byte preservation;
* signed continuity attestations;
* interpretation bundles;
* valid and invalid migration fixtures;
* plural migration witnesses;
* no retroactive rewriting.

Residual risk:

* a migration performed too late may be unable to restore lost secrecy or certainty.

### Steward or protocol-update capture

Threat:

* Ion Commons, a dominant implementation, donor, government, or security council changes semantics through software distribution rather than constitutional procedure.

Responses:

* public specifications and architecture decision records;
* signed releases;
* independent implementations;
* review periods;
* emergency expiry;
* forkable registries and specifications;
* no mandatory first-party root;
* eventual multi-stakeholder protocol governance.

Ion’s security claim must remain bounded. It can make authority, procedure, conflicts, dependencies, and changes more attributable and contestable. It cannot eliminate propaganda, fear, coercion, apathy, corruption, hierarchy, legal force, endpoint compromise, or bad collective judgement.

# 61. Governance of Ion Protocol itself

Community governance and protocol governance are different.

**Community governance** concerns how one Ion namespace admits members, establishes standing, makes decisions, appoints offices, controls resources, and acts.

**Protocol governance** concerns how Ion Commons and the wider implementation ecosystem change the Ion specification, registries, conformance suites, release process, and constitutional invariants.

The existence of Ion Civic primitives does not automatically make Ion Commons decentralised.

Before independent communities, implementations, providers, security reviewers, and constituencies exist, pretending to have elaborate decentralised protocol governance would be theatre. The initial model must remain honest:

* Ion Commons acts as the named steward;
* core decisions are public;
* architecture decision records explain trade-offs;
* protocol changes receive review periods;
* constitutional changes receive greater scrutiny;
* emergency security changes expire unless formally adopted;
* old event meanings are never silently redefined;
* no cloud provider, AI company, donor, corporate member, directory, payment service, or dominant client becomes mandatory through implementation drift;
* conflicts of interest and funding concentration are disclosed;
* conformance remains based on public behaviour and fixtures.

Ion Commons’ registries, specifications, release metadata, and conformance artifacts should be:

* signed;
* versioned;
* mirrored;
* independently verifiable;
* exportable;
* practically forkable.

A possible governance transition is:

```text
named initial stewardship
→ independent implementations and public security review
→ implementation and security council
→ community and operator representation
→ public-interest representation
→ ratified multi-stakeholder constitution
→ periodic constitutional review
```

The transition is evidence-dependent rather than calendar-dependent. Constituencies should not receive symbolic seats before they can independently verify, implement, operate, or be materially affected by the protocol.

Later protocol governance may include:

* an implementation and security chamber;
* a community and operator chamber;
* public-interest and accessibility representation;
* explicit proposal and amendment procedures;
* independent conformance organisations;
* economic-conflict oversight;
* constitutional review panels;
* emergency security procedures;
* fork and migration procedures.

Token-weighted governance must not be used.

Financial contribution must not buy votes in proportion to money.

No founder, donor, state, company, implementation, or provider should possess permanent exceptional authority merely because it was early or useful.

Ion Commons should eventually govern its own binding actions using the same principles Ion Civic asks of communities:

* declared procedures;
* frozen proposals;
* attributable participation;
* conflict disclosure;
* ratification;
* bounded capabilities;
* execution receipts;
* challenge and review;
* succession;
* practical forkability.

Until that machinery and those constituencies exist, named stewardship with public accountability is more honest than fabricated decentralisation.

# 62. Licensing and openness

Recommended initial licensing:
* protocol specification: public, royalty-free, freely implementable;
* core SDKs: permissive licence;
* reference host and administration software: strong network copyleft;
* Ion name and conformance mark: held by Ion Commons under transparent policy;
* conformance: determined through public tests rather than organisational permission.
The exact licences remain a project decision.
Use-based ethical restrictions may conflict with conventional open-source definitions.
Ion’s strongest protection against exploitative implementation is architectural.
Even a hostile conformant implementation should not be able to:
* confiscate identity;
* alter signed records;
* prevent export;
* make itself the only provider;
* convert payment into protocol authority.
Commercial free-riding cannot be completely prevented while remaining genuinely open.
The objective is not to stop all commercial use.
It is to prevent commercial use from capturing the commons.

Ion Civic schemas, authority-lineage verification, continuity-bundle formats, migration records, and conformance fixtures must likewise be publicly inspectable and implementable without organisational permission.

A trademark or certification policy may prevent misleading claims of endorsement. It must not prevent an independent implementation from truthfully stating that it implements a published Ion version or passes reproducible public conformance tests.

No licence, trademark policy, provider contract, contributor agreement, or first-party application term may be used to defeat:

* identity portability;
* record verification;
* provider replacement;
* specification implementation;
* continuity reconstruction;
* practical forkability;
* independent compatibility testing.

The protocol’s openness does not require Ion Commons to certify every implementation. It requires protocol truth to remain independently testable.

# 63. Ion Commons sustainability and value capture

Ion Commons should capture enough value to maintain and defend the protocol without owning network participation.
Its sustainable income may come from:
### 63.1 Grants and public-interest funding
Appropriate for:
* protocol research;
* interoperability;
* security review;
* accessibility;
* public-interest infrastructure;
* independent implementations.
### 63.2 Donations and memberships
Appropriate for:
* public legitimacy;
* recurring stewardship;
* community grants;
* work without a direct customer.
Membership must not buy proportional governance authority.
### 63.3 Conformance and assurance
Providers and institutions may pay Ion Commons for:
* interoperability testing;
* implementation audits;
* security reviews;
* accessibility assessment;
* certification;
* administrator training.
Technical conformance must remain separate from financial contribution.
### 63.4 Engineering and integration
Organisations may contract Ion Commons for:
* migrations;
* deployment design;
* bridges;
* integrations;
* protocol extensions;
* security hardening;
* staff training.
Where changes belong in the commons, they should be developed openly.
### 63.5 Experience-specific services
Experience may earn income from specialised tools and labour it actually supplies.
It must not resell the entire provider ecosystem under one opaque subscription.
### 63.6 Optional Ion-operated provider
Ion Commons or a controlled operating arm may run a provider.
Revenue comes from infrastructure it actually operates.
It receives no protocol privilege.
### 63.7 Sustaining-provider programme
Providers may voluntarily support Ion Commons through:
* annual contributions;
* engineering work;
* infrastructure donation;
* security assistance;
* community subsidies.
A signed Ion Sustaining Provider designation may recognise this contribution.
This must remain separate from Ion Conformant.
A provider cannot buy technical legitimacy.
### 63.8 Strategic meaning of users
Users and followers are not inventory.
Adoption creates:
* legitimacy;
* protocol demand;
* implementation experience;
* institutional credibility;
* an ecosystem of providers;
* demand for conformance and support.
Ion Commons’ value should increase as the wider network becomes less dependent on Ion Commons’ own infrastructure.
A healthy strategic test is:
Does Ion Commons remain financially viable when independent providers become more successful?
The answer should be yes because greater adoption creates more need for:
* standards stewardship;
* conformance;
* security;
* training;
* coordination;
* public-interest maintenance.

Additional legitimate work may include:

* Ion Civic research and conformance;
* procedural-assurance privacy review;
* governance and authority-lineage audits;
* constitutional continuity tooling;
* cryptographic and semantic migration support;
* Catastrophic Exit Test services;
* clean-room implementation grants;
* long-term fixture and specification preservation;
* accessibility review of civic procedures;
* independent incident coordination.

Ion Commons must not make its survival depend on being the necessary election administrator, personhood issuer, tally authority, constitutional ratifier, treasury operator, recovery guardian, directory root, or update gate for every Ion community.

A healthy strategic test remains:

> Does Ion Commons become more valuable as independent communities, providers, verifiers, and implementations become less operationally dependent on Ion Commons?

The answer should be yes because a wider, more independent ecosystem increases the need for stewardship, conformance, security coordination, continuity, training, research, and public-interest maintenance without requiring ownership of participation.

# 64. Engineering rules for downstream agents and contributors

Every coding agent, contributor, contractor, and implementation plan should receive rules equivalent to the following.

> Ion is a protocol, not a Cloudflare application, an Experience database, an Ion Commons billing system, a universal personhood service, or one voting product.

1. Identities are created and controlled locally.
2. Providers never receive root private keys.
3. Authored events are deterministically encoded and signed.
4. Providers may add attestations but never modify authored events.
5. Cloudflare, database, application, and provider-specific identifiers never enter core protocol semantics.
6. Relay, custody, classification, policy, review, indexing, ranking, directory, settlement, assurance, ballot administration, ratification, and execution remain distinct interfaces or powers.
7. Every protocol feature requires schemas, fixtures, conformance tests, and explicit failure states.
8. Never invent cryptographic primitives.
9. Treat every network, file, media, extension, profile, and migration input as hostile.
10. Bound length, nesting, decompression, recursion, field count, and resource use before allocation or execution.
11. Verify signatures, hashes, authority lineage, and relevant profile semantics before indexing an authored claim as valid or acting on it.
12. Never trust authored timestamps for universal ordering or authority-sensitive expiry.
13. Distinguish authored, observed, and effective time.
14. Never log keys, recovery material, private plaintext, raw assurance evidence, ballot linkage, or unnecessary routing metadata.
15. Reject unknown critical extensions.
16. Preserve unknown optional extensions where required by the forwarding profile.
17. Unknown extensions and unknown profiles can never grant authority.
18. A client may preserve unsupported profile events but must not imply that it verified their civic or institutional meaning.
19. No blockchain, cryptocurrency, universal reputation score, universal personhood registry, mandatory government identity, or mandatory voting algorithm may be added without constitutional review.
20. No mandatory Ion fee, provider marketplace, directory root, payment coordinator, or first-party update service may be added without constitutional review.
21. Provider identity, operator dependencies, sponsorship, pricing, custody, and actual service responsibility must never be hidden.
22. Experience must not treat third-party capacity, moderation, identity assurance, governance administration, or treasury action as its own invisible service.
23. Identity, procedural assurance, membership, standing, office, delegated capability, and contextual reputation must remain distinct.
24. Proposal, electorate, procedure, participation, outcome, challenge, ratification, capability, execution, audit, and remedy must remain distinct.
25. A result never grants authority by itself. A capability never authorises action beyond its constraints.
26. High-impact signing must display a human-readable summary and permit verification of the exact signed bytes.
27. Application updates cannot silently amend a constitution, policy, capability grammar, governance procedure, or old event meaning.
28. Protocol-version negotiation must be authenticated and unsafe silent downgrade rejected.
29. Names, directories, registries, certification marks, and defaults are replaceable views, not roots of cryptographic identity or protocol validity.
30. Collect and retain only the information required for the declared purpose. Durable accountability is not a licence for permanent surveillance.
31. A fork preserves attributable lineage but does not inherit private data, active capabilities, member consent, contracts, treasury assets, domains, or physical property automatically.
32. Begin civic implementation with open attributable procedures. Do not deploy secret electronic voting merely because a cryptographic design appears elegant.
33. Secret-ballot, personhood, uniqueness, recovery, and cryptographic-migration mechanisms require independent review before high-stakes use.
34. Distinguish invalid, conflicting, unsupported, unobserved, unverified, non-authoritative, and authoritative-within-scope states.
35. Every downstream task must identify the constitutional and economic invariants it touches and explain how its design preserves them.
36. Specification changes precede incompatible implementation changes.
37. Security-critical ambiguity is a specification defect, not an invitation for each implementation to guess.
38. Test failure, provider exit, controller loss, and malicious forks as normal operating conditions rather than exceptional demonstrations.
39. No agent may treat a provisional mechanism as permanent merely because it appears in the first reference implementation.
40. No agent may weaken a locked invariant for convenience without an explicit constitutional amendment proposal and adversarial analysis.

The implementation method is:

```text
read canonical context
→ identify applicable invariants and profile
→ state assumptions and unresolved decisions
→ write or update the specification
→ add valid, invalid, conflicting, migration, and downgrade fixtures
→ add failing tests
→ implement the smallest passing change
→ add adversarial and resource-exhaustion tests
→ assess Catastrophic Exit Test impact
→ document security and privacy limits
→ obtain review appropriate to the feature’s risk
```

Agents should have bounded responsibilities such as:

* constitutional specification and architecture decision records;
* schemas and fixtures;
* Rust Core;
* cryptographic review;
* Cloudflare provider;
* independent reference host;
* clean-room verifier;
* Experience client;
* provider and directory tooling;
* Civic Profile;
* conformance and adversarial testing;
* privacy and accessibility review;
* migration and continuity tooling.

They should not each independently invent Ion.

Where requirements conflict, downstream work follows the precedence rules at the beginning of this document and escalates the contradiction into an architecture decision record. It must not silently choose the easiest interpretation.

# 65. What is locked now

The following are the highest-confidence foundations. They may be refined in wording and formalisation, but downstream implementation must preserve their meaning unless the constitutional amendment process explicitly changes them.

## 65.1 Ion Core

* User-controlled identity.
* Identity genesis independent from providers, applications, subscriptions, and current keys.
* Root and delegated device authority.
* Immutable, attributable signed events.
* Content-addressed blobs.
* Current state derived from event history rather than provider database state.
* Per-signer causality.
* Conflict preservation rather than silent winner selection.
* Authored time treated as a claim.
* Provider and witness observations represented separately.
* Effective time determined by a declared scope-specific procedure.
* No global blockchain or universal timeline.
* Narrow consistency and head comparison where equivocation matters.
* Attributed relationships.
* Authority- or consent-bearing relationships require capabilities, countersignature, or provider commitment.
* Attenuating capabilities.
* Unknown extensions and unsupported profiles cannot grant authority.
* Core and optional profiles remain distinguishable.
* An implementation may preserve semantics it does not understand but may not claim to verify or act on them.
* Community namespaces.
* Provider-function separation.
* Multi-provider use.
* Provider and directory replacement.
* Classification separated from policy action.
* Policy action separated from review.
* Signed and versioned policy decisions.
* Deterministic Policy IR evaluation over explicit inputs.
* Appeals and remedies represented as new events.
* Storage separated from serving, indexing, and ranking.
* Explicit availability commitments and custody receipts.
* Public, community, and private communication treated differently.
* Private plaintext remains at endpoints.
* Privacy requires minimisation as well as encryption.
* No mandatory token, cloud vendor, provider, payment system, directory, first-party application, or universal reputation system.
* Versioned, algorithm-identifiable records.
* Old event meanings are not silently redefined.
* Cryptographic and semantic migrations create attributable continuity events.
* Names and directories remain contextual claims and replaceable views.
* Client release and protocol-upgrade integrity are part of the trust model.
* Catastrophic exit, not merely ordinary export, is the portability standard.
* At least one independently developed clean-room verifier and state reconstructor before 1.0.
* Independent semantic interoperability before a stable Core version.
* Personal archive stewardship remains distinct from authority to speak as a person.
* Organisational and community continuity may outlive officeholders through attributable succession.
* A fork has a distinct identity and does not automatically inherit consent, private records, active capabilities, or material assets.

## 65.2 Collective agency and Ion Civic

* Cryptographic identity, procedural assurance, membership, standing or franchise, office, delegated capability, and reputation remain distinct claims.
* Procedural assurance is scoped rather than universal.
* Assurance is purpose-bound, expiring or renewable, attributable, challengeable, and minimally linkable by default.
* Ordinary Ion communication does not require unique-personhood proof.
* No universal personhood oracle or global electoral roll.
* Communities may choose different governance forms and procedures.
* Ion does not freeze one voting algorithm as democracy.
* A binding decision references a signed and versioned governance procedure.
* Proposal text, electorate, eligibility rule, decision rule, privacy profile, and challenge route are fixed and identifiable before participation begins.
* Scope-bounded finality does not become global consensus.
* Membership administration, assurance, standing determination, proposal control, administration, counting, certification, ratification, execution, audit, and appeal remain semantically separable powers.
* Concentration of powers remains visible.
* Every binding act exposes a reconstructable authority lineage.
* Outcome is distinct from ratification.
* Ratification is distinct from activated capability.
* Capability is distinct from execution.
* Collective authority remains scoped, attenuating, revocable, and expiring.
* Offices require declared selection, scope, term, conflict, recusal, delegation, recall, succession, emergency replacement, and expiry rules.
* No permanent founder, donor, provider, company, family, government, or original-key privilege.
* Dissent, challenges, conflicts, and minority reasoning remain attributable.
* AI may assist but does not silently define eligibility, alter proposals, declare results, or acquire authority.
* Secret and private procedures must state their real guarantees and assumptions.
* A procedurally valid decision is not automatically true, wise, just, legal outside its scope, or reversible.
* Later invalidation and remedy preserve the fact of prior decision and execution.
* Community succession, fork, merger, and dissolution create new attributable events.
* A fork cannot clone membership consent.
* Material assets require explicit authority, partition, or dispute procedures.
* An optional Democratic Community Profile tests observable procedure rather than self-description.

## 65.3 Economic and institutional alignment

* No mandatory protocol fee.
* Protocol rights are not consumables.
* Direct provider attribution.
* Scarce services may be free, sponsored, cooperative, donated, publicly funded, commercial, or self-hosted.
* Experience is not a compulsory reseller or economic gateway.
* Ion Commons is steward, not network owner.
* Technical conformance is separate from financial contribution, certification, sponsorship, or directory placement.
* Payment cannot purchase identity validity, personhood, membership, standing, vote weight, office, favourable moderation, hidden reach, protocol exceptions, tally authority, ratification authority, appeal authority, or permanent governance power.
* Sponsorship cannot create ownership over identity or unrelated activity.
* Providers and first-party services operate under the same protocol interfaces and visibility requirements.
* Ion Commons’ sustainability must not depend on mandatory intermediation.
* Conformance remains independently testable rather than permissioned by a trademark or organisation.

These foundations define the architectural identity of Ion. A system that abandons them may reuse code or event formats, but it should not be represented as conforming to the same constitutional version.

# 66. What remains provisional

The following are strong starting points, research areas, or first-implementation choices. They remain replaceable so long as the locked foundations are preserved.

## 66.1 Encoding, cryptography, and event mechanics

* deterministic CBOR as the final wire encoding;
* CDDL and COSE as the final schema and envelope technologies;
* SHA-256 and Ed25519 as the long-term suite;
* exact domain-separation strings;
* exact chunking and media-manifest formats;
* exact event names and taxonomy;
* event-size and nesting limits;
* signer-head gossip and witness mechanisms;
* observation-quorum rules;
* delayed-publication and offline-revocation treatment;
* cryptographic continuity witness requirements;
* long-term interpretation-bundle format;
* post-quantum migration path.

## 66.2 Identity and recovery

* root-key recovery;
* threshold and social recovery;
* guardian selection and rotation;
* institutional recovery;
* hardware-security integration;
* retirement and posthumous archive procedures;
* total-controller-loss procedures;
* recovery challenge delays;
* exact human-readable signing-summary format.

## 66.3 Provider, storage, and transport systems

* provider HTTP endpoints;
* Cloudflare implementation details;
* PostgreSQL, MinIO, and filesystem choices;
* peer-to-peer transport;
* local mesh transport;
* directory trust and discovery mechanisms;
* operator-independence verification;
* custody audit method;
* placement coordination;
* service-history metrics;
* operational quotas;
* exact resource-mass formula;
* retention classes;
* blind custody and erasure coding;
* pricing and settlement adapters;
* sponsorship representation;
* optional payment coordination;
* recommendation interfaces.

## 66.4 Moderation and AI

* Policy IR grammar;
* classification schemas;
* model-attestation formats;
* classifier trust aggregation;
* human-review workflows;
* appeal service arrangements;
* policy simulation;
* local and remote AI boundaries;
* community-specific vocabularies;
* conformance criteria for probabilistic model claims.

## 66.5 Procedural assurance and membership

* user-facing assurance tier names;
* exact community-presence ceremony;
* witness number, diversity, and independence requirements;
* validity epochs and renewal periods;
* remote and accessibility alternatives;
* assurance issuer governance;
* evidence-retention periods;
* challenge and appeal routes;
* privacy-preserving uniqueness proofs;
* cross-community credential recognition;
* affected-party standing procedures;
* residency and diaspora rules;
* organisational membership credentials.

## 66.6 Governance and voting

* Governance Procedure IR grammar;
* open-ballot event format;
* majority, consent, consensus, delegation, sortition, jury, and chamber profiles;
* electorate-snapshot data structures;
* opening, closing, and local-finality mechanisms;
* duplicate-participation prevention;
* secret-ballot cryptography;
* eligibility privacy;
* unlinkability;
* receipt-freeness;
* coercion-resistance techniques;
* recount and challenge methods;
* tally-certifier arrangements;
* Democratic Community Profile criteria;
* office-selection procedures;
* delegation-concentration rules;
* emergency governance details;
* treasury and procurement adapters;
* external legal and banking integrations;
* inter-community compacts and arbitration;
* federation representation;
* fork and material-asset partition rules.

## 66.7 Protocol stewardship

* timing of Ion Commons’ governance transition;
* chamber composition;
* selection of implementation and security councils;
* public-interest representation;
* independent conformance organisations;
* registry and trademark governance;
* constitutional review cadence;
* emergency security procedure;
* sustaining-provider programme;
* legal-notice representation;
* funding-concentration thresholds.

A provisional mechanism may ship in a preview version. It must be labelled as provisional, versioned, tested, replaceable, and prevented from hardening into an undeclared constitutional dependency.

The permanent foundation preserves separation, attribution, portability, minimisation, authority lineage, and algorithm agility rather than treating current tools as eternal.

# 67. Future evolution

Once the initial protocol works across independent implementations, the following may evolve.
### 67.1 Private and group messaging
* established group encryption;
* multi-device sessions;
* forward secrecy;
* post-compromise recovery;
* verifiable reporting;
* metadata minimisation.
### 67.2 Recovery
* threshold recovery;
* social recovery;
* guardian rotation;
* institutional recovery with limits;
* secure hardware integration.
### 67.3 Peer-to-peer transport
* direct peer discovery;
* NAT traversal;
* gossip replication;
* intermittent-network operation;
* local mesh communication.
Transport remains replaceable.
### 67.4 Advanced storage
* encrypted erasure coding;
* blind custody;
* proof-of-possession;
* geographic placement;
* automatic replication-deficit markets;
* community-funded archives;
* public-interest custodians.
### 67.5 Resource settlement
* cooperative accounting;
* direct payment adapters;
* storage contribution credits;
* public subsidies;
* institutional plans;
* viewer-supported delivery;
* non-speculative resource instruments.
Collect real cost data before choosing an economy.
### 67.6 Sponsorship federation
* portable sponsorship capabilities;
* community allowances;
* business-funded customer channels;
* public-service subsidies;
* cross-provider sponsored quotas.
Sponsorship must never become ownership.
### 67.7 Optional payment coordination
* itemised multi-provider checkout;
* replaceable payment coordinators;
* transparent fees;
* direct provider receipts;
* no compulsory protocol tax.
### 67.8 Recommendation systems
* portable feed recipes;
* locally executed rankers;
* auditable algorithms;
* algorithm blending;
* user-owned preference models;
* anti-engagement-maximisation defaults.
### 67.9 AI policy tooling
* conversational policy authoring;
* policy simulation;
* adversarial example generation;
* cross-model disagreement;
* ambiguity detection;
* community classification schemas.
### 67.10 Provider trust and independence
* plural provider registries;
* organisational attestations;
* public service histories;
* audit logs;
* independent conformance organisations.
### 67.11 Governance transition
* multi-stakeholder chambers;
* community amendment mechanisms;
* public-interest representation;
* independent security review;
* constitutional review panels;
* fork and migration procedures.
### 67.12 Media at scale
* video transcoding;
* adaptive streaming;
* distributed caches;
* content-defined chunking;
* cross-record deduplication;
* accessibility tracks;
* efficient mobile delivery.
### 67.13 Interoperability bridges
Imported records must preserve provenance.
A bridge cannot falsely claim an external post has a native Ion author signature.
It must identify:
* source network;
* bridge identity;
* original reference;
* limits of verification.
### 67.14 Public knowledge and provenance
Future extensions may support:
* citations;
* evidence graphs;
* versioned datasets;
* signed corrections;
* scientific review;
* document provenance;
* source lineage;
* public-interest archives.
This is where Ion’s principle of memory that remembers how it knows becomes especially powerful.

### 67.15 Civic maturity

Future Civic work may include:

* privacy-preserving assurance credentials;
* accessible community-presence procedures;
* affected-party standing;
* open and secret ballot profiles;
* consent and consensus procedures;
* revocable liquid delegation;
* auditable sortition;
* civic juries;
* multi-chamber constitutions;
* office succession;
* treasury and procurement records;
* campaign and conflict disclosure;
* institutional remedy;
* inter-community compacts;
* federations with bounded mandates;
* democratic conformance testing.

These mechanisms must mature through real communities and adversarial review rather than being frozen from abstract political theory.

### 67.16 Cryptographic and semantic continuity

Future continuity work may include:

* post-quantum algorithm suites;
* plural migration witnesses;
* archival interpretation bundles;
* executable historical verifiers in durable formats;
* schema migration proofs;
* long-term fixture archives;
* independent continuity custodians;
* recovery after total controller loss;
* cross-generation constitutional review.

Migration must preserve original bytes and meanings. It cannot retroactively pretend that an old event used a new algorithm or schema.

### 67.17 Minimum and intermittent operation

A minimum civilisational profile may support:

* text and compact structured records;
* local-first identity and event stores;
* intermittent synchronisation;
* physical transfer of continuity bundles;
* small community directories;
* no AI;
* no global search;
* no payment coordinator;
* no global clock;
* no hyperscale infrastructure;
* ordinary low-power devices;
* printable recovery and constitutional references.

Ion should degrade from global media communication to local signed civic records without ceasing to preserve its core guarantees.

### 67.18 Client and update integrity

Future work may include:

* reproducible client builds;
* diverse build attestations;
* hardware-backed high-impact signing;
* independent semantic previewers;
* safer capability visualisation;
* authenticated migration assistants;
* update transparency logs;
* downgrade and split-view detection;
* independent mobile and web clients;
* long-term release preservation.

The endpoint cannot be removed from the trust model. It can be made more inspectable, diverse, and difficult to capture silently.

# 68. Decisions requiring particular caution

The following areas can compromise the whole system if treated as routine implementation details.

### Key recovery

A strong identity model fails if normal users permanently lose identities or attackers can seize them. Recovery must preserve attributable continuity without creating a provider, sponsor, guardian, or state that can silently become the user.

### Revocation under delayed synchronisation

Offline publication, false timestamps, stolen devices, delayed relay observation, and disconnected communities create difficult edge cases. The protocol must not use authored time as an unexplained solution.

### Time and scope-bounded finality

Offices, custody, ballots, challenges, and emergency powers depend on effective time. Every procedure must state how opening, closing, observation, expiry, and finality are established without smuggling in a global clock or dominant coordinator.

### Signer equivocation and split views

Per-signer chains reveal conflict only when branches meet. High-impact histories require explicit head exchange, independent observations, and honest treatment of incomplete views. “No conflict seen” is not equivalent to “no conflict exists.”

### Capability semantics

A mistake that permits authority expansion could compromise identities, communities, treasuries, or governance. Constraint grammars must remain restricted, deterministic, testable, and non-executable.

### Procedural assurance

The system must resist duplicate use of scarce civic rights without building a universal identity registry. Scope, expiry, privacy, challenge, accessibility, issuer capture, and false attestation all require formal threat analysis.

### Community-presence ceremonies

Embodied witness can create valuable social accountability, but it can also produce clique control, exclusion, coercion, and permanent relationship surveillance. Presence must remain one plural mechanism rather than a universal gate.

### Secret electronic voting

Eligibility, secrecy, integrity, auditability, receipt-freeness, coercion resistance, device compromise, accessibility, and future cryptographic failure interact in ways that are easy to misrepresent. High-stakes deployment requires independent specialists and an explicit statement of limitations.

### Membership and electorate lifecycle

Admission, renewal, suspension, expulsion, death, inactivity, conflict, residency, and affected-party standing must not become tools for changing the electorate after a decision becomes salient. Snapshot and appeal semantics require precise treatment.

### Ratification and execution

A correct tally can still be unconstitutional. A valid decision can still activate an overbroad capability. A valid capability can still be misused. Outcome, ratification, activation, execution, and audit must remain separate.

### Irreversible action and remedy

Payments, disclosures, dismissals, construction, deletion, and physical acts may not be reversible. Later review must preserve what happened and record remedy rather than rewriting institutional history.

### Office succession and total controller loss

A community must survive death, incapacity, lost keys, founder departure, and malicious refusal to transfer control. Recovery must be possible without creating a permanent constitutional backdoor.

### Fork, merger, and material assets

Public history can be copied. Money, private archives, contracts, names, domains, land, equipment, and legal obligations cannot be duplicated by protocol fiat. Consent and asset disposition need predeclared procedures.

### Policy-language semantics

Ambiguous or executable policy systems create vulnerabilities. Probabilistic classifiers may supply inputs, but binding Policy IR evaluation over those inputs should be deterministic. Human judgement must appear as a signed human event.

### Operator independence

Replica counts are misleading when apparent hosts share ownership, infrastructure, keys, funding, or control. The protocol can expose evidence and disclosures but cannot perfectly prove organisational independence.

### Legal hosting boundaries

Encrypted, distributed, blind, or foreign storage does not automatically remove legal responsibility. Provider manifests and legal overlays must remain honest about jurisdiction and enforcement.

### Metadata privacy

Encrypting message bodies, ballots, or assurance evidence does not conceal all communication patterns. Timing, routing, credential reuse, provider choice, and witness structure can expose sensitive relationships.

### Permanent public history

Event sourcing creates accountability and privacy tensions. Ion must distinguish:

* authorship history;
* supersession;
* retraction;
* payload deletion;
* private encrypted state;
* assurance evidence;
* ballot linkage;
* legally required records;
* data whose long-term retention is unnecessary.

### Naming and directory capture

Human-readable names and provider discovery are practical choke points. No default directory, domain, certification mark, or first-party address book should become the hidden sovereign of identity or compatibility.

### Client integrity and signing UX

A compromised client can defeat signatures by lying about what is signed or verified. High-impact actions require semantic summaries, exact-byte verification, independent clients, signed releases, and supply-chain scrutiny.

### Extension and profile governance

Overly rigid extensions prevent evolution. Overly permissive extensions permit hidden authority and fragmentation. Unknown semantics must never create authority, and criticality must not be abused to force accidental centralisation.

### Cryptographic and semantic migration

Migration performed too late may not recover secrecy or trust. Migration performed carelessly may rewrite meaning. Original bytes, old verification rules, plural attestations, and public fixtures are essential.

### Independent implementation

Two deployments sharing one core prove provider portability, not independent semantics. Before 1.0, a clean-room verifier and reconstructor must test whether the specification itself is sufficient.

### Payment coordination

A convenient payment layer may quietly become a central economic and political gatekeeper. It must remain optional, itemised, attributable, exportable, and unable to create identity or governance authority.

### First-party conflicts

Experience, Ion Commons, an Ion-operated provider, directory, verifier, and certification programme create incentives to favour first-party infrastructure. Defaults, listings, releases, and recommendations require public conflict-of-interest rules.

### Sponsorship capture

Sponsored access can become coercive if sponsors gain visibility into unrelated communication, control identity, determine standing, or threaten civic rights. Sponsorship remains scoped to declared service allowances.

### Steward sustainability

A protocol steward dependent on one donor, government, company, founder, or revenue stream may be pressured into violating its constitution. Funding concentration, succession, registry control, and update authority require active monitoring.

### Democratic labels

A technically valid ballot does not make a community democratic. Membership rules, agenda control, information access, office succession, appeal, coercion, and material power matter. Conformance claims must remain narrow and observable.

These areas should generate dedicated specifications, architecture decision records, formal models where practical, adversarial fixtures, and independent review. The canonical foundation intentionally defines their boundaries without pretending their mechanisms are solved.

# 69. The 100-year continuity acceptance test

Ion is designed for continuity across generations, not immutability of every present mechanism.

The test is not whether software written in 2026 still runs unchanged in 2126. Requiring that would make present tools sovereign over future communities.

The test is:

> Could a community founded in 2026 still recognise itself, understand how its current constitution legitimately descended from earlier versions, verify the authority behind present action, replace every obsolete mechanism, and leave or fork in 2126 without asking permission from any original founder or provider?

Assume by 2126 that:

* every original founder and officeholder has departed or died;
* every original root, controller, release, and provider key has been rotated or retired;
* Ion Commons’ original staff and legal form no longer exist;
* Cloudflare, GitHub, Rust, TypeScript, present mobile platforms, and current databases have changed or disappeared;
* SHA-256, Ed25519, and current privacy systems have been replaced;
* Experience is no longer the dominant client or no longer exists;
* the community has amended its constitution several times;
* it has faced disputed elections, moderation errors, provider failures, hostile forks, and periods of intermittent infrastructure;
* some records have been retracted, some payloads deleted, and some archival commitments renewed;
* all original providers and directories are unavailable.

Using portable records, surviving specifications, continuity attestations, and independently implemented verifiers, the community should still be able to determine:

1. which cryptographic identity represents the continuing community;
2. which identities represent people, organisations, offices, services, and pseudonyms without collapsing them into one registry;
3. how current keys and controllers derive from genesis and later valid succession;
4. which constitution currently applies;
5. the attributable amendment, migration, fork, merger, or succession path leading to it;
6. what an old record meant under its original schema and algorithm;
7. which present offices exist and what powers, terms, conflicts, and succession rules govern them;
8. who was eligible for a particular historic or current decision under its declared procedure;
9. which proposal was frozen;
10. how participation was accepted, counted, challenged, and ratified;
11. which capability resulted;
12. whether an execution fell within that capability;
13. how money, property, commitments, or external actions were authorised and audited;
14. what dissent, uncertainty, invalidation, or remedy accompanied a decision;
15. which provider currently supplies each scarce service and how to replace it;
16. which directory or naming view supplied a human-readable label without confusing it with the identity itself;
17. whether conflicting signer or constitutional histories exist;
18. how to migrate again to new cryptography without rewriting old events;
19. how to continue in local or intermittent mode without hyperscale infrastructure;
20. how to fork, merge, or dissolve without falsely inheriting consent, private records, or material assets.

Continuation must not require:

* a founder’s blessing;
* an Ion Commons server;
* an Experience account;
* one historic domain;
* a trademark licence;
* one payment service;
* a proprietary database export;
* one government identity system;
* a universal personhood registry;
* one historic programming language;
* one obsolete cryptographic suite;
* one surviving provider;
* one supposedly canonical social graph.

Ion cannot guarantee that every record survives, every community remains just, every participant agrees, or every external institution honours the protocol.

Its century-scale promise is narrower:

> Failure, capture, disagreement, technological change, institutional succession, and the death of present founders must not silently erase identity, fabricate history, expand authority, or trap a community behind a vanished intermediary.

A version of Ion that passes this test may be radically different internally from Preview 0. Its constitutional lineage and structural freedoms are what make it Ion.

# 70. The intended beginning

The immediate build is not the entire decentralised communication and civic civilisation.

It is:

## Ion Preview 0: No Home Server

Preview 0 should contain:

* one Experience Tauri client;
* the Rust cryptographic and semantic Core;
* local identity creation;
* root and delegated device keys;
* signed text and images;
* deterministic event identifiers;
* authored and observed time separated;
* one founder-controlled development namespace;
* constrained capabilities;
* one Cloudflare provider;
* one independent Docker provider;
* signer-head exchange and conflict display;
* two moderation policies;
* signed classifier and policy attestations;
* deterministic Policy IR;
* human review and appeal;
* two-provider custody;
* provider switching;
* signed provider manifests;
* signed and mirrorable directory snapshots;
* sponsorship display;
* no hidden billing;
* human-readable high-impact signing;
* signed client releases;
* authenticated version negotiation;
* excellent diagnostics;
* invite-only access;
* fixed quotas;
* chronological discovery;
* continuity-bundle export and import;
* the Catastrophic Exit Test;
* an early independently authored verifier.

The initial namespace must be presented accurately:

> Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.

Preview 0 does not claim to have solved:

* democratic governance;
* unique personhood;
* secret voting;
* universal Sybil resistance;
* mature recovery;
* private group messaging;
* permissionless provider registration;
* global search;
* resource markets;
* long-term protocol governance.

The first public proof succeeds when a user can:

1. create and control an identity locally;
2. publish signed text and an image;
3. retrieve and verify them through two unrelated providers;
4. verify that neither provider can rewrite the material;
5. observe different transparent moderation outcomes;
6. see who supplies and funds every active service;
7. detect a conflicting signer head;
8. lose the original provider, directory, client installation, and local cache;
9. recover from user-held material through a fresh compatible client;
10. continue with the same identity through another provider;
11. revoke a lost device;
12. publish a correction or retraction;
13. migrate once more without first-party permission.

That demonstration proves the core political fact:

> A host is a contractor, not a home or sovereign.

Ion Civic should begin only after that fact is real in interoperable software. Its first proof should be an open, attributable community decision whose authority can be reconstructed from constitution to execution—not a premature promise of cryptographically perfect online democracy.

# 71. Canonical summary

Ion Protocol is an open communication and collective-agency substrate in which people create cryptographic identities locally, issue immutable signed events, refer to content-addressed text, images, audio, video, files, and structured records, and use replaceable providers for relay, custody, moderation, review, indexing, ranking, directories, and other scarce services.

Its permanent physical ontology remains deliberately small:

1. signed events;
2. content-addressed blobs.

Identity, profiles, publications, relationships, communities, capabilities, policies, classifications, appeals, provider commitments, civic procedures, decisions, offices, resources, and constitutional changes emerge from signed events referring to events or blobs.

Current state derives from attributable history rather than one provider’s mutable database. Corrections, retractions, recoveries, reviews, amendments, migrations, remedies, and successions create new events. They do not silently rewrite the past.

Ion does not require a blockchain or universal timeline. Each signer maintains causal history. Authored time is a claim, observed time is an attestation, and effective time is determined by a declared scope-specific procedure. Conflicting histories remain visible. Where equivocation could affect identity, governance, custody, or authority, clients and witnesses exchange signed head observations without turning narrow consistency into global consensus.

Identity is controlled by the actor rather than rented from a host. A cryptographic signature establishes which key issued a record. It does not automatically prove unique humanity, legal identity, membership, franchise, expertise, office, or trustworthiness.

Ion distinguishes:

```text
cryptographic identity
procedural assurance
community membership
decision-specific standing or franchise
office
delegated capability
contextual reputation
```

No claim silently establishes another.

Procedural assurance may establish that one participant satisfies a declared uniqueness, presence, continuity, residency, professional, or affected-party condition for a limited scope and period. It is purpose-bound, expiring or renewable, attributable, challengeable, minimally disclosive, and unlinkable across unrelated scopes by default. Ion does not create a universal personhood registry or global electoral roll. Ordinary identity and communication remain available without unique-personhood proof.

Ion Core defines identity, signed records, blobs, capabilities, namespaces, receipts, manifests, cryptographic verification, conflict preservation, profile handling, provider portability, and continuity.

Ion Civic is an optional profile built on Ion Core. It allows communities to establish assurance, membership, standing, deliberation, collective decisions, offices, resource authority, compacts, succession, and constitutional continuity without expanding the permanent ontology or making one contemporary voting method eternal.

Communities may use one-member-one-vote, consent, consensus, elected representation, revocable delegation, sortition, civic juries, chambers, affected-party review, professional review, or declared combinations. Every binding decision references a signed and versioned procedure.

A binding collective act exposes a reconstructable lineage:

```text
community genesis
→ applicable constitution
→ assurance and membership rules
→ decision-specific standing
→ frozen proposal
→ electorate or eligible participant set
→ governance procedure
→ accepted participation
→ outcome
→ challenge resolution
→ constitutional ratification
→ bounded capability
→ attributable execution
→ audit, remedy, review, recall, renewal, or sunset
```

A result is not authority.

Authority is not execution.

A valid execution requires a scoped, attenuating, revocable, and expiring capability derived from a constitutionally valid procedure. Proposal formation, membership administration, assurance, standing, administration, counting, certification, ratification, execution, auditing, and appeal remain semantically distinct powers. A small community may combine them, but their concentration remains visible.

Offices require explicit scope, term, selection, acceptance, conflict, recusal, delegation, recall, succession, emergency replacement, and expiry. No founder, original key, donor, provider, family, company, government, or early contributor receives permanent privilege merely because it existed at genesis.

Communities can replace every officeholder, controller, provider, client, implementation, directory, governance procedure, and cryptographic suite while preserving identity and attributable constitutional history. A person’s archive may survive them, but another person cannot inherit authority to speak as that identity. Organisations and communities may continue through valid succession.

Forking preserves public history and freedom of continuation. A fork receives a distinct identity and does not automatically inherit private records, active capabilities, membership consent, contracts, treasury assets, domains, or physical property. Non-copyable assets require declared partition or dispute procedures.

Ion treats privacy as minimisation as well as encryption. Durable accountability does not justify immortal raw identity evidence, ballot linkage, private relationship graphs, or unnecessary routing metadata. Secret and private procedures must state which properties they actually provide, including eligibility verification, uniqueness, secrecy, auditability, recountability, unlinkability, receipt-freeness, and coercion resistance. No remote protocol may claim to eliminate physical coercion or future cryptographic failure.

Moderation remains a plural system of attributed claims and decisions. Classifiers issue signed descriptive attestations. Deterministic policy engines consume explicit inputs and produce signed actions. Human judgement appears as signed review. Hosts, communities, and users may adopt different policies without altering the original authored event or turning one provider’s refusal into universal erasure.

Names, directories, registries, defaults, certifications, and trademarks remain contextual and replaceable. Human-readable labels are claims from naming systems, not underlying identity. Directory inclusion does not create protocol authority. Conformance is ultimately reproducible behaviour against public specifications and fixtures, not organisational permission.

Client integrity is part of the trust model. High-impact signatures require human-readable semantic summaries and exact-byte verification. Releases and update histories are attributable. Version negotiation is authenticated. Application updates cannot silently amend constitutions, capability semantics, policies, governance procedures, or historical meanings.

Ion separates protocol rights from scarce services. Creating and controlling identity, signing and verifying records, exporting data, changing clients, changing providers, self-hosting, implementing the specification, and leaving Experience require no toll paid to Ion Commons.

Providers may charge, sponsor, donate, cooperatively allocate, or publicly fund storage, bandwidth, custody, moderation labour, indexing, ranking, support, and compute. The provider performing the work remains visible. Payment cannot buy identity validity, personhood, franchise, vote weight, office, favourable moderation, hidden reach, protocol exceptions, tally authority, ratification authority, appeal authority, or governance proportional to wealth.

Experience is one first-party client. It may make Ion understandable and convenient, but it is not the protocol, identity issuer, mandatory provider directory, compulsory reseller, constitutional authority, or sole escape route.

Ion Commons is the initial named steward. It maintains specifications, fixtures, registries, security coordination, reference implementations, and public-interest continuity. It does not own network participation. Its registries and releases remain signed, mirrored, independently verifiable, and forkable. Its sustainability must not depend on becoming the mandatory intermediary for communication, identity assurance, elections, treasuries, payments, recovery, or updates.

Before Ion 1.0, independent implementations must agree not only on bytes, but on event validity, identity continuity, capability evaluation, conflict preservation, state reconstruction, profile handling, policy decisions, authority lineage, and migration semantics. A clean-room verifier and state reconstructor must demonstrate that the public specification, rather than the reference code, is sufficient.

Preview 0 proves No Home Server. Its decisive test is catastrophic exit: after the original provider, directory, installation, and cache disappear, a fresh client using user-held recovery and continuity material must reconstruct the same identity, detect conflicts, revoke a lost device, retrieve surviving records, and continue through another provider.

Ion cannot guarantee wise decisions, truthful people, benevolent institutions, permanent storage, universal deletion, perfect privacy, legal recognition, freedom from coercion, or equal social power.

Its promise is narrower and stronger:

> **Public memory that can remember how it knows. Public authority that can show why it may act.**

Its century-scale standard is:

> **A community should be able to replace every founder, officeholder, provider, client, implementation, directory, cryptographic algorithm, and governing procedure while preserving its identity, attributable history, constitutional continuity, ability to challenge authority, and practical freedom to leave or fork.**

Ion freezes the separations that prevent capture, not the mechanisms future communities must remain free to improve.
