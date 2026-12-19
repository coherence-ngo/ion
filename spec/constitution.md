---
protocol_version: "ion.foundation@0.3"
status: draft-unratified
canonical_source: ION_PROTOCOL_CANONICAL_FOUNDATION_CONTEXT_v0.3.md
owners:
  - unassigned
last_reviewed: 2026-08-05
review_due: 2026-08-12
security_review: missing
evidence:
  - ION-EVID-G1-SPECS
  - ION-EVID-TRACEABILITY
document_status: draft
specification_role: constitutional-source
profile_id: null
normativity: normative
conformance_subjects:
  - rust-core
  - wasm-binding
  - typescript-sdk
  - independent-fixture-checker
requirements:
  - ION-G1-WRITE-001
  - ION-CON-001
  - ION-CON-002
  - ION-CON-003
  - ION-CON-004
  - ION-CON-005
  - ION-CON-006
  - ION-CON-007
  - ION-CON-008
  - ION-CON-009
  - ION-CON-010
  - ION-CON-011
  - ION-CON-012
  - ION-CON-013
  - ION-CON-014
  - ION-CON-015
  - ION-CON-016
  - ION-CON-017
  - ION-CON-018
  - ION-CON-019
  - ION-CON-020
  - ION-CON-021
  - ION-CON-022
  - ION-CON-023
  - ION-CON-024
  - ION-CON-025
  - ION-CON-026
  - ION-CON-027
  - ION-CON-028
  - ION-CON-029
  - ION-CON-030
  - ION-CON-031
  - ION-CON-032
  - ION-CON-033
  - ION-CON-034
  - ION-CON-035
  - ION-CON-036
  - ION-CON-037
  - ION-CON-038
  - ION-CON-039
  - ION-CON-040
  - ION-CON-041
  - ION-CON-042
  - ION-CON-043
  - ION-CON-044
  - ION-CON-045
  - ION-CON-046
  - ION-CON-047
  - ION-CON-048
  - ION-CON-049
  - ION-CON-050
  - ION-CON-051
  - ION-CON-052
  - ION-CON-053
  - ION-CON-054
  - ION-CON-055
  - ION-PRECEDENCE-001
provisional_mechanisms: []
---

# Ion Constitution

This document is the Gate 1 projection of the constitutional red lines in
Canonical Foundation Context v0.3. The source artifact has SHA-256
`6dc6bed471c9bfa05f0652b3f024c91451b4c3fb04d86e2877a74fc36097efb3`.

The editorial shape of this file is draft. The invariant text below is locked.
If this projection differs from the received canonical source or the exact
requirement ledger, the received canonical source controls. An implementation,
fixture, provider policy, profile, or software update cannot amend these rules.

## Constitutional red lines

1. **ION-CON-001 — Identity is user-owned.** A provider cannot confiscate or revoke the underlying identity.
2. **ION-CON-002 — Authored records are immutable and signed.** Edits, corrections, retractions, and remedies are new events.
3. **ION-CON-003 — Content integrity is independently verifiable.** Providers cannot alter a blob while preserving its identifier.
4. **ION-CON-004 — Current state derives from attributable history.** Provider database state is not final authority.
5. **ION-CON-005 — No global blockchain, consensus ledger, clock, or universal timeline is required.**
6. **ION-CON-006 — Authored time, observed time, and effective time are distinct claims.** High-impact authority cannot rely on unexplained timestamp precedence.
7. **ION-CON-007 — Per-signer conflicts are preserved.** Absence of a visible conflict in one provider’s view is not proof that none exists.
8. **ION-CON-008 — Identity, relay, blob storage, custody, moderation, indexing, ranking, settlement, assurance, civic administration, and audit are separable capabilities.**
9. **ION-CON-009 — Users may use several providers simultaneously.**
10. **ION-CON-010 — Changing providers does not require changing identity.**
11. **ION-CON-011 — Portability means recoverability after provider and app disappearance, not merely a proprietary export button.**
12. **ION-CON-012 — Moderation decisions remain separate from the records they judge.**
13. **ION-CON-013 — AI classifications are attributed claims, not universal truth.**
14. **ION-CON-014 — Policies are signed, versioned, inspectable, and deterministic over explicit inputs.**
15. **ION-CON-015 — High-impact moderation may be reviewed and appealed.**
16. **ION-CON-016 — Delegated authority may only remain equal or attenuate.**
17. **ION-CON-017 — Descriptive relationships do not create authority or another person’s consent.**
18. **ION-CON-018 — Unknown extensions and unknown profiles cannot grant authority.**
19. **ION-CON-019 — No mandatory government identity, universal personhood registry, or universal reputation score exists.**
20. **ION-CON-020 — Private plaintext remains at endpoints.**
21. **ION-CON-021 — Private communication is not secretly classified by relays.**
22. **ION-CON-022 — Durability claims require signed custody evidence.**
23. **ION-CON-023 — Storage, serving, indexing, recommendation, and archival preservation remain distinct actions.**
24. **ION-CON-024 — A host’s refusal concerns its own service, not universal erasure or invalidation.**
25. **ION-CON-025 — No cloud vendor, model, payment system, transport, directory, standards body, or cryptocurrency is mandatory to protocol validity.**
26. **ION-CON-026 — Ion never promises permanent storage or permanent deletion where neither can be guaranteed.**
27. **ION-CON-027 — Cloudflare-specific or provider-specific identifiers never appear in core protocol records.**
28. **ION-CON-028 — Every stable core version requires semantic interoperability across independently developed implementations.**
29. **ION-CON-029 — Cryptographic identity, procedural assurance, membership, standing or franchise, office, and reputation are distinct claims.**
30. **ION-CON-030 — Personhood and uniqueness assurance are scoped, purpose-bound, time-bounded, attributable, challengeable, and minimally linkable by default.**
31. **ION-CON-031 — Ordinary Ion identity and communication cannot require entry into a universal personhood registry.**
32. **ION-CON-032 — Procedural standing may reflect presence, continuity, responsibility, affected status, or constitutionally declared eligibility. It cannot be purchased merely through money, tokens, donations, infrastructure, or popularity.**
33. **ION-CON-033 — Ion does not prescribe one universal voting or decision procedure. Binding decisions reference signed and versioned procedures.**
34. **ION-CON-034 — Proposal text, applicable constitution, eligible participant set, decision rule, privacy mode, and challenge route are fixed and identifiable before participation begins.**
35. **ION-CON-035 — Governance procedures may establish scope-bounded finality. They cannot create a universal timeline or authority outside their scope.**
36. **ION-CON-036 — Every binding collective act has a reconstructable authority lineage from constitution through procedure, eligibility, outcome, ratification, capability, and execution.**
37. **ION-CON-037 — Membership administration, assurance, standing determination, proposal control, counting, ratification, execution, auditing, and appeal remain semantically separable capabilities.**
38. **ION-CON-038 — Concentration of civic capabilities in one person, body, provider, or implementation remains visible.**
39. **ION-CON-039 — Collective authority is scoped, attenuating, revocable, and expiring.**
40. **ION-CON-040 — A collective result cannot silently grant authority broader than the proposal and procedure authorised.**
41. **ION-CON-041 — Offices require declared scope, term, appointment process, succession, recusal, recall, emergency replacement, and expiry.**
42. **ION-CON-042 — No founder, donor, provider, family, organisation, or original controller key possesses permanent exceptional authority merely through historical precedence.**
43. **ION-CON-043 — Governance records preserve attributable disagreement, conflicts, challenges, reviews, and minority reports rather than flattening them into one unexplained result.**
44. **ION-CON-044 — AI may assist deliberation and administration but cannot silently define eligibility, alter a frozen proposal, determine a binding result, ratify authority, or acquire execution power.**
45. **ION-CON-045 — Secret or private participation mechanisms declare their actual privacy, verifiability, linkability, and coercion-resistance properties.**
46. **ION-CON-046 — Membership suspension or expulsion cannot erase underlying identity, authorship, evidence, public history, or the practical right to continue elsewhere.**
47. **ION-CON-047 — Constitutional amendments, migrations, forks, mergers, successions, remedies, and dissolutions create new attributable events. They never silently redefine old meanings.**
48. **ION-CON-048 — A community’s declared governance form is inspectable. Democratic conformance depends on observable procedure, not self-description.**
49. **ION-CON-049 — Forkability preserves public history and freedom of continuation but does not clone membership consent, private data, capabilities, contracts, or material assets.**
50. **ION-CON-050 — Personal archives may survive their authors, but authority to speak as a person is not inherited. Organisational and community continuity requires attributable succession.**
51. **ION-CON-051 — Privacy is minimisation as well as encryption. Durable accountability does not justify indefinite retention of unnecessary linkable personal evidence.**
52. **ION-CON-052 — Names and directories are contextual views, not the underlying identity or compulsory root of validity.**
53. **ION-CON-053 — A software update cannot itself amend a constitution or silently redefine historical protocol semantics.**
54. **ION-CON-054 — Later review may change present status and require remedy, but it cannot erase the historical fact of a decision or execution.**
55. **ION-CON-055 — A community must remain capable of replacing every founder, officeholder, controller, provider, client, implementation, directory, and cryptographic suite without surrendering its identity or fabricating its history.**

## Gate 1 consequences

Gate 1 establishes byte, signature, identity-genesis, conflict, extension, and
verification semantics only. It does not establish content truth, observation,
authority, durability, privacy, personhood, membership, democratic conformance,
provider independence, or production readiness.

A Gate 1 implementation therefore:

- rejects any encoding or interpretation that changes signed meaning across
  conforming implementations (`ION-CON-002`, `ION-CON-028`);
- reconstructs state from attributable history and exposes unresolved signer
  branches (`ION-CON-004`, `ION-CON-007`);
- keeps provider and deployment identifiers outside Core meaning
  (`ION-CON-025`, `ION-CON-027`);
- never turns unknown semantics into authority (`ION-CON-018`); and
- reports only the verification layer actually evidenced, never a broader
  constitutional conclusion.

## Amendment boundary

Changing any invariant requires an explicit constitutional amendment proposal,
adversarial analysis, attributable history, and a new canonical release. ADRs may
resolve lower-level ambiguity but cannot weaken these red lines.
