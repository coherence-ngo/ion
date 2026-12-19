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
  - provider
  - client
requirements:
  - ION-G1-WRITE-002
  - ION-ECON-001
  - ION-ECON-002
  - ION-ECON-003
  - ION-ECON-004
  - ION-ECON-005
  - ION-ECON-006
  - ION-ECON-007
  - ION-ECON-008
  - ION-ECON-009
  - ION-ECON-010
  - ION-ECON-011
  - ION-ECON-012
  - ION-ECON-013
  - ION-ECON-014
  - ION-ECON-015
  - ION-ECON-016
  - ION-ECON-017
  - ION-ECON-018
  - ION-ECON-019
  - ION-ECON-020
  - ION-ECON-021
  - ION-ECON-022
  - ION-ECON-023
  - ION-ECON-024
  - ION-PRECEDENCE-002
provisional_mechanisms: []
---

# Ion Economic Constitution

This document is the Gate 1 projection of the economic invariants in Canonical
Foundation Context v0.3, SHA-256
`6dc6bed471c9bfa05f0652b3f024c91451b4c3fb04d86e2877a74fc36097efb3`.

The editorial shape of this file is draft. The invariant text below is locked and
equally constitutional. If this projection differs from the received canonical
source or exact requirement ledger, the received canonical source controls.

## Economic red lines

1. **ION-ECON-001 — Ion Protocol has no mandatory fee or toll.**
2. **ION-ECON-002 — Identity validity cannot depend on payment to Ion Commons.**
3. **ION-ECON-003 — Verification, portability, export, interoperability, and public authority verification cannot be conditioned on payment to Ion Commons.**
4. **ION-ECON-004 — Independent provider capacity cannot be represented as though Ion Commons or Experience supplied it.**
5. **ION-ECON-005 — Providers remain visible as the parties supplying services.**
6. **ION-ECON-006 — Prices, sponsorships, quotas, service commitments, and civic administration fees must be attributable.**
7. **ION-ECON-007 — Experience cannot secretly mark up, bundle, or redirect independent provider services.**
8. **ION-ECON-008 — An optional payment coordinator must disclose recipients and fees and remain replaceable.**
9. **ION-ECON-009 — Providers may bundle their own services, but the bundle cannot confiscate identity, hide dependencies, or prevent export.**
10. **ION-ECON-010 — Ion Commons may operate a provider only under the same protocol rules as competitors.**
11. **ION-ECON-011 — Payment cannot purchase protocol exceptions.**
12. **ION-ECON-012 — Payment cannot purchase favourable moderation outcomes.**
13. **ION-ECON-013 — Payment cannot purchase hidden algorithmic reach into another person’s feed.**
14. **ION-ECON-014 — Technical conformance and financial contribution remain separate statuses.**
15. **ION-ECON-015 — Donors, members, and commercial contributors do not receive governance power proportional to money.**
16. **ION-ECON-016 — A sponsor may fund services but does not own a user’s identity, private communication, unrelated activity, or political standing.**
17. **ION-ECON-017 — Experience remains usable for basic protocol participation without requiring a first-party infrastructure subscription.**
18. **ION-ECON-018 — The protocol steward must be able to survive without becoming the compulsory intermediary for network activity.**
19. **ION-ECON-019 — Payment alone cannot establish personhood assurance, membership, franchise, vote weight, office, tally authority, ratification authority, execution authority, audit authority, or appeal authority.**
20. **ION-ECON-020 — A governance, assurance, counting, translation, accessibility, or audit provider may be paid for declared work, but payment does not make its output constitutionally binding without a valid capability and procedure.**
21. **ION-ECON-021 — Money, tokens, donations, resource contribution, follower count, or service history cannot multiply baseline vote weight in a one-person-one-vote procedure.**
22. **ION-ECON-022 — Collective-resource actions expose the authority, purpose, recipient, constraints, and receipts surrounding expenditure without requiring one universal payment ledger.**
23. **ION-ECON-023 — Funding of proposals, campaigns, civic services, and institutional infrastructure should be attributable where the applicable constitution requires disclosure.**
24. **ION-ECON-024 — A community fork does not automatically acquire the treasury, contracts, private assets, or infrastructure of its predecessor.**

## Gate 1 consequences

Payment, sponsorship, donor status, provider subscription, Experience account
state, quota tier, or operator identity is not an input to event encoding, event
identifier derivation, signature validity, identity genesis, Core semantic
validity, or conformance. A fixture checker must produce the same result without
network access, an Ion Commons account, a payment system, or a first-party
provider.

Gate 1 does not implement payments. Future service and payment records must remain
attributable, replaceable, and semantically unable to buy identity, validity,
authority, moderation outcome, hidden reach, or protocol exceptions.

## Amendment boundary

Changing any economic invariant requires an explicit constitutional amendment
proposal, adversarial and economic analysis, attributable history, and a new
canonical release. Provider terms, product packaging, defaults, code, and ADRs
cannot silently weaken these rules.
