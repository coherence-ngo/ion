# Gate 7 plural-moderation component format 0.1

- Status: Non-normative development component contract; proposed / unratified
- Component format: `ion.moderation@0.1`
- Ion profile: none; Core event integration is missing
- Gate evidence: evaluator parity only; not Gate 7 conformance
- Governing ADR: ADR 0014
- Requirements: `ION-CON-002`, `ION-CON-004`, `ION-CON-008`, `ION-CON-012`,
  `ION-CON-013`, `ION-CON-014`, `ION-CON-015`, `ION-CON-018`, `ION-CON-028`,
  `ION-CON-047`, `ION-CON-053`, `ION-CON-055`, `ION-ENG-003`, `ION-ENG-004`,
  `ION-ENG-011`, `ION-ENG-017`, `ION-ENG-036`, `ION-ENG-039`

These component records explore attributed moderation claims and decisions.
They do not alter the target event, establish universal truth, or make one
host's action universal. They are not Ion events and do not establish issuer
IdentityId, delegated authority, profile support, or interoperable host adoption.

## Signed component-record envelope

Every record is canonical CBOR `[payload_bstr, signature_bstr64]`. Its payload
is the exact canonical map:

```text
{
  0: ["ion.moderation", 0, 1],
  1: kind_uint,
  2: issuer_ed25519_public_key_bstr32,
  3: body
}
```

The signature input is UTF-8 `ion:moderation:signature:v0`, one zero byte, then
the exact payload. The component RecordId is SHA-256 over UTF-8
`ion:moderation:record-id:v0`, one zero byte, then the complete envelope. It is
not an Ion Core EventId. Records are at most 16 KiB. All text fields are
non-empty bounded ASCII.

Kinds are classification=0, policy=1, decision=2, appeal=3, review=4. The CDDL
fixes their exact numeric-key bodies. Created/activated times are non-negative
integers at most 2^53−1 and are descriptive only; they never affect evaluation.

## Classification

A signed classification identifies one immutable target, classifier and model
version, the fixed `ion.moderation.categories@0.1` schema, sorted unique category
scores, overall uncertainty, up to eight sorted unique evidence references, an
inference-settings digest, and creation time.

Scores are integer basis points from 0 through 10,000. Categories are
graphic_injury=0, personal_address=1, targeted_threat=2, and
documentary_context=3. A score is an attributed claim, not truth and not a
policy action.

## Restricted Policy IR

A signed policy declares an identifier, positive version, context, one to 16
ordered rules, default action, appeal route, and activation time. A rule is an
AND of one to eight sorted unique category conditions, an action, and a reason
code. Conditions support only at_least=0 and less_than=1 over basis points.

Evaluation consumes exactly one verified signed classification in this version.
The first rule whose every condition is true wins. A missing category makes a
condition false. If no rule matches, the explicit default and `default_action`
reason apply. The result is deterministic over the signed policy and
attestation: no network calls, model tools, scripts, clocks, randomness,
environment values, or arrival order exist in the evaluator.

Actions are accept=0, label=1, quarantine=2, escalate=3, and refuse=4. The
policy issuer signs the automatic decision, which binds the target, exact
PolicyId, exact attestation RecordId, context, action, reasons, origin, and
descriptive creation time.

## Appeal and human review

An appeal is a separately signed record binding the decision, a statement
digest, requested action, and creation time. It does not reverse anything by
itself.

A human review is another separately signed record binding the decision,
optional appeal, outcome action, reason codes, reviewer identifier, and creation
time. It never edits the source event, classifier claim, policy, decision, or
appeal. Signatures establish attribution only; reviewer authority and host
adoption remain external, explicit decisions.

## Core integration blocker

No implementation may advertise `ion.moderation@0.1` as a supported Ion profile
or publish its component records as interoperable moderation events. Gate 7
integration must define classification, policy, decision, appeal, and review as
versioned Ion events using the shared Core envelope, verified issuer/device
authority, profile/extension handling, per-signer conflict preservation, stable
failure states, SDK interfaces, and continuity import/export. Provider adoption
and enforcement remain separate service decisions.

Existing component bytes remain attributable evaluator evidence. They may be
preserved byte-for-byte or referenced as blobs, but MUST NOT be relabelled as old
Ion events. A future migration issues new events under a new version and records
the relationship explicitly.

## Bounds and limitations

This candidate supports one classification input per decision. It does not yet
define multi-classifier aggregation, reviewer eligibility, panel procedures,
appeal deadlines, remedies, legal reporting, enforcement, retention UX, or
classification calibration. The fixed corpus is deterministic component
evidence, not host-policy operation, Core event interoperability, representative
safety evaluation, ratification, or independent review.
