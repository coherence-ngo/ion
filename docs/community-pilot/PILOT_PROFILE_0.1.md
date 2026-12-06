# Ion Community Pilot Release 0.1 profile

- **Status:** Construction profile; synthetic data only
- **Participant enrolment authorised:** **No**
- **Formal Core Gates passed:** `0/10`
- **Pilot instrument:** None; the venue-specific instrument remains unexecuted
- **Release relationship:** Preview namespace participation, not Civic membership
- **Evidence ledger:** [`pilot/community-pilot-0.1.json`](../../pilot/community-pilot-0.1.json)
- **Status command:** `node tools/ion-pilot-status/index.mjs verify`

This profile fixes a bounded target so the client, community and provider work
can converge. It is not the participant pilot instrument required by the
adopted seed charter and authorises no real identity, private information or
participant enrolment. Until every go condition below is satisfied, sessions
use synthetic, disposable identities and data under the charter's listening and
usability boundary.

## Intended setting and cohort

- One invitation-based makerspace, library, tool community or community-
  communications venue.
- Proposed ceiling: **12 external adult participants**, subject to a lower
  venue-specific ceiling after accessibility, safeguarding and operator review.
- At least two accountable humans, including an appeal reviewer distinct from
  the human whose action is appealed.
- Participation is voluntary, low-stakes and never required for venue access,
  employment, essential services or a binding decision.
- Identity is pseudonymous by default. The release performs no legal-identity,
  unique-personhood, residency or eligibility assurance.

Before the real instrument exists, the only cohort is project-owner-controlled
synthetic identities. A usability guest is not an Ion participant and supplies
no real key, membership, production account or private communication.

## Enabled release scope

The target release enables only:

- local identity creation and user-held recovery;
- distinct delegated devices without copying device secrets;
- signed invitation and countersigned non-Civic Preview participation, after
  ADR/spec adoption;
- public text of 1--16,384 UTF-8 bytes;
- up to eight referenced images per publication, each at most 10 MiB, with
  verified digest, dimensions, media type and alt text;
- chronological, bounded community discovery with provider observation clearly
  distinguished from authored/effective time;
- provider-local admission and fixed quotas;
- exact retrieval, continuity export/import and provider replacement;
- visible providers, operators, funding, quotas, retention posture, policies,
  appeal route and limitations; and
- signed human-review evidence without claiming reviewer eligibility or
  provider enforcement until those procedures are adopted and operated.

Community publication is public or community-scoped metadata, **not encrypted
private communication**. A provider, indexer or any recipient may copy public
bytes.

## Capacity target

Each deployed provider must publish its actual limits. The Release 0.1 target
fits within the current reference-host ceilings:

| Limit | Target |
| --- | ---: |
| External participants | 12 maximum |
| Events per participant admission | 500 |
| Blobs per participant admission | 100 |
| Participant write bytes per provider | 64 MiB |
| Requests per participant | 60 per 60 seconds |
| Event size | 64 KiB maximum |
| Public text | 16 KiB maximum |
| Image blob | 10 MiB maximum |
| Total per provider | 10,000 events, 10,000 blobs, 1 GiB retained bytes |
| Concurrent connections | 64 per provider |

Quota exhaustion is one provider's service refusal, not identity invalidation or
community removal. The pilot must reserve operational headroom; adding a person
or raising a limit creates a new capacity assessment and, where material, a new
instrument version.

## Provider topology

The go target is:

1. one attributable primary provider; and
2. one secondary provider/custodian operated by a genuinely distinct accountable
   operator on an independently controlled account and failure domain.

Two instances controlled by the same person, organisation, cloud account,
billing principal or secret store are labelled `same_operator`, never
independent. Both providers use authenticated TLS, persistent storage, explicit
quotas, signed manifests, credential-free retrieval/export and independently
obtainable endpoints. A surviving endpoint must reconstruct exact history
without the original domain, directory, installation or cache.

## What providers can observe

Providers can observe the public signed event/blob bytes they receive, network
source metadata at the transport layer, request timing and size, provider-local
admission/usage state, selected namespace/provider relationships, and public
continuity evidence. Multiple providers may correlate the same public IdentityId
and publication.

Application logs must not contain raw IP addresses, admission/bearer secrets,
authorization headers, root/device keys, recovery material, request bodies,
private plaintext, full continuity bundles or stable identity-to-network maps.
Operational metrics remain coarse and low-cardinality. The final pilot
instrument must name every processor, storage location, access role and
cross-border flow.

## Retention and deletion

- Target standard provider term: **30 days** for ordinary Preview event/blob
  service, unless a shorter signed manifest applies or a separately accepted
  custody term says otherwise.
- Current reference hosts report retention enforcement as `not_implemented`;
  therefore real enrolment is blocked.
- User-held identity, recovery and continuity material follows the user's own
  lifetime and is never provider-retained by default.
- Public bytes may already have been copied. Retraction records intent and
  projected state; it cannot promise universal erasure.
- Backups must not silently extend the source term. Restore must reapply expiry,
  revocation and deletion state before serving.
- An incident retention exception names exact fields, readers, purpose and hard
  deletion date. It never permits collection of signing/recovery secrets.

The real instrument must state the deletion timetable, backup purge grace,
legal holds and what cannot be deleted.

## Funding and cost disclosure

No participant payment, protocol payment or sponsorship authority is enabled.
The following funders are **unassigned and block enrolment**:

| Service | Release 0.1 funding state |
| --- | --- |
| Client build/signing/distribution | Unassigned |
| Primary provider and monitoring | Unassigned |
| Independent secondary/custodian | Unassigned |
| Venue/accessibility support | Unassigned |
| Security, privacy, accessibility and legal review | Unassigned |
| Incident response and participant support | Unassigned |

The final instrument records the source, amount or range, in-kind support,
billing principal, intermediary fee, conflicts and participant cost for each.
Funding grants no identity, moderation, review, participation or protocol power.

## Accountable operation and incidents

The following human roles are unassigned for a real pilot and therefore block
enrolment: pilot lead, second accountable human, venue contact, each provider
operator, safety/moderation contact, incident stop authority, privacy/data lead
and distinct appeal reviewer. Zauh's Founding Steward role does not silently
fill any venue- or participant-specific role.

Before go, the pilot instrument sets local-time acknowledgement, pause,
affected-person notice, initial-record and follow-up targets for key compromise,
private-data disclosure, loss of appeal, continuity failure, safeguarding risk,
misleading claims and loss of an operator. Until then, any local construction
incident stops affected work, preserves minimal evidence and uses
[`INCIDENT_GUIDE.md`](INCIDENT_GUIDE.md).

## Accessibility requirements

The client and documentation must support keyboard-only and switch access,
screen readers, visible focus, high zoom/reflow, non-colour status cues, readable
plain language, alt text, reduced motion, copyable identifiers and an equivalent
non-graphical route. Identity creation, invitation understanding, high-impact
signing, appeal and recovery require task-based review with varied access needs.

No physical-presence-only requirement may exclude remote, disabled, displaced,
caregiving or otherwise access-constrained people without a reviewed accessible
alternative. Automated accessibility checks alone do not satisfy the go gate.

## Explicitly disabled

- private or group messaging;
- binding Ion Civic decisions, membership or standing;
- elections, secret ballots, personhood or legal-identity assurance;
- payments, settlement, tokens, treasury or pooled-fund control;
- global/open discovery and open provider registration;
- algorithmic or personalised ranking feeds;
- autonomous AI moderation, appeal, eligibility or authority;
- coercive, safety-critical, essential-service or irreversible external action;
- universal deletion, permanent availability or organisational-independence
  guarantees; and
- automatic client updates from an unreviewed trust root.

## Exact no-go / go dependencies

Enrolment remains **NO-GO** until all are true and linked from one frozen pilot
instrument:

1. Formal Core Gates 1--9 have immutable passage records; later construction
   does not waive an earlier gate.
2. Invitation/participation, bootstrap/handover, provider deployment/key,
   moderation/appeal, custody/retention and release semantics used by the pilot
   are ratified at their actual versions.
3. A versioned graphical client and macOS/Windows/Linux install artifacts have
   checksums, release provenance, human-readable signing summaries and local
   clean-machine evidence.
4. The primary and genuinely independently operated secondary are deployed with
   TLS, restrictive secrets, persistent storage, backup/restore, monitoring,
   upgrades and attributable manifests.
5. Enforced retention/deletion, backup re-expiry and alert delivery have operated
   evidence rather than only scheduler code.
6. Fresh-state drills prove lost-client recovery, primary-provider loss,
   independently discovered failover, exact reconstruction on a fresh provider
   and another migration.
7. A recipient-run handover proves new controller authority, revocation of
   founder-held operational grants, rotation of provider/TLS/host/backup access
   and fresh recovery; secret destruction remains an attributable limitation.
8. At least two accountable humans and every operator/contact above are named,
   conflict-disclosed and reachable; the appeal reviewer is distinct where
   required.
9. Venue, cohort, eligibility, funding, privacy responsibility, safeguarding,
   accessibility, incident timetable, end/review date and stop conditions are
   frozen in a completed pilot instrument.
10. Independent security, privacy and accessibility review plus jurisdiction-
    specific legal/venue review have no unresolved Critical or High finding
    affecting the pilot.
11. A person who did not author the software completes the clean-machine install,
    invitation, recovery and operator tasks; this is usability evidence only
    unless independence also qualifies.
12. Exact frozen instrument bytes receive attributable human authorisation and
    the project's licence/distribution position permits the intended release.

If any dependency later fails, enrolment or the affected operation pauses under
the adopted charter. Completing this profile, a merge, silence, AI output or a
local check satisfies none of these conditions by itself.
