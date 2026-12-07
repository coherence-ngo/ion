# Public community discovery

A network operator advertises a finite catalog at GET /.well-known/ion-communities.json. Each slug names a community on that HTTPS origin. Installing one saves its origin and slug on this device. Catalog entries are service descriptions. Membership, votes and authority remain separate. An operator may independently host the catalog and public ask interface on their own domain.

This optional directory and its clients implement ION-CON-001–004, 008–011 and ION-ECON-007–008. Ion signatures, key custody and the private transfer format are unchanged. The application-level catalog, feed and ask formats are versioned. Reject unsupported versions, invalid signatures and conflicting histories; keep old private links usable. A catalog operator controls inclusion and can omit a newer record. Readers can export public data, and a signer retains the original evidence in Ion. Private payment details and donor identity never enter the public index automatically.

An ask is an Ion public-text record signed by its author for a particular network URL. People must choose to submit the public ask history for review. The service reconstructs that history, checks the signature and saves only the public listing. Operators review before listing and can remove a listing. A target amount is a goal, not a payment instruction.

## HTTP

GET /.well-known/ion-communities.json returns schema ion.communities/1 and a communities array. Use at most 40 entries. Each has a unique lowercase slug, display name and supported interface ion.public-asks/1. Paths stay on the catalog's HTTPS origin. A compatible community exposes GET /networks/SLUG/api/asks returning schema ion.public-asks/1, items and next. Each item contains id (signed event ID), author (Ion identity), name (signed profile name or null), title, details, contact (HTTPS project page), cents (AUD) and published_at (directory timestamp). Use ?after=NEXT for another finite page. A withdrawn or unlisted item returns 404 at /api/asks/ID. This catalog grants access to public reads; membership and provider trust remain explicit, separate operations.

Receipt accepts POST /networks/receipt/api/asks with an event ID and a base64 events array from a dedicated asking identity. Issuers sign the network URL in the ask. Only a settled, current, authoritative publication for this exact network is eligible. Public submission is rate-limited and review capacity is bounded. Duplicate evidence is idempotent. The directory retains a projection and the signed event ID, not the submitted public history. Public pages attribute the author and serve the operator’s checked listing. The operator can hide a listing; disappearance from one index is not revocation of the signed record.

### Browsing donation requests

The Receipt marketplace is an optional client of this directory (ION-CON-001–004, 008–011 and ION-ECON-007–008). Operators choose which signed public requests to list. A listing identifies its author and their stated goal. Its contact page is external and remains under that organiser’s control. Search, order and layout are client conventions. Key custody, signature checks and the original request format stay fixed.

The list accepts an optional `q` (up to 96 characters) and `sort` (`newest`, `goal-low` or `goal-high`). Words match the public title, description or signed display name. Follow `next` with the same search and sort. Old clients can keep using the existing chronological cursor. Invalid sort values or malformed cursors receive 400; hidden, pending, conflicting and unsupported submissions retain their existing rules. Existing records require no conversion. Operators can host the same catalog, API and static pages independently, and organisers retain their signed originals.
