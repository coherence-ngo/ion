# Ion Community Pilot provider deployment candidate 0.1

- Status: constructed candidate; not operated, independently reviewed, or Gate-passed
- Release version: `0.1.0-alpha.1`
- Scope: one replaceable Rust provider and a separate TLS proxy
- Requirements: `ION-CON-003/004/009–011/022–027/051/053/055`,
  `ION-ECON-003–006/009/016`, `ION-ENG-036/038/039`

This is the first fail-closed deployment and same-provider recovery vertical.
It does not author Ion semantics, make a provider truthful, create community
membership, prove retention, or turn two deployments under one operator into
independent providers.

## What the stack guarantees locally

- the provider has no published host port and is reachable only from the TLS
  proxy over an internal container network;
- Preview admission is required and the signed public endpoint must be HTTPS;
- provider data, the raw 32-byte provider seed, TLS state, and proxy
  configuration are separate mounts;
- the provider runs without Linux capabilities, with a read-only root,
  resource ceilings, a healthcheck, and a 30-second graceful-stop budget;
- the TLS proxy drops every capability except `NET_BIND_SERVICE`, which remains
  in the bounding set because the stock Caddy binary carries that file
  capability; `no-new-privileges` prevents gaining it, and the proxy listens
  only on internal ports 8080/8443 before host port forwarding;
- an empty provider root is immutably bound to one ProviderId before other
  state is created, and a wrong-key restart fails;
- backup/restore and the serving host contend on one stable OS advisory lock;
  the configured provider-secret and TLS-state paths stay outside data backups.

The OCI build hashes the exact allowed reference-host and `ion-core` input paths,
including untracked bytes, before and after the build. The provider image tag is
state-specific; the receipt inspects the actual running Compose container image
ID and matching labels. `operator up` force-recreates both containers so a
fresh provenance manifest cannot leave a previous container detached from the
just-built image tag. This is still only a local observation: the current
Rust, Debian, and Caddy base tags are not registry-digest pinned, and the image
is neither reproducible nor signed. Registry publication, digest pinning,
signing, SBOM/provenance, and cross-machine reproducibility remain Gate 9 work.

## Prerequisites

- a dedicated Linux operator account with Docker Engine and Compose v2.20+;
- util-linux `flock`, used to share the provider's OS advisory data-root lock
  with the Node backup/restore command;
- Node.js 22+ for the package-free operator command;
- this source checkout at the revision being built;
- for public mode, a DNS name already resolving to the host and inbound TCP 80
  and 443 available.

Run commands from the repository root. State must live outside the source tree
for real operation.

## Local construction flow

```sh
node deploy/community-pilot/operator.mjs init \
  --state /absolute/private/path/ion-provider \
  --tls local \
  --operator-label "Local synthetic-data operator" \
  --certificate-owner-label "Local TLS certificate custodian" \
  --certificate-expiry-responsibility-label "Local TLS expiry responder"

node deploy/community-pilot/operator.mjs config-check \
  --state /absolute/private/path/ion-provider

node deploy/community-pilot/operator.mjs up \
  --state /absolute/private/path/ion-provider

node deploy/community-pilot/operator.mjs doctor \
  --state /absolute/private/path/ion-provider

node deploy/community-pilot/operator.mjs tls-check \
  --state /absolute/private/path/ion-provider
```

Local mode binds only `127.0.0.1:8443`. Caddy issues an internal certificate;
the operator command temporarily trusts that exact local CA for `doctor`.
Neither the certificate nor the successful diagnostic establishes a public
operator identity, public availability, independent review, or an operated
pilot.

The two responsibility labels are required bounded caller declarations. They
name the intended certificate custodian and the person or role expected to act
before expiry; the command does not verify either identity, account control,
availability or action. The state fixes a mode-specific renewal horizon: one
hour for local internal TLS and seven days for public TLS. Caddy's
[`tls internal` documentation](https://caddyserver.com/docs/caddyfile/directives/tls#internal)
records a default 12-hour internal leaf lifetime, so the one-hour local horizon
leaves a bounded margin without changing Caddy's certificate lifetime.

`up` performs the same six-source canonical bind preflight before Compose
configuration and force-recreation, so an already-aliased data, lock, TLS,
provider-seed or Caddyfile source is refused before mounting.

`tls-check` accepts no caller-selected time. It reads the operator clock
internally and rechecks freshness immediately before writing
`public/tls-check-receipt.json`. A pass requires exactly one healthy running
provider and TLS proxy, the current provider image receipt, the exact
declared mount inventory whose six sources are currently canonical under the
state root, Compose-network project/name labels and exact current membership,
no provider host ports or TLS mounts, the proxy's two loopback high-port
bindings, read-only roots, the fixed capability boundary, an in-container
`caddy validate`, and a live leaf certificate whose chain and exact `localhost`
hostname verify against the single-link state-bound local CA. The CA is stably
reread after the handshake; its domain-separated byte length and digest bind
the receipt. The certificate must remain outside the one-hour local horizon.

The low-disclosure receipt binds the exact Compose, operator, resolved Compose,
Caddyfile and public-state bytes; both running image IDs; Compose and selected
runtime-configuration hashes; ProviderId; endpoint; observation time; expiry;
leaf DER digest; and the local CA byte length/digest. It includes only
domain-separated commitments to the two responsibility labels, never their raw
values, paths, certificate subject/SAN, secret material or raw failure detail.
A failed retry removes any earlier success receipt before checking, emits one
finite failure class and writes no replacement receipt. This is same-project
local evidence only: mount and network observations are current non-atomic
same-host daemon reports; mutable image tags, public TLS, ACME, DNS,
firewalling, reachability, renewal/alert history, operation and independent
review remain unproved.

## Public-certificate candidate

```sh
node deploy/community-pilot/operator.mjs init \
  --state /srv/ion/community-a-provider \
  --tls public \
  --hostname provider-a.example.org \
  --acme-email operator@example.org \
  --operator-label "Named community provider operator" \
  --certificate-owner-label "Named TLS certificate custodian" \
  --certificate-expiry-responsibility-label "Named TLS expiry responder"
```

Public mode exposes host ports 80 and 443 only through Caddy. Successful ACME
issuance, DNS control, firewalling, endpoint reachability, jurisdictional
disclosures, and external monitoring must be checked in the real environment.
The provider container never mounts Caddy's TLS data.

## Status, stop, backup, and same-provider restore

```sh
node deploy/community-pilot/operator.mjs status --state /srv/ion/community-a-provider

node deploy/community-pilot/operator.mjs stop \
  --state /srv/ion/community-a-provider \
  --confirm-stop \
  --confirm-provider-id EXACT_PROVIDER_ID

node deploy/community-pilot/operator.mjs backup \
  --state /srv/ion/community-a-provider \
  --output /separate/protected/path/provider-backup-2026-08-26
```

Backup takes the same non-blocking OS advisory lock held by the server and then
refuses every non-exited Compose state, including running, restarting, paused,
created, removing or dead containers. It also refuses symbolic/hard links,
special files, unsupported filenames, excessive trees, an invalid ProviderId
binding, and an existing output. It creates `manifest.json`, `SHA256SUMS`, and
the exact `provider/` tree. It intentionally omits these configured paths:

- `secrets/provider.seed` — separately protect this recovery-critical key;
- `tls/` — separately operated proxy/certificate state;
- `.env`, the advisory lock, and proxy configuration.

`SHA256SUMS` is colocated and unauthenticated. It detects accidental corruption
and substitution only when compared with a digest or signature retained in
separate trusted custody. Anyone who can replace both the backup and ledger can
recompute it.

Backup also verifies any signed provider-local namespace allocation policy and
all corresponding usage records before and after the copy. Usage without its
policy, crossed selectors, malformed counters, or a changed copied boundary are
refused. The default Compose setting is `optional` for compatibility; a host
claiming multi-community namespace allocation must install the signed policy
and change `ION_REFERENCE_NAMESPACE_ALLOCATION` to `required` before start.
This remains a full same-provider backup with verified accounting boundaries,
not a confidential or independently restorable per-community archive.

To recover the same provider on a fresh host, initialise with a separately
recovered copy of the exact seed. The source seed must be a non-symlink regular
file of exactly 32 bytes and mode `0600` on Unix.

```sh
node deploy/community-pilot/operator.mjs init \
  --state /srv/ion/recovered-provider \
  --tls public \
  --hostname provider-a.example.org \
  --operator-label "Named community provider operator" \
  --certificate-owner-label "Named TLS certificate custodian" \
  --certificate-expiry-responsibility-label "Named TLS expiry responder" \
  --provider-secret-source /secure/recovery/provider.seed \
  --confirm-provider-id EXACT_PROVIDER_ID

node deploy/community-pilot/operator.mjs restore \
  --state /srv/ion/recovered-provider \
  --backup /separate/protected/path/provider-backup-2026-08-26 \
  --confirm-empty-provider-data \
  --confirm-provider-id EXACT_PROVIDER_ID

node deploy/community-pilot/operator.mjs up --state /srv/ion/recovered-provider
node deploy/community-pilot/operator.mjs doctor --state /srv/ion/recovered-provider
```

Restore holds the same advisory lock and verifies the closed manifest, exact
checksum coverage, every file, the public-key-derived ProviderId, exact public
key, separately recovered seed, and empty destination before an atomic directory
replacement. This is implementation-specific **same-provider recovery**, not
fresh-provider or community reconstruction.

## New provider, secondary, and handover boundaries

- A newly keyed provider starts with an empty data root and receives verified
  Ion continuity plus exact blobs. Never copy another provider's
  `ops/provider-instance.json` into it.
- Continuity v0 is per identity and carries no blobs; continuity v1 is selected
  evidence and currently excludes the development namespace. Complete
  community reconstruction is therefore not yet claimed.
- Deploy a prospective secondary with this same package under its own operator,
  account, infrastructure, provider seed, TLS state, endpoint, monitoring, and
  disclosures. Same-owner instances are redundancy, not independence.
- In an assisted handover, the receiving operator should generate the provider
  seed on the destination account. If the existing ProviderId itself must be
  retained, transferring its seed transfers the power to speak as that
  provider and needs a witnessed key-custody ceremony. No provider-key
  succession protocol exists yet.
- Community-controller, user root/device, provider, and TLS keys must never be
  combined. This stack accepts only the provider seed; the proxy alone owns TLS
  state.

### Bounded same-provider custody handover check

The provider tool can verify one deliberately narrow assisted-handover state:
an outgoing and recipient tree are both stopped, both contain the exact verified
backup, and both derive the same explicitly confirmed ProviderId from the same
provider key. Each deployment declaration must also bind its exact state root
before the stopped check runs. This is a local custody-handover **readiness
check**, not proof that custody transferred and not key rotation or succession.
A different recipient key creates a new ProviderId and refuses this path;
complete new-provider reconstruction remains separate.

Prepare a deterministic JSON plan in a canonical single-link `0600` file outside
both states and the backup. Its schema is
`ion.community-provider-handover-plan@0.1`. It contains only the confirmed
ProviderId; SHA-256 commitments to the exact outgoing/recipient operator labels,
endpoints, backup manifest, checksum ledger, closed tree inventory and
verification receipt; and these closed declarations:

```text
schema                       = ion.community-provider-handover-plan@0.1
transition_kind              = same_provider_custody_handover_readiness_check
provider_id                  = 64 lowercase-hex characters
outgoing_operator_label_sha256
recipient_operator_label_sha256
outgoing_endpoint_sha256
recipient_endpoint_sha256
backup_manifest_sha256
backup_checksum_ledger_sha256
backup_tree_inventory_sha256
backup_verification_receipt_sha256
provider_key_disposition     = same_key_present_in_checked_states_no_succession
tls_credential_disposition   = recipient_control_declared_not_verified
host_access_disposition      = recipient_control_declared_not_verified
outgoing_access_disposition  = removal_declared_not_verified
outgoing_secret_disposition  = destruction_declared_unprovable
independence_status          = unverified
community_authority_claim    = none
```

Label and endpoint commitments are SHA-256 over UTF-8
`ion:community-provider-handover:FIELD:v0`, one zero byte, then the exact value;
`FIELD` is respectively `outgoing-operator-label`, `recipient-operator-label`,
`outgoing-endpoint`, or `recipient-endpoint`. The manifest and checksum-ledger
commitments are ordinary SHA-256 over the exact `manifest.json` and
`SHA256SUMS` bytes after the backup itself verifies. The tree-inventory and
verification-receipt commitments come from that same successful
`ion.community-provider-backup-verification@0.1` result.

After initialising the recipient with the confirmed existing provider seed and
restoring the exact backup, run:

```sh
ion_handover_observed_ms="$(node -p 'Date.now()')"
node deploy/community-pilot/operator.mjs handover-check \
  --state /srv/ion/recipient-provider \
  --outgoing-state /srv/ion/outgoing-provider \
  --backup /separate/protected/path/provider-backup-2026-08-26 \
  --handover-plan /separate/protected/path/provider-handover-plan.json \
  --confirm-provider-id EXACT_PROVIDER_ID \
  --observed-at-ms "$ion_handover_observed_ms"
```

The low-disclosure receipt contains no paths, raw labels/endpoints or secret
material. It records verified exact state separately from declarations. It
can receive the normal success schema only from the real operator clock and
real Compose inactivity checks; the clock bound is checked again immediately
before receipt assembly, and injected runtime controls are rejected by the
production entrypoint. The explicitly synthetic test seam uses a different
schema, scope and result and always reports stopped-process proof as false. It
cannot prove that an outgoing seed copy or hidden account was removed, that TLS
or host access moved, that the recipient is independent, or that the handover
was completed or operated. Start the recipient and run `doctor` plus
`maintenance-check` after an independently authorised handover; those checks
remain distinct.

## Explicitly dangerous operations

- `stop` requires `--confirm-stop` and the exact current ProviderId.
- `restore` requires `--confirm-empty-provider-data` and still refuses a
  non-empty destination, wrong explicit ProviderId or mismatched key.
- Importing an existing provider seed requires its exact derived ProviderId;
  random new-provider initialisation rejects that confirmation option.
- `docker compose down --volumes`, manual state deletion, editing
  `provider-instance.json`, or replacing `provider.seed` bypasses this guided
  path. Do not use them as recovery or key rotation.
- An old unbound root is accepted only by the offline host command
  `bind-legacy-root --confirm-provider-id PROVIDER_ID`; preserve the historical
  manifest first. The command creates no succession evidence.
- Enforced lifecycle deletion remains separately controlled by
  `ops/lifecycle.json`. A data backup may retain bytes after the live primary
  copy is removed; no universal deletion claim follows.

## Focused local checks

```sh
cargo test --manifest-path services/reference-host/Cargo.toml --locked provider_instance_tests
node --test deploy/community-pilot/tests/operator.test.mjs
node --check deploy/community-pilot/operator.mjs
node deploy/community-pilot/operator.mjs config-check --state /an/initialized/state
```

The first two checks require no Docker. Compose validation and the HTTPS
exercise require the actual deployment runtime. None is independent evidence.

## One-shot maintenance and upgrade preflight

After a stopped-state backup has been created, start the provider and retain a
single-link `0600` monitor expectation outside both the live-state and backup
trees. It pins the exact current `ProviderId`, `ManifestId`, permitted modes and
`admission_required:true`. Supply canonical real paths rather than symlink
aliases. The host-integrated lifecycle scheduler must have produced a current
valid `dry_run` or `enforced` report. Then run:

```sh
ion_maintenance_observed_ms="$(node -p 'Date.now()')"
node deploy/community-pilot/operator.mjs maintenance-check \
  --state /srv/ion/community-a-provider \
  --backup /separate/protected/path/provider-backup-2026-08-26 \
  --monitor-expectation /secure/provider-monitor.json \
  --observed-at-ms "$ion_maintenance_observed_ms"
```

The command verifies, in one bounded invocation:

- the initialized provider key and immutable data-root binding;
- the exact backup tree and same-provider binding, with a maximum age of seven
  days;
- the running image receipt against the current release source and build-input
  digest, plus exactly one running Compose provider container whose actual
  image ID, declared image reference, service/project labels, release label,
  source revision and build-input label match that receipt and candidate;
- a fresh signed monitor pass, including admission policy, authenticated
  negotiation, exact exit probe and the expected provider/manifest;
- a valid lifecycle report no older than two days, with no integrity failure or
  unresolved recovery; and
- the live TLS chain, hostname and leaf certificate, outside the exact
  state-declared mode horizon: one hour for local internal TLS or seven days
  for public TLS.

It emits one low-cardinality JSON result and exits non-zero on any failure. A
real operator scheduler must retain the result, route the non-zero status to a
named alert destination, test that delivery, and own history and timestamps.
The command itself is not elapsed monitoring or proof that an alert reached a
person. Docker/Compose inspection is mandatory: an absent runtime, stopped or
ambiguous provider container, unavailable Docker command, label mismatch or
receipt/image-ID mismatch fails the check rather than reporting a bound current
image. The monitor subprocess is time-bounded and receives a private exact
snapshot of the already validated expectation bytes.

Use the check immediately before an upgrade or same-provider restore window,
and again after `up`. A successor release must explicitly support the current
state/backup version before it can pass; editing `release_version`, the image
receipt or data-root binding is not migration. Rollback is permitted only to an
exact retained build whose declared data compatibility still includes the
current state. Both directions must keep exact reads and continuity export
available. The current same-version local tests exercise the closed evidence
binding, exact synthetic runtime observation and filesystem refusal paths, not
an actual cross-version or Docker upgrade.
