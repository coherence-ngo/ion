#!/usr/bin/env sh
# One valid proposed device-pairing vertical plus finite security rejections.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
for required_command in cargo node openssl mktemp; do
  command -v "$required_command" >/dev/null 2>&1 || {
    printf 'device-pairing-smoke: required command is unavailable: %s\n' "$required_command" >&2
    exit 1
  }
done

tmp_root=$(mktemp -d)
cleanup() {
  rm -rf "$tmp_root"
}
trap cleanup EXIT INT TERM
umask 077

client_manifest="$repo_root/apps/ion-client/Cargo.toml"
client_binary="$repo_root/apps/ion-client/target/debug/ion-client"
(cd "$repo_root" && cargo build --quiet --manifest-path "$client_manifest" --locked)
openssl rand 32 >"$tmp_root/a-credential.bin"
openssl rand 32 >"$tmp_root/b-credential.bin"

"$client_binary" create \
  --output "$tmp_root/a" \
  --credential-file "$tmp_root/a-credential.bin" \
  --display-name 'Installation A' \
  --text 'Pairing source evidence.' \
  --confirm-high-impact delegate-device >/dev/null

identity_id=$(node -e '
  const fs = require("fs");
  const value = JSON.parse(fs.readFileSync(process.argv[1]));
  process.stdout.write(value.identity_id);
' "$tmp_root/a/manifest.json")

"$client_binary" export-pairing-continuity-capsule \
  --identity-id "$identity_id" \
  --event-directory "$tmp_root/a/events" \
  --output "$tmp_root/public-continuity-capsule.json" >/dev/null

node -e '
  const fs = require("fs");
  const capsule = JSON.parse(fs.readFileSync(process.argv[1]));
  if (capsule.schema_version !== "ion-client-public-continuity-capsule/1") process.exit(2);
  if (capsule.status !== "proposed-unratified") process.exit(3);
  if (capsule.identity_id !== process.argv[2]) process.exit(4);
  if (capsule.warning !== "This file contains public exact Ion event evidence which may correlate an identity and its history. It contains no secret and is not proof of completeness, authority, current state, provider custody, membership, or recovery.") process.exit(5);
  if (!Array.isArray(capsule.events) || capsule.events.length === 0) process.exit(6);
  const eventIds = capsule.events.map((event) => event.event_id);
  if (new Set(eventIds).size !== eventIds.length) process.exit(7);
  if (eventIds.some((eventId, index) => eventId !== [...eventIds].sort()[index])) process.exit(8);
  const forbidden = new Set(["credential", "device_seed", "root_seed", "secret", "signing_review", "vault"]);
  const inspect = (value) => {
    if (!value || typeof value !== "object") return;
    for (const [key, nested] of Object.entries(value)) {
      if (forbidden.has(key)) process.exit(9);
      inspect(nested);
    }
  };
  inspect(capsule);
' "$tmp_root/public-continuity-capsule.json" "$identity_id"

printf '%s\n' 'do-not-replace-continuity' >"$tmp_root/existing-continuity-capsule.json"
cp "$tmp_root/existing-continuity-capsule.json" "$tmp_root/existing-continuity-before.txt"
if "$client_binary" export-pairing-continuity-capsule \
  --identity-id "$identity_id" \
  --event-directory "$tmp_root/a/events" \
  --output "$tmp_root/existing-continuity-capsule.json" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: continuity capsule replaced an existing output' >&2
  exit 1
fi
cmp "$tmp_root/existing-continuity-before.txt" "$tmp_root/existing-continuity-capsule.json"
if "$client_binary" export-pairing-continuity-capsule \
  --identity-id "$identity_id" \
  --event-directory "$tmp_root/a/events" \
  --output "$tmp_root/a/events/capsule.json" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: continuity capsule mutated its event input' >&2
  exit 1
fi
[ ! -e "$tmp_root/a/events/capsule.json" ]

"$client_binary" begin-device-pairing \
  --identity-id "$identity_id" \
  --event-directory "$tmp_root/a/events" \
  --credential-file "$tmp_root/b-credential.bin" \
  --output "$tmp_root/b-pending" >/dev/null

# A one-byte-equivalent public signature mutation must fail before review or root use.
node -e '
  const fs = require("fs");
  const source = JSON.parse(fs.readFileSync(process.argv[1]));
  const last = source.signature_hex.at(-1);
  source.signature_hex = source.signature_hex.slice(0, -1) + (last === "0" ? "1" : "0");
  fs.writeFileSync(process.argv[2], JSON.stringify(source, null, 2) + "\n", { mode: 0o600 });
' "$tmp_root/b-pending/pairing-request.json" "$tmp_root/tampered-request.json"
if "$client_binary" review-device-pairing \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --request "$tmp_root/tampered-request.json" \
  --output "$tmp_root/tampered-review.json" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: tampered request was accepted' >&2
  exit 1
fi
[ ! -e "$tmp_root/tampered-review.json" ]

"$client_binary" review-device-pairing \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --request "$tmp_root/b-pending/pairing-request.json" \
  --output "$tmp_root/pairing-review.json" >/dev/null

summary_id=$(node -e '
  const fs = require("fs");
  const value = JSON.parse(fs.readFileSync(process.argv[1]));
  if (value.signing_review.impact !== 1 || value.signing_review.kind !== "key.delegate") process.exit(2);
  if (!value.signing_review.payload_hex || !value.signing_review.signature_structure_hex) process.exit(3);
  process.stdout.write(value.signing_review.summary_id);
' "$tmp_root/pairing-review.json")

if "$client_binary" approve-device-pairing \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --request "$tmp_root/b-pending/pairing-request.json" \
  --review "$tmp_root/pairing-review.json" \
  --confirm-summary-id 0000000000000000000000000000000000000000000000000000000000000000 \
  --output "$tmp_root/wrong-confirmation" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: wrong SummaryId was accepted' >&2
  exit 1
fi
[ ! -e "$tmp_root/wrong-confirmation" ]
[ ! -e "$tmp_root/a/identity.ionvault.pairing.lock" ]

# A cooperative vault lock must fail closed before signing or output.
printf '%s\n' 'simulated-active-approval' >"$tmp_root/a/identity.ionvault.pairing.lock"
if "$client_binary" approve-device-pairing \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --request "$tmp_root/b-pending/pairing-request.json" \
  --review "$tmp_root/pairing-review.json" \
  --confirm-summary-id "$summary_id" \
  --output "$tmp_root/locked-approval" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: approval ignored an existing vault lock' >&2
  exit 1
fi
[ ! -e "$tmp_root/locked-approval" ]
rm "$tmp_root/a/identity.ionvault.pairing.lock"

cp "$tmp_root/a/identity.ionvault" "$tmp_root/a-vault-before-approval.ionvault"
"$client_binary" approve-device-pairing \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --request "$tmp_root/b-pending/pairing-request.json" \
  --review "$tmp_root/pairing-review.json" \
  --confirm-summary-id "$summary_id" \
  --output "$tmp_root/a-approved" >/dev/null

[ ! -e "$tmp_root/a/identity.ionvault.pairing.lock" ]
[ ! -e "$tmp_root/a-approved/identity.ionvault" ]
if cmp -s "$tmp_root/a-vault-before-approval.ionvault" "$tmp_root/a/identity.ionvault"; then
  printf '%s\n' 'device-pairing-smoke: approval did not advance A private state' >&2
  exit 1
fi

node -e '
  const fs = require("fs");
  const response = JSON.parse(fs.readFileSync(process.argv[1]));
  const manifest = JSON.parse(fs.readFileSync(process.argv[2]));
  if (response.schema_version !== "ion-client-device-pairing-response/2") process.exit(2);
  if (Object.hasOwn(response, "signing_review")) process.exit(3);
  if (manifest.vault !== null) process.exit(4);
' "$tmp_root/a-approved/pairing-response.json" "$tmp_root/a-approved/manifest.json"

"$client_binary" pack-pairing-response-capsule \
  --response-kit "$tmp_root/a-approved" \
  --output "$tmp_root/pairing-response-capsule.json" >/dev/null

node -e '
  const fs = require("fs");
  const capsule = JSON.parse(fs.readFileSync(process.argv[1]));
  const request = JSON.parse(fs.readFileSync(process.argv[2]));
  if (capsule.schema_version !== "ion-client-device-pairing-response-capsule/1") process.exit(2);
  if (capsule.status !== "proposed-unratified") process.exit(3);
  if (capsule.warning !== "This public wrapper and metadata transport exact Ion event evidence for device pairing. They are not authority or signing-review material; authority must be rederived from the exact signed events and reconstructed continuity.") process.exit(4);
  if (capsule.metadata?.schema_version !== "ion-client-device-pairing-response/2") process.exit(5);
  if (capsule.metadata.status !== "proposed-unratified") process.exit(6);
  if (capsule.metadata.request_id !== request.request_id) process.exit(7);
  if (!Array.isArray(capsule.events) || capsule.events.length === 0) process.exit(8);
  const eventIds = capsule.events.map((event) => event.event_id);
  if (new Set(eventIds).size !== eventIds.length) process.exit(9);
  if (eventIds.some((eventId, index) => eventId !== [...eventIds].sort()[index])) process.exit(10);
  const forbidden = new Set(["credential", "device_seed", "root_seed", "secret", "signing_review", "vault"]);
  const inspect = (value) => {
    if (!value || typeof value !== "object") return;
    for (const [key, nested] of Object.entries(value)) {
      if (forbidden.has(key)) process.exit(11);
      inspect(nested);
    }
  };
  inspect(capsule);
' "$tmp_root/pairing-response-capsule.json" "$tmp_root/b-pending/pairing-request.json"

printf '%s\n' 'do-not-replace-response' >"$tmp_root/existing-response-capsule.json"
cp "$tmp_root/existing-response-capsule.json" "$tmp_root/existing-response-before.txt"
if "$client_binary" pack-pairing-response-capsule \
  --response-kit "$tmp_root/a-approved" \
  --output "$tmp_root/existing-response-capsule.json" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: response capsule replaced an existing output' >&2
  exit 1
fi
cmp "$tmp_root/existing-response-before.txt" "$tmp_root/existing-response-capsule.json"
if "$client_binary" pack-pairing-response-capsule \
  --response-kit "$tmp_root/a-approved" \
  --output "$tmp_root/a-approved/capsule.json" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: response capsule mutated its response-kit input' >&2
  exit 1
fi
[ ! -e "$tmp_root/a-approved/capsule.json" ]

"$client_binary" list-devices \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --output "$tmp_root/a-devices-after-approval.json" >/dev/null
node -e '
  const fs = require("fs");
  const value = JSON.parse(fs.readFileSync(process.argv[1]));
  if (value.local_root_secret_present !== true) process.exit(2);
  if (value.devices.length !== 2) process.exit(3);
  if (value.devices.filter((device) => device.local_secret_present).length !== 1) process.exit(4);
' "$tmp_root/a-devices-after-approval.json"

# The consumed request cannot be approved again from A's advanced live vault.
if "$client_binary" approve-device-pairing \
  --vault "$tmp_root/a/identity.ionvault" \
  --credential-file "$tmp_root/a-credential.bin" \
  --request "$tmp_root/b-pending/pairing-request.json" \
  --review "$tmp_root/pairing-review.json" \
  --confirm-summary-id "$summary_id" \
  --output "$tmp_root/replayed-approval" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: consumed pairing request was approved again' >&2
  exit 1
fi
[ ! -e "$tmp_root/replayed-approval" ]

# Response v2 is closed: an injected unauthenticated signing-review copy fails.
cp -R "$tmp_root/a-approved" "$tmp_root/response-with-review"
node -e '
  const fs = require("fs");
  const path = process.argv[1];
  const value = JSON.parse(fs.readFileSync(path));
  value.signing_review = { summary_id: "attacker-controlled" };
  fs.writeFileSync(path, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
' "$tmp_root/response-with-review/pairing-response.json"
if "$client_binary" complete-device-pairing \
  --pending "$tmp_root/b-pending/pending-device.ionpair" \
  --credential-file "$tmp_root/b-credential.bin" \
  --response-kit "$tmp_root/response-with-review" \
  --output "$tmp_root/b-from-tampered-review" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: response accepted injected signing review' >&2
  exit 1
fi
[ ! -e "$tmp_root/b-from-tampered-review" ]

# B also rejects any response directory that carries a purported private vault.
cp -R "$tmp_root/a-approved" "$tmp_root/response-with-vault"
: >"$tmp_root/response-with-vault/identity.ionvault"
if "$client_binary" pack-pairing-response-capsule \
  --response-kit "$tmp_root/response-with-vault" \
  --output "$tmp_root/capsule-from-response-vault.json" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: packed a response kit carrying a private vault' >&2
  exit 1
fi
[ ! -e "$tmp_root/capsule-from-response-vault.json" ]
if "$client_binary" complete-device-pairing \
  --pending "$tmp_root/b-pending/pending-device.ionpair" \
  --credential-file "$tmp_root/b-credential.bin" \
  --response-kit "$tmp_root/response-with-vault" \
  --output "$tmp_root/b-from-response-vault" >/dev/null 2>&1; then
  printf '%s\n' 'device-pairing-smoke: response carrying a private vault was accepted' >&2
  exit 1
fi
[ ! -e "$tmp_root/b-from-response-vault" ]

"$client_binary" complete-device-pairing \
  --pending "$tmp_root/b-pending/pending-device.ionpair" \
  --credential-file "$tmp_root/b-credential.bin" \
  --response-kit "$tmp_root/a-approved" \
  --output "$tmp_root/b" >/dev/null

"$client_binary" list-devices \
  --vault "$tmp_root/b/identity.ionvault" \
  --credential-file "$tmp_root/b-credential.bin" \
  --output "$tmp_root/b-devices.json" >/dev/null

node -e '
  const fs = require("fs");
  const value = JSON.parse(fs.readFileSync(process.argv[1]));
  if (value.local_root_secret_present !== false) process.exit(2);
  if (value.devices.length !== 2) process.exit(3);
  if (value.devices.filter((device) => device.local_secret_present).length !== 1) process.exit(4);
  if (value.devices.some((device) => !device.authoritative || device.revoked)) process.exit(5);
' "$tmp_root/b-devices.json"

# Two globally active devices must not block B from selecting its one local key.
"$client_binary" author-profile \
  --vault "$tmp_root/b/identity.ionvault" \
  --credential-file "$tmp_root/b-credential.bin" \
  --display-name 'Installation B' \
  --output "$tmp_root/b-authored" >/dev/null

printf '%s\n' 'device-pairing-smoke: valid pairing and finite security rejections passed'
