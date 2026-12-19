#!/usr/bin/env sh
# One product-level exit proof, intentionally not a general test harness.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
demo_narrate=${ION_EXIT_DEMO_NARRATE:-0}
demo_evidence=${ION_EXIT_DEMO_EVIDENCE:-}
demo_work_root=${ION_EXIT_DEMO_WORK_ROOT:-}
demo_required_admission=${ION_EXIT_DEMO_REQUIRED_ADMISSION:-0}

case "$demo_narrate:$demo_required_admission" in
  0:0|0:1|1:0|1:1) ;;
  *) printf '%s\n' 'fresh-exit-smoke: demo flags must be 0 or 1' >&2; exit 1 ;;
esac
case "$demo_narrate" in
  0|1) ;;
  *) printf '%s\n' 'fresh-exit-smoke: ION_EXIT_DEMO_NARRATE must be 0 or 1' >&2; exit 1 ;;
esac
for required_command in node cargo wasm-bindgen openssl curl cmp mktemp; do
  command -v "$required_command" >/dev/null 2>&1 || {
    printf 'fresh-exit-smoke: required command is unavailable: %s\n' "$required_command" >&2
    exit 1
  }
done

if [ -n "$demo_work_root" ]; then
  case "$demo_work_root" in
    /*) ;;
    *) printf '%s\n' 'fresh-exit-smoke: ION_EXIT_DEMO_WORK_ROOT must be absolute' >&2; exit 1 ;;
  esac
  [ ! -e "$demo_work_root" ] || {
    printf '%s\n' 'fresh-exit-smoke: demo work root already exists' >&2
    exit 1
  }
  umask 077
  mkdir "$demo_work_root"
  tmp_root=$demo_work_root
else
  tmp_root=$(mktemp -d)
fi

if [ -n "$demo_evidence" ]; then
  case "$demo_evidence" in
    /*) ;;
    *) printf '%s\n' 'fresh-exit-smoke: ION_EXIT_DEMO_EVIDENCE must be absolute' >&2; exit 1 ;;
  esac
  [ ! -e "$demo_evidence" ] || {
    printf '%s\n' 'fresh-exit-smoke: demo evidence target already exists' >&2
    exit 1
  }
  [ "$demo_required_admission" = 1 ] || {
    printf '%s\n' 'fresh-exit-smoke: reportable demo runs require provider admission' >&2
    exit 1
  }
fi

stage() {
  if [ "$demo_narrate" = 1 ]; then
    printf '\n[%s/9] %s\n' "$1" "$2"
  fi
}

# Bound every local HTTP operation. The presentation wrapper additionally owns
# one aggregate deadline for builds, child processes, and cleanup.
curl() {
  command curl --connect-timeout 2 --max-time 10 "$@"
}

provider_pid=''
provider_pids=''
cleanup() {
  for pid in $provider_pids; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$tmp_root"
}
trap cleanup EXIT INT TERM

client_manifest="$repo_root/apps/ion-client/Cargo.toml"
client_binary="$repo_root/apps/ion-client/target/debug/ion-client"
node_service="$repo_root/services/reference-host-node"
provider_ops="$repo_root/tools/ion-provider-ops/index.mjs"

stage 1 'Preflight passed. Building the real Rust client and Node/WASM provider boundary.'
(cd "$repo_root" && node "$node_service/scripts/build-wasm.mjs" >/dev/null)
(cd "$repo_root" && cargo build --quiet --manifest-path "$client_manifest" --locked)
openssl rand 32 >"$tmp_root/credential.bin"
printf '%s' 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/l0eZ1QAAAABJRU5ErkJggg==' \
  | openssl base64 -d -A >"$tmp_root/avatar.png"

stage 2 'Creating one local identity, delegated device, signed text/image, and encrypted portable vault.'
"$client_binary" create \
  --output "$tmp_root/original-kit" \
  --credential-file "$tmp_root/credential.bin" \
  --display-name 'Portable Ion' \
  --biography 'My provider is not my identity.' \
  --text 'This record survives provider replacement.' \
  --image "$tmp_root/avatar.png" \
  --image-media-type image/png \
  --image-width 1 \
  --image-height 1 \
  --image-alt 'One pixel portability proof' \
  --confirm-high-impact delegate-device >/dev/null

identity_id=$(node --input-type=module - "$tmp_root/original-kit/manifest.json" <<'NODE'
import { readFile } from "node:fs/promises";
process.stdout.write(JSON.parse(await readFile(process.argv[2], "utf8")).identity_id);
NODE
)

write_provider_seed() {
  seed_path=$1
  ION_DEMO_PROVIDER_SEED_PATH="$seed_path" \
    node --input-type=module -e '
      import { randomBytes } from "node:crypto";
      import { closeSync, openSync, writeFileSync } from "node:fs";
      const descriptor = openSync(process.env.ION_DEMO_PROVIDER_SEED_PATH, "wx", 0o600);
      try { writeFileSync(descriptor, randomBytes(32)); } finally { closeSync(descriptor); }
    '
}

issue_admission() {
  seed_path=$1
  output_path=$2
  expires_at_ms=$3
  node "$provider_ops" issue \
    --provider-secret-file "$seed_path" \
    --identity-id "$identity_id" \
    --output "$output_path" \
    --expires-at-ms "$expires_at_ms" \
    --max-requests-per-window 64 \
    --window-seconds 3600 \
    --max-events 32 \
    --max-blobs 4 \
    --max-write-bytes 2097152 >/dev/null
}

write_provider_seed "$tmp_root/provider-one.seed"
write_provider_seed "$tmp_root/provider-two.seed"
write_provider_seed "$tmp_root/provider-three.seed"

if [ "$demo_required_admission" = 1 ]; then
  admission_expires_at=$(node -e 'process.stdout.write(String(Date.now() + 10 * 60 * 1000))')
  issue_admission "$tmp_root/provider-one.seed" "$tmp_root/provider-one.admission.json" "$admission_expires_at"
  issue_admission "$tmp_root/provider-two.seed" "$tmp_root/provider-two.admission.json" "$admission_expires_at"
  issue_admission "$tmp_root/provider-three.seed" "$tmp_root/provider-three.admission.json" "$admission_expires_at"
fi

publish_kit() {
  kit=$1
  provider_url=$2
  admission_path=$3
  if [ "$demo_required_admission" = 1 ]; then
    node "$repo_root/apps/ion-client/scripts/publish-kit.mjs" \
      "$kit" "$provider_url" --admission-file "$admission_path"
  else
    node "$repo_root/apps/ion-client/scripts/publish-kit.mjs" "$kit" "$provider_url"
  fi
}

start_provider() {
  data_dir=$1
  port=$2
  log=$3
  secret_file=$4
  provider_secret_hex=$(ION_DEMO_PROVIDER_SEED_PATH="$secret_file" node --input-type=module -e '
    import { readFileSync } from "node:fs";
    const bytes = readFileSync(process.env.ION_DEMO_PROVIDER_SEED_PATH);
    if (bytes.byteLength !== 32) throw new Error("provider seed length invalid");
    process.stdout.write(bytes.toString("hex"));
  ')
  if [ "$demo_required_admission" = 1 ]; then
    ION_NODE_PROVIDER_SECRET_HEX="$provider_secret_hex" \
    ION_NODE_REFERENCE_DATA="$data_dir" \
    ION_NODE_REFERENCE_LISTEN="127.0.0.1:$port" \
    ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
    ION_NODE_PREVIEW_ADMISSION=required \
    node "$node_service/src/main.ts" >"$log" 2>&1 & provider_pid=$!
  else
    ION_NODE_PROVIDER_SECRET_HEX="$provider_secret_hex" \
    ION_NODE_REFERENCE_DATA="$data_dir" \
    ION_NODE_REFERENCE_LISTEN="127.0.0.1:$port" \
    ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
    node "$node_service/src/main.ts" >"$log" 2>&1 & provider_pid=$!
  fi
  provider_secret_hex=''
  provider_pids="$provider_pids $provider_pid"
  tries=0
  until curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 80 ]; then
      sed -n '1,120p' "$log" >&2
      exit 1
    fi
    sleep 0.1
  done
}

if [ "$demo_required_admission" = 1 ]; then
  stage 3 'Requiring provider-specific admission, then publishing exact bytes through the first provider and reading them back.'
else
  stage 3 'Publishing exact bytes through the first provider and reading them back.'
fi
start_provider "$tmp_root/provider-one" 18482 "$tmp_root/provider-one.log" \
  "$tmp_root/provider-one.seed"
curl -fsS http://127.0.0.1:18482/v0/manifest -o "$tmp_root/provider-one-manifest.json"
curl -fsS http://127.0.0.1:18482/v0/status -o "$tmp_root/provider-one-status.json"
publish_kit "$tmp_root/original-kit" http://127.0.0.1:18482 \
  "$tmp_root/provider-one.admission.json" >/dev/null

node --input-type=module - "$tmp_root/original-kit" http://127.0.0.1:18482 <<'NODE'
import { readFile } from "node:fs/promises";
const [kit, base] = process.argv.slice(2);
const manifest = JSON.parse(await readFile(`${kit}/manifest.json`, "utf8"));
const observed = await (await fetch(`${base}/v0/identities/${manifest.identity_id}/events`)).json();
if (observed.event_ids.length !== manifest.events.length) throw new Error("first provider lacks identity events");
for (const event of manifest.events) {
  const actual = new Uint8Array(await (await fetch(`${base}/v0/events/${event.event_id}`)).arrayBuffer());
  const expected = new Uint8Array(await readFile(`${kit}/${event.path}`));
  if (!Buffer.from(actual).equals(Buffer.from(expected))) throw new Error("first provider changed event bytes");
}
for (const blob of manifest.blobs) {
  const actual = new Uint8Array(await (await fetch(`${base}/v0/blobs/${blob.digest}`)).arrayBuffer());
  const expected = new Uint8Array(await readFile(`${kit}/${blob.path}`));
  if (!Buffer.from(actual).equals(Buffer.from(expected))) throw new Error("first provider changed blob bytes");
}
NODE

# Two ordinary clients start from the same settled vault and author different
# next profile updates. Neither branch is silently selected.
stage 4 'Creating two valid signer heads from the same device snapshot; neither branch is silently selected.'
"$client_binary" author-profile \
  --vault "$tmp_root/original-kit/identity.ionvault" \
  --credential-file "$tmp_root/credential.bin" \
  --blob-directory "$tmp_root/original-kit/blobs" \
  --display-name 'Portable Ion — branch A' \
  --output "$tmp_root/branch-a" >/dev/null
"$client_binary" author-profile \
  --vault "$tmp_root/original-kit/identity.ionvault" \
  --credential-file "$tmp_root/credential.bin" \
  --blob-directory "$tmp_root/original-kit/blobs" \
  --display-name 'Portable Ion — branch B' \
  --output "$tmp_root/branch-b" >/dev/null
publish_kit "$tmp_root/branch-a" http://127.0.0.1:18482 \
  "$tmp_root/provider-one.admission.json" >/dev/null
publish_kit "$tmp_root/branch-b" http://127.0.0.1:18482 \
  "$tmp_root/provider-one.admission.json" >/dev/null
accepted_head=$(node --input-type=module - "$tmp_root/branch-a/manifest.json" <<'NODE'
import { readFile } from "node:fs/promises";
const manifest = JSON.parse(await readFile(process.argv[2], "utf8"));
process.stdout.write(manifest.events.at(-1).event_id);
NODE
)

# Preserve only explicit user-held recovery material, then make the original
# installation, its two client branches, provider data, domain, directory, and
# cache unavailable to the recovery commands.
stage 5 'Stopping the original provider and excluding its installation, data, domain, directory, and cache from recovery.'
mkdir -p "$tmp_root/held/events"
cp "$tmp_root/branch-a/identity.ionvault" "$tmp_root/held/identity.ionvault"
cp "$tmp_root/credential.bin" "$tmp_root/held/credential.bin"
cp -R "$tmp_root/branch-a/blobs" "$tmp_root/held/blobs"
cp "$tmp_root/branch-a/events/"*.cbor "$tmp_root/held/events/"
cp "$tmp_root/branch-b/events/"*.cbor "$tmp_root/held/events/"
curl -fsS "http://127.0.0.1:18482/v0/continuity/$identity_id" \
  -o "$tmp_root/held/source-continuity-bundle.json"
kill "$provider_pid"
wait "$provider_pid" 2>/dev/null || true
provider_pid=''
mv "$tmp_root/original-kit" "$tmp_root/vanished-original-kit"
mv "$tmp_root/branch-a" "$tmp_root/vanished-branch-a"
mv "$tmp_root/branch-b" "$tmp_root/vanished-branch-b"
mv "$tmp_root/provider-one" "$tmp_root/vanished-provider-data"

stage 6 'Recovering from user-held vault, credential, exact events, and blob bytes; checking that both heads remain visible.'
"$client_binary" recover \
  --vault "$tmp_root/held/identity.ionvault" \
  --credential-file "$tmp_root/held/credential.bin" \
  --event-directory "$tmp_root/held/events" \
  --blob-directory "$tmp_root/held/blobs" \
  --output "$tmp_root/recovered-kit" >/dev/null

node --input-type=module - "$tmp_root/recovered-kit" <<'NODE'
import { readFile } from "node:fs/promises";
const kit = process.argv[2];
const state = JSON.parse(await readFile(`${kit}/state.json`, "utf8"));
const recovery = JSON.parse(await readFile(`${kit}/recovery.json`, "utf8"));
if (state.status !== "conflicting") throw new Error("fresh recovery hid the signer conflict");
if (recovery.conflicting_devices.length !== 1
  || recovery.conflicting_devices[0].observed_head_event_ids.length !== 2) {
  throw new Error("fresh recovery did not preserve both device heads");
}
NODE

stage 7 'Applying the explicit root checkpoint, revoking the lost device grant, and delegating a replacement device.'
"$client_binary" resolve-device-conflict \
  --vault "$tmp_root/recovered-kit/identity.ionvault" \
  --credential-file "$tmp_root/held/credential.bin" \
  --event-directory "$tmp_root/recovered-kit/events" \
  --blob-directory "$tmp_root/recovered-kit/blobs" \
  --accepted-device-head "$accepted_head" \
  --display-name 'Portable Ion — recovered' \
  --biography 'Conflict visible; old device revoked; identity continued.' \
  --confirm-high-impact revoke-and-replace-device \
  --output "$tmp_root/resolved-kit" >/dev/null

if [ "$demo_required_admission" = 1 ]; then
  stage 8 'Continuing the same identity through a clean replacement provider under its distinct admission, then running the exact-byte doctor.'
else
  stage 8 'Continuing the same identity through a clean replacement provider and verifying exact bytes.'
fi
start_provider "$tmp_root/provider-two" 18483 "$tmp_root/provider-two.log" \
  "$tmp_root/provider-two.seed"
curl -fsS http://127.0.0.1:18483/v0/manifest -o "$tmp_root/provider-two-manifest.json"
curl -fsS http://127.0.0.1:18483/v0/status -o "$tmp_root/provider-two-status.json"
publish_kit "$tmp_root/resolved-kit" http://127.0.0.1:18483 \
  "$tmp_root/provider-two.admission.json" >/dev/null

node --input-type=module - "$tmp_root/resolved-kit" http://127.0.0.1:18483 "$accepted_head" <<'NODE'
import { readFile } from "node:fs/promises";
const [kit, base, acceptedHead] = process.argv.slice(2);
const manifest = JSON.parse(await readFile(`${kit}/manifest.json`, "utf8"));
const state = JSON.parse(await readFile(`${kit}/state.json`, "utf8"));
const identity = state.identities.find((candidate) => candidate.identity_id === manifest.identity_id);
if (state.status !== "settled" || identity?.profile?.status !== "settled") throw new Error("resolved identity is not settled");
const revoked = identity.devices.find((device) => device.revoked);
if (revoked?.accepted_head !== acceptedHead || revoked.observed_head_event_ids.length !== 2) {
  throw new Error("lost device checkpoint did not preserve and resolve both heads");
}
if (!identity.devices.some((device) => !device.revoked && device.authoritative_event_ids.length > 0)) {
  throw new Error("replacement device did not continue the identity");
}
if (!identity.records.some((record) => record.status === "settled")) throw new Error("recovered record is not settled");
if (!identity.images.some((image) => image.blob_status === "available")) throw new Error("recovered blob is unavailable");
const observed = await (await fetch(`${base}/v0/identities/${manifest.identity_id}/events`)).json();
if (observed.event_ids.length !== manifest.events.length) throw new Error("replacement provider lacks identity events");
for (const event of manifest.events) {
  const actual = new Uint8Array(await (await fetch(`${base}/v0/events/${event.event_id}`)).arrayBuffer());
  const expected = new Uint8Array(await readFile(`${kit}/${event.path}`));
  if (!Buffer.from(actual).equals(Buffer.from(expected))) throw new Error("replacement provider changed event bytes");
}
for (const blob of manifest.blobs) {
  const response = await fetch(`${base}/v0/blobs/${blob.digest}`);
  const actual = new Uint8Array(await response.arrayBuffer());
  const expected = new Uint8Array(await readFile(`${kit}/${blob.path}`));
  if (!response.ok || !Buffer.from(actual).equals(Buffer.from(expected))) throw new Error("replacement provider lacks exact blob");
}
NODE

if [ "$demo_required_admission" = 1 ]; then
  doctor_event_id=$(node --input-type=module - "$tmp_root/resolved-kit/manifest.json" <<'NODE'
import { readFile } from "node:fs/promises";
const manifest = JSON.parse(await readFile(process.argv[2], "utf8"));
process.stdout.write(manifest.events[0].event_id);
NODE
  )
  node "$provider_ops" doctor \
    --provider-url http://127.0.0.1:18483 \
    --identity-id "$identity_id" \
    --event-id "$doctor_event_id" \
    --event-file "$tmp_root/resolved-kit/events/$doctor_event_id.cbor" \
    >"$tmp_root/provider-two-doctor.json"
fi

# The replacement provider's signed bundle is imported by a third provider,
# which verifies the source manifest, receipts, exact events, and Core state.
if [ "$demo_required_admission" = 1 ]; then
  stage 9 'Using the third provider credential to migrate a signed continuity bundle and exact blob into a third clean provider.'
else
  stage 9 'Migrating once more through a signed continuity bundle into a third clean provider.'
fi
curl -fsS "http://127.0.0.1:18483/v0/continuity/$identity_id" \
  -o "$tmp_root/replacement-continuity-bundle.json"
start_provider "$tmp_root/provider-three" 18484 "$tmp_root/provider-three.log" \
  "$tmp_root/provider-three.seed"
curl -fsS http://127.0.0.1:18484/v0/manifest -o "$tmp_root/provider-three-manifest.json"
curl -fsS http://127.0.0.1:18484/v0/status -o "$tmp_root/provider-three-status.json"
if [ "$demo_required_admission" = 1 ]; then
  node "$repo_root/tools/ion-preview-demo/admitted-request.mjs" continuity-import \
    --provider-url http://127.0.0.1:18484 \
    --admission-file "$tmp_root/provider-three.admission.json" \
    --body-file "$tmp_root/replacement-continuity-bundle.json" \
    --output "$tmp_root/third-import.json"
else
  curl -fsS -X POST \
    -H 'Content-Type: application/vnd.ion.continuity-bundle+json' \
    --data-binary "@$tmp_root/replacement-continuity-bundle.json" \
    http://127.0.0.1:18484/v0/continuity/import >"$tmp_root/third-import.json"
fi

if [ "$demo_required_admission" = 1 ]; then
  resolved_blob_digest=$(node --input-type=module - "$tmp_root/resolved-kit/manifest.json" <<'NODE'
import { readFile } from "node:fs/promises";
const manifest = JSON.parse(await readFile(process.argv[2], "utf8"));
if (manifest.blobs.length !== 1) throw new Error("demo expected one public blob");
process.stdout.write(manifest.blobs[0].digest);
NODE
  )
  node "$repo_root/tools/ion-preview-demo/admitted-request.mjs" blob-put \
    --provider-url http://127.0.0.1:18484 \
    --admission-file "$tmp_root/provider-three.admission.json" \
    --body-file "$tmp_root/resolved-kit/blobs/$resolved_blob_digest" \
    --blob-digest "$resolved_blob_digest" \
    --output "$tmp_root/third-blob-put.json"
else
  node --input-type=module - "$tmp_root/resolved-kit" http://127.0.0.1:18484 <<'NODE'
import { readFile } from "node:fs/promises";
const [kit, base] = process.argv.slice(2);
const manifest = JSON.parse(await readFile(`${kit}/manifest.json`, "utf8"));
for (const blob of manifest.blobs) {
  const response = await fetch(`${base}/v0/blobs/${blob.digest}`, {
    method: "PUT",
    headers: { "content-type": "application/octet-stream" },
    body: await readFile(`${kit}/${blob.path}`),
  });
  if (!response.ok) throw new Error("third provider rejected exact blob transfer");
}
NODE
fi

node --input-type=module - "$tmp_root/resolved-kit" http://127.0.0.1:18484 <<'NODE'
import { readFile } from "node:fs/promises";
const [kit, base] = process.argv.slice(2);
const manifest = JSON.parse(await readFile(`${kit}/manifest.json`, "utf8"));
const observed = await (await fetch(`${base}/v0/identities/${manifest.identity_id}/events`)).json();
if (observed.event_ids.length !== manifest.events.length) throw new Error("third provider lacks identity events");
for (const event of manifest.events) {
  const actual = new Uint8Array(await (await fetch(`${base}/v0/events/${event.event_id}`)).arrayBuffer());
  const expected = new Uint8Array(await readFile(`${kit}/${event.path}`));
  if (!Buffer.from(actual).equals(Buffer.from(expected))) throw new Error("third provider changed event bytes");
}
for (const blob of manifest.blobs) {
  const actual = new Uint8Array(await (await fetch(`${base}/v0/blobs/${blob.digest}`)).arrayBuffer());
  const expected = new Uint8Array(await readFile(`${kit}/${blob.path}`));
  if (!Buffer.from(actual).equals(Buffer.from(expected))) throw new Error("third provider lacks exact blob");
}
NODE

if [ -n "$demo_evidence" ]; then
  node "$repo_root/tools/ion-preview-demo/report.mjs" evidence \
    --output "$demo_evidence" \
    --original-manifest "$tmp_root/vanished-original-kit/manifest.json" \
    --recovered "$tmp_root/recovered-kit/recovery.json" \
    --resolved-manifest "$tmp_root/resolved-kit/manifest.json" \
    --resolution "$tmp_root/resolved-kit/resolution.json" \
    --provider-one-manifest "$tmp_root/provider-one-manifest.json" \
    --provider-one-status "$tmp_root/provider-one-status.json" \
    --provider-two-manifest "$tmp_root/provider-two-manifest.json" \
    --provider-two-status "$tmp_root/provider-two-status.json" \
    --provider-two-doctor "$tmp_root/provider-two-doctor.json" \
    --provider-three-manifest "$tmp_root/provider-three-manifest.json" \
    --provider-three-status "$tmp_root/provider-three-status.json" \
    --held-continuity "$tmp_root/held/source-continuity-bundle.json" \
    --replacement-continuity "$tmp_root/replacement-continuity-bundle.json" \
    --third-import "$tmp_root/third-import.json" \
    --third-blob-put "$tmp_root/third-blob-put.json"
fi

printf '%s\n' 'Catastrophic-exit smoke passed (fresh recovery, visible conflict, root checkpoint, replacement device, signed-bundle third migration).'
