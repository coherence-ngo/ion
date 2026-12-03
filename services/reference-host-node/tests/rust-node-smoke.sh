#!/usr/bin/env sh
# One cross-implementation proof, intentionally not a general test harness.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$repo_root"
tmp_root=$(mktemp -d)
node_pid=''
rust_pid=''
rust_import_pid=''
rust_core_pid=''
node_bad_pid=''
node_orphan_pid=''
cleanup() {
  [ -z "$node_pid" ] || kill "$node_pid" 2>/dev/null || true
  [ -z "$rust_pid" ] || kill "$rust_pid" 2>/dev/null || true
  [ -z "$rust_import_pid" ] || kill "$rust_import_pid" 2>/dev/null || true
  [ -z "$rust_core_pid" ] || kill "$rust_core_pid" 2>/dev/null || true
  [ -z "$node_bad_pid" ] || kill "$node_bad_pid" 2>/dev/null || true
  [ -z "$node_orphan_pid" ] || kill "$node_orphan_pid" 2>/dev/null || true
  rm -rf "$tmp_root"
}
trap cleanup EXIT INT TERM

node_service="$repo_root/services/reference-host-node"
client_binary="$repo_root/apps/ion-client/target/debug/ion-client"
(cd "$repo_root" && node "$node_service/scripts/build-wasm.mjs" >/dev/null)
(cd "$repo_root" && cargo build --quiet --manifest-path services/reference-host/Cargo.toml --locked)
(cd "$repo_root" && cargo build --quiet --manifest-path apps/ion-client/Cargo.toml --locked)

ION_NODE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
ION_NODE_REFERENCE_DATA="$tmp_root/node" \
ION_NODE_REFERENCE_LISTEN=127.0.0.1:18282 \
ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
node "$node_service/src/main.ts" >"$tmp_root/node.log" 2>&1 & node_pid=$!

rust_binary="$repo_root/services/reference-host/target/debug/ion-reference-host"
ION_REFERENCE_PROVIDER_SECRET_HEX=606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f \
ION_REFERENCE_DATA="$tmp_root/rust" \
ION_REFERENCE_LISTEN=127.0.0.1:18283 \
"$rust_binary" >"$tmp_root/rust.log" 2>&1 & rust_pid=$!

ION_REFERENCE_PROVIDER_SECRET_HEX=707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f \
ION_REFERENCE_DATA="$tmp_root/rust-import" \
ION_REFERENCE_LISTEN=127.0.0.1:18284 \
"$rust_binary" >"$tmp_root/rust-import.log" 2>&1 & rust_import_pid=$!

ION_REFERENCE_PROVIDER_SECRET_HEX=808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f \
ION_REFERENCE_DATA="$tmp_root/rust-core" \
ION_REFERENCE_LISTEN=127.0.0.1:18285 \
"$rust_binary" >"$tmp_root/rust-core.log" 2>&1 & rust_core_pid=$!

for port in 18282 18283 18284 18285; do
  tries=0
  until curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 60 ]; then
      [ "$port" -ne 18282 ] || sed -n '1,120p' "$tmp_root/node.log" >&2
      [ "$port" -ne 18283 ] || sed -n '1,120p' "$tmp_root/rust.log" >&2
      [ "$port" -ne 18284 ] || sed -n '1,120p' "$tmp_root/rust-import.log" >&2
      [ "$port" -ne 18285 ] || sed -n '1,120p' "$tmp_root/rust-core.log" >&2
      exit 1
    fi
    sleep 0.1
  done
done

# Health alone could belong to a stale listener. The fourth child must still be
# alive and its signed manifest must bind port 18285 to the ProviderId/public
# key deterministically derived from the 0x80..0x9f seed. Exact imported files
# below separately bind the serving process to this fresh data root.
if ! kill -0 "$rust_core_pid" 2>/dev/null; then
  sed -n '1,120p' "$tmp_root/rust-core.log" >&2
  exit 1
fi
curl -fsS http://127.0.0.1:18285/v0/manifest -o "$tmp_root/rust-core-manifest.json"
node --input-type=module -e '
  import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
  import { readFileSync } from "node:fs";
  import { verifyProviderManifest } from "./tools/ion-transparency/index.mjs";
  const manifest = JSON.parse(readFileSync(process.argv[1], "utf8"));
  const seed = Buffer.from(
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "hex",
  );
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKeyHex = Buffer.from(
    createPublicKey(privateKey).export({ format: "der", type: "spki" }),
  ).subarray(12).toString("hex");
  const providerId = createHash("sha256")
    .update("ion:provider-id:v0\0")
    .update(Buffer.from(publicKeyHex, "hex"))
    .digest("hex");
  const verified = verifyProviderManifest(manifest);
  if (verified.publicKeyHex !== publicKeyHex
      || verified.providerId !== providerId
      || manifest.body.provider_public_key_hex !== publicKeyHex
      || manifest.body.provider_id !== providerId
      || manifest.body.endpoint !== "http://127.0.0.1:18285") {
    throw new Error("port 18285 is not the expected signed fresh-Rust provider");
  }
' "$tmp_root/rust-core-manifest.json"
if ! kill -0 "$rust_core_pid" 2>/dev/null; then
  sed -n '1,120p' "$tmp_root/rust-core.log" >&2
  exit 1
fi

# Both separate same-project implementations disclose the active operator/service boundary and sign
# the strongest mutually accepted transport/profile properties. The verifier
# binds each response to the exact request and current signed manifest.
printf '%s' '{"schema":"ion.protocol-negotiation-request@0.1","acceptable_protocol_versions":["ion.transport@0.1"],"required_profiles":["ion.core@0.1","ion.dev-namespace@0.3","ion.moderation@0.2"],"required_properties":["continuity-export","exact-event-bytes","signed-provider-manifest","signed-relay-receipts"],"nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' >"$tmp_root/negotiation-request.json"
curl -fsS http://127.0.0.1:18282/v0/manifest -o "$tmp_root/node-manifest.json"
curl -fsS http://127.0.0.1:18283/v0/manifest -o "$tmp_root/rust-manifest.json"
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$tmp_root/negotiation-request.json" \
  http://127.0.0.1:18282/v0/negotiate -o "$tmp_root/node-negotiation.json"
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$tmp_root/negotiation-request.json" \
  http://127.0.0.1:18283/v0/negotiate -o "$tmp_root/rust-negotiation.json"
node "$repo_root/scripts/verify-gate9-live.mjs" \
  "$tmp_root/negotiation-request.json" \
  "$tmp_root/node-manifest.json" \
  "$tmp_root/node-negotiation.json" \
  "$tmp_root/rust-manifest.json" \
  "$tmp_root/rust-negotiation.json"

fixture="$repo_root/tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor"
event_id=9cb2914b801fc3b80f768902309efdcabafa65fb909c71482c36e853d250ce3e
identity_id=f5db9ff289cdf9551e0d493649502755dce395fab2b31eb992792c69f3787793
delegation="$repo_root/tests/fixtures/gate-1/candidate-vectors/ION-G1-FX-VALID-DELEGATION-001.cbor"
delegation_id=$(node --input-type=module -e '
  import { createHash } from "node:crypto";
  import { readFileSync } from "node:fs";
  const bytes = readFileSync(process.argv[1]);
  process.stdout.write(createHash("sha256").update("ion:event:id:v0\0").update(bytes).digest("hex"));
' "$delegation")
node --input-type=module -e '
  import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
  import { createRequire } from "node:module";
  import { writeFileSync } from "node:fs";
  import { cborBytes, cborInteger, cborMap } from "./tools/ion-fixture-gen/lib/cbor.mjs";
  const [bindingPath, outputPath, metadataPath, output03Path, metadata03Path, delegationId] = process.argv.slice(1);
  const seed = Buffer.from("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "hex");
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = Buffer.from(createPublicKey(privateKey).export({ format: "der", type: "spki" })).subarray(12);
  const descriptor = cborMap([
    [cborInteger(1), cborInteger(1)],
    [cborInteger(3), cborInteger(-8)],
    [cborInteger(-1), cborInteger(6)],
    [cborInteger(-2), cborBytes(publicKey)],
  ]);
  const identityId = "f5db9ff289cdf9551e0d493649502755dce395fab2b31eb992792c69f3787793";
  const fingerprint = createHash("sha256")
    .update("ion:key:fingerprint:v0\0").update(descriptor).digest();
  const signingKeyRef = createHash("sha256")
    .update("ion:key:id:v0\0").update(Buffer.from(identityId, "hex")).update(fingerprint).digest("hex");
  const controllerSeed = Buffer.from("34".repeat(32), "hex");
  const controllerPrivateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), controllerSeed]),
    format: "der",
    type: "pkcs8",
  });
  const controllerPublicKey = Buffer.from(createPublicKey(controllerPrivateKey).export({ format: "der", type: "spki" })).subarray(12);
  const controllerDescriptor = cborMap([
    [cborInteger(1), cborInteger(1)],
    [cborInteger(3), cborInteger(-8)],
    [cborInteger(-1), cborInteger(6)],
    [cborInteger(-2), cborBytes(controllerPublicKey)],
  ]);
  const controllerFingerprint = createHash("sha256")
    .update("ion:key:fingerprint:v0\0").update(controllerDescriptor).digest();
  const controllerKeyRef = createHash("sha256")
    .update("ion:key:id:v0\0").update(Buffer.from(identityId, "hex")).update(controllerFingerprint).digest("hex");
  const wasm = createRequire(import.meta.url)(bindingPath);
  const signed = JSON.parse(wasm.signProfileJson(
    "ion.dev-namespace@0.2",
    JSON.stringify({
      issuer_identity: identityId,
      signing_key_ref: signingKeyRef,
      signer_sequence: 0,
      signer_previous: null,
      namespace_id: null,
      authored_at_ms: 1,
      capability_proofs: [delegationId],
      body: {
        kind: "namespace.genesis",
        nonce: "41".repeat(32),
        constitution_digest: "42".repeat(32),
        controller_key_ref: signingKeyRef,
        controller_attribution: "Development fixture controller",
        mandatory_label: "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.",
      },
    }),
    Buffer.from(seed),
  ));
  writeFileSync(outputPath, Buffer.from(signed.bytes_hex, "hex"));
  writeFileSync(metadataPath, JSON.stringify({ event_id: signed.event_id, identity_id: identityId }));
  const signed03 = JSON.parse(wasm.signProfileJson(
    "ion.dev-namespace@0.3",
    JSON.stringify({
      issuer_identity: identityId,
      signing_key_ref: signingKeyRef,
      signer_sequence: 0,
      signer_previous: null,
      namespace_id: null,
      authored_at_ms: 2,
      capability_proofs: [delegationId],
      body: {
        kind: "namespace.genesis",
        nonce: "43".repeat(32),
        constitution_digest: "44".repeat(32),
        initial_controller_identity: identityId,
        initial_controller_key_ref: controllerKeyRef,
        controller_attribution: "Development fixture controller v0.3",
        mandatory_label: "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.",
      },
    }),
    seed,
  ));
  writeFileSync(output03Path, Buffer.from(signed03.bytes_hex, "hex"));
  writeFileSync(metadata03Path, JSON.stringify({ event_id: signed03.event_id, identity_id: identityId }));
' "$node_service/runtime/ion-wasm/ion_wasm.js" "$tmp_root/gate6.cbor" "$tmp_root/gate6.json" "$tmp_root/gate6-v03.cbor" "$tmp_root/gate6-v03.json" "$delegation_id"
gate6_event_id=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).event_id)' "$tmp_root/gate6.json")
gate6_v03_event_id=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).event_id)' "$tmp_root/gate6-v03.json")
node --input-type=module -e '
  import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
  import { createRequire } from "node:module";
  import { writeFileSync } from "node:fs";
  import { cborBytes, cborInteger, cborMap } from "./tools/ion-fixture-gen/lib/cbor.mjs";
  const [bindingPath, outputPath, metadataPath, delegationId, targetEvent] = process.argv.slice(1);
  const seed = Buffer.from("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "hex");
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = Buffer.from(createPublicKey(privateKey).export({ format: "der", type: "spki" })).subarray(12);
  const descriptor = cborMap([
    [cborInteger(1), cborInteger(1)],
    [cborInteger(3), cborInteger(-8)],
    [cborInteger(-1), cborInteger(6)],
    [cborInteger(-2), cborBytes(publicKey)],
  ]);
  const identityId = "f5db9ff289cdf9551e0d493649502755dce395fab2b31eb992792c69f3787793";
  const fingerprint = createHash("sha256")
    .update("ion:key:fingerprint:v0\0").update(descriptor).digest();
  const signingKeyRef = createHash("sha256")
    .update("ion:key:id:v0\0").update(Buffer.from(identityId, "hex")).update(fingerprint).digest("hex");
  const wasm = createRequire(import.meta.url)(bindingPath);
  const signed = JSON.parse(wasm.signProfileJson(
    "ion.moderation@0.2",
    JSON.stringify({
      issuer_identity: identityId,
      signing_key_ref: signingKeyRef,
      signer_sequence: 0,
      signer_previous: null,
      authored_at_ms: 3,
      core_delegation_proof: delegationId,
      body: {
        kind: "classification.attest",
        target_event: targetEvent,
        classifier_identifier: "bounded-reference-fixture",
        model_version: "deterministic-1",
        scores: [{ category: "documentary_context", basis_points: 7500 }],
        uncertainty_basis_points: 250,
        evidence_references: [],
        inference_settings_digest: "45".repeat(32),
        created_time: 3,
      },
    }),
    seed,
  ));
  writeFileSync(outputPath, Buffer.from(signed.bytes_hex, "hex"));
  writeFileSync(metadataPath, JSON.stringify({ event_id: signed.event_id, identity_id: identityId }));
' "$node_service/runtime/ion-wasm/ion_wasm.js" "$tmp_root/moderation.cbor" \
  "$tmp_root/moderation.json" "$delegation_id" "$event_id"
moderation_event_id=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).event_id)' "$tmp_root/moderation.json")

# Restart Node behind a provider-signed ADR 0026 allocation before the first
# write. Core events remain outside the policy; both independently verified
# development namespace selectors share their provider-local counters across
# direct writes and the later reverse continuity import.
gate6_namespace_id=$(node -e '
  const { createHash } = require("crypto");
  process.stdout.write(createHash("sha256")
    .update("ion:namespace:id:v0.2\0")
    .update(Buffer.from(process.argv[1], "hex"))
    .digest("hex"));
' "$gate6_event_id")
gate6_v03_namespace_id=$(node -e '
  const { createHash } = require("crypto");
  process.stdout.write(createHash("sha256")
    .update("ion:namespace:id:v0.3\0")
    .update(Buffer.from(process.argv[1], "hex"))
    .digest("hex"));
' "$gate6_v03_event_id")
node -e '
  const fs = require("fs");
  fs.writeFileSync(process.argv[1], Buffer.from(process.argv[2], "hex"), { mode: 0o600 });
  fs.writeFileSync(process.argv[3], JSON.stringify({ allocations: [
    { profile_id: "ion.dev-namespace@0.2", namespace_id: process.argv[4], max_events: 8, max_retained_bytes: 16777216 },
    { profile_id: "ion.dev-namespace@0.3", namespace_id: process.argv[5], max_events: 8, max_retained_bytes: 16777216 },
  ]}), { mode: 0o600 });
' "$tmp_root/node-provider.seed" \
  404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
  "$tmp_root/node-namespace-allocations.json" "$gate6_namespace_id" "$gate6_v03_namespace_id"
kill "$node_pid"
wait "$node_pid" 2>/dev/null || true
node_pid=''
node tools/ion-provider-ops/index.mjs namespace-policy \
  --provider-secret-file "$tmp_root/node-provider.seed" \
  --allocation-file "$tmp_root/node-namespace-allocations.json" \
  --output "$tmp_root/node/ops/namespace-allocation.json" >/dev/null
ION_NODE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
ION_NODE_REFERENCE_DATA="$tmp_root/node" \
ION_NODE_REFERENCE_LISTEN=127.0.0.1:18282 \
ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
ION_NODE_NAMESPACE_ALLOCATION=required \
node "$node_service/src/main.ts" >"$tmp_root/node-namespace.log" 2>&1 & node_pid=$!
tries=0
until curl -fsS http://127.0.0.1:18282/healthz >/dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    sed -n '1,120p' "$tmp_root/node-namespace.log" >&2
    exit 1
  fi
  sleep 0.1
done

# Node admits the exact hostile bytes only through the real SDK/WASM boundary.
node_submit_status=$(curl -sS -o "$tmp_root/accepted.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$fixture" \
  http://127.0.0.1:18282/v0/events)
if [ "$node_submit_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/accepted.json" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:18282/v0/events/$event_id" | cmp -s - "$fixture"

# The widened SDK/WASM boundary reconstructs the stored genesis plus exact
# predecessor-linked delegation; no transport header becomes authority.
curl -fsS -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  -H "Ion-Predecessor-Event-Id: $event_id" \
  --data-binary "@$delegation" \
  http://127.0.0.1:18282/v0/events >"$tmp_root/delegation-accepted.json"
curl -fsS "http://127.0.0.1:18282/v0/events/$delegation_id" | cmp -s - "$delegation"

# The same permanent envelope is classified through the closed profile registry.
# This fixture deliberately has a Core delegation with the wrong scope/kinds, so
# its exact bytes are preserved as valid non-authoritative profile evidence.
gate6_node_status=$(curl -sS -o "$tmp_root/gate6-node-accepted.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$tmp_root/gate6.cbor" \
  http://127.0.0.1:18282/v0/events)
if [ "$gate6_node_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/gate6-node-accepted.json" >&2
  sed -n '1,120p' "$tmp_root/node-namespace.log" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:18282/v0/events/$gate6_event_id" | cmp -s - "$tmp_root/gate6.cbor"
curl -fsS "http://127.0.0.1:18282/v0/identities/$identity_id/events" -o "$tmp_root/node-identity-events.json"
node -e '
  const view = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const id = process.argv[2];
  const item = view.evidence.find((entry) => entry.event_id === id);
  if (!item || item.profile !== "ion.dev-namespace@0.2"
      || item.disposition !== "accept_without_authority" || item.authoritative !== false) process.exit(1);
' "$tmp_root/node-identity-events.json" "$gate6_event_id"

# The no-reinterpretation v0.3 profile is signed through the same generic
# SDK/WASM boundary, stored under its distinct NamespaceId domain, and retained
# as non-authoritative because this fixture's Core delegation is deliberately
# not a valid v0.3 role grant.
gate6_v03_node_status=$(curl -sS -o "$tmp_root/gate6-v03-node-accepted.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$tmp_root/gate6-v03.cbor" \
  http://127.0.0.1:18282/v0/events)
if [ "$gate6_v03_node_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/gate6-v03-node-accepted.json" >&2
  sed -n '1,120p' "$tmp_root/node-namespace.log" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:18282/v0/events/$gate6_v03_event_id" | cmp -s - "$tmp_root/gate6-v03.cbor"
curl -fsS "http://127.0.0.1:18282/v0/identities/$identity_id/events" -o "$tmp_root/node-identity-events-v03.json"
node -e '
  const view = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const item = view.evidence.find((entry) => entry.event_id === process.argv[2]);
  if (!item || item.profile !== "ion.dev-namespace@0.3"
      || item.authoritative !== false
      || !["accept_without_authority", "preserve_pending_evidence"].includes(item.disposition)) process.exit(1);
' "$tmp_root/node-identity-events-v03.json" "$gate6_v03_event_id"

# A direct exact duplicate adds neither an event nor retained bytes. The two
# verified namespaces remain isolated usage records even though one provider
# and one open development write surface served both.
curl -fsS -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$tmp_root/gate6.cbor" \
  http://127.0.0.1:18282/v0/events >/dev/null
node -e '
  const fs = require("fs");
  const path = process.argv[1];
  const records = fs.readdirSync(path).sort().map((name) =>
    JSON.parse(fs.readFileSync(`${path}/${name}`, "utf8")));
  if (records.length !== 2
      || records.some((record) => record.events !== 1 || !(record.retained_bytes > 0))
      || records.map((record) => record.profile_id).sort().join(",")
        !== "ion.dev-namespace@0.2,ion.dev-namespace@0.3") process.exit(1);
' "$tmp_root/node/ops/namespace-usage"

# Node signs the manifest and bundle. Rust verifies that attribution, replays
# every event through native ion-core, then must return the identical bytes.
curl -fsS "http://127.0.0.1:18282/v0/continuity/$identity_id" -o "$tmp_root/node-bundle.json"
# Store the same history directly first: continuity provenance must be additive,
# not fail merely because exact bytes already committed without a source sidecar.
curl -fsS -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$fixture" \
  http://127.0.0.1:18283/v0/events >/dev/null
curl -fsS -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  -H "Ion-Predecessor-Event-Id: $event_id" \
  --data-binary "@$delegation" \
  http://127.0.0.1:18283/v0/events >/dev/null
rust_gate6_status=$(curl -sS -o "$tmp_root/rust-gate6-accepted.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$tmp_root/gate6.cbor" \
  http://127.0.0.1:18283/v0/events)
if [ "$rust_gate6_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/rust-gate6-accepted.json" >&2
  sed -n '1,120p' "$tmp_root/rust.log" >&2
  exit 1
fi
curl -fsS -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  --data-binary "@$tmp_root/gate6-v03.cbor" \
  http://127.0.0.1:18283/v0/events >/dev/null
import_status=$(curl -sS -o "$tmp_root/imported.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle+json' \
  --data-binary "@$tmp_root/node-bundle.json" \
  http://127.0.0.1:18283/v0/continuity/import)
if [ "$import_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/imported.json" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:18283/v0/events/$event_id" | cmp -s - "$fixture"
curl -fsS "http://127.0.0.1:18283/v0/events/$delegation_id" | cmp -s - "$delegation"
curl -fsS "http://127.0.0.1:18283/v0/events/$gate6_event_id" | cmp -s - "$tmp_root/gate6.cbor"
curl -fsS "http://127.0.0.1:18283/v0/events/$gate6_v03_event_id" | cmp -s - "$tmp_root/gate6-v03.cbor"
curl -fsS "http://127.0.0.1:18283/v0/identities/$identity_id/events" -o "$tmp_root/rust-identity-events.json"
node -e '
  const view = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const item02 = view.evidence.find((entry) => entry.event_id === process.argv[2]);
  const item03 = view.evidence.find((entry) => entry.event_id === process.argv[3]);
  if (!item02 || item02.profile !== "ion.dev-namespace@0.2"
      || item02.disposition !== "accept_without_authority" || item02.authoritative !== false
      || !item03 || item03.profile !== "ion.dev-namespace@0.3"
      || item03.authoritative !== false
      || !["accept_without_authority", "preserve_pending_evidence"].includes(item03.disposition)) process.exit(1);
' "$tmp_root/rust-identity-events.json" "$gate6_event_id" "$gate6_v03_event_id"

# The product-level Node→Node exit smoke already exercises this Core history;
# carry the same semantic family across the implementation boundary. Two
# clients create competing device heads, a root checkpoint retains one branch,
# the other remains exact non-authoritative history, and a replacement device
# continues the identity. The Node source signs one ordinary v0 bundle and a
# fresh Rust data root must derive every disposition from the complete union.
printf '%s' 'bounded-core01-cross-host-credential' >"$tmp_root/core-credential.bin"
"$client_binary" create \
  --output "$tmp_root/core-original" \
  --credential-file "$tmp_root/core-credential.bin" \
  --display-name 'Cross-host Core history' \
  --text 'Exact authored history survives the provider boundary.' \
  --confirm-high-impact delegate-device >/dev/null
"$client_binary" author-profile \
  --vault "$tmp_root/core-original/identity.ionvault" \
  --credential-file "$tmp_root/core-credential.bin" \
  --output "$tmp_root/core-branch-a" \
  --display-name 'Cross-host branch A' >/dev/null
"$client_binary" author-profile \
  --vault "$tmp_root/core-original/identity.ionvault" \
  --credential-file "$tmp_root/core-credential.bin" \
  --output "$tmp_root/core-branch-b" \
  --display-name 'Cross-host branch B' >/dev/null
mkdir "$tmp_root/core-branches"
cp "$tmp_root/core-branch-a/events/"*.cbor "$tmp_root/core-branches/"
cp "$tmp_root/core-branch-b/events/"*.cbor "$tmp_root/core-branches/"
core_accepted_head=$(node -e '
  const manifest = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  process.stdout.write(manifest.events.at(-1).event_id);
' "$tmp_root/core-branch-a/manifest.json")
"$client_binary" resolve-device-conflict \
  --vault "$tmp_root/core-original/identity.ionvault" \
  --credential-file "$tmp_root/core-credential.bin" \
  --event-directory "$tmp_root/core-branches" \
  --accepted-device-head "$core_accepted_head" \
  --output "$tmp_root/core-resolved" \
  --display-name 'Cross-host identity continued' \
  --biography 'Both branches retained; authority explicitly continued.' \
  --confirm-high-impact revoke-and-replace-device >/dev/null
core_identity_id=$(node -e '
  process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).identity_id);
' "$tmp_root/core-resolved/manifest.json")
node "$repo_root/apps/ion-client/scripts/publish-kit.mjs" \
  "$tmp_root/core-resolved" http://127.0.0.1:18282 >/dev/null
curl -fsS "http://127.0.0.1:18282/v0/continuity/$core_identity_id" \
  -o "$tmp_root/core-node-bundle.json"
core_import_status=$(curl -sS -o "$tmp_root/core-rust-import.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle+json' \
  --data-binary "@$tmp_root/core-node-bundle.json" \
  http://127.0.0.1:18285/v0/continuity/import)
if [ "$core_import_status" != 201 ]; then
  sed -n '1,100p' "$tmp_root/core-rust-import.json" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:18285/v0/identities/$core_identity_id/events" \
  -o "$tmp_root/core-rust-view.json"
mkdir "$tmp_root/core-rust-events"
node --input-type=module - "$tmp_root" <<'NODE'
import { readFile, writeFile } from "node:fs/promises";

const root = process.argv[2];
const manifest = JSON.parse(await readFile(`${root}/core-resolved/manifest.json`, "utf8"));
const resolution = JSON.parse(await readFile(`${root}/core-resolved/resolution.json`, "utf8"));
const imported = JSON.parse(await readFile(`${root}/core-rust-import.json`, "utf8"));
const view = JSON.parse(await readFile(`${root}/core-rust-view.json`, "utf8"));
const bundle = JSON.parse(await readFile(`${root}/core-node-bundle.json`, "utf8"));
const nodeManifest = JSON.parse(await readFile(`${root}/node-manifest.json`, "utf8"));
if (imported.imported_events !== manifest.events.length
  || view.event_ids.length !== manifest.events.length
  || bundle.body.events.length !== manifest.events.length) {
  throw new Error("fresh Rust import did not retain the complete bounded Core history");
}
for (const event of manifest.events) {
  const expected = await readFile(`${root}/core-resolved/${event.path}`);
  const response = await fetch(`http://127.0.0.1:18285/v0/events/${event.event_id}`);
  const actual = Buffer.from(await response.arrayBuffer());
  if (!response.ok || !actual.equals(expected)) {
    throw new Error(`fresh Rust import changed Core event ${event.event_id}`);
  }
  await writeFile(`${root}/core-rust-events/${event.event_id}.cbor`, actual);
  const portable = bundle.body.events.find((candidate) => candidate.event_id === event.event_id);
  const sourceReceipt = JSON.parse(await readFile(
    `${root}/rust-core/events/${event.event_id}.source-receipt.${nodeManifest.body.provider_id}.json`,
    "utf8",
  ));
  if (JSON.stringify(sourceReceipt) !== JSON.stringify(portable?.source_relay_receipt)) {
    throw new Error(`fresh Rust import did not preserve source receipt ${event.event_id}`);
  }
}
NODE

# Re-open the exact bytes downloaded from the fresh Rust host through the
# existing native Rust client/Core boundary. The resulting projection, not the
# client resolution sidecar, must bind the revoked grant and accepted branch to
# an active replacement grant whose authoritative head is the continuation.
"$client_binary" recover \
  --vault "$tmp_root/core-original/identity.ionvault" \
  --credential-file "$tmp_root/core-credential.bin" \
  --event-directory "$tmp_root/core-rust-events" \
  --output "$tmp_root/core-rust-native" >/dev/null
node --input-type=module - "$tmp_root" <<'NODE'
import { readFile } from "node:fs/promises";

const root = process.argv[2];
const manifest = JSON.parse(await readFile(`${root}/core-resolved/manifest.json`, "utf8"));
const resolution = JSON.parse(await readFile(`${root}/core-resolved/resolution.json`, "utf8"));
const state = JSON.parse(await readFile(`${root}/core-rust-native/state.json`, "utf8"));
const view = JSON.parse(await readFile(`${root}/core-rust-view.json`, "utf8"));
const manifestById = new Map(manifest.events.map((event) => [event.event_id, event]));
const resultById = new Map(
  state.event_results.filter((result) => result.event_id !== null)
    .map((result) => [result.event_id, result]),
);
const viewById = new Map(view.evidence.map((item) => [item.event_id, item]));
const identity = state.identities.find((candidate) => candidate.identity_id === resolution.identity_id);
const rejectedHead = resolution.observed_conflicting_heads.find(
  (eventId) => eventId !== resolution.accepted_device_head,
);
const revokes = manifest.events.filter((event) => event.kind === "key.revoke");
const exactKind = (eventId, kind) => manifestById.get(eventId)?.kind === kind
  && resultById.get(eventId)?.kind === kind;
if (identity === undefined
    || identity.status !== "settled"
    || identity.profile.status !== "settled"
    || resolution.observed_conflicting_heads.length !== 2
    || rejectedHead === undefined
    || revokes.length !== 1
    || !exactKind(resolution.revoked_delegation_event_id, "key.delegate")
    || !exactKind(resolution.accepted_device_head, "profile.update")
    || !exactKind(rejectedHead, "profile.update")
    || !exactKind(resolution.replacement_delegation_event_id, "key.delegate")
    || !exactKind(revokes[0].event_id, "key.revoke")
    || !exactKind(resolution.continuation_event_id, "profile.update")
    || revokes[0].predecessor_event_id !== resolution.replacement_delegation_event_id) {
  throw new Error("exact Rust-retrieved events do not bind the declared resolution kinds");
}
const revoked = identity.devices.find(
  (device) => device.delegation_event_id === resolution.revoked_delegation_event_id,
);
const replacement = identity.devices.find(
  (device) => device.delegation_event_id === resolution.replacement_delegation_event_id,
);
const observedHeads = [...resolution.observed_conflicting_heads].sort();
if (revoked === undefined
    || revoked.revoked !== true
    || revoked.accepted_head !== resolution.accepted_device_head
    || JSON.stringify(revoked.observed_head_event_ids) !== JSON.stringify(observedHeads)
    || !revoked.authoritative_event_ids.includes(resolution.accepted_device_head)
    || revoked.authoritative_event_ids.includes(rejectedHead)
    || replacement === undefined
    || replacement.authoritative !== true
    || replacement.authority_status !== "settled"
    || replacement.revoked !== false
    || replacement.observed_head_event_ids.length !== 1
    || replacement.observed_head_event_ids[0] !== resolution.continuation_event_id
    || !replacement.authoritative_event_ids.includes(resolution.continuation_event_id)
    || identity.profile.event_id !== resolution.continuation_event_id) {
  throw new Error("native Core projection did not revoke the conflicted grant and activate its replacement");
}
for (const eventId of [
  resolution.accepted_device_head,
  resolution.replacement_delegation_event_id,
  revokes[0].event_id,
  resolution.continuation_event_id,
]) {
  const result = resultById.get(eventId);
  const served = viewById.get(eventId);
  if (result?.disposition !== "accept_authority_within_scope" || result.authoritative !== true
      || served?.disposition !== result.disposition || served.authoritative !== result.authoritative) {
    throw new Error(`fresh Rust authority view differs from native projection for ${eventId}`);
  }
}
const rejected = resultById.get(rejectedHead);
const servedRejected = viewById.get(rejectedHead);
if (rejected?.disposition !== "accept_without_authority" || rejected.authoritative !== false
    || servedRejected?.disposition !== rejected.disposition
    || servedRejected.authoritative !== rejected.authoritative) {
  throw new Error("fresh Rust replay erased or re-authorised the rejected signer branch");
}
NODE

# Optional moderation is evidence transport only: the wrong-kind Core grant
# keeps this classifier claim non-authoritative, but both hosts preserve and
# identify the exact bytes through their real reducer boundaries.
for port in 18282 18283; do
  curl -fsS -X POST \
    -H 'Content-Type: application/ion-event+cbor' \
    --data-binary "@$tmp_root/moderation.cbor" \
    "http://127.0.0.1:$port/v0/events" >"$tmp_root/moderation-$port-accepted.json"
  curl -fsS "http://127.0.0.1:$port/v0/events/$moderation_event_id" | cmp -s - "$tmp_root/moderation.cbor"
done
curl -fsS "http://127.0.0.1:18282/v0/identities/$identity_id/events" -o "$tmp_root/moderation-node-view.json"
curl -fsS "http://127.0.0.1:18283/v0/identities/$identity_id/events" -o "$tmp_root/moderation-rust-view.json"
for view in "$tmp_root/moderation-node-view.json" "$tmp_root/moderation-rust-view.json"; do
  node -e '
    const value = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    const item = value.evidence.find((entry) => entry.event_id === process.argv[2]);
    if (!item || item.profile !== "ion.moderation@0.2" || item.authoritative !== false
        || item.disposition !== "accept_without_authority") process.exit(1);
  ' "$view" "$moderation_event_id"
done

# One bounded moderation continuity proof. The classified target remains a
# leaf, while exact claim bytes and Core authority cross implementations. Empty
# provider/object sections prove transport did not adopt or enforce the claim.
node -e '
  const fs = require("fs");
  fs.writeFileSync(process.argv[1], JSON.stringify({
    schema: "ion.continuity-export-request@1",
    anchor_identity_id: process.argv[2],
    seed_event_ids: [process.argv[3]],
    reverse_lineage_event_ids: [],
    selected_profiles: ["ion.moderation@0.2"],
    inline_blob_ids: [],
  }));
' "$tmp_root/moderation-continuity-request.json" "$identity_id" "$moderation_event_id"
# A structurally valid but unknown selected profile has the stable version
# refusal at the direct Node export parser.
node -e '
  const fs = require("fs");
  const request = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  request.selected_profiles = ["ion.unknown@0.1"];
  fs.writeFileSync(process.argv[2], JSON.stringify(request));
' "$tmp_root/moderation-continuity-request.json" "$tmp_root/unknown-profile-request.json"
unknown_export_status=$(curl -sS -o "$tmp_root/unknown-profile-export.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' --data-binary "@$tmp_root/unknown-profile-request.json" \
  http://127.0.0.1:18282/v1/continuity/export)
if [ "$unknown_export_status" != 422 ]; then
  exit 1
fi
node -e '
  const body = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  if (body.code !== "profile_version_unsupported") process.exit(1);
' "$tmp_root/unknown-profile-export.json"
# The host intentionally applies a short export retry guard after every attempt.
sleep 1
moderation_export_status=$(curl -sS -o "$tmp_root/moderation-continuity-bundle.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "@$tmp_root/moderation-continuity-request.json" \
  http://127.0.0.1:18282/v1/continuity/export)
if [ "$moderation_export_status" != 200 ]; then
  sed -n '1,100p' "$tmp_root/moderation-continuity-bundle.json" >&2
  exit 1
fi
node -e '
  const bundle = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const id = process.argv[2];
  const section = bundle.body.sections[0];
  const event = bundle.body.events.find((candidate) => candidate.event_id === id);
  if (bundle.body.schema !== "ion.continuity-bundle@1"
      || bundle.body.sections.length !== 1
      || section?.profile !== "ion.moderation@0.2"
      || !section.semantic_event_ids.includes(id)
      || section.provider_binding_refs.length !== 0
      || section.object_refs.length !== 0
      || bundle.body.provider_bindings.length !== 0
      || bundle.body.blobs.length !== 0
      || event?.role !== "semantic") process.exit(1);
' "$tmp_root/moderation-continuity-bundle.json" "$moderation_event_id"

# The same structurally valid unknown profile has the same stable refusal when
# nested in an otherwise well-shaped v1 bundle.
node -e '
  const fs = require("fs");
  const bundle = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  bundle.body.export_request.selected_profiles = ["ion.unknown@0.1"];
  fs.writeFileSync(process.argv[2], JSON.stringify(bundle));
' "$tmp_root/moderation-continuity-bundle.json" "$tmp_root/unknown-profile-bundle.json"
unknown_import_status=$(curl -sS -o "$tmp_root/unknown-profile-import.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle.v1+json' \
  --data-binary "@$tmp_root/unknown-profile-bundle.json" \
  http://127.0.0.1:18282/v1/continuity/import)
if [ "$unknown_import_status" != 422 ]; then
  exit 1
fi
node -e '
  const body = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  if (body.code !== "profile_version_unsupported") process.exit(1);
' "$tmp_root/unknown-profile-import.json"
moderation_import_status=$(curl -sS -o "$tmp_root/moderation-continuity-import.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle.v1+json' \
  --data-binary "@$tmp_root/moderation-continuity-bundle.json" \
  http://127.0.0.1:18284/v1/continuity/import)
if [ "$moderation_import_status" != 201 ]; then
  sed -n '1,100p' "$tmp_root/moderation-continuity-import.json" >&2
  exit 1
fi
node -e '
  const result = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  if (result.schema !== "ion.continuity-import-result@1"
      || !(result.imported_events > 0)) process.exit(1);
' "$tmp_root/moderation-continuity-import.json"
curl -fsS "http://127.0.0.1:18284/v0/events/$moderation_event_id" | cmp -s - "$tmp_root/moderation.cbor"

# The reverse path adds Rust source receipts to Node's already-direct records.
curl -fsS "http://127.0.0.1:18283/v0/continuity/$identity_id" -o "$tmp_root/rust-bundle.json"
reverse_import_status=$(curl -sS -o "$tmp_root/reverse-imported.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle+json' \
  --data-binary "@$tmp_root/rust-bundle.json" \
  http://127.0.0.1:18282/v0/continuity/import)
if [ "$reverse_import_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/reverse-imported.json" >&2
  exit 1
fi
curl -fsS "http://127.0.0.1:18282/v0/identities/$identity_id/events" -o "$tmp_root/node-after-reimport.json"
node -e '
  const view = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const item02 = view.evidence.find((entry) => entry.event_id === process.argv[2]);
  const item03 = view.evidence.find((entry) => entry.event_id === process.argv[3]);
  if (!item02 || item02.disposition !== "accept_without_authority" || item02.authoritative !== false
      || !item03 || item03.profile !== "ion.dev-namespace@0.3" || item03.authoritative !== false) process.exit(1);
' "$tmp_root/node-after-reimport.json" "$gate6_event_id" "$gate6_v03_event_id"

# A correctly signed bundle still fails if one valid source receipt is
# substituted for another event: receipt authority is exact, not transferable.
node --input-type=module -e '
  import { readFileSync, writeFileSync } from "node:fs";
  import { signDocument, signingKeyFromSeed } from "./tools/ion-transparency/index.mjs";
  const [source, target] = process.argv.slice(1);
  const bundle = JSON.parse(readFileSync(source, "utf8"));
  bundle.body.events[0].source_relay_receipt = bundle.body.events[1].source_relay_receipt;
  const key = signingKeyFromSeed("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
  const signed = signDocument("ion:continuity-bundle:v0", bundle.body, key);
  bundle.signed_payload_hex = signed.signed_payload_hex;
  bundle.signature_hex = signed.signature_hex;
  writeFileSync(target, JSON.stringify(bundle));
' "$tmp_root/node-bundle.json" "$tmp_root/substituted-receipt-bundle.json"
! curl -fsS -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle+json' \
  --data-binary "@$tmp_root/substituted-receipt-bundle.json" \
  http://127.0.0.1:18283/v0/continuity/import >/dev/null 2>&1

# One bounded Gate 8 Node durability path. The request and its exact Core
# dependencies enter the ordinary event store in the same mutation as the
# provider evidence and receipt. Restart must reconstruct the provider signer
# head from disk before an authoritative release can follow it.
(cd "$repo_root" && cargo run --quiet --manifest-path services/reference-host/Cargo.toml --locked --example custody-request) > "$tmp_root/custody-fixture.json"
node -e '
  const fs = require("fs");
  const fixture = JSON.parse(fs.readFileSync(process.argv[1]));
  fs.writeFileSync(process.argv[2], Buffer.from(fixture.blob_hex, "hex"));
  fs.writeFileSync(process.argv[3], JSON.stringify({
    schema: "ion.custody-receipt-request@0.2",
    request_event_cbor_hex: fixture.request_event_cbor_hex,
    core_evidence_cbor_hex: fixture.core_evidence_cbor_hex,
  }));
' "$tmp_root/custody-fixture.json" "$tmp_root/custody-blob" "$tmp_root/custody-receipt-request.json"
custody_digest=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1])).blob_digest)' "$tmp_root/custody-fixture.json")
curl -fsS -X PUT --data-binary "@$tmp_root/custody-blob" \
  "http://127.0.0.1:18282/v0/blobs/$custody_digest" >/dev/null
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$tmp_root/custody-receipt-request.json" \
  http://127.0.0.1:18282/v0/custody/receipts -o "$tmp_root/custody-receipt.json"
custody_receipt_id=$(node -e '
  const result = JSON.parse(require("fs").readFileSync(process.argv[1]));
  process.stdout.write(result.custody_event_id);
' "$tmp_root/custody-receipt.json")
curl -fsS "http://127.0.0.1:18282/v0/events/$custody_receipt_id" \
  -o "$tmp_root/custody-receipt.cbor"
lifecycle_observed_at=$(node -e '
  const result = JSON.parse(require("fs").readFileSync(process.argv[1]));
  const receipt = result.reconstruction.receipts.find(
    (candidate) => candidate.event_id === result.custody_event_id,
  );
  if (!receipt || !Number.isSafeInteger(receipt.retention_end_ms)) process.exit(1);
  process.stdout.write(String(receipt.retention_end_ms + 60000));
' "$tmp_root/custody-receipt.json")
kill "$node_pid"
wait "$node_pid" 2>/dev/null || true
node_pid=''

# A malformed recovery journal cannot be waved through by metadata or the
# provider clock. The host refuses to listen and leaves exact blob bytes alone.
cp -R "$tmp_root/node" "$tmp_root/node-bad-lifecycle"
printf '%s' '{"schema":"invalid"}' \
  >"$tmp_root/node-bad-lifecycle/ops/lifecycle-journal.json"
ION_NODE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
ION_NODE_REFERENCE_DATA="$tmp_root/node-bad-lifecycle" \
ION_NODE_REFERENCE_LISTEN=127.0.0.1:18286 \
ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
ION_NODE_LIFECYCLE_OBSERVED_AT_MS="$lifecycle_observed_at" \
node "$node_service/src/main.ts" >"$tmp_root/node-bad-lifecycle.log" 2>&1 & node_bad_pid=$!
tries=0
while kill -0 "$node_bad_pid" 2>/dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    kill "$node_bad_pid" 2>/dev/null || true
    wait "$node_bad_pid" 2>/dev/null || true
    node_bad_pid=''
    exit 1
  fi
  sleep 0.1
done
if wait "$node_bad_pid"; then
  node_bad_pid=''
  exit 1
fi
node_bad_pid=''
cmp -s "$tmp_root/node-bad-lifecycle/blobs/$custody_digest" "$tmp_root/custody-blob"

# The valid one-shot path uses the same host writer queue as admission and
# continuity import. It removes only the expired exact blob and attribution;
# signed custody/Core history remains byte-for-byte retrievable.
printf '%s' '{"schema":"ion.provider-lifecycle-control@0.1","mode":"enforced","check_interval_ms":60000,"purge_grace_ms":60000}' \
  >"$tmp_root/node/ops/lifecycle.json"
node -e '' & stale_lifecycle_pid=$!
wait "$stale_lifecycle_pid"
stale_lifecycle_temp="$tmp_root/node/ops/.lifecycle.$stale_lifecycle_pid.aaaaaaaaaaaaaaaa.tmp"
cp "$tmp_root/custody-blob" "$stale_lifecycle_temp"
ION_NODE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
ION_NODE_REFERENCE_DATA="$tmp_root/node" \
ION_NODE_REFERENCE_LISTEN=127.0.0.1:18282 \
ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
ION_NODE_LIFECYCLE_OBSERVED_AT_MS="$lifecycle_observed_at" \
node "$node_service/src/main.ts" >"$tmp_root/node-restart.log" 2>&1 & node_pid=$!
tries=0
until curl -fsS http://127.0.0.1:18282/healthz >/dev/null 2>&1; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    sed -n '1,120p' "$tmp_root/node-restart.log" >&2
    exit 1
  fi
  sleep 0.1
done
test ! -e "$stale_lifecycle_temp"
test ! -e "$tmp_root/node/blobs/$custody_digest"
test ! -e "$tmp_root/node/blobs/$custody_digest.meta.json"
curl -fsS "http://127.0.0.1:18282/v0/events/$custody_receipt_id" \
  | cmp -s - "$tmp_root/custody-receipt.cbor"
node -e '
  const fs = require("fs");
  const reportPath = process.argv[1];
  const report = JSON.parse(fs.readFileSync(reportPath));
  if (Object.keys(report).join(",") !== [
    "schema", "provider_id", "manifest_id", "mode", "observed_at_ms",
    "managed", "checked", "integrity_failed", "purge_eligible", "purged",
    "control_status", "recovery_status", "limitations",
  ].join(",")
      || report.schema !== "ion.provider-lifecycle-report@0.1"
      || report.mode !== "enforced"
      || report.managed !== 1
      || report.checked !== 1
      || report.integrity_failed !== 0
      || report.purge_eligible !== 1
      || report.purged !== 1
      || report.control_status !== "valid"
      || report.recovery_status !== "none"
      || report.limitations.join(",") !== [
        "local_primary_copy_only",
        "provider_clock_not_core_time",
        "self_check_not_custody_audit",
        "no_backup_or_universal_deletion_proof",
      ].join(",")
      || (fs.statSync(reportPath).mode & 0o777) !== 0o600) process.exit(1);
' "$tmp_root/node/ops/lifecycle-report.json"
node -e '
  const fs = require("fs");
  const fixture = JSON.parse(fs.readFileSync(process.argv[1]));
  const receipt = JSON.parse(fs.readFileSync(process.argv[2]));
  fs.writeFileSync(process.argv[3], JSON.stringify({
    schema: "ion.custody-release-request@0.2",
    request_event_cbor_hex: fixture.request_event_cbor_hex,
    receipt_event_cbor_hex: receipt.custody_event_cbor_hex,
    core_evidence_cbor_hex: fixture.core_evidence_cbor_hex,
    reason: "requested",
  }));
' "$tmp_root/custody-fixture.json" "$tmp_root/custody-receipt.json" "$tmp_root/custody-release-request.json"
curl -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "@$tmp_root/custody-release-request.json" \
  http://127.0.0.1:18282/v0/custody/releases -o "$tmp_root/custody-release.json"
node -e '
  const release = JSON.parse(require("fs").readFileSync(process.argv[1]));
  const result = release.reconstruction.event_results.find(
    (candidate) => candidate.event_id === release.custody_event_id,
  );
  if (release.operation !== "custody.release"
      || result?.disposition !== "accept_authority_within_scope") process.exit(1);
' "$tmp_root/custody-release.json"

# The proposed v1 continuity transport carries custody and moderation as two
# typed sections, not one provider projection. Rust independently inspects and
# reconstructs both closures before committing the new custody lineage.
node -e '
  const fs = require("fs");
  const fixture = JSON.parse(fs.readFileSync(process.argv[1]));
  const release = JSON.parse(fs.readFileSync(process.argv[2]));
  fs.writeFileSync(process.argv[3], JSON.stringify({
    schema: "ion.continuity-export-request@1",
    anchor_identity_id: fixture.identity_id,
    seed_event_ids: [release.custody_event_id, process.argv[5]].sort(),
    reverse_lineage_event_ids: [],
    selected_profiles: ["ion.custody@0.2", "ion.moderation@0.2"],
    inline_blob_ids: [],
  }));
  fs.writeFileSync(process.argv[4], Buffer.from(release.custody_event_cbor_hex, "hex"));
' "$tmp_root/custody-fixture.json" "$tmp_root/custody-release.json" \
  "$tmp_root/continuity-v1-request.json" "$tmp_root/custody-release.cbor" "$moderation_event_id"
continuity_v1_export_status=$(curl -sS -o "$tmp_root/continuity-v1-bundle.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "@$tmp_root/continuity-v1-request.json" \
  http://127.0.0.1:18282/v1/continuity/export)
if [ "$continuity_v1_export_status" != 200 ]; then
  sed -n '1,80p' "$tmp_root/continuity-v1-bundle.json" >&2
  find "$tmp_root/node/custody/providers" -maxdepth 1 -type f -print >&2
  sed -n '1,40p' "$tmp_root/custody-release.json" >&2
  exit 1
fi
node -e '
  const body = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).body;
  if (body.sections.map((section) => section.profile).join(",")
      !== "ion.custody@0.2,ion.moderation@0.2") process.exit(1);
' "$tmp_root/continuity-v1-bundle.json"
continuity_v1_status=$(curl -sS -o "$tmp_root/continuity-v1-import.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/vnd.ion.continuity-bundle.v1+json' \
  --data-binary "@$tmp_root/continuity-v1-bundle.json" \
  http://127.0.0.1:18283/v1/continuity/import)
if [ "$continuity_v1_status" != 201 ]; then
  sed -n '1,80p' "$tmp_root/continuity-v1-import.json" >&2
  exit 1
fi
release_event_id=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1])).custody_event_id)' "$tmp_root/custody-release.json")
curl -fsS "http://127.0.0.1:18283/v0/events/$release_event_id" | cmp -s - "$tmp_root/custody-release.cbor"

# One finite CLIENT-11 path uses two portable Core text publications already
# common to Node and fresh Rust. Each implementation paginates its own signed
# receipt-observed times, then both restart over an explicitly re-signed equal-
# time fixture and converge on the EventId-desc pagination tie break.
printf '%s' 'bounded-chronological-feed-credential' >"$tmp_root/feed-credential.bin"
"$client_binary" create \
  --output "$tmp_root/feed-extra" \
  --credential-file "$tmp_root/feed-credential.bin" \
  --display-name 'Chronological parity fixture' \
  --text 'A second exact text publication makes pagination observable.' \
  --confirm-high-impact delegate-device >/dev/null
node "$repo_root/apps/ion-client/scripts/publish-kit.mjs" \
  "$tmp_root/feed-extra" http://127.0.0.1:18282 >/dev/null
node "$repo_root/apps/ion-client/scripts/publish-kit.mjs" \
  "$tmp_root/feed-extra" http://127.0.0.1:18285 >/dev/null

node --input-type=module - "$tmp_root/feed-event-ids.json" <<'NODE'
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";

const output = process.argv[2];
const endpoints = ["http://127.0.0.1:18282", "http://127.0.0.1:18285"];
const limitations = [
  "selected_provider_view_not_globally_complete",
  "receipt_observed_time_is_provider_claim_not_effective_time",
  "event_id_tie_break_is_pagination_only_not_chronology_or_authority",
  "page_membership_and_cursor_are_unsigned_service_metadata",
  "provider_index_does_not_prove_community_membership",
];

function manifestId(manifest) {
  return createHash("sha256")
    .update("ion:provider-manifest:id:v0\0")
    .update(Buffer.from(manifest.signed_payload_hex, "hex"))
    .update(Buffer.from(manifest.signature_hex, "hex"))
    .digest("hex");
}

async function json(endpoint, path) {
  const response = await fetch(`${endpoint}${path}`, {
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  if (response.status !== 200) {
    assert.fail(`${path}: HTTP ${response.status}: ${await response.text()}`);
  }
  return response.json();
}

function validate(page, manifest) {
  assert.deepEqual(Object.keys(page), [
    "schema", "provider_id", "provider_manifest_id", "order", "items",
    "next_before", "transport_status", "limitations",
  ]);
  assert.equal(page.schema, "ion.provider-chronological-index@0.1");
  assert.equal(page.provider_id, manifest.body.provider_id);
  assert.equal(page.provider_manifest_id, manifestId(manifest));
  assert.equal(page.order, "provider_receipt_observed_at_desc_event_id_desc");
  assert.equal(page.transport_status, "provisional");
  assert.deepEqual(page.limitations, limitations);
  for (const item of page.items) {
    assert.deepEqual(Object.keys(item), ["event_id", "receipt"]);
    assert.equal(item.receipt.body.event_id, item.event_id);
    assert.equal(item.receipt.body.provider_id, page.provider_id);
    assert.ok(Number.isSafeInteger(item.receipt.body.observed_at_ms));
  }
}

async function allIds(endpoint, manifest) {
  const ids = [];
  let cursor = "";
  for (;;) {
    const page = await json(endpoint, `/v0/index/chronological?limit=1${cursor}`);
    validate(page, manifest);
    if (page.items.length === 0) {
      assert.equal(page.next_before, null);
      break;
    }
    const item = page.items[0];
    ids.push(item.event_id);
    assert.ok(ids.length <= 20, "bounded parity fixture unexpectedly exceeded one page");
    if (page.next_before === null) break;
    assert.deepEqual(page.next_before, {
      observed_at_ms: item.receipt.body.observed_at_ms,
      event_id: item.event_id,
    });
    cursor = `&before_observed_at_ms=${page.next_before.observed_at_ms}`
      + `&before_event_id=${page.next_before.event_id}`;
  }
  return ids;
}

const manifests = await Promise.all(endpoints.map((endpoint) => json(endpoint, "/v0/manifest")));
const full = await Promise.all(endpoints.map((endpoint) => json(
  endpoint,
  "/v0/index/chronological?limit=20",
)));
full.forEach((page, index) => validate(page, manifests[index]));
assert.equal(full[0].items.length, 2, "chronological parity fixture must have two text publications");
assert.deepEqual(
  full[0].items.map((item) => item.event_id),
  full[1].items.map((item) => item.event_id),
);
const paged = await Promise.all(endpoints.map((endpoint, index) => allIds(endpoint, manifests[index])));
assert.deepEqual(paged[0], paged[1]);
assert.deepEqual(paged[0], full[0].items.map((item) => item.event_id));
await writeFile(output, JSON.stringify(paged[0]));
NODE

kill "$node_pid"
wait "$node_pid" 2>/dev/null || true
node_pid=''
kill "$rust_core_pid"
wait "$rust_core_pid" 2>/dev/null || true
rust_core_pid=''

node --input-type=module - "$tmp_root/feed-event-ids.json" "$tmp_root/node" \
  404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
  "$tmp_root/rust-core" \
  808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f <<'NODE'
import { createHash } from "node:crypto";
import { statSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  signDocument,
  signingKeyFromSeed,
  verifySignedDocument,
} from "./tools/ion-transparency/index.mjs";

const [idsPath, nodeRoot, nodeSeed, rustRoot, rustSeed] = process.argv.slice(2);
const ids = JSON.parse(readFileSync(idsPath, "utf8"));
for (const [root, seed] of [[nodeRoot, nodeSeed], [rustRoot, rustSeed]]) {
  const key = signingKeyFromSeed(seed);
  const providerId = createHash("sha256")
    .update("ion:provider-id:v0\0")
    .update(Buffer.from(key.publicKeyHex, "hex"))
    .digest("hex");
  for (const eventId of ids) {
    const receiptPath = path.join(root, "events", `${eventId}.receipt.json`);
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    const body = {
      receipt_version: receipt.body.receipt_version,
      transport_status: receipt.body.transport_status,
      provider_id: receipt.body.provider_id,
      event_id: receipt.body.event_id,
      byte_length: receipt.body.byte_length,
      observed_at_ms: 424242,
      statement: receipt.body.statement,
    };
    if (body.provider_id !== providerId
        || body.event_id !== eventId
        || body.byte_length !== statSync(path.join(root, "events", `${eventId}.cbor`)).size) {
      throw new Error("tie fixture receipt does not bind its exact event bytes");
    }
    const signed = signDocument("ion:relay-receipt:v0", body, key);
    verifySignedDocument("ion:relay-receipt:v0", signed, key.publicKeyHex, "tie fixture receipt");
    writeFileSync(receiptPath, JSON.stringify(signed));
  }
}
NODE

ION_NODE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
ION_NODE_REFERENCE_DATA="$tmp_root/node" \
ION_NODE_REFERENCE_LISTEN=127.0.0.1:18282 \
ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
node "$node_service/src/main.ts" >"$tmp_root/node-feed-restart.log" 2>&1 & node_pid=$!
ION_REFERENCE_PROVIDER_SECRET_HEX=808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f \
ION_REFERENCE_DATA="$tmp_root/rust-core" \
ION_REFERENCE_LISTEN=127.0.0.1:18285 \
"$rust_binary" >"$tmp_root/rust-feed-restart.log" 2>&1 & rust_core_pid=$!
for port in 18282 18285; do
  tries=0
  until curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 60 ]; then
      [ "$port" -ne 18282 ] || sed -n '1,120p' "$tmp_root/node-feed-restart.log" >&2
      [ "$port" -ne 18285 ] || sed -n '1,120p' "$tmp_root/rust-feed-restart.log" >&2
      exit 1
    fi
    sleep 0.1
  done
done

node --input-type=module - "$tmp_root/feed-event-ids.json" "$tmp_root/node" <<'NODE'
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const expected = JSON.parse(await readFile(process.argv[2], "utf8")).sort().reverse();
const nodeRoot = process.argv[3];
for (const endpoint of ["http://127.0.0.1:18282", "http://127.0.0.1:18285"]) {
  const collected = [];
  let cursor = "";
  for (;;) {
    const response = await fetch(
      `${endpoint}/v0/index/chronological?limit=1${cursor}`,
      { redirect: "error", signal: AbortSignal.timeout(10_000) },
    );
    if (response.status !== 200) {
      assert.fail(`chronological restart page: HTTP ${response.status}: ${await response.text()}`);
    }
    const page = await response.json();
    if (page.items.length === 0) break;
    const item = page.items[0];
    assert.equal(item.receipt.body.observed_at_ms, 424242);
    collected.push(item.event_id);
    if (page.next_before === null) break;
    assert.deepEqual(page.next_before, { observed_at_ms: 424242, event_id: item.event_id });
    cursor = `&before_observed_at_ms=424242&before_event_id=${item.event_id}`;
  }
  assert.deepEqual(collected, expected);
}

const receiptPath = path.join(nodeRoot, "events", `${expected[0]}.receipt.json`);
const exactReceipt = await readFile(receiptPath);
try {
  await writeFile(receiptPath, Buffer.from('{"substituted":true}', "utf8"));
  const refused = await fetch("http://127.0.0.1:18282/v0/index/chronological?limit=20", {
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  assert.equal(refused.status, 503);
  await refused.arrayBuffer();
} finally {
  await writeFile(receiptPath, exactReceipt);
}
let recovered = null;
for (let attempt = 0; attempt < 20; attempt += 1) {
  const response = await fetch("http://127.0.0.1:18282/v0/index/chronological?limit=20", {
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  if (response.status === 200) {
    recovered = response;
    break;
  }
  assert.equal(response.status, 503);
  await response.arrayBuffer();
  await new Promise((resolvePromise) => setTimeout(resolvePromise, 100));
}
assert.notEqual(recovered, null, "restored receipt did not invalidate the failed cache");
await recovered.arrayBuffer();
NODE

kill "$node_pid"
wait "$node_pid" 2>/dev/null || true
node_pid=''

# A missing commit-marker event must stop a real prepare/restart without erasing
# the now-orphaned metadata, local receipt, or imported source receipt. The
# fixture restores the event only after hashing every retained sidecar.
node --input-type=module - "$tmp_root/node" "$tmp_root/orphan-selection.json" \
  "$tmp_root/orphaned-event.cbor" <<'NODE'
import { createHash } from "node:crypto";
import { readFile, readdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";

const [nodeRoot, selectionPath, backupPath] = process.argv.slice(2);
const eventsRoot = path.join(nodeRoot, "events");
const entries = (await readdir(eventsRoot)).sort();
const sourceName = entries.find((name) => (
  /^[0-9a-f]{64}\.source-receipt(?:\.[0-9a-f]{64})?\.json$/u.test(name)
));
if (sourceName === undefined) throw new Error("orphan restart fixture lacks a source receipt");
const eventId = sourceName.slice(0, 64);
const names = {
  metadata: `${eventId}.meta.json`,
  receipt: `${eventId}.receipt.json`,
  source_receipt: sourceName,
};
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const hashes = {};
for (const [label, name] of Object.entries(names)) {
  hashes[label] = sha256(await readFile(path.join(eventsRoot, name)));
}
const eventPath = path.join(eventsRoot, `${eventId}.cbor`);
const eventBytes = await readFile(eventPath);
await rename(eventPath, backupPath);
await writeFile(selectionPath, JSON.stringify({
  event_id: eventId,
  names,
  hashes,
  event_hash: sha256(eventBytes),
}));
NODE

ION_NODE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f \
ION_NODE_REFERENCE_DATA="$tmp_root/node" \
ION_NODE_REFERENCE_LISTEN=127.0.0.1:18282 \
ION_NODE_WASM_BINDING="$node_service/runtime/ion-wasm/ion_wasm.js" \
node "$node_service/src/main.ts" >"$tmp_root/node-orphan-restart.log" 2>&1 & node_orphan_pid=$!
tries=0
while kill -0 "$node_orphan_pid" 2>/dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    sed -n '1,120p' "$tmp_root/node-orphan-restart.log" >&2
    exit 1
  fi
  sleep 0.1
done
if wait "$node_orphan_pid"; then
  sed -n '1,120p' "$tmp_root/node-orphan-restart.log" >&2
  exit 1
fi
node_orphan_pid=''
grep -q 'stored event bytes, metadata, relay receipts, and source receipts do not form a recoverable committed set' \
  "$tmp_root/node-orphan-restart.log"

node --input-type=module - "$tmp_root/node" "$tmp_root/orphan-selection.json" \
  "$tmp_root/orphaned-event.cbor" <<'NODE'
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { access, readFile, rename } from "node:fs/promises";
import path from "node:path";

const [nodeRoot, selectionPath, backupPath] = process.argv.slice(2);
const selection = JSON.parse(await readFile(selectionPath, "utf8"));
const eventsRoot = path.join(nodeRoot, "events");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
for (const [label, name] of Object.entries(selection.names)) {
  assert.equal(
    sha256(await readFile(path.join(eventsRoot, name))),
    selection.hashes[label],
    `${label} evidence changed during refused startup`,
  );
}
await assert.rejects(access(path.join(eventsRoot, `${selection.event_id}.cbor`)));
assert.equal(sha256(await readFile(backupPath)), selection.event_hash);
await rename(backupPath, path.join(eventsRoot, `${selection.event_id}.cbor`));
NODE

printf '%s\n' 'Node↔fresh-Rust Core 0.1 conflict/revocation/continuation, Gate6, Gate 7 moderation fresh import, Gate 9 transparency, host-integrated custody lifecycle, mixed v1 custody/moderation closure, receipt-backed chronological pagination/restart/tie parity, and orphan-evidence restart refusal smoke passed.'
