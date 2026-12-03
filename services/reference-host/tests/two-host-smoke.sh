#!/usr/bin/env sh
# One intentionally high-value portability check; not a broad test harness.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
tmp_root=$(mktemp -d)
pid_a=''
pid_b=''
pid_c=''
pid_orphan=''
pid_invalid=''
pid_bad=''
cleanup() { [ -z "$pid_a" ] || kill "$pid_a" 2>/dev/null || true; [ -z "$pid_b" ] || kill "$pid_b" 2>/dev/null || true; [ -z "$pid_c" ] || kill "$pid_c" 2>/dev/null || true; [ -z "$pid_orphan" ] || kill "$pid_orphan" 2>/dev/null || true; [ -z "$pid_invalid" ] || kill "$pid_invalid" 2>/dev/null || true; [ -z "$pid_bad" ] || kill "$pid_bad" 2>/dev/null || true; rm -rf "$tmp_root"; }
trap cleanup EXIT INT TERM

(cd "$repo_root" && cargo build --quiet --manifest-path services/reference-host/Cargo.toml --locked)
host_binary="$repo_root/services/reference-host/target/debug/ion-reference-host"
orphan_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
mkdir -p "$tmp_root/a/events" "$tmp_root/a/blobs"
: >"$tmp_root/a/events/$orphan_id.meta.json"
: >"$tmp_root/a/events/$orphan_id.receipt.json"
: >"$tmp_root/a/events/$orphan_id.source-receipt.json"
: >"$tmp_root/a/events/$orphan_id.source-receipt.$orphan_id.json"
: >"$tmp_root/a/blobs/$orphan_id.meta.json"
provider_a_id=$(ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a" "$host_binary" provider-id)
ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a" "$host_binary" bind-legacy-root --confirm-provider-id "$provider_a_id" >/dev/null

# Orphaned event evidence is never silently discarded. Startup refuses while
# preserving every sidecar so an operator can recover the exact event or make
# an explicit bounded cleanup decision. Blob attribution retains its separate
# startup cleanup contract once the event-sidecar refusal is resolved.
ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a" ION_REFERENCE_LISTEN=127.0.0.1:18180 "$host_binary" >"$tmp_root/orphan-event.log" 2>&1 & pid_orphan=$!
tries=0
while kill -0 "$pid_orphan" 2>/dev/null; do
  ! curl -fsS http://127.0.0.1:18180/healthz >/dev/null 2>&1
  tries=$((tries + 1))
  if [ "$tries" -ge 40 ]; then kill "$pid_orphan" 2>/dev/null || true; wait "$pid_orphan" 2>/dev/null || true; pid_orphan=''; exit 1; fi
  sleep 0.1
done
if wait "$pid_orphan"; then pid_orphan=''; exit 1; fi
pid_orphan=''
grep -q 'orphan event metadata or receipt is preserved' "$tmp_root/orphan-event.log"
[ -e "$tmp_root/a/events/$orphan_id.meta.json" ]
[ -e "$tmp_root/a/events/$orphan_id.receipt.json" ]
[ -e "$tmp_root/a/events/$orphan_id.source-receipt.json" ]
[ -e "$tmp_root/a/events/$orphan_id.source-receipt.$orphan_id.json" ]
! grep -q "$orphan_id" "$tmp_root/orphan-event.log"
rm "$tmp_root/a/events/$orphan_id.meta.json" \
  "$tmp_root/a/events/$orphan_id.receipt.json" \
  "$tmp_root/a/events/$orphan_id.source-receipt.json" \
  "$tmp_root/a/events/$orphan_id.source-receipt.$orphan_id.json"

ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a" ION_REFERENCE_LISTEN=127.0.0.1:18180 "$host_binary" >/dev/null 2>&1 & pid_a=$!
ION_REFERENCE_PROVIDER_SECRET_HEX=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f ION_REFERENCE_DATA="$tmp_root/b" ION_REFERENCE_LISTEN=127.0.0.1:18181 "$host_binary" >/dev/null 2>&1 & pid_b=$!
ION_REFERENCE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f ION_REFERENCE_DATA="$tmp_root/c" ION_REFERENCE_LISTEN=127.0.0.1:18182 "$host_binary" >/dev/null 2>&1 & pid_c=$!

for port in 18180 18181 18182; do
  tries=0
  until curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; do tries=$((tries + 1)); [ "$tries" -lt 40 ] || exit 1; sleep 0.1; done
done
[ ! -e "$tmp_root/a/blobs/$orphan_id.meta.json" ]

# Declared route bounds are rejected before body allocation/read, with a
# protocol-visible response rather than a dropped connection.
oversized_status=$(curl -sS -o "$tmp_root/oversized.json" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/ion-event+cbor' \
  -H 'Content-Length: 65537' \
  --data-binary '' \
  http://127.0.0.1:18180/v0/events)
[ "$oversized_status" = 413 ]
unknown_body_status=$(curl -sS -o "$tmp_root/unknown-body.json" -w '%{http_code}' -X GET \
  -H 'Content-Length: 1' \
  --data-binary x \
  http://127.0.0.1:18180/unknown)
[ "$unknown_body_status" = 413 ]

fixture="$repo_root/tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor"
event_id=9cb2914b801fc3b80f768902309efdcabafa65fb909c71482c36e853d250ce3e
identity_id=f5db9ff289cdf9551e0d493649502755dce395fab2b31eb992792c69f3787793
curl -fsS -X POST -H 'Content-Type: application/ion-event+cbor' --data-binary "@$fixture" http://127.0.0.1:18180/v0/events >/dev/null
curl -fsS http://127.0.0.1:18180/v0/events/$event_id | cmp -s - "$fixture"
! curl -fsS -X POST -H 'Content-Type: application/ion-event+cbor' --data-binary 'not-cbor' http://127.0.0.1:18180/v0/events >/dev/null 2>&1
! curl -fsS -X PUT --data-binary 'wrong' http://127.0.0.1:18180/v0/blobs/0000000000000000000000000000000000000000000000000000000000000000 >/dev/null 2>&1
curl -fsS http://127.0.0.1:18180/v0/continuity/$identity_id -o "$tmp_root/bundle.json"
curl -fsS -X POST -H 'Content-Type: application/vnd.ion.continuity-bundle+json' --data-binary "@$tmp_root/bundle.json" http://127.0.0.1:18181/v0/continuity/import >/dev/null
curl -fsS http://127.0.0.1:18181/v0/events/$event_id | cmp -s - "$fixture"

# One bounded custody operation: two attributable promises, full-object audit
# after provider A fails, exact repair through provider B into provider C, and
# provider-evidence substitution rejection. These are same-machine service
# identities, not proof of independent organisations or elapsed retention.
(cd "$repo_root" && cargo run --quiet --manifest-path services/reference-host/Cargo.toml --locked --example custody-request) > "$tmp_root/custody-fixture.json"
node -e 'const fs=require("fs");const f=JSON.parse(fs.readFileSync(process.argv[1]));fs.writeFileSync(process.argv[2],Buffer.from(f.blob_hex,"hex"));fs.writeFileSync(process.argv[3],JSON.stringify({schema:"ion.custody-receipt-request@0.2",request_event_cbor_hex:f.request_event_cbor_hex,core_evidence_cbor_hex:f.core_evidence_cbor_hex}));' \
  "$tmp_root/custody-fixture.json" "$tmp_root/custody-blob" "$tmp_root/custody-receipt-request.json"
custody_digest=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1])).blob_digest)' "$tmp_root/custody-fixture.json")
for port in 18180 18181; do
  curl -fsS -X PUT --data-binary "@$tmp_root/custody-blob" "http://127.0.0.1:$port/v0/blobs/$custody_digest" >/dev/null
done
curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-receipt-request.json" http://127.0.0.1:18180/v0/custody/receipts -o "$tmp_root/custody-receipt-a.json"
curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-receipt-request.json" http://127.0.0.1:18181/v0/custody/receipts -o "$tmp_root/custody-receipt-b.json"
custody_receipt_a_id=$(node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1]));process.stdout.write(r.custody_event_id)' "$tmp_root/custody-receipt-a.json")
lifecycle_observed_at=$(node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1]));const receipt=r.reconstruction.receipts.find(x=>x.event_id===r.custody_event_id);if(!receipt)throw new Error("current receipt projection missing");process.stdout.write(String(receipt.retention_end_ms+60000))' "$tmp_root/custody-receipt-a.json")
node -e 'const fs=require("fs");const r=JSON.parse(fs.readFileSync(process.argv[1]));fs.writeFileSync(process.argv[2],Buffer.from(r.custody_event_cbor_hex,"hex"))' "$tmp_root/custody-receipt-a.json" "$tmp_root/custody-receipt-a.cbor"
curl -fsS "http://127.0.0.1:18180/v0/events/$custody_receipt_a_id" | cmp -s - "$tmp_root/custody-receipt-a.cbor"
cp "$tmp_root/a/blobs/$custody_digest.meta.json" "$tmp_root/custody-attribution-a.json"
kill "$pid_a" 2>/dev/null || true
wait "$pid_a" 2>/dev/null || true
pid_a=''
node -e 'const fs=require("fs");const f=JSON.parse(fs.readFileSync(process.argv[1]));const a=JSON.parse(fs.readFileSync(process.argv[2]));fs.writeFileSync(process.argv[3],JSON.stringify({schema:"ion.custody-audit-request@0.2",request_event_cbor_hex:f.request_event_cbor_hex,receipt_event_cbor_hex:a.custody_event_cbor_hex,core_evidence_cbor_hex:f.core_evidence_cbor_hex,custodian_provider_evidence:a.provider_evidence,challenge_nonce_hex:"55".repeat(32)}));' \
  "$tmp_root/custody-fixture.json" "$tmp_root/custody-receipt-a.json" "$tmp_root/custody-audit-request.json"
curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-audit-request.json" http://127.0.0.1:18181/v0/custody/audits -o "$tmp_root/custody-audit.json"
node -e 'const fs=require("fs");const f=JSON.parse(fs.readFileSync(process.argv[1]));const a=JSON.parse(fs.readFileSync(process.argv[2]));const b=JSON.parse(fs.readFileSync(process.argv[3]));const audit=JSON.parse(fs.readFileSync(process.argv[4]));if(audit.retrieval_status!=="failed")throw new Error("provider failure was not recorded as a failed full-object audit");fs.writeFileSync(process.argv[5],JSON.stringify({schema:"ion.custody-repair-request@0.2",request_event_cbor_hex:f.request_event_cbor_hex,failed_receipt_event_cbor_hex:a.custody_event_cbor_hex,surviving_receipt_event_cbor_hex:b.custody_event_cbor_hex,failed_audit_event_cbor_hex:audit.custody_event_cbor_hex,core_evidence_cbor_hex:f.core_evidence_cbor_hex,failed_provider_evidence:a.provider_evidence,surviving_provider_evidence:b.provider_evidence,auditor_provider_evidence:audit.provider_evidence}));' \
  "$tmp_root/custody-fixture.json" "$tmp_root/custody-receipt-a.json" "$tmp_root/custody-receipt-b.json" "$tmp_root/custody-audit.json" "$tmp_root/custody-repair-request.json"
curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-repair-request.json" http://127.0.0.1:18182/v0/custody/repairs -o "$tmp_root/custody-repair.json"
node -e 'const fs=require("fs");const r=JSON.parse(fs.readFileSync(process.argv[1]));const result=r.reconstruction.event_results.find(x=>x.event_id===r.custody_event_id);if(r.operation!=="custody.repair"||!r.replacement_receipt_event_cbor_hex||result?.disposition!=="accept_authority_within_scope"||r.reconstruction.repairs.length!==1)throw new Error("custody repair did not reconstruct as one authoritative lineage");const request=JSON.parse(fs.readFileSync(process.argv[2]));request.surviving_provider_evidence=request.failed_provider_evidence;fs.writeFileSync(process.argv[3],JSON.stringify(request));' \
  "$tmp_root/custody-repair.json" "$tmp_root/custody-repair-request.json" "$tmp_root/custody-repair-substitution.json"
curl -fsS "http://127.0.0.1:18182/v0/blobs/$custody_digest" | cmp -s - "$tmp_root/custody-blob"
substitution_status=$(curl -sS -o "$tmp_root/custody-repair-substitution-response.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-repair-substitution.json" http://127.0.0.1:18182/v0/custody/repairs)
[ "$substitution_status" = 422 ]
# A second valid manifest signed by the surviving provider key cannot replace
# the exact manifest bound into that provider's receipt.
node --input-type=module -e '
  import { readFileSync, writeFileSync } from "node:fs";
  import { signDocument, signingKeyFromSeed } from "./tools/ion-transparency/index.mjs";
  const request = JSON.parse(readFileSync(process.argv[1], "utf8"));
  const evidence = request.surviving_provider_evidence;
  const endpoint = "http://127.0.0.1:18182";
  const body = { ...evidence.manifest.body, endpoint, endpoints: [`ion.transport@0.1=${endpoint}`] };
  evidence.manifest = signDocument("ion:provider-manifest:v0", body,
    signingKeyFromSeed("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"));
  writeFileSync(process.argv[2], JSON.stringify(request));
' "$tmp_root/custody-repair-request.json" "$tmp_root/custody-repair-manifest-substitution.json"
manifest_substitution_status=$(curl -sS -o "$tmp_root/custody-repair-manifest-substitution-response.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-repair-manifest-substitution.json" http://127.0.0.1:18182/v0/custody/repairs)
[ "$manifest_substitution_status" = 422 ]
kill "$pid_c" 2>/dev/null || true
wait "$pid_c" 2>/dev/null || true
pid_c=''
ION_REFERENCE_PROVIDER_SECRET_HEX=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f ION_REFERENCE_DATA="$tmp_root/c" ION_REFERENCE_LISTEN=127.0.0.1:18182 "$host_binary" >/dev/null 2>&1 & pid_c=$!
tries=0
until curl -fsS http://127.0.0.1:18182/healthz >/dev/null 2>&1; do tries=$((tries + 1)); [ "$tries" -lt 40 ] || exit 1; sleep 0.1; done
node -e 'const fs=require("fs");const f=JSON.parse(fs.readFileSync(process.argv[1]));const repair=JSON.parse(fs.readFileSync(process.argv[2]));fs.writeFileSync(process.argv[3],JSON.stringify({schema:"ion.custody-release-request@0.2",request_event_cbor_hex:f.request_event_cbor_hex,receipt_event_cbor_hex:repair.replacement_receipt_event_cbor_hex,core_evidence_cbor_hex:f.core_evidence_cbor_hex,reason:"requested"}));' \
  "$tmp_root/custody-fixture.json" "$tmp_root/custody-repair.json" "$tmp_root/custody-release-request.json"
curl -fsS -X POST -H 'Content-Type: application/json' --data-binary "@$tmp_root/custody-release-request.json" http://127.0.0.1:18182/v0/custody/releases -o "$tmp_root/custody-release.json"
node -e 'const r=JSON.parse(require("fs").readFileSync(process.argv[1]));const result=r.reconstruction.event_results.find(x=>x.event_id===r.custody_event_id);if(r.operation!=="custody.release"||result?.disposition!=="accept_authority_within_scope")throw new Error("custody signer/provider evidence did not survive restart");' "$tmp_root/custody-release.json"

# One startup-only provider lifecycle pass under the same host writer lock.
# Malformed control must stay disabled without consulting corrupt state or
# stored provider evidence, and it must preserve exact reads/export.
cp -R "$tmp_root/a" "$tmp_root/a-invalid-control"
mkdir -p "$tmp_root/a-invalid-control/ops"
printf '%s' '{"schema":"wrong"}' > "$tmp_root/a-invalid-control/ops/lifecycle.json"
printf '%s' '{"schema":"wrong"}' > "$tmp_root/a-invalid-control/ops/lifecycle-state.json"
provider_file=''
for candidate in "$tmp_root/a-invalid-control/custody/providers/"*.json; do [ -f "$candidate" ] || continue; provider_file=$candidate; break; done
[ -n "$provider_file" ]
printf '%s' 'not-json' > "$provider_file"
ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a-invalid-control" ION_REFERENCE_LISTEN=127.0.0.1:18180 ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS="$lifecycle_observed_at" "$host_binary" >"$tmp_root/lifecycle-invalid-control.log" 2>&1 & pid_invalid=$!
tries=0
until curl -fsS http://127.0.0.1:18180/healthz >/dev/null 2>&1; do tries=$((tries + 1)); [ "$tries" -lt 40 ] || exit 1; sleep 0.1; done
curl -fsS "http://127.0.0.1:18180/v0/events/$custody_receipt_a_id" | cmp -s - "$tmp_root/custody-receipt-a.cbor"
curl -fsS "http://127.0.0.1:18180/v0/continuity/$identity_id" -o "$tmp_root/invalid-control-bundle.json"
cmp -s "$tmp_root/invalid-control-bundle.json" "$tmp_root/bundle.json"
curl -fsS http://127.0.0.1:18180/v0/status -o "$tmp_root/invalid-control-status.json"
node -e 'const fs=require("fs");const report=JSON.parse(fs.readFileSync(process.argv[1]));const keys=["schema","provider_id","manifest_id","mode","observed_at_ms","managed","checked","integrity_failed","purge_eligible","purged","control_status","recovery_status","limitations"];if(JSON.stringify(Object.keys(report))!==JSON.stringify(keys)||report.schema!=="ion.provider-lifecycle-report@0.1"||report.mode!=="disabled"||report.control_status!=="control_invalid"||report.recovery_status!=="none"||report.managed!==0||report.checked!==0||report.purged!==0)throw new Error("invalid lifecycle control did not remain disabled");const text=JSON.stringify(report);if(text.includes(process.argv[2])||text.includes(process.argv[3]))throw new Error("lifecycle report exposed an object identifier");if((fs.statSync(process.argv[1]).mode&0o777)!==0o600)throw new Error("lifecycle report is not private");const status=JSON.parse(fs.readFileSync(process.argv[4])).body;if(status.schema!=="ion.provider-status@0.1"||status.retention_enforcement!=="not_implemented"||Object.hasOwn(status,"lifecycle"))throw new Error("lifecycle changed public v0 status semantics");' "$tmp_root/a-invalid-control/ops/lifecycle-report.json" "$custody_digest" "$custody_receipt_a_id" "$tmp_root/invalid-control-status.json"
kill "$pid_invalid" 2>/dev/null || true
wait "$pid_invalid" 2>/dev/null || true
pid_invalid=''

# A well-formed journal bound to a different provider selector must refuse
# startup before serving and leave both exact preimages untouched.
cp -R "$tmp_root/a" "$tmp_root/a-bad-lifecycle"
node -e 'const fs=require("fs"),crypto=require("crypto");const root=process.argv[1],digest=process.argv[2],response=JSON.parse(fs.readFileSync(process.argv[3]));const receipt=response.reconstruction.receipts.find(x=>x.event_id===response.custody_event_id);if(!receipt)throw new Error("receipt projection missing");const provider="00".repeat(32),blob=fs.readFileSync(`${root}/blobs/${digest}`),attr=fs.readFileSync(`${root}/blobs/${digest}.meta.json`);const files=[{relative_path:`blobs/${digest}`,bytes_hex:blob.toString("hex")},{relative_path:`blobs/${digest}.meta.json`,bytes_hex:attr.toString("hex")}];const hash=crypto.createHash("sha256");for(const part of [Buffer.from("ion:provider-lifecycle-journal:id:v0\0"),Buffer.from(provider,"hex"),Buffer.from(receipt.manifest_id,"hex"),Buffer.from(digest,"hex"),Buffer.from(response.custody_event_id,"hex"),blob,attr])hash.update(part);const journal={schema:"ion.provider-lifecycle-journal@0.1",transaction_id:hash.digest("hex"),provider_id:provider,manifest_id:receipt.manifest_id,blob_digest:digest,controlling_receipt_event_id:response.custody_event_id,files};fs.mkdirSync(`${root}/ops`,{recursive:true});fs.writeFileSync(`${root}/ops/lifecycle-journal.json`,JSON.stringify(journal));' "$tmp_root/a-bad-lifecycle" "$custody_digest" "$tmp_root/custody-receipt-a.json"
ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a-bad-lifecycle" ION_REFERENCE_LISTEN=127.0.0.1:18180 ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS="$lifecycle_observed_at" "$host_binary" >"$tmp_root/lifecycle-bad-journal.log" 2>&1 & pid_bad=$!
tries=0
while kill -0 "$pid_bad" 2>/dev/null; do
  ! curl -fsS http://127.0.0.1:18180/healthz >/dev/null 2>&1
  tries=$((tries + 1))
  if [ "$tries" -ge 40 ]; then kill "$pid_bad" 2>/dev/null || true; wait "$pid_bad" 2>/dev/null || true; pid_bad=''; exit 1; fi
  sleep 0.1
done
if wait "$pid_bad"; then pid_bad=''; exit 1; fi
pid_bad=''
cmp -s "$tmp_root/a-bad-lifecycle/blobs/$custody_digest" "$tmp_root/custody-blob"
cmp -s "$tmp_root/a-bad-lifecycle/blobs/$custody_digest.meta.json" "$tmp_root/custody-attribution-a.json"
! grep -q "$custody_digest\|$custody_receipt_a_id" "$tmp_root/lifecycle-bad-journal.log"

# Exact expired local blob + attribution purge, with stale private temporary
# residue removed first. Event and continuity bytes remain retrievable.
mkdir -p "$tmp_root/a/ops"
printf '%s' '{"schema":"ion.provider-lifecycle-control@0.1","mode":"enforced","check_interval_ms":60000,"purge_grace_ms":60000}' > "$tmp_root/a/ops/lifecycle.json"
cp "$tmp_root/custody-blob" "$tmp_root/a/ops/.lifecycle.999999999.aaaaaaaaaaaaaaaa.tmp"
ION_REFERENCE_PROVIDER_SECRET_HEX=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f ION_REFERENCE_DATA="$tmp_root/a" ION_REFERENCE_LISTEN=127.0.0.1:18180 ION_REFERENCE_LIFECYCLE_OBSERVED_AT_MS="$lifecycle_observed_at" "$host_binary" >"$tmp_root/lifecycle-enforced.log" 2>&1 & pid_a=$!
tries=0
until curl -fsS http://127.0.0.1:18180/healthz >/dev/null 2>&1; do tries=$((tries + 1)); [ "$tries" -lt 40 ] || exit 1; sleep 0.1; done
[ ! -e "$tmp_root/a/ops/.lifecycle.999999999.aaaaaaaaaaaaaaaa.tmp" ]
[ ! -e "$tmp_root/a/blobs/$custody_digest" ]
[ ! -e "$tmp_root/a/blobs/$custody_digest.meta.json" ]
[ ! -e "$tmp_root/a/ops/lifecycle-journal.json" ]
curl -fsS "http://127.0.0.1:18180/v0/events/$custody_receipt_a_id" | cmp -s - "$tmp_root/custody-receipt-a.cbor"
curl -fsS "http://127.0.0.1:18180/v0/events/$event_id" | cmp -s - "$fixture"
curl -fsS "http://127.0.0.1:18180/v0/continuity/$identity_id" -o "$tmp_root/lifecycle-bundle.json"
cmp -s "$tmp_root/lifecycle-bundle.json" "$tmp_root/bundle.json"
curl -fsS http://127.0.0.1:18180/v0/status -o "$tmp_root/lifecycle-status.json"
node -e 'const fs=require("fs");const report=JSON.parse(fs.readFileSync(process.argv[1]));const expectedLimitations=["local_primary_copy_only","provider_clock_not_core_time","self_check_not_custody_audit","no_backup_or_universal_deletion_proof"];if(report.schema!=="ion.provider-lifecycle-report@0.1"||report.mode!=="enforced"||report.observed_at_ms!==Number(process.argv[2])||report.managed!==1||report.checked!==1||report.integrity_failed!==0||report.purge_eligible!==1||report.purged!==1||report.control_status!=="valid"||report.recovery_status!=="none"||JSON.stringify(report.limitations)!==JSON.stringify(expectedLimitations))throw new Error("enforced lifecycle report differs from the closed contract");const text=JSON.stringify(report);if(text.includes(process.argv[3])||text.includes(process.argv[4]))throw new Error("lifecycle report exposed an object identifier");for(const path of [process.argv[1],process.argv[5]])if((fs.statSync(path).mode&0o777)!==0o600)throw new Error("lifecycle derived files are not private");const status=JSON.parse(fs.readFileSync(process.argv[6])).body;if(status.schema!=="ion.provider-status@0.1"||status.retention_enforcement!=="not_implemented"||Object.hasOwn(status,"lifecycle"))throw new Error("lifecycle changed public v0 status semantics");' "$tmp_root/a/ops/lifecycle-report.json" "$lifecycle_observed_at" "$custody_digest" "$custody_receipt_a_id" "$tmp_root/a/ops/lifecycle-state.json" "$tmp_root/lifecycle-status.json"
