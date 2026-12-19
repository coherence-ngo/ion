#!/usr/bin/env node

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const MAX_EVIDENCE_BYTES = 8 * 1024;
export const MAX_REPORT_BYTES = 16 * 1024;

const MAX_JSON_INPUT_BYTES = 1024 * 1024;
const MAX_CONTINUITY_BYTES = 64 * 1024 * 1024;
const DIGEST = /^[0-9a-f]{64}$/u;
const EVIDENCE_SCHEMA = "ion.local-catastrophic-exit-demo-evidence@0.1";
const REPORT_SCHEMA = "ion.local-catastrophic-exit-demo-report@0.1";
const CLAIM = "A same-project, same-machine local development run recovered and continued one synthetic public Ion identity after excluding its original provider and client state.";
const LIMITATIONS = Object.freeze([
  "same_project_same_machine_loopback_only",
  "all_provider_instances_use_the_node_sdk_wasm_reference_host",
  "provider_admission_is_local_write_permission_not_core_identity_authority",
  "replacement_provider_started_after_original_loss_not_a_preexisting_survivor",
  "replacement_endpoint_not_obtained_independently",
  "held_source_continuity_bundle_not_consumed_during_recovery",
  "continuity_v0_does_not_carry_blob_bytes_third_blob_reuploaded_from_user_held_copy",
  "no_capability_moderation_or_custody_reconstruction_in_this_demo",
  "no_gate_preview_independence_security_deployment_or_production_claim",
]);

function fail(message) {
  throw new Error(message);
}

function object(value, label) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(`${label} must be an object`);
  return value;
}

function exactKeys(value, keys, label) {
  object(value, label);
  const actual = Object.keys(value);
  if (actual.length !== keys.length || actual.some((key, index) => key !== keys[index])) {
    fail(`${label} has an unexpected shape`);
  }
}

function digest(value, label) {
  if (typeof value !== "string" || !DIGEST.test(value)) fail(`${label} must be 64 lowercase hex characters`);
  return value;
}

function count(value, maximum, label) {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximum) fail(`${label} is outside its bound`);
  return value;
}

async function readBounded(path, maximum, label) {
  let handle;
  try {
    handle = await open(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0),
    );
    const before = await handle.stat();
    if (!before.isFile() || !Number.isSafeInteger(before.size)
        || before.size < 1 || before.size > maximum) {
      fail(`${label} is not a bounded regular file`);
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(
        bytes,
        offset,
        Math.min(64 * 1024, bytes.byteLength - offset),
        offset,
      );
      if (bytesRead === 0) fail(`${label} changed while it was read`);
      offset += bytesRead;
    }
    const after = await handle.stat();
    const trailing = Buffer.alloc(1);
    const { bytesRead: trailingBytes } = await handle.read(trailing, 0, 1, bytes.byteLength);
    if (trailingBytes !== 0
        || after.size !== before.size
        || after.dev !== before.dev
        || after.ino !== before.ino) fail(`${label} changed while it was read`);
    return bytes;
  } finally {
    await handle?.close();
  }
}

async function readJson(path, label) {
  const bytes = await readBounded(path, MAX_JSON_INPUT_BYTES, label);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail(`${label} is not UTF-8`);
  }
  try {
    return object(JSON.parse(text), label);
  } catch (error) {
    if (error instanceof SyntaxError) fail(`${label} is not JSON`);
    throw error;
  }
}

async function fileDigest(path, label) {
  const bytes = await readBounded(path, MAX_CONTINUITY_BYTES, label);
  return Object.freeze({
    byte_length: bytes.byteLength,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  });
}

function clientManifest(value, label) {
  object(value, label);
  if (value.schema_version !== "ion-client-kit/1") fail(`${label} has an unsupported schema`);
  digest(value.identity_id, `${label}.identity_id`);
  if (!Array.isArray(value.events) || value.events.length < 2 || value.events.length > 1024) {
    fail(`${label}.events is outside 2..1024`);
  }
  if (!Array.isArray(value.blobs) || value.blobs.length > 256) fail(`${label}.blobs is outside 0..256`);
  return value;
}

function providerId(value, label) {
  return digest(object(object(value, label).body, `${label}.body`).provider_id, `${label}.body.provider_id`);
}

function providerAdmissionRequired(value, expectedProviderId, label) {
  const body = object(object(value, label).body, `${label}.body`);
  if (digest(body.provider_id, `${label}.body.provider_id`) !== expectedProviderId
      || body.admission_required !== true
      || body.accepting_writes !== true) {
    fail(`${label} does not attest required admission for the expected write-ready provider`);
  }
}

function providerDoctorVerified(value, expectedProviderId) {
  object(value, "provider two doctor");
  if (value.schema !== "ion.provider-doctor@0.1"
      || value.verified !== true
      || digest(object(value.provider, "provider two doctor.provider").provider_id,
        "provider two doctor.provider.provider_id") !== expectedProviderId
      || object(value.readiness, "provider two doctor.readiness").read_ready !== true
      || value.readiness.write_ready !== true
      || value.readiness.ready_endpoint_http_status !== 200
      || object(value.negotiation, "provider two doctor.negotiation").authenticated !== true
      || value.negotiation.request_bound !== true
      || object(value.exit, "provider two doctor.exit").advertised !== true
      || value.exit.credential_free_probe_verified !== true
      || object(value.exit.exact_event_canary,
        "provider two doctor.exit.exact_event_canary").requested !== true
      || value.exit.exact_event_canary.verified !== true) {
    fail("provider two doctor did not verify the bounded presentation diagnostic");
  }
}

export function validateEvidence(value) {
  exactKeys(value, ["schema", "public_subject", "provider_path", "recovery", "continuity", "completion"], "evidence");
  if (value.schema !== EVIDENCE_SCHEMA) fail("evidence schema is unsupported");

  exactKeys(value.public_subject, ["identity_id", "original_event_count", "resolved_event_count", "blob_count"], "evidence.public_subject");
  digest(value.public_subject.identity_id, "evidence.public_subject.identity_id");
  count(value.public_subject.original_event_count, 1024, "evidence.public_subject.original_event_count");
  count(value.public_subject.resolved_event_count, 1024, "evidence.public_subject.resolved_event_count");
  count(value.public_subject.blob_count, 256, "evidence.public_subject.blob_count");

  exactKeys(value.provider_path, [
    "provider_ids",
    "implementation",
    "required_admission_all_providers",
    "distinct_provider_specific_credentials_issued",
    "provider_one_authenticated_publication",
    "provider_two_authenticated_publication",
    "provider_three_authenticated_continuity_import",
    "provider_three_authenticated_blob_upload",
    "provider_two_doctor_verified",
    "original_provider_process_stopped",
    "original_provider_state_excluded_from_recovery",
    "replacement_provider_accepted_exact_republication",
    "third_provider_verified_signed_bundle_import",
  ], "evidence.provider_path");
  if (!Array.isArray(value.provider_path.provider_ids) || value.provider_path.provider_ids.length !== 3) {
    fail("evidence.provider_path.provider_ids must contain three providers");
  }
  for (const [index, valueAtIndex] of value.provider_path.provider_ids.entries()) {
    digest(valueAtIndex, `evidence.provider_path.provider_ids[${index}]`);
  }
  if (new Set(value.provider_path.provider_ids).size !== 3) fail("provider identifiers must be distinct");
  if (value.provider_path.implementation !== "node_typescript_sdk_wasm_reference_host") {
    fail("provider implementation label changed");
  }
  for (const key of [
    "required_admission_all_providers",
    "distinct_provider_specific_credentials_issued",
    "provider_one_authenticated_publication",
    "provider_two_authenticated_publication",
    "provider_three_authenticated_continuity_import",
    "provider_three_authenticated_blob_upload",
    "provider_two_doctor_verified",
    "original_provider_process_stopped",
    "original_provider_state_excluded_from_recovery",
    "replacement_provider_accepted_exact_republication",
    "third_provider_verified_signed_bundle_import",
  ]) {
    if (value.provider_path[key] !== true) fail(`evidence.provider_path.${key} must be true`);
  }

  exactKeys(value.recovery, [
    "fresh_reconstruction",
    "provider_domain_directory_or_cache_consulted",
    "conflicting_device_count",
    "observed_head_count",
    "conflict_hidden",
    "explicit_root_checkpoint",
    "old_device_revoked",
    "replacement_device_delegated",
    "held_source_continuity_bundle_consumed",
    "preexisting_surviving_provider",
    "surviving_endpoint_obtained_independently",
  ], "evidence.recovery");
  if (value.recovery.fresh_reconstruction !== true
      || value.recovery.provider_domain_directory_or_cache_consulted !== false
      || value.recovery.conflicting_device_count !== 1
      || value.recovery.observed_head_count !== 2
      || value.recovery.conflict_hidden !== false
      || value.recovery.explicit_root_checkpoint !== true
      || value.recovery.old_device_revoked !== true
      || value.recovery.replacement_device_delegated !== true
      || value.recovery.held_source_continuity_bundle_consumed !== false
      || value.recovery.preexisting_surviving_provider !== false
      || value.recovery.surviving_endpoint_obtained_independently !== false) {
    fail("recovery evidence differs from the bounded local demo claim");
  }

  exactKeys(value.continuity, [
    "held_source_bundle_sha256",
    "held_source_bundle_byte_length",
    "replacement_bundle_sha256",
    "replacement_bundle_byte_length",
  ], "evidence.continuity");
  digest(value.continuity.held_source_bundle_sha256, "evidence.continuity.held_source_bundle_sha256");
  digest(value.continuity.replacement_bundle_sha256, "evidence.continuity.replacement_bundle_sha256");
  count(value.continuity.held_source_bundle_byte_length, MAX_CONTINUITY_BYTES, "held source bundle length");
  count(value.continuity.replacement_bundle_byte_length, MAX_CONTINUITY_BYTES, "replacement bundle length");

  exactKeys(value.completion, ["third_imported_event_count", "exact_event_retrieval", "exact_blob_retrieval"], "evidence.completion");
  count(value.completion.third_imported_event_count, 1024, "evidence.completion.third_imported_event_count");
  if (value.completion.third_imported_event_count !== value.public_subject.resolved_event_count
      || value.completion.exact_event_retrieval !== "pass"
      || value.completion.exact_blob_retrieval !== "pass") {
    fail("completion evidence is inconsistent");
  }
  return value;
}

export async function buildEvidenceFromFiles(paths) {
  const original = clientManifest(await readJson(paths.originalManifest, "original manifest"), "original manifest");
  const resolved = clientManifest(await readJson(paths.resolvedManifest, "resolved manifest"), "resolved manifest");
  const recovered = await readJson(paths.recovered, "recovery record");
  const resolution = await readJson(paths.resolution, "resolution record");
  const providers = await Promise.all([
    readJson(paths.providerOneManifest, "provider one manifest"),
    readJson(paths.providerTwoManifest, "provider two manifest"),
    readJson(paths.providerThreeManifest, "provider three manifest"),
  ]);
  const providerStatuses = await Promise.all([
    readJson(paths.providerOneStatus, "provider one status"),
    readJson(paths.providerTwoStatus, "provider two status"),
    readJson(paths.providerThreeStatus, "provider three status"),
  ]);
  const providerTwoDoctor = await readJson(paths.providerTwoDoctor, "provider two doctor");
  const thirdImport = await readJson(paths.thirdImport, "third import result");
  const thirdBlobPut = await readJson(paths.thirdBlobPut, "third blob put result");
  const [heldContinuity, replacementContinuity] = await Promise.all([
    fileDigest(paths.heldContinuity, "held source continuity bundle"),
    fileDigest(paths.replacementContinuity, "replacement continuity bundle"),
  ]);

  digest(recovered.identity_id, "recovery record identity_id");
  digest(resolution.identity_id, "resolution record identity_id");
  if (original.identity_id !== recovered.identity_id
      || original.identity_id !== resolved.identity_id
      || original.identity_id !== resolution.identity_id) {
    fail("identity changed across recovery or resolution");
  }
  if (!Array.isArray(recovered.conflicting_devices) || recovered.conflicting_devices.length !== 1
      || !Array.isArray(recovered.conflicting_devices[0]?.observed_head_event_ids)
      || recovered.conflicting_devices[0].observed_head_event_ids.length !== 2) {
    fail("recovery record does not expose exactly one two-head device conflict");
  }
  const observedHeads = recovered.conflicting_devices[0].observed_head_event_ids;
  for (const [index, value] of observedHeads.entries()) digest(value, `observed head ${index}`);
  if (!observedHeads.includes(resolution.accepted_device_head)) fail("root checkpoint did not name an observed head");
  digest(resolution.revoked_delegation_event_id, "revoked delegation event");
  digest(resolution.replacement_delegation_event_id, "replacement delegation event");
  exactKeys(thirdImport, ["imported_events", "verification", "transport_status"], "third import result");
  if (thirdImport.imported_events !== resolved.events.length
      || typeof thirdImport.verification !== "string"
      || thirdImport.verification.length < 1
      || thirdImport.verification.length > 256
      || thirdImport.transport_status !== "provisional") {
    fail("third import result differs from the resolved kit");
  }
  exactKeys(thirdBlobPut, ["blob_digest", "byte_length", "transport_status"], "third blob put result");
  if (resolved.blobs.length !== 1) fail("resolved kit must contain exactly one demo blob");
  const resolvedBlobDigest = digest(resolved.blobs[0]?.digest, "resolved manifest blob digest");
  if (digest(thirdBlobPut.blob_digest, "third blob put digest") !== resolvedBlobDigest
      || !Number.isSafeInteger(thirdBlobPut.byte_length)
      || thirdBlobPut.byte_length < 1
      || thirdBlobPut.byte_length > 10 * 1024 * 1024
      || thirdBlobPut.transport_status !== "provisional") {
    fail("third blob put result differs from the resolved kit");
  }
  const providerIds = providers.map((manifest, index) => providerId(manifest, `provider ${index + 1} manifest`));
  for (const [index, status] of providerStatuses.entries()) {
    providerAdmissionRequired(status, providerIds[index], `provider ${index + 1} status`);
  }
  providerDoctorVerified(providerTwoDoctor, providerIds[1]);

  const evidence = {
    schema: EVIDENCE_SCHEMA,
    public_subject: {
      identity_id: original.identity_id,
      original_event_count: original.events.length,
      resolved_event_count: resolved.events.length,
      blob_count: resolved.blobs.length,
    },
    provider_path: {
      provider_ids: providerIds,
      implementation: "node_typescript_sdk_wasm_reference_host",
      required_admission_all_providers: true,
      distinct_provider_specific_credentials_issued: true,
      provider_one_authenticated_publication: true,
      provider_two_authenticated_publication: true,
      provider_three_authenticated_continuity_import: true,
      provider_three_authenticated_blob_upload: true,
      provider_two_doctor_verified: true,
      original_provider_process_stopped: true,
      original_provider_state_excluded_from_recovery: true,
      replacement_provider_accepted_exact_republication: true,
      third_provider_verified_signed_bundle_import: true,
    },
    recovery: {
      fresh_reconstruction: true,
      provider_domain_directory_or_cache_consulted: false,
      conflicting_device_count: 1,
      observed_head_count: 2,
      conflict_hidden: false,
      explicit_root_checkpoint: true,
      old_device_revoked: true,
      replacement_device_delegated: true,
      held_source_continuity_bundle_consumed: false,
      preexisting_surviving_provider: false,
      surviving_endpoint_obtained_independently: false,
    },
    continuity: {
      held_source_bundle_sha256: heldContinuity.sha256,
      held_source_bundle_byte_length: heldContinuity.byte_length,
      replacement_bundle_sha256: replacementContinuity.sha256,
      replacement_bundle_byte_length: replacementContinuity.byte_length,
    },
    completion: {
      third_imported_event_count: thirdImport.imported_events,
      exact_event_retrieval: "pass",
      exact_blob_retrieval: "pass",
    },
  };
  validateEvidence(evidence);
  if (Buffer.byteLength(JSON.stringify(evidence)) > MAX_EVIDENCE_BYTES) fail("demo evidence exceeds its output bound");
  return evidence;
}

function boundedText(value, label) {
  if (typeof value !== "string" || value.length < 1 || value.length > 128 || !/^[\x20-\x7e]+$/u.test(value)) {
    fail(`${label} must be bounded printable ASCII`);
  }
  return value;
}

export function finalizeReport(evidence, environment, completedAt) {
  validateEvidence(evidence);
  exactKeys(environment, ["platform", "architecture", "node", "rustc", "wasm_bindgen"], "environment");
  for (const [key, value] of Object.entries(environment)) boundedText(value, `environment.${key}`);
  if (typeof completedAt !== "string" || new Date(completedAt).toISOString() !== completedAt) {
    fail("completion time must be canonical ISO-8601");
  }
  const report = {
    schema: REPORT_SCHEMA,
    result: "pass",
    exact_claim: CLAIM,
    profile_scope: "ion.core@0.1 synthetic public identity, text, image, and continuity-v0 transport",
    gates_passed: [],
    preview_ready: false,
    independence: "none_same_project_same_machine_loopback",
    runner_observed_completed_at: completedAt,
    environment: { ...environment },
    evidence,
    cleanup: {
      private_state_removed: true,
      removed_classes: [
        "credential_bytes",
        "encrypted_identity_vaults",
        "provider_admission_credentials",
        "provider_processes_and_data",
        "provider_secret_configuration",
        "private_temporary_state",
        "raw_event_blob_and_continuity_working_copies",
      ],
      preserved_artifacts: ["this_secret_free_bounded_report"],
    },
    limitations: [...LIMITATIONS],
  };
  validateReport(report);
  if (Buffer.byteLength(JSON.stringify(report)) > MAX_REPORT_BYTES) fail("demo report exceeds its output bound");
  return report;
}

export function validateReport(value) {
  exactKeys(value, [
    "schema", "result", "exact_claim", "profile_scope", "gates_passed", "preview_ready",
    "independence", "runner_observed_completed_at", "environment", "evidence", "cleanup", "limitations",
  ], "report");
  if (value.schema !== REPORT_SCHEMA || value.result !== "pass" || value.exact_claim !== CLAIM
      || value.profile_scope !== "ion.core@0.1 synthetic public identity, text, image, and continuity-v0 transport"
      || !Array.isArray(value.gates_passed) || value.gates_passed.length !== 0
      || value.preview_ready !== false || value.independence !== "none_same_project_same_machine_loopback") {
    fail("report claim boundary changed");
  }
  if (typeof value.runner_observed_completed_at !== "string"
      || new Date(value.runner_observed_completed_at).toISOString() !== value.runner_observed_completed_at) {
    fail("report completion time is invalid");
  }
  exactKeys(value.environment, ["platform", "architecture", "node", "rustc", "wasm_bindgen"], "report.environment");
  for (const [key, environmentValue] of Object.entries(value.environment)) {
    boundedText(environmentValue, `report.environment.${key}`);
  }
  validateEvidence(value.evidence);
  exactKeys(value.cleanup, ["private_state_removed", "removed_classes", "preserved_artifacts"], "report.cleanup");
  if (value.cleanup.private_state_removed !== true
      || JSON.stringify(value.cleanup.removed_classes) !== JSON.stringify([
        "credential_bytes",
        "encrypted_identity_vaults",
        "provider_admission_credentials",
        "provider_processes_and_data",
        "provider_secret_configuration",
        "private_temporary_state",
        "raw_event_blob_and_continuity_working_copies",
      ])
      || JSON.stringify(value.cleanup.preserved_artifacts) !== JSON.stringify(["this_secret_free_bounded_report"])) {
    fail("report cleanup boundary changed");
  }
  if (JSON.stringify(value.limitations) !== JSON.stringify(LIMITATIONS)) fail("report limitations changed");
  return value;
}

export async function writeExclusiveJson(path, value, maximum) {
  const bytes = Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8");
  if (bytes.byteLength > maximum) fail("JSON output exceeds its bound");
  let handle;
  let created = false;
  try {
    handle = await open(path, "wx", 0o600);
    created = true;
    await handle.writeFile(bytes);
    await handle.sync();
  } catch (error) {
    if (created) await handle?.truncate(0).catch(() => {});
    throw error;
  } finally {
    await handle?.close();
  }
}

function parseEvidenceArguments(argumentsList) {
  const names = [
    "--output", "--original-manifest", "--recovered", "--resolved-manifest", "--resolution",
    "--provider-one-manifest", "--provider-one-status",
    "--provider-two-manifest", "--provider-two-status", "--provider-two-doctor",
    "--provider-three-manifest", "--provider-three-status",
    "--held-continuity", "--replacement-continuity", "--third-import", "--third-blob-put",
  ];
  if (argumentsList.length !== names.length * 2) fail("evidence command has an unexpected argument count");
  const parsed = new Map();
  for (let index = 0; index < argumentsList.length; index += 2) {
    const name = argumentsList[index];
    const value = argumentsList[index + 1];
    if (!names.includes(name) || parsed.has(name) || typeof value !== "string" || value.length < 1) {
      fail("evidence command has invalid arguments");
    }
    parsed.set(name, resolve(value));
  }
  if (names.some((name) => !parsed.has(name))) fail("evidence command is missing an argument");
  return Object.fromEntries(names.map((name) => [name.slice(2).replaceAll("-", "_"), parsed.get(name)]));
}

async function main() {
  const [command, ...argumentsList] = process.argv.slice(2);
  if (command !== "evidence") fail("usage: report.mjs evidence --output FILE --original-manifest FILE --recovered FILE --resolved-manifest FILE --resolution FILE --provider-one-manifest FILE --provider-one-status FILE --provider-two-manifest FILE --provider-two-status FILE --provider-two-doctor FILE --provider-three-manifest FILE --provider-three-status FILE --held-continuity FILE --replacement-continuity FILE --third-import FILE --third-blob-put FILE");
  const args = parseEvidenceArguments(argumentsList);
  const evidence = await buildEvidenceFromFiles({
    originalManifest: args.original_manifest,
    recovered: args.recovered,
    resolvedManifest: args.resolved_manifest,
    resolution: args.resolution,
    providerOneManifest: args.provider_one_manifest,
    providerOneStatus: args.provider_one_status,
    providerTwoManifest: args.provider_two_manifest,
    providerTwoStatus: args.provider_two_status,
    providerTwoDoctor: args.provider_two_doctor,
    providerThreeManifest: args.provider_three_manifest,
    providerThreeStatus: args.provider_three_status,
    heldContinuity: args.held_continuity,
    replacementContinuity: args.replacement_continuity,
    thirdImport: args.third_import,
    thirdBlobPut: args.third_blob_put,
  });
  await writeExclusiveJson(args.output, evidence, MAX_EVIDENCE_BYTES);
}

if (resolve(process.argv[1] ?? "") === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`ion-preview-demo-report: ${error instanceof Error ? error.message : "unknown failure"}\n`);
    process.exitCode = 1;
  });
}
