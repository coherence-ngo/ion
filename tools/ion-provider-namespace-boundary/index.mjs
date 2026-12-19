#!/usr/bin/env node

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";

import {
  deterministicJsonBytes,
  parseDeterministicJsonBytes,
  signedDocumentId,
  verifySignedDocument,
} from "../ion-transparency/index.mjs";

export const POLICY_DOMAIN = "ion:provider-namespace-allocation:v0";
const PROVIDER_ID_DOMAIN = Buffer.from("ion:provider-id:v0\0", "utf8");
const PARTITION_ID_DOMAIN = Buffer.from("ion:provider-namespace-partition:v0\0", "utf8");
const POLICY_SCHEMA = "ion.provider-namespace-allocation@0.1";
const USAGE_SCHEMA = "ion.provider-namespace-usage@0.1";
const PARTITION_SCHEMA = "ion.provider-namespace-backup-partition-plan@0.1";
const POLICY_STATEMENT =
  "provider-local namespace service allocation; no identity membership capability validity custody or authority";
const PROFILES = Object.freeze(["ion.dev-namespace@0.2", "ion.dev-namespace@0.3"]);
const LIMITATIONS = Object.freeze([
  "caller_supplied_inventory_not_object_or_dependency_verification",
  "logical_partition_not_confidentiality_boundary",
  "partition_inventory_not_complete_restore_or_custody_proof",
  "provider_snapshot_not_off_host_durability_proof",
  "standalone_blobs_excluded_without_verified_namespace_relation",
].sort());
const MAX_POLICY_BYTES = 64 * 1024;
const MAX_ALLOCATIONS = 256;
const MAX_MUTATIONS = 4_096;
const MAX_PARTITION_RECORDS = 20_000;

export class NamespaceBoundaryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "NamespaceBoundaryError";
    this.code = code;
  }
}

function refuse(code, message) {
  throw new NamespaceBoundaryError(code, message);
}

function exactOrderedKeys(value, expected, label, code = "policy_invalid") {
  if (value === null || typeof value !== "object" || Array.isArray(value)
      || !isDeepStrictEqual(Object.keys(value), expected)) {
    refuse(code, `${label} has an unsupported shape or key order`);
  }
}

function lowerHex(value, bytes, label, code = "policy_invalid") {
  if (typeof value !== "string" || value.length !== bytes * 2
      || !/^[0-9a-f]+$/u.test(value)) {
    refuse(code, `${label} must be ${bytes}-byte lowercase hex`);
  }
  return value;
}

function boundedInteger(value, minimum, maximum, label, code = "policy_invalid") {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    refuse(code, `${label} is outside its closed integer bound`);
  }
  return value;
}

function sha256(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function selector(profileId, namespaceId) {
  return `${profileId}\0${namespaceId}`;
}

function compareAllocation(left, right) {
  return left.profile_id.localeCompare(right.profile_id, "en")
    || left.namespace_id.localeCompare(right.namespace_id, "en");
}

function providerIdFromPublicKey(publicKeyHex) {
  return sha256(PROVIDER_ID_DOMAIN, Buffer.from(publicKeyHex, "hex"));
}

export function partitionId(providerId, profileId, namespaceId) {
  lowerHex(providerId, 32, "provider id");
  if (!PROFILES.includes(profileId)) refuse("policy_invalid", "unsupported namespace profile");
  lowerHex(namespaceId, 32, "namespace id");
  return sha256(
    PARTITION_ID_DOMAIN,
    Buffer.from(providerId, "hex"),
    Buffer.from([0]),
    Buffer.from(profileId, "utf8"),
    Buffer.from([0]),
    Buffer.from(namespaceId, "hex"),
  );
}

function validateAllocation(value, providerId, globalLimits, index) {
  const label = `allocation ${index}`;
  exactOrderedKeys(value, [
    "profile_id", "namespace_id", "max_events", "max_retained_bytes", "partition_id",
  ], label);
  if (!PROFILES.includes(value.profile_id)) {
    refuse("policy_unsupported", `${label} uses an unsupported namespace profile`);
  }
  lowerHex(value.namespace_id, 32, `${label} namespace id`);
  boundedInteger(value.max_events, 1, globalLimits.max_events, `${label} max events`);
  boundedInteger(
    value.max_retained_bytes,
    1,
    globalLimits.max_total_data_bytes,
    `${label} max retained bytes`,
  );
  const expectedPartitionId = partitionId(providerId, value.profile_id, value.namespace_id);
  if (value.partition_id !== expectedPartitionId) {
    refuse("policy_invalid", `${label} partition id does not bind its selector`);
  }
  return Object.freeze({ ...value });
}

export function verifyPolicy(document, publicKeyHex, globalLimits) {
  lowerHex(publicKeyHex, 32, "provider public key");
  exactOrderedKeys(globalLimits, ["max_events", "max_total_data_bytes"], "global limits");
  boundedInteger(globalLimits.max_events, 1, 10_000, "global max events");
  boundedInteger(
    globalLimits.max_total_data_bytes,
    1,
    1024 * 1024 * 1024,
    "global max total data bytes",
  );
  if (deterministicJsonBytes(document).byteLength > MAX_POLICY_BYTES) {
    refuse("policy_invalid", "policy exceeds its byte bound");
  }
  let verified;
  try {
    verified = verifySignedDocument(POLICY_DOMAIN, document, publicKeyHex, "namespace policy");
  } catch (error) {
    refuse("policy_invalid", error instanceof Error ? error.message : "policy signature invalid");
  }
  const body = verified.body;
  exactOrderedKeys(body, [
    "schema", "provider_id", "policy_nonce_hex", "previous_policy_id", "allocations",
    "statement",
  ], "policy body");
  if (body.schema !== POLICY_SCHEMA) refuse("policy_unsupported", "policy schema is unsupported");
  lowerHex(body.provider_id, 32, "policy provider id");
  lowerHex(body.policy_nonce_hex, 32, "policy nonce");
  if (body.previous_policy_id !== null) {
    refuse("policy_unsupported", "policy succession is not implemented by this slice");
  }
  if (body.provider_id !== providerIdFromPublicKey(publicKeyHex)) {
    refuse("policy_invalid", "policy provider id does not derive from its signing key");
  }
  if (!Array.isArray(body.allocations)
      || body.allocations.length < 1 || body.allocations.length > MAX_ALLOCATIONS) {
    refuse("policy_invalid", "policy allocation count is outside its closed bound");
  }
  const allocations = body.allocations.map((entry, index) =>
    validateAllocation(entry, body.provider_id, globalLimits, index));
  for (let index = 1; index < allocations.length; index += 1) {
    if (compareAllocation(allocations[index - 1], allocations[index]) >= 0) {
      refuse("policy_invalid", "policy selectors must be unique and sorted");
    }
  }
  if (body.statement !== POLICY_STATEMENT) {
    refuse("policy_invalid", "policy statement overclaims or is unsupported");
  }
  const policyId = signedDocumentId(POLICY_DOMAIN, document);
  const bySelector = new Map(allocations.map((allocation) => [
    selector(allocation.profile_id, allocation.namespace_id),
    allocation,
  ]));
  return Object.freeze({
    policyId,
    providerId: body.provider_id,
    allocations: Object.freeze(allocations),
    bySelector,
  });
}

function emptyUsage(policy, allocation) {
  return {
    schema: USAGE_SCHEMA,
    provider_id: policy.providerId,
    profile_id: allocation.profile_id,
    namespace_id: allocation.namespace_id,
    partition_id: allocation.partition_id,
    events: 0,
    retained_bytes: 0,
    policy_id: policy.policyId,
  };
}

function validateUsage(value, policy, allocation) {
  exactOrderedKeys(value, [
    "schema", "provider_id", "profile_id", "namespace_id", "partition_id", "events",
    "retained_bytes", "policy_id",
  ], "namespace usage", "usage_invalid");
  if (value.schema !== USAGE_SCHEMA
      || value.provider_id !== policy.providerId
      || value.profile_id !== allocation.profile_id
      || value.namespace_id !== allocation.namespace_id
      || value.partition_id !== allocation.partition_id
      || typeof value.policy_id !== "string") {
    refuse("usage_invalid", "namespace usage does not bind the selected policy allocation");
  }
  lowerHex(value.policy_id, 32, "usage policy id", "usage_invalid");
  if (value.policy_id !== policy.policyId) {
    refuse("usage_invalid", "namespace usage does not name the exact current policy");
  }
  boundedInteger(value.events, 0, Number.MAX_SAFE_INTEGER, "usage events", "usage_invalid");
  boundedInteger(
    value.retained_bytes,
    0,
    Number.MAX_SAFE_INTEGER,
    "usage retained bytes",
    "usage_invalid",
  );
  if (value.events > allocation.max_events
      || value.retained_bytes > allocation.max_retained_bytes) {
    refuse("usage_invalid", "namespace usage exceeds its signed allocation");
  }
  return { ...value, policy_id: policy.policyId };
}

function usageMap(policy, records) {
  if (!Array.isArray(records) || records.length > MAX_ALLOCATIONS) {
    refuse("usage_invalid", "usage records exceed their count bound");
  }
  const map = new Map();
  for (const value of records) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      refuse("usage_invalid", "usage record must be an object");
    }
    const allocation = policy.bySelector.get(selector(value.profile_id, value.namespace_id));
    if (allocation === undefined) refuse("usage_invalid", "usage names an unallocated namespace");
    const record = validateUsage(value, policy, allocation);
    if (map.has(record.partition_id)) refuse("usage_invalid", "duplicate namespace usage record");
    map.set(record.partition_id, record);
  }
  return map;
}

export function auditUsage(policy, records) {
  const map = usageMap(policy, records);
  return [...map.values()].sort((left, right) =>
    left.profile_id.localeCompare(right.profile_id, "en")
      || left.namespace_id.localeCompare(right.namespace_id, "en"));
}

function validateMutation(value, index) {
  exactOrderedKeys(value, [
    "profile_id", "namespace_id", "event_id", "retained_bytes", "created",
  ], `mutation ${index}`, "policy_invalid");
  if (!PROFILES.includes(value.profile_id)) {
    refuse("policy_unsupported", `mutation ${index} uses an unsupported profile`);
  }
  lowerHex(value.namespace_id, 32, `mutation ${index} namespace id`);
  lowerHex(value.event_id, 32, `mutation ${index} event id`);
  boundedInteger(
    value.retained_bytes,
    0,
    Number.MAX_SAFE_INTEGER,
    `mutation ${index} retained bytes`,
  );
  if (typeof value.created !== "boolean") {
    refuse("policy_invalid", `mutation ${index} created flag must be boolean`);
  }
  return value;
}

export function evaluateMutation(policy, usageRecords, mutations) {
  if (!Array.isArray(mutations) || mutations.length < 1 || mutations.length > MAX_MUTATIONS) {
    refuse("policy_invalid", "mutation count is outside its closed bound");
  }
  const current = usageMap(policy, usageRecords);
  const seenEvents = new Set();
  const charges = new Map();
  for (const [index, value] of mutations.entries()) {
    const mutation = validateMutation(value, index);
    if (seenEvents.has(mutation.event_id)) {
      refuse("policy_invalid", "transaction repeats an EventId");
    }
    seenEvents.add(mutation.event_id);
    const key = selector(mutation.profile_id, mutation.namespace_id);
    const allocation = policy.bySelector.get(key);
    if (allocation === undefined) {
      refuse("namespace_unallocated", "verified namespace has no provider allocation");
    }
    const charge = charges.get(key) ?? { allocation, events: 0, retainedBytes: 0 };
    if (mutation.created) charge.events += 1;
    charge.retainedBytes += mutation.retained_bytes;
    if (!Number.isSafeInteger(charge.events) || !Number.isSafeInteger(charge.retainedBytes)) {
      refuse("namespace_quota_exceeded", "namespace transaction charge overflowed");
    }
    charges.set(key, charge);
  }

  const next = new Map(current);
  for (const charge of charges.values()) {
    const before = current.get(charge.allocation.partition_id)
      ?? emptyUsage(policy, charge.allocation);
    const events = before.events + charge.events;
    const retainedBytes = before.retained_bytes + charge.retainedBytes;
    if (!Number.isSafeInteger(events) || !Number.isSafeInteger(retainedBytes)
        || events > charge.allocation.max_events
        || retainedBytes > charge.allocation.max_retained_bytes) {
      refuse("namespace_quota_exceeded", "namespace allocation would be exceeded");
    }
    next.set(charge.allocation.partition_id, {
      ...before,
      events,
      retained_bytes: retainedBytes,
    });
  }

  const records = [...next.values()].sort((left, right) =>
    left.profile_id.localeCompare(right.profile_id, "en")
      || left.namespace_id.localeCompare(right.namespace_id, "en"));
  const changed = [...charges.values()].some((charge) =>
    charge.events !== 0 || charge.retainedBytes !== 0);
  return {
    result: changed ? "applied" : "duplicate_no_charge",
    usage: records,
  };
}

function validatePartitionRecord(record, index) {
  exactOrderedKeys(record, [
    "class", "profile_id", "namespace_id", "kind", "object_id", "byte_length", "sha256",
  ], `partition record ${index}`, "partition_contaminated");
  if (record.class !== "namespace_record" && record.class !== "shared_core_dependency") {
    refuse("partition_contaminated", "partition record class is unsupported");
  }
  if (!["event", "metadata", "provider_receipt"].includes(record.kind)) {
    refuse("partition_contaminated", "partition record kind is unsupported");
  }
  lowerHex(record.object_id, 32, "partition object id", "partition_contaminated");
  lowerHex(record.sha256, 32, "partition object digest", "partition_contaminated");
  boundedInteger(
    record.byte_length,
    1,
    1024 * 1024,
    "partition object length",
    "partition_contaminated",
  );
  return record;
}

function partitionEntry(record) {
  return {
    kind: record.kind,
    object_id: record.object_id,
    byte_length: record.byte_length,
    sha256: record.sha256,
  };
}

function comparePartitionEntry(left, right) {
  return left.kind.localeCompare(right.kind, "en")
    || left.object_id.localeCompare(right.object_id, "en");
}

export function planPartition(policy, usageRecords, profileId, namespaceId, records) {
  const allocation = policy.bySelector.get(selector(profileId, namespaceId));
  if (allocation === undefined) refuse("namespace_unallocated", "partition selector is unallocated");
  if (!Array.isArray(records) || records.length < 1 || records.length > MAX_PARTITION_RECORDS) {
    refuse("partition_contaminated", "partition record count is outside its closed bound");
  }
  const usages = usageMap(policy, usageRecords);
  const usage = usages.get(allocation.partition_id) ?? emptyUsage(policy, allocation);
  const namespaceRecords = [];
  const sharedCoreDependencies = [];
  const seen = new Set();
  for (const [index, raw] of records.entries()) {
    const record = validatePartitionRecord(raw, index);
    const recordKey = `${record.kind}\0${record.object_id}`;
    if (seen.has(recordKey)) refuse("partition_contaminated", "partition repeats an object");
    seen.add(recordKey);
    if (record.class === "namespace_record") {
      if (record.profile_id !== profileId || record.namespace_id !== namespaceId) {
        refuse("partition_contaminated", "partition contains another namespace selector");
      }
      namespaceRecords.push(partitionEntry(record));
    } else {
      if (record.profile_id !== "ion.core@0.1" || record.namespace_id !== null
          || record.kind !== "event") {
        refuse("partition_contaminated", "shared dependency is not an explicit Core event");
      }
      sharedCoreDependencies.push(partitionEntry(record));
    }
  }
  namespaceRecords.sort(comparePartitionEntry);
  sharedCoreDependencies.sort(comparePartitionEntry);
  return {
    schema: PARTITION_SCHEMA,
    provider_id: policy.providerId,
    policy_id: policy.policyId,
    profile_id: profileId,
    namespace_id: namespaceId,
    partition_id: allocation.partition_id,
    usage_sha256: sha256(deterministicJsonBytes(usage)),
    namespace_records: namespaceRecords,
    shared_core_dependencies: sharedCoreDependencies,
    limitations: [...LIMITATIONS],
  };
}

async function main(argumentsList) {
  const [command, inputPath] = argumentsList;
  if (!(["evaluate", "partition"].includes(command)) || inputPath === undefined
      || argumentsList.length !== 2) {
    refuse("policy_invalid", "usage: ion-provider-namespace-boundary evaluate|partition INPUT.json");
  }
  const bytes = await readFile(inputPath);
  if (bytes.byteLength > 1024 * 1024) refuse("policy_invalid", "input exceeds 1 MiB");
  const input = parseDeterministicJsonBytes(bytes, "namespace boundary input");
  exactOrderedKeys(input, command === "evaluate"
    ? ["provider_public_key_hex", "global_limits", "policy", "usage", "mutations"]
    : [
      "provider_public_key_hex", "global_limits", "policy", "usage", "profile_id",
      "namespace_id", "records",
    ], "namespace boundary input");
  const policy = verifyPolicy(input.policy, input.provider_public_key_hex, input.global_limits);
  const result = command === "evaluate"
    ? evaluateMutation(policy, input.usage, input.mutations)
    : planPartition(
      policy,
      input.usage,
      input.profile_id,
      input.namespace_id,
      input.records,
    );
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    const code = error instanceof NamespaceBoundaryError ? error.code : "policy_invalid";
    process.stdout.write(`${JSON.stringify({ result: "refused", code })}\n`);
    process.exitCode = 1;
  });
}
