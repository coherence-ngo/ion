// Provider-local namespace allocation and crash-conservative usage accounting.
//
// This module consumes only (profile, NamespaceId) selectors already produced
// by the closed Core/profile verifier. Policy, partition and usage identifiers
// remain provider metadata and never enter authored event bytes.

import {
  createHash,
  createPublicKey,
  randomBytes,
  verify as ed25519Verify,
} from "node:crypto";
import {
  chmod,
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  unlink,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";

const POLICY_SCHEMA = "ion.provider-namespace-allocation@0.1";
const USAGE_SCHEMA = "ion.provider-namespace-usage@0.1";
const POLICY_DOMAIN = Buffer.from("ion:provider-namespace-allocation:v0\0", "utf8");
const POLICY_ID_DOMAIN = Buffer.from("ion:provider-namespace-allocation:id:v0\0", "utf8");
const PARTITION_ID_DOMAIN = Buffer.from("ion:provider-namespace-partition:v0\0", "utf8");
const PROVIDER_ID_DOMAIN = Buffer.from("ion:provider-id:v0\0", "utf8");
const POLICY_STATEMENT =
  "provider-local namespace service allocation; no identity membership capability validity custody or authority";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const MAX_POLICY_BYTES = 64 * 1024;
const MAX_USAGE_BYTES = 16 * 1024;
const MAX_ALLOCATIONS = 256;
const MAX_EVENTS = 10_000;
const MAX_DATA_BYTES = 1024 * 1024 * 1024;

type JsonPrimitive = null | boolean | number | string;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
type JsonObject = { [key: string]: JsonValue };

export type NodeNamespaceProfile = "ion.dev-namespace@0.2" | "ion.dev-namespace@0.3";

export type NodeNamespaceAllocationErrorCode =
  | "policy_invalid"
  | "policy_unsupported"
  | "namespace_unallocated"
  | "namespace_quota_exceeded"
  | "usage_invalid"
  | "persistence_failed";

export class NodeNamespaceAllocationError extends Error {
  readonly code: NodeNamespaceAllocationErrorCode;

  constructor(code: NodeNamespaceAllocationErrorCode, message: string) {
    super(message);
    this.name = "NodeNamespaceAllocationError";
    this.code = code;
  }
}

export interface NodeNamespaceGlobalLimits {
  maxEvents: number;
  maxTotalDataBytes: number;
}

export interface NodeNamespaceAllocation {
  readonly profile_id: NodeNamespaceProfile;
  readonly namespace_id: string;
  readonly max_events: number;
  readonly max_retained_bytes: number;
  readonly partition_id: string;
}

export interface NodeNamespacePolicy {
  readonly providerId: string;
  readonly policyId: string;
  readonly allocations: readonly NodeNamespaceAllocation[];
  readonly bySelector: ReadonlyMap<string, NodeNamespaceAllocation>;
}

export interface NodeNamespaceCharge {
  readonly profileId: NodeNamespaceProfile;
  readonly namespaceId: string;
  readonly events: number;
  readonly retainedBytes: number;
}

export interface NodeNamespaceUsageRecord extends JsonObject {
  schema: typeof USAGE_SCHEMA;
  provider_id: string;
  profile_id: NodeNamespaceProfile;
  namespace_id: string;
  partition_id: string;
  events: number;
  retained_bytes: number;
  policy_id: string;
}

export interface PreparedNodeNamespaceUsage {
  readonly path: string;
  readonly previous: Uint8Array | null;
  readonly bytes: Uint8Array;
}

export interface NodeNamespaceUsageReservation extends PreparedNodeNamespaceUsage {}

function refuse(code: NodeNamespaceAllocationErrorCode, message: string): never {
  throw new NodeNamespaceAllocationError(code, message);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactOrderedKeys(value: unknown, expected: readonly string[]): value is Record<string, unknown> {
  return isObject(value) && isDeepStrictEqual(Object.keys(value), expected);
}

function isErrno(error: unknown, code: string): boolean {
  return isObject(error) && error.code === code;
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
}

function isLowerHex(value: unknown, bytes: number): value is string {
  return typeof value === "string"
    && value.length === bytes * 2
    && /^[0-9a-f]+$/u.test(value);
}

function safeInteger(value: unknown, minimum: number, maximum: number): value is number {
  return Number.isSafeInteger(value) && Number(value) >= minimum && Number(value) <= maximum;
}

function isProfile(value: unknown): value is NodeNamespaceProfile {
  return value === "ion.dev-namespace@0.2" || value === "ion.dev-namespace@0.3";
}

function selector(profileId: NodeNamespaceProfile, namespaceId: string): string {
  return `${profileId}\0${namespaceId}`;
}

function sha256(...parts: readonly Uint8Array[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function deterministicJsonBytes(value: JsonValue): Uint8Array {
  return Buffer.from(JSON.stringify(value), "utf8");
}

function parseDeterministicJson(raw: Uint8Array, maximumBytes: number, label: string): JsonValue {
  const bytes = Buffer.from(raw);
  if (bytes.byteLength === 0 || bytes.byteLength > maximumBytes) {
    refuse("policy_invalid", `${label} violates its byte bound`);
  }
  const text = bytes.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(bytes)) {
    refuse("policy_invalid", `${label} is not valid UTF-8`);
  }
  let value: JsonValue;
  try {
    value = JSON.parse(text) as JsonValue;
  } catch {
    refuse("policy_invalid", `${label} is not valid JSON`);
  }
  if (!Buffer.from(deterministicJsonBytes(value)).equals(bytes)) {
    refuse("policy_invalid", `${label} is not deterministic JSON`);
  }
  return value;
}

async function boundedRegularFile(
  path: string,
  maximumBytes: number,
  label: string,
  errorCode: NodeNamespaceAllocationErrorCode,
): Promise<Uint8Array> {
  let info: any;
  try {
    info = await lstat(path);
  } catch (error) {
    if (isErrno(error, "ENOENT")) throw error;
    refuse(errorCode, `${label} metadata is unavailable`);
  }
  if (!info.isFile() || info.isSymbolicLink() || info.size < 1 || info.size > maximumBytes) {
    refuse(errorCode, `${label} must be a bounded regular file`);
  }
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await readFile(path));
  } catch {
    refuse(errorCode, `${label} is unavailable`);
  }
  if (bytes.byteLength !== info.size) refuse(errorCode, `${label} changed during its complete read`);
  return bytes;
}

function parseUsageJson(raw: Uint8Array, label: string): JsonValue {
  try {
    return parseDeterministicJson(raw, MAX_USAGE_BYTES, label);
  } catch (error) {
    if (error instanceof NodeNamespaceAllocationError) {
      refuse("usage_invalid", error.message);
    }
    throw error;
  }
}

function publicKeyFromRawHex(publicKeyHex: string): any {
  if (!isLowerHex(publicKeyHex, 32)) refuse("policy_invalid", "provider public key is invalid");
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
    format: "der",
    type: "spki",
  });
}

function validateGlobalLimits(value: NodeNamespaceGlobalLimits): void {
  if (!exactOrderedKeys(value, ["maxEvents", "maxTotalDataBytes"])
    || !safeInteger(value.maxEvents, 1, MAX_EVENTS)
    || !safeInteger(value.maxTotalDataBytes, 1, MAX_DATA_BYTES)) {
    refuse("policy_invalid", "provider global namespace limits are invalid");
  }
}

export function nodeNamespacePartitionId(
  providerId: string,
  profileId: NodeNamespaceProfile,
  namespaceId: string,
): string {
  if (!isDigest(providerId) || !isProfile(profileId) || !isDigest(namespaceId)) {
    refuse("policy_invalid", "namespace partition selector is invalid");
  }
  return sha256(
    PARTITION_ID_DOMAIN,
    Buffer.from(providerId, "hex"),
    Buffer.from(Uint8Array.of(0)),
    Buffer.from(profileId, "utf8"),
    Buffer.from(Uint8Array.of(0)),
    Buffer.from(namespaceId, "hex"),
  );
}

export function verifyNodeNamespacePolicy(
  value: JsonValue,
  providerPublicKeyHex: string,
  globalLimits: NodeNamespaceGlobalLimits,
): NodeNamespacePolicy {
  validateGlobalLimits(globalLimits);
  if (deterministicJsonBytes(value).byteLength > MAX_POLICY_BYTES) {
    refuse("policy_invalid", "namespace allocation policy exceeds its byte bound");
  }
  if (!exactOrderedKeys(value, ["body", "signed_payload_hex", "signature_hex"])
    || !isObject(value.body)
    || typeof value.signed_payload_hex !== "string"
    || value.signed_payload_hex.length === 0
    || value.signed_payload_hex.length % 2 !== 0
    || !/^[0-9a-f]+$/u.test(value.signed_payload_hex)
    || !isLowerHex(value.signature_hex, 64)) {
    refuse("policy_invalid", "namespace allocation policy envelope is invalid");
  }
  const payload = Buffer.from(value.signed_payload_hex, "hex");
  let decoded: JsonValue;
  try {
    decoded = parseDeterministicJson(payload, MAX_POLICY_BYTES, "namespace allocation payload");
  } catch (error) {
    if (error instanceof NodeNamespaceAllocationError) throw error;
    refuse("policy_invalid", "namespace allocation payload is invalid");
  }
  if (!isDeepStrictEqual(decoded, value.body)) {
    refuse("policy_invalid", "namespace allocation body differs from its signed payload");
  }
  let verified = false;
  try {
    verified = ed25519Verify(
      null,
      Buffer.concat([POLICY_DOMAIN, payload]),
      publicKeyFromRawHex(providerPublicKeyHex),
      Buffer.from(value.signature_hex, "hex"),
    );
  } catch {
    verified = false;
  }
  if (!verified) refuse("policy_invalid", "namespace allocation signature is invalid");

  const body = decoded;
  if (!exactOrderedKeys(body, [
    "schema",
    "provider_id",
    "policy_nonce_hex",
    "previous_policy_id",
    "allocations",
    "statement",
  ])) {
    refuse("policy_invalid", "namespace allocation policy body has an invalid shape");
  }
  if (body.schema !== POLICY_SCHEMA) {
    refuse("policy_unsupported", "namespace allocation policy schema is unsupported");
  }
  if (body.previous_policy_id !== null) {
    refuse("policy_unsupported", "namespace allocation policy succession is unsupported");
  }
  const expectedProviderId = sha256(
    PROVIDER_ID_DOMAIN,
    Buffer.from(providerPublicKeyHex, "hex"),
  );
  if (body.provider_id !== expectedProviderId
    || !isLowerHex(body.policy_nonce_hex, 32)
    || body.statement !== POLICY_STATEMENT
    || !Array.isArray(body.allocations)
    || body.allocations.length < 1
    || body.allocations.length > MAX_ALLOCATIONS) {
    refuse("policy_invalid", "namespace allocation policy body is invalid");
  }

  const allocations: NodeNamespaceAllocation[] = [];
  for (const [index, candidate] of body.allocations.entries()) {
    if (!exactOrderedKeys(candidate, [
      "profile_id",
      "namespace_id",
      "max_events",
      "max_retained_bytes",
      "partition_id",
    ])) {
      refuse("policy_invalid", `namespace allocation ${index} has an invalid shape`);
    }
    if (!isProfile(candidate.profile_id)) {
      refuse("policy_unsupported", `namespace allocation ${index} uses an unsupported profile`);
    }
    if (!isDigest(candidate.namespace_id)
      || !safeInteger(candidate.max_events, 1, globalLimits.maxEvents)
      || !safeInteger(candidate.max_retained_bytes, 1, globalLimits.maxTotalDataBytes)
      || candidate.partition_id !== nodeNamespacePartitionId(
        expectedProviderId,
        candidate.profile_id,
        candidate.namespace_id,
      )) {
      refuse("policy_invalid", `namespace allocation ${index} is invalid`);
    }
    allocations.push({
      profile_id: candidate.profile_id,
      namespace_id: candidate.namespace_id,
      max_events: candidate.max_events,
      max_retained_bytes: candidate.max_retained_bytes,
      partition_id: candidate.partition_id,
    });
  }
  for (let index = 1; index < allocations.length; index += 1) {
    const previous = selector(allocations[index - 1].profile_id, allocations[index - 1].namespace_id);
    const current = selector(allocations[index].profile_id, allocations[index].namespace_id);
    if (previous >= current) refuse("policy_invalid", "namespace allocation selectors are not unique and sorted");
  }
  const policyId = sha256(
    POLICY_ID_DOMAIN,
    payload,
    Buffer.from(value.signature_hex, "hex"),
  );
  return {
    providerId: expectedProviderId,
    policyId,
    allocations,
    bySelector: new Map(allocations.map((allocation) => [
      selector(allocation.profile_id, allocation.namespace_id),
      allocation,
    ])),
  };
}

function emptyUsage(
  policy: NodeNamespacePolicy,
  allocation: NodeNamespaceAllocation,
): NodeNamespaceUsageRecord {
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

function validateUsage(
  value: JsonValue,
  policy: NodeNamespacePolicy,
  allocation: NodeNamespaceAllocation,
): NodeNamespaceUsageRecord {
  if (!exactOrderedKeys(value, [
    "schema",
    "provider_id",
    "profile_id",
    "namespace_id",
    "partition_id",
    "events",
    "retained_bytes",
    "policy_id",
  ])
    || value.schema !== USAGE_SCHEMA
    || value.provider_id !== policy.providerId
    || value.profile_id !== allocation.profile_id
    || value.namespace_id !== allocation.namespace_id
    || value.partition_id !== allocation.partition_id
    || value.policy_id !== policy.policyId
    || !safeInteger(value.events, 0, Number.MAX_SAFE_INTEGER)
    || !safeInteger(value.retained_bytes, 0, Number.MAX_SAFE_INTEGER)) {
    refuse("usage_invalid", "namespace usage does not bind its exact policy allocation");
  }
  return value as unknown as NodeNamespaceUsageRecord;
}

function usageDirectory(dataRoot: string): string {
  return join(dataRoot, "ops", "namespace-usage");
}

function usagePath(dataRoot: string, partitionId: string): string {
  return join(usageDirectory(dataRoot), `${partitionId}.json`);
}

async function ensureUsageDirectory(dataRoot: string): Promise<void> {
  const directory = usageDirectory(dataRoot);
  try {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink()) {
      refuse("usage_invalid", "namespace usage directory is not a real directory");
    }
  } catch (error) {
    if (error instanceof NodeNamespaceAllocationError) throw error;
    refuse("usage_invalid", "namespace usage directory is unavailable");
  }
}

async function loadUsage(
  dataRoot: string,
  policy: NodeNamespacePolicy,
  allocation: NodeNamespaceAllocation,
): Promise<{ record: NodeNamespaceUsageRecord; previous: Uint8Array | null }> {
  const path = usagePath(dataRoot, allocation.partition_id);
  let raw: Uint8Array;
  try {
    raw = await boundedRegularFile(path, MAX_USAGE_BYTES, "namespace usage", "usage_invalid");
  } catch (error) {
    if (isErrno(error, "ENOENT")) return { record: emptyUsage(policy, allocation), previous: null };
    throw error;
  }
  return {
    record: validateUsage(parseUsageJson(raw, "namespace usage"), policy, allocation),
    previous: raw,
  };
}

export async function auditNodeNamespaceUsage(
  dataRoot: string,
  policy: NodeNamespacePolicy,
): Promise<readonly NodeNamespaceUsageRecord[]> {
  await ensureUsageDirectory(dataRoot);
  let entries: any[];
  try {
    entries = await readdir(usageDirectory(dataRoot), { withFileTypes: true });
  } catch {
    refuse("usage_invalid", "namespace usage directory is unavailable");
  }
  if (entries.length > MAX_ALLOCATIONS) refuse("usage_invalid", "namespace usage count exceeds its bound");
  entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
  const records: NodeNamespaceUsageRecord[] = [];
  const knownByPartition = new Map(policy.allocations.map((allocation) => [
    allocation.partition_id,
    allocation,
  ]));
  for (const entry of entries) {
    const match = /^([0-9a-f]{64})\.json$/u.exec(entry.name);
    if (!entry.isFile() || entry.isSymbolicLink() || match === null) {
      refuse("usage_invalid", "namespace usage directory contains an unsupported entry");
    }
    const allocation = knownByPartition.get(match[1]);
    if (allocation === undefined) refuse("usage_invalid", "namespace usage names an unknown partition");
    const loaded = await loadUsage(dataRoot, policy, allocation);
    if (loaded.previous === null) refuse("usage_invalid", "namespace usage entry disappeared during audit");
    records.push(loaded.record);
  }
  return records.sort((left, right) => {
    const a = selector(left.profile_id, left.namespace_id);
    const b = selector(right.profile_id, right.namespace_id);
    return a < b ? -1 : a > b ? 1 : 0;
  });
}

export async function loadNodeNamespacePolicy(
  dataRoot: string,
  providerPublicKeyHex: string,
  required: boolean,
  globalLimits: NodeNamespaceGlobalLimits,
): Promise<NodeNamespacePolicy | null> {
  await ensureUsageDirectory(dataRoot);
  const path = join(dataRoot, "ops", "namespace-allocation.json");
  let raw: Uint8Array;
  try {
    raw = await boundedRegularFile(path, MAX_POLICY_BYTES, "namespace allocation policy", "policy_invalid");
  } catch (error) {
    if (!isErrno(error, "ENOENT")) throw error;
    const entries = await readdir(usageDirectory(dataRoot), { withFileTypes: true });
    if (required || entries.length !== 0) {
      refuse("policy_invalid", required
        ? "required namespace allocation policy is missing"
        : "namespace usage exists without its allocation policy");
    }
    return null;
  }
  let parsed: JsonValue;
  try {
    parsed = parseDeterministicJson(raw, MAX_POLICY_BYTES, "namespace allocation policy");
  } catch (error) {
    if (error instanceof NodeNamespaceAllocationError) throw error;
    refuse("policy_invalid", "namespace allocation policy is invalid");
  }
  const policy = verifyNodeNamespacePolicy(parsed, providerPublicKeyHex, globalLimits);
  await auditNodeNamespaceUsage(dataRoot, policy);
  return policy;
}

export async function prepareNodeNamespaceUsage(
  dataRoot: string,
  policy: NodeNamespacePolicy | null,
  charges: readonly NodeNamespaceCharge[],
): Promise<readonly PreparedNodeNamespaceUsage[]> {
  if (policy === null) return [];
  if (charges.length > 4_096) refuse("policy_invalid", "namespace charge count exceeds its bound");
  const grouped = new Map<string, {
    allocation: NodeNamespaceAllocation;
    events: number;
    retainedBytes: number;
  }>();
  for (const charge of charges) {
    if (!isProfile(charge.profileId)
      || !isDigest(charge.namespaceId)
      || !safeInteger(charge.events, 0, Number.MAX_SAFE_INTEGER)
      || !safeInteger(charge.retainedBytes, 0, Number.MAX_SAFE_INTEGER)) {
      refuse("policy_unsupported", "namespace charge has an unsupported selector or bound");
    }
    const allocation = policy.bySelector.get(selector(charge.profileId, charge.namespaceId));
    if (allocation === undefined) refuse("namespace_unallocated", "verified namespace is unallocated");
    const key = allocation.partition_id;
    const current = grouped.get(key) ?? { allocation, events: 0, retainedBytes: 0 };
    const events = current.events + charge.events;
    const retainedBytes = current.retainedBytes + charge.retainedBytes;
    if (!Number.isSafeInteger(events) || !Number.isSafeInteger(retainedBytes)) {
      refuse("namespace_quota_exceeded", "namespace charge overflowed");
    }
    grouped.set(key, { allocation, events, retainedBytes });
  }

  const prepared: PreparedNodeNamespaceUsage[] = [];
  const ordered = [...grouped.values()].sort((left, right) =>
    left.allocation.partition_id < right.allocation.partition_id ? -1 : 1);
  for (const charge of ordered) {
    const loaded = await loadUsage(dataRoot, policy, charge.allocation);
    const events = loaded.record.events + charge.events;
    const retainedBytes = loaded.record.retained_bytes + charge.retainedBytes;
    if (!Number.isSafeInteger(events)
      || !Number.isSafeInteger(retainedBytes)
      || events > charge.allocation.max_events
      || retainedBytes > charge.allocation.max_retained_bytes) {
      refuse("namespace_quota_exceeded", "namespace allocation would be exceeded");
    }
    const next: NodeNamespaceUsageRecord = {
      ...loaded.record,
      events,
      retained_bytes: retainedBytes,
    };
    prepared.push({
      path: usagePath(dataRoot, charge.allocation.partition_id),
      previous: loaded.previous,
      bytes: deterministicJsonBytes(next),
    });
  }
  return prepared;
}

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function atomicPrivateWrite(path: string, bytes: Uint8Array): Promise<void> {
  const directory = dirname(path);
  const temporary = join(
    directory,
    `.namespace-usage.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  let handle: any;
  try {
    handle = await open(temporary, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporary, path);
    await chmod(path, 0o600);
    await syncDirectory(directory);
  } finally {
    await handle?.close().catch(() => undefined);
    await unlink(temporary).catch(() => undefined);
  }
}

async function currentBytes(path: string): Promise<Uint8Array | null> {
  try {
    return await boundedRegularFile(
      path,
      MAX_USAGE_BYTES,
      "namespace usage reservation target",
      "persistence_failed",
    );
  } catch (error) {
    if (isErrno(error, "ENOENT")) return null;
    throw error;
  }
}

function sameBytes(left: Uint8Array | null, right: Uint8Array | null): boolean {
  return (left === null && right === null)
    || (left !== null && right !== null && Buffer.from(left).equals(Buffer.from(right)));
}

export async function reserveNodeNamespaceUsage(
  prepared: readonly PreparedNodeNamespaceUsage[],
): Promise<readonly NodeNamespaceUsageReservation[]> {
  const reservations: NodeNamespaceUsageReservation[] = [];
  try {
    for (const update of prepared) {
      const current = await currentBytes(update.path);
      if (!sameBytes(current, update.previous)) {
        refuse("persistence_failed", "namespace usage changed after preparation");
      }
      // Include the exact preimage before writing: a rename may have succeeded
      // even if a later chmod or directory sync reports failure.
      reservations.push(update);
      await atomicPrivateWrite(update.path, update.bytes);
    }
    return reservations;
  } catch (error) {
    await rollbackNodeNamespaceUsage(reservations);
    if (error instanceof NodeNamespaceAllocationError) throw error;
    refuse("persistence_failed", "namespace usage reservation failed");
  }
}

/**
 * Restore exact counter preimages in reverse order. A changed target is left
 * untouched and returns false, preserving conservative over-count rather than
 * overwriting a concurrent or uncertain state.
 */
export async function rollbackNodeNamespaceUsage(
  reservations: readonly NodeNamespaceUsageReservation[],
): Promise<boolean> {
  let complete = true;
  const directories = new Set<string>();
  for (const reservation of [...reservations].reverse()) {
    directories.add(dirname(reservation.path));
    let current: Uint8Array | null;
    try {
      current = await currentBytes(reservation.path);
    } catch {
      complete = false;
      continue;
    }
    if (sameBytes(current, reservation.previous)) continue;
    if (!sameBytes(current, reservation.bytes)) {
      complete = false;
      continue;
    }
    try {
      if (reservation.previous === null) await unlink(reservation.path);
      else await atomicPrivateWrite(reservation.path, reservation.previous);
    } catch {
      complete = false;
    }
  }
  for (const directory of directories) {
    try { await syncDirectory(directory); }
    catch { complete = false; }
  }
  return complete;
}

export const NODE_NAMESPACE_POLICY_STATEMENT = POLICY_STATEMENT;
export const NODE_NAMESPACE_POLICY_DOMAIN = "ion:provider-namespace-allocation:v0";
