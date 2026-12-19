// Provider-local lifecycle machinery for the Node reference host. The caller
// must hold FilesystemStore.mutate's single-writer boundary for the whole pass.

import { createHash, randomBytes } from "node:crypto";
import type { Dirent } from "node:fs";
import {
  chmod,
  lstat,
  open,
  opendir,
  readFile,
  rename,
  unlink,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";

import type { IonSdk } from "../../../packages/ion-sdk/src/index.ts";
import type {
  Custody02ProviderBindingInput,
  Custody02ReconstructionResult,
  ProfileReferenceInspectionResult,
} from "../../../packages/ion-sdk/src/types.ts";

const CONTROL_SCHEMA = "ion.provider-lifecycle-control@0.1";
const REPORT_SCHEMA = "ion.provider-lifecycle-report@0.1";
const STATE_SCHEMA = "ion.provider-lifecycle-state@0.1";
const JOURNAL_SCHEMA = "ion.provider-lifecycle-journal@0.1";
const JOURNAL_ID_DOMAIN = Buffer.from("ion:provider-lifecycle-journal:id:v0\0", "utf8");
const EVENT_ID_DOMAIN = Buffer.from("ion:event:id:v0\0", "utf8");
const MINIMUM_INTERVAL_MS = 60_000;
const MAXIMUM_INTERVAL_MS = 30 * 24 * 60 * 60 * 1_000;
const MAXIMUM_EVENT_BYTES = 65_536;
const MAXIMUM_EVENTS = 10_000;
const MAXIMUM_CORE_EVENTS = 1_024;
const MAXIMUM_CORE_BYTES = 16 * 1024 * 1024;
const MAXIMUM_CUSTODY_EVENTS = 256;
const MAXIMUM_CUSTODY_BYTES = 2 * 1024 * 1024;
const MAXIMUM_PROVIDER_BINDINGS = 32;
const MAXIMUM_BLOB_BYTES = 10 * 1024 * 1024;
const MAXIMUM_BLOBS = 10_000;
const MAXIMUM_CONTROL_BYTES = 65_536;
const MAXIMUM_STATE_BYTES = 4 * 1024 * 1024;
// Exact maximal canonical state: 58-byte empty envelope, 260 bytes per
// closed object at the safe-integer/digest maxima, and one comma per gap.
const MAXIMUM_CANONICAL_STATE_BYTES = 58 + MAXIMUM_BLOBS * 260 + (MAXIMUM_BLOBS - 1);
if (MAXIMUM_STATE_BYTES < MAXIMUM_CANONICAL_STATE_BYTES) {
  throw new Error("lifecycle state byte bound cannot contain the closed object bound");
}
const MAXIMUM_ATTRIBUTION_BYTES = 65_536;
const MAXIMUM_JOURNAL_BYTES = (MAXIMUM_BLOB_BYTES + MAXIMUM_ATTRIBUTION_BYTES) * 2 + 65_536;
const MAXIMUM_TEMP_SCAN_ENTRIES = 25_000;
const MAXIMUM_EVENT_SCAN_ENTRIES = MAXIMUM_EVENTS * (MAXIMUM_PROVIDER_BINDINGS + 4);
const MODES = ["disabled", "dry_run", "enforced"] as const;
const CHECK_RESULTS = ["passed", "failed", "purged"] as const;
const LIMITATIONS = [
  "local_primary_copy_only",
  "provider_clock_not_core_time",
  "self_check_not_custody_audit",
  "no_backup_or_universal_deletion_proof",
] as const;

type JsonPrimitive = null | boolean | number | string;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
type LifecycleMode = typeof MODES[number];
type CheckResult = typeof CHECK_RESULTS[number];

interface LifecycleControl {
  schema: typeof CONTROL_SCHEMA;
  mode: LifecycleMode;
  check_interval_ms: number;
  purge_grace_ms: number;
}

interface LifecycleStateObject {
  blob_digest: string;
  last_complete_check_ms: number;
  last_complete_check_result: CheckResult;
  controlling_receipt_event_id: string;
}

interface LifecycleState {
  schema: typeof STATE_SCHEMA;
  objects: LifecycleStateObject[];
}

interface LifecycleJournalFile {
  relative_path: string;
  bytes_hex: string;
}

interface LifecycleJournal {
  schema: typeof JOURNAL_SCHEMA;
  transaction_id: string;
  provider_id: string;
  manifest_id: string;
  blob_digest: string;
  controlling_receipt_event_id: string;
  files: LifecycleJournalFile[];
}

interface ManagedObject {
  blobId: string;
  byteLength: number;
  retentionEndMs: number;
  controllingReceiptEventId: string;
}

interface ExactManagedBytes {
  blobBytes: Uint8Array;
  attributionBytes: Uint8Array | null;
  blobPath: string;
  attributionPath: string;
}

export interface NodeLifecycleProviderBinding {
  providerId: string;
  manifestId: string;
  binding: Custody02ProviderBindingInput;
}

export interface NodeLifecycleReport {
  schema: typeof REPORT_SCHEMA;
  provider_id: string;
  manifest_id: string;
  mode: LifecycleMode;
  observed_at_ms: number;
  managed: number;
  checked: number;
  integrity_failed: number;
  purge_eligible: number;
  purged: number;
  control_status: "valid" | "missing_disabled" | "control_invalid";
  recovery_status: "none" | "required" | "completed_commit" | "restored_preimage";
  limitations: typeof LIMITATIONS;
}

export interface NodeLifecycleSchedulerHooks {
  nowMs: () => number;
  nextDelayMs: () => Promise<number>;
  wait: (delayMs: number) => Promise<boolean>;
  runPass: (observedAtMs: number) => Promise<NodeLifecycleReport>;
  onPass: (report: NodeLifecycleReport, delayMs: number) => void;
  onFailure: () => void;
}

function fail(message: string): never {
  throw new Error(message);
}

function digest(...parts: readonly Uint8Array[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value: unknown, expected: readonly string[]): value is Record<string, unknown> {
  return isObject(value) && isDeepStrictEqual(Object.keys(value), expected);
}

function lowerDigest(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/u.test(value)) {
    fail(`${label}: 32-byte lowercase digest required`);
  }
  return value;
}

function safeInteger(
  value: unknown,
  label: string,
  minimum = 0,
  maximum = Number.MAX_SAFE_INTEGER,
): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) {
    fail(`${label}: safe integer outside the closed bound`);
  }
  return value as number;
}

function lowerHex(
  value: unknown,
  label: string,
  minimumBytes: number,
  maximumBytes: number,
): string {
  if (typeof value !== "string"
    || value.length % 2 !== 0
    || value.length < minimumBytes * 2
    || value.length > maximumBytes * 2
    || !/^[0-9a-f]+$/u.test(value)) {
    fail(`${label}: bounded lowercase hexadecimal bytes required`);
  }
  return value;
}

function deterministicBytes(value: unknown): Uint8Array {
  return Buffer.from(JSON.stringify(value), "utf8");
}

function parseBoundedDeterministicJson(
  raw: Uint8Array,
  maximumBytes: number,
  label: string,
): JsonValue {
  const bytes = Buffer.from(raw);
  if (bytes.byteLength === 0 || bytes.byteLength > maximumBytes) {
    fail(`${label}: byte bound violated`);
  }
  const text = bytes.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(bytes)) fail(`${label}: invalid UTF-8`);
  let value: JsonValue;
  try { value = JSON.parse(text) as JsonValue; }
  catch { fail(`${label}: invalid JSON`); }
  if (!Buffer.from(deterministicBytes(value)).equals(bytes)) {
    fail(`${label}: duplicate members, whitespace, or non-deterministic encoding`);
  }
  return value;
}

async function regularFileBytes(path: string, maximumBytes: number, label: string): Promise<Uint8Array> {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size < 1 || info.size > maximumBytes) {
    fail(`${label}: bounded regular file required`);
  }
  const bytes = new Uint8Array(await readFile(path));
  if (bytes.byteLength !== info.size) fail(`${label}: file changed during its complete read`);
  return bytes;
}

async function pathPresent(path: string): Promise<boolean> {
  try { await lstat(path); return true; }
  catch (error) {
    if (isObject(error) && error.code === "ENOENT") return false;
    throw error;
  }
}

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, "r");
  try { await handle.sync(); }
  finally { await handle.close(); }
}

async function atomicPrivateWrite(path: string, bytes: Uint8Array): Promise<void> {
  const directory = dirname(path);
  const temporary = join(directory, `.lifecycle.${process.pid}.${randomBytes(8).toString("hex")}.tmp`);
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

function processIsAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return !isObject(error) || error.code !== "ESRCH";
  }
}

async function collectInactiveLifecycleTemps(directory: string, label: string): Promise<string[]> {
  const removals: string[] = [];
  const handle = await opendir(directory);
  let entryCount = 0;
  try {
    for await (const entry of handle) {
      entryCount += 1;
      if (entryCount > MAXIMUM_TEMP_SCAN_ENTRIES) {
        fail(`${label}: directory exceeds the lifecycle temporary-file scan bound`);
      }
      if (!entry.name.startsWith(".lifecycle.")) continue;
      const match = /^\.lifecycle\.([1-9][0-9]{0,9})\.([0-9a-f]{16})\.tmp$/u.exec(entry.name);
      if (match === null) fail(`${label}: malformed lifecycle temporary file`);
      const path = join(directory, entry.name);
      const info = await lstat(path);
      if (!entry.isFile() || entry.isSymbolicLink?.() || !info.isFile()
        || info.isSymbolicLink() || info.size > MAXIMUM_JOURNAL_BYTES) {
        fail(`${label}: lifecycle temporary entry is not a bounded regular file`);
      }
      const ownerPid = Number(match[1]);
      if (!Number.isSafeInteger(ownerPid) || processIsAlive(ownerPid)) {
        fail(`${label}: lifecycle temporary file has an active owner`);
      }
      removals.push(path);
    }
  } finally {
    await handle.close().catch(() => undefined);
  }
  return removals;
}

async function cleanupInactiveLifecycleTemps(dataRoot: string): Promise<void> {
  const opsDirectory = join(dataRoot, "ops");
  const blobsDirectory = join(dataRoot, "blobs");
  const [opsTemps, blobTemps] = await Promise.all([
    collectInactiveLifecycleTemps(opsDirectory, "provider operations directory"),
    collectInactiveLifecycleTemps(blobsDirectory, "provider blob directory"),
  ]);
  // Both directories are completely checked before the first unlink.
  for (const path of [...opsTemps, ...blobTemps]) await unlink(path);
  await syncDirectory(opsDirectory);
  await syncDirectory(blobsDirectory);
}

function validateControl(value: JsonValue): LifecycleControl {
  if (!exactKeys(value, ["schema", "mode", "check_interval_ms", "purge_grace_ms"])
    || value.schema !== CONTROL_SCHEMA
    || typeof value.mode !== "string"
    || !MODES.includes(value.mode as LifecycleMode)) {
    fail("lifecycle control violates its closed schema");
  }
  return {
    schema: CONTROL_SCHEMA,
    mode: value.mode as LifecycleMode,
    check_interval_ms: safeInteger(
      value.check_interval_ms,
      "lifecycle control check interval",
      MINIMUM_INTERVAL_MS,
      MAXIMUM_INTERVAL_MS,
    ),
    purge_grace_ms: safeInteger(
      value.purge_grace_ms,
      "lifecycle control purge grace",
      MINIMUM_INTERVAL_MS,
      MAXIMUM_INTERVAL_MS,
    ),
  };
}

async function readControl(dataRoot: string): Promise<{
  control: LifecycleControl;
  status: NodeLifecycleReport["control_status"];
}> {
  try {
    return {
      control: validateControl(parseBoundedDeterministicJson(
        await regularFileBytes(
          join(dataRoot, "ops", "lifecycle.json"),
          MAXIMUM_CONTROL_BYTES,
          "lifecycle control",
        ),
        MAXIMUM_CONTROL_BYTES,
        "lifecycle control",
      )),
      status: "valid",
    };
  } catch (error) {
    const fallback: LifecycleControl = {
      schema: CONTROL_SCHEMA,
      mode: "disabled",
      check_interval_ms: MINIMUM_INTERVAL_MS,
      purge_grace_ms: MINIMUM_INTERVAL_MS,
    };
    if (isObject(error) && error.code === "ENOENT") {
      return { control: fallback, status: "missing_disabled" };
    }
    return { control: fallback, status: "control_invalid" };
  }
}

function emptyState(): LifecycleState {
  return { schema: STATE_SCHEMA, objects: [] };
}

function validateState(value: JsonValue): LifecycleState {
  if (!exactKeys(value, ["schema", "objects"])
    || value.schema !== STATE_SCHEMA
    || !Array.isArray(value.objects)
    || value.objects.length > MAXIMUM_BLOBS) {
    fail("lifecycle state violates its closed schema");
  }
  let previous: string | null = null;
  const objects: LifecycleStateObject[] = [];
  for (const item of value.objects) {
    if (!exactKeys(item, [
      "blob_digest",
      "last_complete_check_ms",
      "last_complete_check_result",
      "controlling_receipt_event_id",
    ])) fail("lifecycle state object violates its closed schema");
    const blobDigest = lowerDigest(item.blob_digest, "lifecycle state blob digest");
    const result = item.last_complete_check_result;
    if (typeof result !== "string" || !CHECK_RESULTS.includes(result as CheckResult)) {
      fail("lifecycle state check result is unsupported");
    }
    if (previous !== null && previous >= blobDigest) {
      fail("lifecycle state objects must be sorted and unique");
    }
    previous = blobDigest;
    objects.push({
      blob_digest: blobDigest,
      last_complete_check_ms: safeInteger(item.last_complete_check_ms, "lifecycle state check time"),
      last_complete_check_result: result as CheckResult,
      controlling_receipt_event_id: lowerDigest(
        item.controlling_receipt_event_id,
        "lifecycle state receipt",
      ),
    });
  }
  return { schema: STATE_SCHEMA, objects };
}

async function readState(dataRoot: string): Promise<LifecycleState> {
  try {
    return validateState(parseBoundedDeterministicJson(
      await regularFileBytes(
        join(dataRoot, "ops", "lifecycle-state.json"),
        MAXIMUM_STATE_BYTES,
        "lifecycle state",
      ),
      MAXIMUM_STATE_BYTES,
      "lifecycle state",
    ));
  } catch (error) {
    if (isObject(error) && error.code === "ENOENT") return emptyState();
    throw error;
  }
}

function stateFromMap(objects: ReadonlyMap<string, LifecycleStateObject>): LifecycleState {
  return validateState({
    schema: STATE_SCHEMA,
    objects: [...objects.values()].sort((left, right) =>
      left.blob_digest.localeCompare(right.blob_digest)) as unknown as JsonValue,
  });
}

async function writeState(dataRoot: string, objects: ReadonlyMap<string, LifecycleStateObject>): Promise<void> {
  const state = stateFromMap(objects);
  const bytes = deterministicBytes(state);
  if (bytes.byteLength > MAXIMUM_STATE_BYTES) fail("lifecycle state exceeds its byte bound");
  await atomicPrivateWrite(
    join(dataRoot, "ops", "lifecycle-state.json"),
    bytes,
  );
}

function validateAttribution(value: JsonValue, blobId: string): void {
  if (!exactKeys(value, ["schema", "blob_digest", "provider_admission_id"])
    || value.schema !== "ion.provider-blob-attribution/0.1"
    || value.blob_digest !== blobId
    || (value.provider_admission_id !== "open"
      && (typeof value.provider_admission_id !== "string"
        || !/^[0-9a-f]{64}$/u.test(value.provider_admission_id)))) {
    fail("managed blob attribution violates its closed schema");
  }
}

async function exactManagedBytes(
  dataRoot: string,
  blobId: string,
  expectedLength: number,
): Promise<ExactManagedBytes> {
  const blobPath = join(dataRoot, "blobs", blobId);
  const attributionPath = join(dataRoot, "blobs", `${blobId}.meta.json`);
  const blobBytes = await regularFileBytes(blobPath, MAXIMUM_BLOB_BYTES, "managed blob");
  if (blobBytes.byteLength !== expectedLength || digest(blobBytes) !== blobId) {
    fail("managed blob bytes differ from signed custody evidence");
  }
  let attributionBytes: Uint8Array | null = null;
  try {
    attributionBytes = await regularFileBytes(
      attributionPath,
      MAXIMUM_ATTRIBUTION_BYTES,
      "managed blob attribution",
    );
    validateAttribution(
      parseBoundedDeterministicJson(
        attributionBytes,
        MAXIMUM_ATTRIBUTION_BYTES,
        "managed blob attribution",
      ),
      blobId,
    );
  } catch (error) {
    if (!isObject(error) || error.code !== "ENOENT") throw error;
  }
  return { blobBytes, attributionBytes, blobPath, attributionPath };
}

function journalTransactionId(value: Omit<LifecycleJournal, "transaction_id"> | LifecycleJournal): string {
  return digest(
    JOURNAL_ID_DOMAIN,
    Buffer.from(value.provider_id, "hex"),
    Buffer.from(value.manifest_id, "hex"),
    Buffer.from(value.blob_digest, "hex"),
    Buffer.from(value.controlling_receipt_event_id, "hex"),
    ...value.files.map((item) => Buffer.from(item.bytes_hex, "hex")),
  );
}

function validateJournal(value: JsonValue): LifecycleJournal {
  if (!exactKeys(value, [
    "schema",
    "transaction_id",
    "provider_id",
    "manifest_id",
    "blob_digest",
    "controlling_receipt_event_id",
    "files",
  ])
    || value.schema !== JOURNAL_SCHEMA
    || !Array.isArray(value.files)
    || value.files.length < 1
    || value.files.length > 2) {
    fail("lifecycle journal violates its closed schema");
  }
  const transactionId = lowerDigest(value.transaction_id, "lifecycle journal transaction");
  const providerId = lowerDigest(value.provider_id, "lifecycle journal provider");
  const manifestId = lowerDigest(value.manifest_id, "lifecycle journal manifest");
  const blobDigest = lowerDigest(value.blob_digest, "lifecycle journal blob");
  const controllingReceipt = lowerDigest(
    value.controlling_receipt_event_id,
    "lifecycle journal receipt",
  );
  const expectedPaths = value.files.length === 1
    ? [`blobs/${blobDigest}`]
    : [`blobs/${blobDigest}`, `blobs/${blobDigest}.meta.json`];
  const files: LifecycleJournalFile[] = value.files.map((item, index) => {
    if (!exactKeys(item, ["relative_path", "bytes_hex"])
      || item.relative_path !== expectedPaths[index]) {
      fail("lifecycle journal path is outside the closed removal set");
    }
    return {
      relative_path: item.relative_path as string,
      bytes_hex: lowerHex(
        item.bytes_hex,
        "lifecycle journal preimage",
        1,
        (item.relative_path as string).endsWith(".meta.json")
          ? MAXIMUM_ATTRIBUTION_BYTES
          : MAXIMUM_BLOB_BYTES,
      ),
    };
  });
  if (digest(Buffer.from(files[0]!.bytes_hex, "hex")) !== blobDigest) {
    fail("lifecycle journal blob preimage differs from its identifier");
  }
  if (files.length === 2) {
    validateAttribution(
      parseBoundedDeterministicJson(
        Buffer.from(files[1]!.bytes_hex, "hex"),
        MAXIMUM_ATTRIBUTION_BYTES,
        "lifecycle journal attribution preimage",
      ),
      blobDigest,
    );
  }
  const journal: LifecycleJournal = {
    schema: JOURNAL_SCHEMA,
    transaction_id: transactionId,
    provider_id: providerId,
    manifest_id: manifestId,
    blob_digest: blobDigest,
    controlling_receipt_event_id: controllingReceipt,
    files,
  };
  if (journalTransactionId(journal) !== journal.transaction_id) {
    fail("lifecycle journal transaction identifier mismatch");
  }
  return journal;
}

async function readJournal(dataRoot: string): Promise<LifecycleJournal | null> {
  try {
    return validateJournal(parseBoundedDeterministicJson(
      await regularFileBytes(
        join(dataRoot, "ops", "lifecycle-journal.json"),
        MAXIMUM_JOURNAL_BYTES,
        "lifecycle journal",
      ),
      MAXIMUM_JOURNAL_BYTES,
      "lifecycle journal",
    ));
  } catch (error) {
    if (isObject(error) && error.code === "ENOENT") return null;
    throw error;
  }
}

async function recoverJournal(
  dataRoot: string,
  providerId: string,
  manifestId: string,
  objects: ReadonlyMap<string, LifecycleStateObject>,
): Promise<NodeLifecycleReport["recovery_status"]> {
  const journal = await readJournal(dataRoot);
  if (journal === null) return "none";
  if (journal.provider_id !== providerId || journal.manifest_id !== manifestId) {
    fail("lifecycle journal selector differs from this pass");
  }
  const cached = objects.get(journal.blob_digest);
  const committed = cached?.last_complete_check_result === "purged"
    && cached.controlling_receipt_event_id === journal.controlling_receipt_event_id;
  const targets: { destination: string; preimage: Uint8Array; current: Uint8Array | null }[] = [];
  for (const item of journal.files) {
    const destination = join(dataRoot, item.relative_path);
    const preimage = new Uint8Array(Buffer.from(item.bytes_hex, "hex"));
    let current: Uint8Array | null = null;
    try {
      current = await regularFileBytes(
        destination,
        item.relative_path.endsWith(".meta.json")
          ? MAXIMUM_ATTRIBUTION_BYTES
          : MAXIMUM_BLOB_BYTES,
        "lifecycle recovery target",
      );
    } catch (error) {
      if (!isObject(error) || error.code !== "ENOENT") throw error;
    }
    if (current !== null && !Buffer.from(current).equals(Buffer.from(preimage))) {
      fail("lifecycle recovery target changed after journal preparation");
    }
    targets.push({ destination, preimage, current });
  }
  // All targets are checked before the first restore or unlink.
  for (const target of targets) {
    if (committed) {
      if (target.current !== null) await unlink(target.destination);
    } else if (target.current === null) {
      await atomicPrivateWrite(target.destination, target.preimage);
    }
  }
  await syncDirectory(join(dataRoot, "blobs"));
  await unlink(join(dataRoot, "ops", "lifecycle-journal.json"));
  await syncDirectory(join(dataRoot, "ops"));
  return committed ? "completed_commit" : "restored_preimage";
}

async function writeJournal(
  dataRoot: string,
  providerId: string,
  manifestId: string,
  managed: ManagedObject,
  exact: ExactManagedBytes,
): Promise<void> {
  const files: LifecycleJournalFile[] = [{
    relative_path: `blobs/${managed.blobId}`,
    bytes_hex: Buffer.from(exact.blobBytes).toString("hex"),
  }];
  if (exact.attributionBytes !== null) {
    files.push({
      relative_path: `blobs/${managed.blobId}.meta.json`,
      bytes_hex: Buffer.from(exact.attributionBytes).toString("hex"),
    });
  }
  const base: Omit<LifecycleJournal, "transaction_id"> = {
    schema: JOURNAL_SCHEMA,
    provider_id: providerId,
    manifest_id: manifestId,
    blob_digest: managed.blobId,
    controlling_receipt_event_id: managed.controllingReceiptEventId,
    files,
  };
  const journal: LifecycleJournal = {
    schema: JOURNAL_SCHEMA,
    transaction_id: journalTransactionId(base),
    provider_id: providerId,
    manifest_id: manifestId,
    blob_digest: managed.blobId,
    controlling_receipt_event_id: managed.controllingReceiptEventId,
    files,
  };
  validateJournal(JSON.parse(JSON.stringify(journal)) as JsonValue);
  await atomicPrivateWrite(
    join(dataRoot, "ops", "lifecycle-journal.json"),
    deterministicBytes(journal),
  );
}

async function loadExactEvents(
  dataRoot: string,
  sdk: IonSdk,
  providers: readonly NodeLifecycleProviderBinding[],
): Promise<{
  core: Map<string, Uint8Array>;
  custody: Map<string, Uint8Array>;
  custodyInspections: Map<string, ProfileReferenceInspectionResult>;
}> {
  const directory = join(dataRoot, "events");
  const entries: Dirent[] = [];
  const handle = await opendir(directory);
  let totalEntries = 0;
  try {
    for await (const entry of handle) {
      totalEntries += 1;
      if (totalEntries > MAXIMUM_EVENT_SCAN_ENTRIES) {
        fail("provider event directory exceeds the lifecycle total-entry bound");
      }
      if (!entry.name.endsWith(".cbor")) continue;
      if (entries.length >= MAXIMUM_EVENTS) {
        fail("provider event store exceeds the lifecycle scan bound");
      }
      entries.push(entry);
    }
  } finally {
    await handle.close().catch(() => undefined);
  }
  entries.sort((left, right) => left.name.localeCompare(right.name));
  const core = new Map<string, Uint8Array>();
  const custody = new Map<string, Uint8Array>();
  const custodyInspections = new Map<string, ProfileReferenceInspectionResult>();
  let coreBytes = 0;
  let custodyBytes = 0;
  const isSupportedDevelopmentEvent = (eventId: string, bytes: Uint8Array): boolean => {
    for (const profile of ["ion.dev-namespace@0.2", "ion.dev-namespace@0.3"] as const) {
      try {
        const probe = sdk.profile.reconstruct({
          operation: "profile.reconstruct",
          profile,
          coreInputs: [],
          inputs: [{ label: `lifecycle-non-custody-${eventId}`, bytes }],
        });
        const result = probe.event_results.find((candidate) => candidate.event_id === eventId);
        if (result !== undefined && result.identity_id !== null && result.kind !== null) return true;
      } catch {
        // Try the other closed development profile. If neither parses the
        // exact event, the original inspector failure remains fatal.
      }
    }
    return false;
  };
  for (const entry of entries) {
    const match = /^([0-9a-f]{64})\.cbor$/u.exec(entry.name);
    if (!entry.isFile() || entry.isSymbolicLink?.() || match === null) {
      fail("provider event store contains an invalid event file");
    }
    const bytes = await regularFileBytes(
      join(directory, entry.name),
      MAXIMUM_EVENT_BYTES,
      "provider event",
    );
    if (digest(EVENT_ID_DOMAIN, bytes) !== match[1]) {
      fail("provider event filename differs from its exact EventId bytes");
    }
    let inspection: ProfileReferenceInspectionResult;
    try {
      inspection = sdk.profile.inspectReferences({
        operation: "profile.inspect-references",
        input: { label: `lifecycle-inspect-${match[1]}`, bytes },
      });
    } catch (error) {
      // The ADR 0018 reference inspector intentionally excludes the two
      // development profiles that this host also stores. Exclude them only
      // after their own real reducer parses the exact bytes; metadata is not a
      // lifecycle authority or profile classifier.
      if (isSupportedDevelopmentEvent(match[1], bytes)) continue;
      throw error;
    }
    if (inspection.profile === "ion.core@0.0" || inspection.profile === "ion.core@0.1") {
      if (core.size >= MAXIMUM_CORE_EVENTS
        || coreBytes + bytes.byteLength > MAXIMUM_CORE_BYTES) {
        fail("Core evidence exceeds the lifecycle reconstruction bound");
      }
      core.set(match[1], bytes);
      coreBytes += bytes.byteLength;
    } else if (inspection.profile === "ion.custody@0.2") {
      if (custody.size >= MAXIMUM_CUSTODY_EVENTS
        || custodyBytes + bytes.byteLength > MAXIMUM_CUSTODY_BYTES) {
        fail("custody evidence exceeds the lifecycle reconstruction bound");
      }
      custody.set(match[1], bytes);
      custodyInspections.set(match[1], inspection);
      custodyBytes += bytes.byteLength;
    }
  }
  for (const provider of providers) {
    const bytes = new Uint8Array(provider.binding.identityGenesisBytes);
    const eventId = digest(EVENT_ID_DOMAIN, bytes);
    const existing = core.get(eventId);
    if (existing !== undefined && !Buffer.from(existing).equals(Buffer.from(bytes))) {
      fail("provider service genesis conflicts with stored exact Core evidence");
    }
    if (existing === undefined) {
      if (core.size >= MAXIMUM_CORE_EVENTS
        || coreBytes + bytes.byteLength > MAXIMUM_CORE_BYTES) {
        fail("Core evidence exceeds the lifecycle reconstruction bound");
      }
      core.set(eventId, bytes);
      coreBytes += bytes.byteLength;
    }
  }
  return { core, custody, custodyInspections };
}

function reconstructManaged(
  reconstruction: Custody02ReconstructionResult,
  inspections: ReadonlyMap<string, ProfileReferenceInspectionResult>,
  providerId: string,
  manifestId: string,
): ManagedObject[] {
  const authoritative = new Map(reconstruction.event_results
    .filter((result) => result.authoritative === true && result.event_id !== null)
    .map((result) => [result.event_id!, result]));
  const unsafeOwnBlobs = new Set<string>();
  for (const result of reconstruction.event_results) {
    if (result.authoritative === true || result.event_id === null) continue;
    const inspection = inspections.get(result.event_id);
    if (inspection === undefined
      || !inspection.provider_refs.some((reference) =>
        reference.relation === "receipt_provider" && reference.provider_id === providerId)) continue;
    for (const reference of inspection.object_refs) {
      if (reference.relation === "custodied_object" && reference.object_kind === "blob") {
        unsafeOwnBlobs.add(reference.object_id);
      }
    }
  }
  const requests = new Map(reconstruction.requests
    .filter((request) => authoritative.get(request.event_id)?.kind === "availability.request")
    .map((request) => [request.event_id, request]));
  const ownByBlob = new Map<string, typeof reconstruction.receipts[number][]>();
  for (const receipt of reconstruction.receipts) {
    if (receipt.provider_id !== providerId
      || authoritative.get(receipt.event_id)?.kind !== "custody.receipt") continue;
    const request = requests.get(receipt.request_event_id);
    if (request === undefined
      || request.object_kind !== "blob"
      || request.object_id !== receipt.object_id
      || request.byte_length !== receipt.byte_length) continue;
    const receipts = ownByBlob.get(receipt.object_id) ?? [];
    receipts.push(receipt);
    ownByBlob.set(receipt.object_id, receipts);
  }
  const managed: ManagedObject[] = [];
  for (const [blobId, receipts] of ownByBlob) {
    if (unsafeOwnBlobs.has(blobId)) continue;
    if (!receipts.some((receipt) => receipt.manifest_id === manifestId)) continue;
    if (new Set(receipts.map((receipt) => receipt.byte_length)).size !== 1) continue;
    const controlling = [...receipts].sort((left, right) =>
      left.retention_end_ms - right.retention_end_ms
      || left.event_id.localeCompare(right.event_id)).at(-1)!;
    managed.push({
      blobId,
      byteLength: controlling.byte_length,
      retentionEndMs: controlling.retention_end_ms,
      controllingReceiptEventId: controlling.event_id,
    });
  }
  return managed.sort((left, right) => left.blobId.localeCompare(right.blobId));
}

async function reconstructLifecycleView(options: {
  dataRoot: string;
  sdk: IonSdk;
  providerId: string;
  manifestId: string;
  providerBindings: readonly NodeLifecycleProviderBinding[];
}): Promise<ManagedObject[]> {
  if (options.providerBindings.length > MAXIMUM_PROVIDER_BINDINGS) {
    fail("custody provider evidence exceeds the profile binding bound");
  }
  if (!options.providerBindings.some((provider) =>
    provider.providerId === options.providerId && provider.manifestId === options.manifestId)) {
    fail("selected provider and manifest lack exact local signed evidence");
  }
  const events = await loadExactEvents(options.dataRoot, options.sdk, options.providerBindings);
  const reconstruction = options.sdk.profile.reconstruct({
    operation: "profile.reconstruct",
    profile: "ion.custody@0.2",
    coreInputs: [...events.core.entries()].sort(([left], [right]) => left.localeCompare(right))
      .map(([eventId, bytes]) => ({ label: `lifecycle-core-${eventId}`, bytes })),
    inputs: [...events.custody.entries()].sort(([left], [right]) => left.localeCompare(right))
      .map(([eventId, bytes]) => ({ label: `lifecycle-custody-${eventId}`, bytes })),
    providerBindings: options.providerBindings.map((provider) => provider.binding),
  });
  if (reconstruction.profile !== "ion.custody@0.2") {
    fail("SDK returned an unexpected lifecycle reconstruction profile");
  }
  return reconstructManaged(
    reconstruction,
    events.custodyInspections,
    options.providerId,
    options.manifestId,
  );
}

async function purgeManagedBlob(options: {
  dataRoot: string;
  providerId: string;
  manifestId: string;
  managed: ManagedObject;
  exact: ExactManagedBytes;
  observedAtMs: number;
  objects: Map<string, LifecycleStateObject>;
}): Promise<void> {
  await writeJournal(
    options.dataRoot,
    options.providerId,
    options.manifestId,
    options.managed,
    options.exact,
  );
  if (options.exact.attributionBytes !== null) await unlink(options.exact.attributionPath);
  await unlink(options.exact.blobPath);
  await syncDirectory(join(options.dataRoot, "blobs"));
  options.objects.set(options.managed.blobId, {
    blob_digest: options.managed.blobId,
    last_complete_check_ms: options.observedAtMs,
    last_complete_check_result: "purged",
    controlling_receipt_event_id: options.managed.controllingReceiptEventId,
  });
  await writeState(options.dataRoot, options.objects);
  await unlink(join(options.dataRoot, "ops", "lifecycle-journal.json"));
  await syncDirectory(join(options.dataRoot, "ops"));
}

function makeReport(options: {
  providerId: string;
  manifestId: string;
  mode: LifecycleMode;
  observedAtMs: number;
  controlStatus: NodeLifecycleReport["control_status"];
  recoveryStatus: NodeLifecycleReport["recovery_status"];
  managed?: number;
  checked?: number;
  integrityFailed?: number;
  purgeEligible?: number;
  purged?: number;
}): NodeLifecycleReport {
  return {
    schema: REPORT_SCHEMA,
    provider_id: options.providerId,
    manifest_id: options.manifestId,
    mode: options.mode,
    observed_at_ms: options.observedAtMs,
    managed: options.managed ?? 0,
    checked: options.checked ?? 0,
    integrity_failed: options.integrityFailed ?? 0,
    purge_eligible: options.purgeEligible ?? 0,
    purged: options.purged ?? 0,
    control_status: options.controlStatus,
    recovery_status: options.recoveryStatus,
    limitations: LIMITATIONS,
  };
}

async function writeReport(dataRoot: string, report: NodeLifecycleReport): Promise<void> {
  await atomicPrivateWrite(
    join(dataRoot, "ops", "lifecycle-report.json"),
    deterministicBytes(report),
  );
}

/** Parse the closed, opt-in startup trigger. Undefined means no pass requested. */
export function parseNodeLifecycleObservedAt(value: string | undefined): number | null {
  if (value === undefined) return null;
  if (!/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    fail("ION_NODE_LIFECYCLE_OBSERVED_AT_MS must be canonical unsigned decimal text");
  }
  return safeInteger(Number(value), "ION_NODE_LIFECYCLE_OBSERVED_AT_MS");
}

/** Host-local run-loop switch. It does not alter the lifecycle control schema. */
export function parseNodeLifecycleSchedulerEnabled(value: string | undefined): boolean {
  if (value === undefined || value === "disabled") return false;
  if (value === "enabled") return true;
  fail("ION_NODE_LIFECYCLE_SCHEDULER must be enabled or disabled");
}

/**
 * Disabled, missing, or invalid controls are revisited at the one-minute
 * minimum so an operator can safely enable or repair them without restarting.
 */
export async function nodeLifecycleScheduleDelay(dataRoot: string): Promise<number> {
  const { control, status } = await readControl(resolve(dataRoot));
  return status === "valid" && control.mode !== "disabled"
    ? control.check_interval_ms
    : MINIMUM_INTERVAL_MS;
}

/** Abortable bounded wait, chunked below Node's maximum timer delay. */
export async function waitForNodeLifecycleDelay(
  delayMs: number,
  signal: AbortSignal,
): Promise<boolean> {
  let remaining = safeInteger(
    delayMs,
    "lifecycle scheduler delay",
    MINIMUM_INTERVAL_MS,
    MAXIMUM_INTERVAL_MS,
  );
  const maximumTimerDelayMs = 2_147_000_000;
  while (remaining > 0) {
    if (signal.aborted) return false;
    const chunk = Math.min(remaining, maximumTimerDelayMs);
    const elapsed = await new Promise<boolean>((resolvePromise) => {
      let timer: ReturnType<typeof setTimeout>;
      const onAbort = (): void => {
        clearTimeout(timer);
        signal.removeEventListener("abort", onAbort);
        resolvePromise(false);
      };
      timer = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolvePromise(true);
      }, chunk);
      signal.addEventListener("abort", onAbort, { once: true });
      if (signal.aborted) onAbort();
    });
    if (!elapsed) return false;
    remaining -= chunk;
  }
  return true;
}

/**
 * Serialize recurring callbacks by awaiting every pass before another wait.
 * Any timer, clock, or pass failure invokes one fail-closed callback and stops.
 */
export async function runNodeLifecycleSchedulerLoop(
  hooks: NodeLifecycleSchedulerHooks,
): Promise<void> {
  while (true) {
    try {
      const delayMs = safeInteger(
        await hooks.nextDelayMs(),
        "lifecycle scheduler delay",
        MINIMUM_INTERVAL_MS,
        MAXIMUM_INTERVAL_MS,
      );
      if (!await hooks.wait(delayMs)) return;
      const observedAtMs = safeInteger(hooks.nowMs(), "lifecycle scheduler observed time");
      const report = await hooks.runPass(observedAtMs);
      hooks.onPass(report, delayMs);
    } catch {
      hooks.onFailure();
      return;
    }
  }
}

export async function hasNodeLifecycleJournal(dataRoot: string): Promise<boolean> {
  return pathPresent(join(resolve(dataRoot), "ops", "lifecycle-journal.json"));
}

/**
 * Execute one explicit provider-clock pass. This function has no lock of its
 * own: the Node host must call it only from FilesystemStore.mutate.
 */
export async function runNodeLifecyclePass(options: {
  dataRoot: string;
  observedAtMs: number;
  providerId: string;
  manifestId: string;
  sdk: IonSdk;
  loadProviderBindings: () => Promise<readonly NodeLifecycleProviderBinding[]>;
}): Promise<NodeLifecycleReport> {
  const dataRoot = resolve(options.dataRoot);
  const observedAtMs = safeInteger(options.observedAtMs, "observed_at_ms");
  const providerId = lowerDigest(options.providerId, "provider_id");
  const manifestId = lowerDigest(options.manifestId, "manifest_id");
  await cleanupInactiveLifecycleTemps(dataRoot);
  const { control, status: controlStatus } = await readControl(dataRoot);
  if (controlStatus === "control_invalid") {
    const report = makeReport({
      providerId,
      manifestId,
      mode: "disabled",
      observedAtMs,
      controlStatus,
      recoveryStatus: await pathPresent(join(dataRoot, "ops", "lifecycle-journal.json"))
        ? "required"
        : "none",
    });
    await writeReport(dataRoot, report);
    return report;
  }
  const state = await readState(dataRoot);
  const objects = new Map(state.objects.map((item) => [item.blob_digest, item]));
  const recoveryStatus = await recoverJournal(dataRoot, providerId, manifestId, objects);
  if (control.mode === "disabled") {
    const report = makeReport({
      providerId,
      manifestId,
      mode: "disabled",
      observedAtMs,
      controlStatus,
      recoveryStatus,
    });
    await writeReport(dataRoot, report);
    return report;
  }

  const providerBindings = await options.loadProviderBindings();
  const managedObjects = await reconstructLifecycleView({
    dataRoot,
    sdk: options.sdk,
    providerId,
    manifestId,
    providerBindings,
  });
  let checked = 0;
  let integrityFailed = 0;
  let purgeEligible = 0;
  let purged = 0;
  for (const managed of managedObjects) {
    const previous = objects.get(managed.blobId);
    if (previous?.last_complete_check_result === "purged"
      && previous.controlling_receipt_event_id === managed.controllingReceiptEventId) {
      const blobPresent = await pathPresent(join(dataRoot, "blobs", managed.blobId));
      const attributionPresent = await pathPresent(join(dataRoot, "blobs", `${managed.blobId}.meta.json`));
      if (!blobPresent && !attributionPresent) continue;
      if (!blobPresent) {
        checked += 1;
        integrityFailed += 1;
        objects.set(managed.blobId, {
          blob_digest: managed.blobId,
          last_complete_check_ms: observedAtMs,
          last_complete_check_result: "failed",
          controlling_receipt_event_id: managed.controllingReceiptEventId,
        });
        continue;
      }
    }
    const graceEnd = managed.retentionEndMs + control.purge_grace_ms;
    if (!Number.isSafeInteger(graceEnd)) fail("custody term plus lifecycle grace overflows");
    const eligible = observedAtMs >= graceEnd;
    const due = previous === undefined
      || previous.last_complete_check_result !== "passed"
      || observedAtMs < previous.last_complete_check_ms
      || observedAtMs - previous.last_complete_check_ms >= control.check_interval_ms;
    let exact: ExactManagedBytes | null = null;
    if (due || eligible) {
      checked += 1;
      try {
        exact = await exactManagedBytes(dataRoot, managed.blobId, managed.byteLength);
        objects.set(managed.blobId, {
          blob_digest: managed.blobId,
          last_complete_check_ms: observedAtMs,
          last_complete_check_result: "passed",
          controlling_receipt_event_id: managed.controllingReceiptEventId,
        });
      } catch {
        integrityFailed += 1;
        objects.set(managed.blobId, {
          blob_digest: managed.blobId,
          last_complete_check_ms: observedAtMs,
          last_complete_check_result: "failed",
          controlling_receipt_event_id: managed.controllingReceiptEventId,
        });
        continue;
      }
    }
    if (!eligible) continue;
    purgeEligible += 1;
    if (control.mode !== "enforced") continue;
    if (exact === null) {
      checked += 1;
      try { exact = await exactManagedBytes(dataRoot, managed.blobId, managed.byteLength); }
      catch {
        integrityFailed += 1;
        continue;
      }
    }
    await purgeManagedBlob({
      dataRoot,
      providerId,
      manifestId,
      managed,
      exact,
      observedAtMs,
      objects,
    });
    purged += 1;
  }
  await writeState(dataRoot, objects);
  const report = makeReport({
    providerId,
    manifestId,
    mode: control.mode,
    observedAtMs,
    managed: managedObjects.length,
    checked,
    integrityFailed,
    purgeEligible,
    purged,
    controlStatus,
    recoveryStatus,
  });
  await writeReport(dataRoot, report);
  return report;
}
