#! /usr/bin/env node
// A deliberately small, separate same-project provider-role implementation. Authored
// event validity always crosses the injected @ion-protocol/sdk -> Ion Core WASM
// boundary; provider metadata never enters authored CBOR bytes.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as ed25519Sign,
  verify as ed25519Verify,
} from "node:crypto";
import {
  constants as fsConstants,
  existsSync,
  watch,
  type FSWatcher,
} from "node:fs";
import {
  mkdir,
  lstat,
  open,
  opendir,
  readFile,
  readdir,
  rename,
  stat,
  unlink,
} from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import {
  createIonSdk,
  type IonSdk,
} from "../../../packages/ion-sdk/src/index.ts";
import type {
  Core01EventResult,
  Core01ReconstructionResult,
  Custody02Body,
  Custody02EventResult,
  Custody02ObjectKind,
  Custody02ProviderBindingInput,
  Custody02ReconstructionResult,
  Custody02RequestProjection,
  DevNamespace02EventResult,
  DevNamespace02ReconstructionResult,
  DevNamespace03EventResult,
  DevNamespace03ReconstructionResult,
  Disposition,
  IonWasmBinding,
  Moderation02EventResult,
  Moderation02ReconstructionResult,
} from "../../../packages/ion-sdk/src/types.ts";
import {
  hasNodeLifecycleJournal,
  nodeLifecycleScheduleDelay,
  parseNodeLifecycleObservedAt,
  parseNodeLifecycleSchedulerEnabled,
  runNodeLifecycleSchedulerLoop,
  runNodeLifecyclePass,
  waitForNodeLifecycleDelay,
  type NodeLifecycleReport,
  type NodeLifecycleProviderBinding,
} from "./lifecycle.ts";
import { custodyObjectMatches } from "./custody-object.ts";
import {
  CHRONOLOGICAL_INDEX_LIMITATIONS,
  CHRONOLOGICAL_INDEX_PATH,
  ChronologicalRequestGate,
  chronologicalIndexPageFromOrdered,
  compareChronologicalCandidatesNewestFirst,
  parseChronologicalIndexQuery,
} from "./chronological-index.ts";
import {
  NodeNamespaceAllocationError,
  loadNodeNamespacePolicy,
  prepareNodeNamespaceUsage,
  type NodeNamespaceCharge,
  type NodeNamespacePolicy,
  type PreparedNodeNamespaceUsage,
} from "./namespace-allocation.ts";
import {
  NodeNamespaceTransactionError,
  NodeNamespaceTransactionManager,
  type NodeNamespaceTransactionFile,
  type NodeNamespaceTransactionIntent,
} from "./namespace-transaction.ts";

type FileMetadata = Awaited<ReturnType<typeof lstat>>;

const timingSafeEqual = (createRequire(import.meta.url)("node:crypto") as {
  timingSafeEqual(left: Uint8Array, right: Uint8Array): boolean;
}).timingSafeEqual;

const MAX_EVENT_BYTES = 65_536;
const MAX_PROVIDER_EVENT_METADATA_BYTES = 1024 * 1024;
const MAX_PROVIDER_SERVICE_DOCUMENT_BYTES = 65_536;
const MAX_BLOB_BYTES = 10 * 1024 * 1024;
const MAX_BLOB_ATTRIBUTION_BYTES = 512;
const MAX_BUNDLE_BYTES = 64 * 1024 * 1024;
const MAX_IMPORT_EVENT_BYTES = 16 * 1024 * 1024;
const MAX_EVENTS = 10_000;
const MAX_BLOBS = 10_000;
const MAX_DATA_BYTES = 1024 * 1024 * 1024;
const MAX_REPLAY = 100;
const MAX_CONNECTIONS = 64;
const MAX_CHRONOLOGICAL_REQUESTS_PER_MINUTE = 60;
const MAX_CONCURRENT_CHRONOLOGICAL_REQUESTS = 2;
const MAX_CHRONOLOGICAL_SNAPSHOT_AGE_MS = 30_000;
const MAX_IMPORT_EVENTS = 1_024;
const MAX_JSON_DEPTH = 64;
const MAX_CUSTODY_REQUEST_BYTES = 4_500_000;
const SUBSCRIPTION_WAIT_MS = 25_000;

const MANIFEST_DOMAIN = "ion:provider-manifest:v0";
const RECEIPT_DOMAIN = "ion:relay-receipt:v0";
const CONTINUITY_DOMAIN = "ion:continuity-bundle:v0";
const CONTINUITY_V1_DOMAIN = "ion:continuity-bundle:v1";
const CONTINUITY_V1_MEDIA_TYPE = "application/vnd.ion.continuity-bundle.v1+json";
const NEGOTIATION_DOMAIN = "ion:protocol-negotiation:v0";
const ADMISSION_DOMAIN = "ion:provider-admission:v0";
const ADMISSION_ID_DOMAIN = "ion:provider-admission:id:v0\0";
const STATUS_DOMAIN = "ion:provider-status:v0";
const PROVIDER_ID_DOMAIN = "ion:provider-id:v0\0";
const EVENT_ID_DOMAIN = "ion:event:id:v0\0";
const DEV_NAMESPACE_0_2_ID_DOMAIN = "ion:namespace:id:v0.2\0";
const DEV_NAMESPACE_0_3_ID_DOMAIN = "ion:namespace:id:v0.3\0";
const IDENTITY_ID_DOMAIN = "ion:identity:id:v0\0";
const KEY_FINGERPRINT_DOMAIN = "ion:key:fingerprint:v0\0";
const KEY_ID_DOMAIN = "ion:key:id:v0\0";
const MANIFEST_ID_DOMAIN = "ion:provider-manifest:id:v0\0";
const PROVIDER_IDENTITY_NONCE_DOMAIN = "ion:provider-identity-nonce:v0.2\0";
const EVENT_SIGNATURE_DOMAIN = "ion:event:signature:v0\0";
const CUSTODY_SERVICE_SCHEMA = "ion.custody-service-evidence@0.2";
const CUSTODY_INDEPENDENCE_LIMITATION = "Distinct provider identities and disclosures do not cryptographically prove distinct organisations.";
const ADMISSION_STATEMENT = "provider-local/no identity membership capability validity authority";
const MAX_ADMISSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1_000;
const MAX_ADMISSION_HEADER_BYTES = 32_768;
const MAX_RATE_ENTRIES = 4_096;
const MAX_REVOCATIONS = 512;
const STATUS_TTL_MS = 30_000;
const MAX_CONTINUITY_V1_PROFILE_EVENTS = 256;
const MAX_CONTINUITY_V1_PROFILE_BYTES = 2 * 1024 * 1024;
const MAX_CONTINUITY_V1_CORE_EVENTS = 1_024;
const MAX_CONTINUITY_V1_CORE_BYTES = 16 * 1024 * 1024;
const MAX_CONTINUITY_V1_PROVIDER_BINDINGS = 32;
const MAX_CONTINUITY_V1_BLOBS = 256;
const MAX_CONTINUITY_V1_INLINE_BLOBS = 16;
const MAX_CONTINUITY_V1_INLINE_BLOB_BYTES = 10 * 1024 * 1024;
const MAX_CONTINUITY_V1_JOURNAL_BYTES = 4 * MAX_BUNDLE_BYTES;
const MAX_CONTINUITY_V1_JOURNAL_FILES = 5_000;
const STORED_DISPOSITIONS = new Set<Disposition>([
  "accept_authority_within_scope",
  "accept_without_authority",
  "preserve_conflict",
  "preserve_pending_evidence",
  "preserve_without_semantic_claim",
]);
const ED25519_PKCS8_PREFIX = "302e020100300506032b657004220420";
const ED25519_SPKI_PREFIX = "302a300506032b6570032100";

type JsonPrimitive = null | boolean | number | string;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
type JsonObject = { [key: string]: JsonValue };

interface VerifiedChronologicalCandidate {
  eventId: string;
  observedAtMs: number;
  receipt: JsonObject;
}

interface VerifiedChronologicalCache {
  storeRevision: number;
  watchEpoch: number;
  verifiedAtMs: number;
  candidates: readonly VerifiedChronologicalCandidate[];
}

type DevNamespaceProfile = "ion.dev-namespace@0.2" | "ion.dev-namespace@0.3";
type DevNamespaceEventResult = DevNamespace02EventResult | DevNamespace03EventResult;
type DevNamespaceReconstructionResult =
  | DevNamespace02ReconstructionResult
  | DevNamespace03ReconstructionResult;

const DEV_NAMESPACE_PROFILES: readonly DevNamespaceProfile[] = [
  "ion.dev-namespace@0.2",
  "ion.dev-namespace@0.3",
];

function isDevNamespaceProfile(value: unknown): value is DevNamespaceProfile {
  return value === "ion.dev-namespace@0.2" || value === "ion.dev-namespace@0.3";
}

function namespaceViewKey(profile: DevNamespaceProfile, namespaceId: string): string {
  return `${profile}\0${namespaceId}`;
}

interface SignedDocument<T extends JsonObject> {
  body: T;
  signed_payload_hex: string;
  signature_hex: string;
}

interface EventMetadataV2 extends JsonObject {
  schema_version: "ion-node-provider-event-meta/2";
  event_id: string;
  identity_id: string;
  profile:
    | "ion.core@0.1"
    | "ion.dev-namespace@0.2"
    | "ion.dev-namespace@0.3"
    | "ion.custody@0.2";
  namespace_id: string | null;
  disposition: Disposition;
  authoritative: boolean;
  predecessor_event_id: string | null;
  known_head_event_ids: string[];
}

interface EventMetadataV3 extends JsonObject {
  schema: "ion.provider-event-metadata@3";
  event_id: string;
  profile: InspectedProfile;
  kind: string;
  issuer_identity_id: string | null;
  signing_key_id: string | null;
  signer_sequence: number;
  signer_predecessor_event_id: string | null;
  reference_index: ProfileReferenceInspection;
  identity_id: string;
  namespace_id: null;
  disposition: Disposition;
  authoritative: boolean;
  predecessor_event_id: string | null;
  known_head_event_ids: string[];
}

type EventMetadata = EventMetadataV2 | EventMetadataV3;

function isEventMetadataV3(value: EventMetadata): value is EventMetadataV3 {
  return value.schema === "ion.provider-event-metadata@3";
}

function isCoreMetadata(value: EventMetadata): boolean {
  return value.profile === "ion.core@0.0" || value.profile === "ion.core@0.1";
}

function metadataProfileMatches(value: EventMetadata, profile: VerifiedEvent["profile"]): boolean {
  return profile === "ion.core@0.1" ? isCoreMetadata(value) : value.profile === profile;
}

interface PortableEvent extends JsonObject {
  event_id: string;
  event_cbor_hex: string;
  predecessor_event_id: string | null;
  source_relay_receipt: JsonValue;
}

interface PortableBundleBody extends JsonObject {
  identity_id: string;
  events: PortableEvent[];
  provider_observed_head_event_ids: string[];
}

interface PortableBundle extends JsonObject {
  body: PortableBundleBody;
  source_manifest: JsonObject;
  signed_payload_hex: string;
  signature_hex: string;
}

type ContinuityV1Profile = "ion.custody@0.2" | "ion.moderation@0.2";
type InspectedProfile = "ion.core@0.0" | "ion.core@0.1" | ContinuityV1Profile;
type ContinuityV1Role = "semantic" | "chain_witness" | "core_authority" | "referenced_subject";

interface ProfileSemanticEventRef extends JsonObject {
  relation: string;
  event_id: string;
}

interface ProfileObjectRef extends JsonObject {
  relation: string;
  object_kind: "event" | "blob" | "dependency_typed";
  object_id: string;
  byte_length: number | null;
}

interface ProfileProviderRef extends JsonObject {
  relation: string;
  provider_id: string;
  manifest_id: string | null;
}

interface ProfileOpaqueDigestRef extends JsonObject {
  relation: string;
  digest: string;
}

interface ProfileReferenceInspection extends JsonObject {
  schema: "profile.inspect-references@1";
  input_label: string;
  event_id: string;
  wire_version: "0.0";
  profile: InspectedProfile;
  kind: string;
  issuer_identity_id: string | null;
  signing_key_id: string | null;
  signer_sequence: number;
  signer_predecessor_event_id: string | null;
  capability_proof_event_ids: string[];
  semantic_event_refs: ProfileSemanticEventRef[];
  object_refs: ProfileObjectRef[];
  provider_refs: ProfileProviderRef[];
  opaque_digest_refs: ProfileOpaqueDigestRef[];
  authority: "not_evaluated";
}

interface ContinuityV1ExportRequest extends JsonObject {
  schema: "ion.continuity-export-request@1";
  anchor_identity_id: string;
  seed_event_ids: string[];
  reverse_lineage_event_ids: string[];
  selected_profiles: ContinuityV1Profile[];
  inline_blob_ids: string[];
}

interface ContinuityV1Event extends JsonObject {
  event_id: string;
  event_cbor_hex: string;
  role: ContinuityV1Role;
  reference_index: ProfileReferenceInspection;
}

interface ContinuityV1ProviderBinding extends JsonObject {
  provider_id: string;
  manifest_id: string;
  signed_manifest_payload_hex: string;
  manifest_signature_hex: string;
  identity_genesis_cbor_hex: string;
}

interface ContinuityV1Blob extends JsonObject {
  blob_id: string;
  byte_length: number;
  mode: "referenced_only" | "inline_exact" | "unavailable_at_export";
  bytes_hex: string | null;
}

interface ContinuityV1SectionProviderRef extends JsonObject {
  provider_id: string;
  manifest_id: string;
}

interface ContinuityV1SectionObjectRef extends JsonObject {
  object_kind: "event" | "blob";
  object_id: string;
  byte_length: number;
}

interface ContinuityV1Section extends JsonObject {
  profile: ContinuityV1Profile;
  semantic_event_ids: string[];
  chain_witness_event_ids: string[];
  core_authority_event_ids: string[];
  involved_identity_ids: string[];
  provider_binding_refs: ContinuityV1SectionProviderRef[];
  object_refs: ContinuityV1SectionObjectRef[];
}

interface ContinuityV1Body extends JsonObject {
  schema: "ion.continuity-bundle@1";
  export_request: ContinuityV1ExportRequest;
  events: ContinuityV1Event[];
  provider_bindings: ContinuityV1ProviderBinding[];
  blobs: ContinuityV1Blob[];
  sections: ContinuityV1Section[];
  source_manifest_id: string;
  completeness: "complete";
  limitations: [
    "chain_witnesses_may_correlate_unrelated_public_claims",
    "not_globally_complete",
  ];
}

interface ContinuityV1Bundle extends JsonObject {
  body: ContinuityV1Body;
  source_manifest: JsonObject;
  signed_payload_hex: string;
  signature_hex: string;
}

interface ContinuityV1SnapshotEvent {
  eventId: string;
  bytes: Uint8Array;
  inspection: ProfileReferenceInspection;
  identityId: string;
  storedMetadata: EventMetadataV3 | null;
}

interface ContinuityV1Snapshot {
  events: Map<string, ContinuityV1SnapshotEvent>;
  providers: OwnedCustodyProvider[];
  blobs: Map<string, Uint8Array>;
}

interface ContinuityV1Closure {
  request: ContinuityV1ExportRequest;
  roles: Map<string, ContinuityV1Role>;
  events: Map<string, ContinuityV1SnapshotEvent>;
  providers: OwnedCustodyProvider[];
  blobs: ContinuityV1Blob[];
  sections: ContinuityV1Section[];
  metadata: Map<string, EventMetadataV3>;
}

type ContinuityV1ErrorCode =
  | "request_invalid"
  | "event_unavailable"
  | "reverse_lineage_unconnected"
  | "reference_inspection_failed"
  | "metadata_upgrade_required"
  | "evidence_incomplete"
  | "closure_bound_exceeded"
  | "checkpoint_required"
  | "provider_evidence_invalid_or_conflicting"
  | "blob_invalid_or_unavailable"
  | "source_attribution_invalid"
  | "bundle_noncanonical"
  | "bundle_version_unsupported"
  | "profile_version_unsupported"
  | "downgrade_refused"
  | "reconstruction_mismatch"
  | "persistence_failed";

interface VerifiedEvent {
  eventId: string;
  identityId: string;
  profile:
    | "ion.core@0.1"
    | "ion.dev-namespace@0.2"
    | "ion.dev-namespace@0.3"
    | "ion.custody@0.2"
    | "ion.moderation@0.2";
  namespaceId: string | null;
  disposition: Disposition;
  authoritative: boolean;
  knownHeadEventIds: string[];
}

interface PreparedImport {
  event: PortableEvent;
  bytes: Uint8Array;
  verified: VerifiedEvent;
}

interface SourceReceiptContext {
  receipt: JsonValue;
  providerId: string;
  publicKeyHex: string;
}

interface AdmissionQuota extends JsonObject {
  max_requests_per_window: number;
  window_seconds: number;
  max_events: number;
  max_blobs: number;
  max_write_bytes: number;
}

interface AdmissionBody extends JsonObject {
  schema: "ion.provider-admission@0.1";
  provider_id: string;
  identity_id: string;
  bearer_secret_sha256: string;
  not_before_ms: number;
  expires_at_ms: number;
  allowed_routes: string[];
  quota: AdmissionQuota;
  statement: string;
}

interface AdmissionContext {
  admissionId: string;
  body: AdmissionBody;
}

interface OpsControl {
  schema: "ion.provider-ops-control/1";
  mode: "normal" | "read_only" | "draining";
  revoked_admission_ids: string[];
}

interface UsageRecord extends JsonObject {
  schema: "ion.provider-admission-usage/1";
  admission_id: string;
  events: number;
  blobs: number;
  imports: number;
  write_bytes: number;
  updated_at_ms: number;
}

interface UsageReservation {
  path: string;
  previous: Uint8Array | null;
}

interface FileMutation {
  path: string;
  previous: Uint8Array | null;
}

interface PreparedEventMutation extends NodeNamespaceTransactionFile {}

interface CustodyServiceEvidence extends JsonObject {
  schema: "ion.custody-service-evidence@0.2";
  provider_id: string;
  manifest: JsonObject;
  identity_genesis_cbor_hex: string;
}

interface OwnedCustodyProvider {
  evidence: CustodyServiceEvidence;
  providerId: string;
  manifestId: string;
  endpoint: string;
  publicKey: Uint8Array;
  manifestPayload: Uint8Array;
  manifestSignature: Uint8Array;
  genesisBytes: Uint8Array;
}

interface CustodyIdentity {
  genesisBytes: Uint8Array;
  genesisEventId: string;
  identityId: string;
  rootKeyId: string;
}

interface CustodyReceiptRequest extends JsonObject {
  schema: "ion.custody-receipt-request@0.2";
  request_event_cbor_hex: string;
  core_evidence_cbor_hex: string[];
}

interface CustodyReleaseRequest extends JsonObject {
  schema: "ion.custody-release-request@0.2";
  request_event_cbor_hex: string;
  receipt_event_cbor_hex: string;
  core_evidence_cbor_hex: string[];
  reason: "requested" | "term_ended" | "provider_policy";
}

interface CustodyAuditRequest extends JsonObject {
  schema: "ion.custody-audit-request@0.2";
  request_event_cbor_hex: string;
  receipt_event_cbor_hex: string;
  core_evidence_cbor_hex: string[];
  custodian_provider_evidence: CustodyServiceEvidence;
  challenge_nonce_hex: string;
}

interface CustodyRepairRequest extends JsonObject {
  schema: "ion.custody-repair-request@0.2";
  request_event_cbor_hex: string;
  failed_receipt_event_cbor_hex: string;
  surviving_receipt_event_cbor_hex: string;
  failed_audit_event_cbor_hex: string;
  core_evidence_cbor_hex: string[];
  failed_provider_evidence: CustodyServiceEvidence;
  surviving_provider_evidence: CustodyServiceEvidence;
  auditor_provider_evidence: CustodyServiceEvidence;
}

interface CustodyStagedFile {
  path: string;
  bytes: Uint8Array;
  commitMarker: boolean;
}

interface ContinuityV1StagedFile {
  path: string;
  bytes: Uint8Array;
  previous: Uint8Array | null;
  commitRank: -1 | 0 | 1 | 2;
}

interface ContinuityV1JournalFile extends JsonObject {
  relative_path: string;
  previous_bytes_hex: string | null;
  target_bytes_hex: string;
  commit_rank: -1 | 0 | 1 | 2;
}

interface ContinuityV1Journal extends JsonObject {
  schema: "ion.continuity-import-transaction@1";
  transaction_id: string;
  files: ContinuityV1JournalFile[];
}

function custodyEventResult(
  reconstruction: Custody02ReconstructionResult,
  eventId: string,
): Custody02EventResult {
  const result = reconstruction.event_results.find((candidate) => candidate.event_id === eventId);
  if (result === undefined
    || result.disposition !== "accept_authority_within_scope"
    || !result.authoritative
    || result.identity_id === null
    || result.kind === null) {
    throw new Error(`custody event ${eventId} is not authoritative (${result?.reason ?? "absent"})`);
  }
  return result;
}

function custodyRequestProjection(
  reconstruction: Custody02ReconstructionResult,
  eventId: string,
): Custody02RequestProjection {
  custodyEventResult(reconstruction, eventId);
  const request = reconstruction.requests.find((candidate) => candidate.event_id === eventId);
  if (request === undefined) throw new Error("custody request projection is unavailable");
  if (request.funding_kind === "sponsor" || request.sponsor_or_contract !== null) {
    throw new Error("Preview custody routes do not implement sponsor settlement");
  }
  return request;
}

function decodeCustodyEvent(label: string, value: unknown): { eventId: string; bytes: Uint8Array } {
  if (!isLowerHex(value) || value.length === 0 || value.length > MAX_EVENT_BYTES * 2) {
    throw new Error(`${label} violates the event encoding bound`);
  }
  const bytes = Buffer.from(value, "hex");
  return { eventId: sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes), bytes };
}

function decodeCustodyCoreEvidence(value: unknown): Uint8Array[] {
  if (!Array.isArray(value) || value.length > 88) {
    throw new Error("custody Core evidence exceeds the Core input bound");
  }
  let previous: string | null = null;
  return value.map((candidate, index) => {
    const decoded = decodeCustodyEvent(`core_evidence[${index}]`, candidate);
    if (previous !== null && previous >= decoded.eventId) {
      throw new Error("custody Core evidence must be strictly EventId-sorted");
    }
    previous = decoded.eventId;
    return decoded.bytes;
  });
}

function parseCustodyReceiptRequest(value: JsonValue): CustodyReceiptRequest {
  if (!isRecord(value)
    || !exactKeys(value, ["schema", "request_event_cbor_hex", "core_evidence_cbor_hex"])
    || value.schema !== "ion.custody-receipt-request@0.2"
    || !Array.isArray(value.core_evidence_cbor_hex)) {
    throw new Error("custody receipt request violates its closed schema");
  }
  return value as CustodyReceiptRequest;
}

function parseCustodyReleaseRequest(value: JsonValue): CustodyReleaseRequest {
  if (!isRecord(value)
    || !exactKeys(value, [
      "schema", "request_event_cbor_hex", "receipt_event_cbor_hex",
      "core_evidence_cbor_hex", "reason",
    ])
    || value.schema !== "ion.custody-release-request@0.2"
    || !Array.isArray(value.core_evidence_cbor_hex)
    || (value.reason !== "requested"
      && value.reason !== "term_ended"
      && value.reason !== "provider_policy")) {
    throw new Error("custody release request violates its closed schema");
  }
  return value as CustodyReleaseRequest;
}

function parseCustodyAuditRequest(value: JsonValue): CustodyAuditRequest {
  if (!isRecord(value)
    || !exactKeys(value, [
      "schema", "request_event_cbor_hex", "receipt_event_cbor_hex",
      "core_evidence_cbor_hex", "custodian_provider_evidence", "challenge_nonce_hex",
    ])
    || value.schema !== "ion.custody-audit-request@0.2"
    || !Array.isArray(value.core_evidence_cbor_hex)
    || !isRecord(value.custodian_provider_evidence)
    || !isLowerHex(value.challenge_nonce_hex, 32)) {
    throw new Error("custody audit request violates its closed schema");
  }
  return value as CustodyAuditRequest;
}

function parseCustodyRepairRequest(value: JsonValue): CustodyRepairRequest {
  if (!isRecord(value)
    || !exactKeys(value, [
      "schema", "request_event_cbor_hex", "failed_receipt_event_cbor_hex",
      "surviving_receipt_event_cbor_hex", "failed_audit_event_cbor_hex",
      "core_evidence_cbor_hex", "failed_provider_evidence",
      "surviving_provider_evidence", "auditor_provider_evidence",
    ])
    || value.schema !== "ion.custody-repair-request@0.2"
    || !Array.isArray(value.core_evidence_cbor_hex)
    || !isRecord(value.failed_provider_evidence)
    || !isRecord(value.surviving_provider_evidence)
    || !isRecord(value.auditor_provider_evidence)) {
    throw new Error("custody repair request violates its closed schema");
  }
  return value as CustodyRepairRequest;
}

function custodyObjectMaximum(kind: Custody02ObjectKind): number {
  return kind === "event" ? MAX_EVENT_BYTES : MAX_BLOB_BYTES;
}

async function readLocalCustodyObject(
  sdk: IonSdk,
  path: string,
  kind: Custody02ObjectKind,
  objectId: string,
  expectedLength: number,
): Promise<Uint8Array> {
  const maximum = custodyObjectMaximum(kind);
  if (!isDigest(objectId) || !Number.isSafeInteger(expectedLength)
      || expectedLength < 1 || expectedLength > maximum) {
    throw new Error("custody object violates the host bound");
  }
  let handle;
  try {
    handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch {
    throw new Error("custody object is not locally retrievable");
  }
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size !== expectedLength || before.size > maximum) {
      throw new Error("custody object bytes do not match the signed request");
    }
    const bytes = Buffer.alloc(expectedLength);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const result = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (result.bytesRead === 0) throw new Error("custody object changed while being read");
      offset += result.bytesRead;
    }
    const trailing = await handle.read(Buffer.alloc(1), 0, 1, bytes.byteLength);
    const after = await handle.stat();
    if (trailing.bytesRead !== 0
        || after.size !== before.size || after.dev !== before.dev || after.ino !== before.ino) {
      throw new Error("custody object changed while being read");
    }
    if (!custodyObjectMatches(sdk, kind, objectId, bytes)) {
      throw new Error("custody object bytes do not match the signed request");
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

async function readBoundedRegularFile(
  path: string,
  maximum: number,
  label: string,
): Promise<Uint8Array> {
  let handle;
  try { handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW); }
  catch { throw new Error(`${label} is unavailable`); }
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size < 1 || before.size > maximum) {
      throw new Error(`${label} is not a bounded regular file`);
    }
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const read = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (read.bytesRead === 0) throw new Error(`${label} changed while being read`);
      offset += read.bytesRead;
    }
    const trailing = await handle.read(Buffer.alloc(1), 0, 1, bytes.byteLength);
    const after = await handle.stat();
    if (trailing.bytesRead !== 0
      || after.size !== before.size || after.dev !== before.dev || after.ino !== before.ino) {
      throw new Error(`${label} changed while being read`);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

async function fetchLoopbackCustodyObject(
  sdk: IonSdk,
  endpoint: string,
  kind: Custody02ObjectKind,
  objectId: string,
  expectedLength: number,
): Promise<Uint8Array> {
  const match = /^http:\/\/(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})\/?$/u.exec(endpoint);
  if (match === null || Number(match[1]) > 65_535) {
    throw new Error("Preview custody retrieval rejects non-loopback endpoints");
  }
  if (!isDigest(objectId) || !Number.isSafeInteger(expectedLength)
      || expectedLength < 1 || expectedLength > custodyObjectMaximum(kind)) {
    throw new Error("custody source object violates the host bound");
  }
  const objectRoute = kind === "event" ? "events" : "blobs";
  const expectedMediaType = kind === "event"
    ? "application/ion-event+cbor"
    : "application/octet-stream";
  const url = `${endpoint.replace(/\/$/u, "")}/v0/${objectRoute}/${objectId}`;
  return new Promise<Uint8Array>((resolvePromise, rejectPromise) => {
    let settled = false;
    let responseRef: any = null;
    let call: any = null;
    const absoluteTimeout = setTimeout(() => {
      responseRef?.destroy();
      call?.destroy();
      reject(new Error("custody source request exceeded the absolute deadline"));
    }, 10_000);
    const reject = (error: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(absoluteTimeout);
      rejectPromise(error);
    };
    try {
      call = httpRequest(url, { method: "GET", headers: { connection: "close" } }, (response: any) => {
        responseRef = response;
        const fail = (message: string): void => {
          response.destroy();
          reject(new Error(message));
        };
        if (response.statusCode !== 200) { fail("custody source did not return the requested object"); return; }
        if ((response.headers["content-type"] ?? "").split(";", 1)[0] !== expectedMediaType) {
          fail("custody source media type differs from the signed object kind"); return;
        }
        if (response.headers["transfer-encoding"] !== undefined) {
          fail("custody source transfer encoding is unsupported"); return;
        }
        const contentLength = response.headers["content-length"];
        if (typeof contentLength !== "string" || contentLength !== String(expectedLength)) {
          fail("custody source Content-Length differs from the signed claim"); return;
        }
        const chunks: Uint8Array[] = [];
        let total = 0;
        response.on("data", (chunk: Uint8Array) => {
          if (settled) return;
          const bytes = Buffer.from(chunk);
          total += bytes.byteLength;
          if (total > expectedLength) { fail("custody source exceeded the signed length"); return; }
          chunks.push(bytes);
        });
        response.on("error", () => reject(new Error("custody source response failed")));
        response.on("end", () => {
          if (settled) return;
          const bytes = Buffer.concat(chunks);
          if (bytes.byteLength !== expectedLength
              || !custodyObjectMatches(sdk, kind, objectId, bytes)) {
            reject(new Error("custody source bytes differ from the signed object identifier"));
            return;
          }
          settled = true;
          clearTimeout(absoluteTimeout);
          resolvePromise(bytes);
        });
      });
    } catch (error) {
      reject(error instanceof Error ? error : new Error("custody source request setup failed"));
      return;
    }
    call.setTimeout(10_000, () => call.destroy(new Error("custody source request timed out")));
    call.on("error", () => reject(new Error("custody source request failed")));
    call.end();
  });
}

class HttpFailure extends Error {
  readonly status: number;
  readonly retryAfterSeconds: number | null;

  constructor(status: number, message: string, retryAfterSeconds: number | null = null) {
    super(message);
    this.name = "HttpFailure";
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/** Object residue may remain, so conservative quota reservations must remain too. */
class ObjectRollbackIncomplete extends HttpFailure {
  constructor(message: string) {
    super(500, message);
    this.name = "ObjectRollbackIncomplete";
  }
}

class ContinuityV1Failure extends Error {
  readonly code: ContinuityV1ErrorCode;
  readonly status: number;

  constructor(code: ContinuityV1ErrorCode, status = 422) {
    super(code);
    this.name = "ContinuityV1Failure";
    this.code = code;
    this.status = status;
  }
}

function continuityV1Failure(error: unknown, fallback: ContinuityV1ErrorCode): ContinuityV1Failure {
  if (error instanceof ContinuityV1Failure) return error;
  if (error instanceof HttpFailure) return new ContinuityV1Failure(fallback, error.status);
  return new ContinuityV1Failure(fallback);
}

function continuityV1ErrorResponse(response: any, failure: ContinuityV1Failure): void {
  jsonResponse(response, failure.status, {
    schema: "ion.continuity-error@1",
    code: failure.code,
  });
}

function custodyFailure(error: unknown): HttpFailure {
  if (error instanceof HttpFailure) return error;
  const message = error instanceof Error ? error.message : "invalid custody operation";
  const status = message.includes("quota exceeded")
    ? 429
    : message.includes("stored ")
      || message.includes("persistence")
      || message.includes("storage changed")
      || message.includes("index unavailable")
        ? 503
        : 422;
  return new HttpFailure(status, message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && expected.every((key) => keys.includes(key));
}

function exactOrderedKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && keys.every((key, index) => key === expected[index]);
}

function isContinuityV1TransactionTarget(relativePath: string): boolean {
  return /^(?:events\/[0-9a-f]{64}\.(?:cbor|meta\.json|receipt\.json)|blobs\/[0-9a-f]{64}(?:\.meta\.json)?|custody\/providers\/[0-9a-f]{64}\.json|continuity\/v1\/[0-9a-f]{64}\.json|ops\/usage\/[0-9a-f]{64}\.json)$/u
    .test(relativePath);
}

function continuityV1Journal(value: JsonValue): ContinuityV1Journal {
  if (!isRecord(value)
    || !exactOrderedKeys(value, ["schema", "transaction_id", "files"])
    || value.schema !== "ion.continuity-import-transaction@1"
    || !isDigest(value.transaction_id)
    || !Array.isArray(value.files)
    || value.files.length < 1
    || value.files.length > MAX_CONTINUITY_V1_JOURNAL_FILES) {
    throw new Error("continuity v1 transaction journal violates its closed envelope");
  }
  let previousRank = -2;
  let previousPath = "";
  const seen = new Set<string>();
  for (const file of value.files) {
    if (!isRecord(file)
      || !exactOrderedKeys(file, [
        "relative_path",
        "previous_bytes_hex",
        "target_bytes_hex",
        "commit_rank",
      ])
      || typeof file.relative_path !== "string"
      || !isContinuityV1TransactionTarget(file.relative_path)
      || !(file.previous_bytes_hex === null || isLowerHex(file.previous_bytes_hex))
      || !isLowerHex(file.target_bytes_hex)
      || ![-1, 0, 1, 2].includes(Number(file.commit_rank))
      || seen.has(file.relative_path)
      || Number(file.commit_rank) < previousRank
      || (Number(file.commit_rank) === previousRank
        && asciiCompare(file.relative_path, previousPath) <= 0)) {
      throw new Error("continuity v1 transaction journal has an invalid file entry");
    }
    seen.add(file.relative_path);
    previousRank = Number(file.commit_rank);
    previousPath = file.relative_path;
  }
  return value as unknown as ContinuityV1Journal;
}

function isSafeIntegerWithin(value: unknown, minimum: number, maximum: number): value is number {
  return Number.isSafeInteger(value) && Number(value) >= minimum && Number(value) <= maximum;
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
}

function isLowerHex(value: unknown, byteLength?: number): value is string {
  return typeof value === "string"
    && /^(?:[0-9a-f]{2})*$/u.test(value)
    && (byteLength === undefined || value.length === byteLength * 2);
}

function isSortedUniqueDigests(value: unknown, minimum: number, maximum: number): value is string[] {
  return Array.isArray(value)
    && value.length >= minimum
    && value.length <= maximum
    && value.every(isDigest)
    && value.every((item, index) => index === 0 || value[index - 1] < item);
}

function isContinuityV1Profile(value: unknown): value is ContinuityV1Profile {
  return value === "ion.custody@0.2" || value === "ion.moderation@0.2";
}

function isInspectedProfile(value: unknown): value is InspectedProfile {
  return value === "ion.core@0.0"
    || value === "ion.core@0.1"
    || isContinuityV1Profile(value);
}

function isReferenceRelation(value: unknown): value is string {
  return typeof value === "string" && /^[a-z][a-z0-9_]{0,63}$/u.test(value);
}

function isStrictlyOrdered<T>(value: readonly T[], compare: (left: T, right: T) => number): boolean {
  return value.every((item, index) => index === 0 || compare(value[index - 1], item) < 0);
}

function asciiCompare(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function continuityObjectKindCompare(left: "event" | "blob", right: "event" | "blob"): number {
  const rank = { event: 0, blob: 1 } as const;
  return rank[left] - rank[right];
}

function isProfileSemanticEventRef(value: unknown): value is ProfileSemanticEventRef {
  return isRecord(value)
    && exactOrderedKeys(value, ["relation", "event_id"])
    && isReferenceRelation(value.relation)
    && isDigest(value.event_id);
}

function isProfileObjectRef(value: unknown): value is ProfileObjectRef {
  return isRecord(value)
    && exactOrderedKeys(value, ["relation", "object_kind", "object_id", "byte_length"])
    && isReferenceRelation(value.relation)
    && (value.object_kind === "event"
      || value.object_kind === "blob"
      || value.object_kind === "dependency_typed")
    && isDigest(value.object_id)
    && (value.byte_length === null || isSafeIntegerWithin(value.byte_length, 1, MAX_BLOB_BYTES));
}

function isProfileProviderRef(value: unknown): value is ProfileProviderRef {
  return isRecord(value)
    && exactOrderedKeys(value, ["relation", "provider_id", "manifest_id"])
    && isReferenceRelation(value.relation)
    && isDigest(value.provider_id)
    && (value.manifest_id === null || isDigest(value.manifest_id));
}

function isProfileOpaqueDigestRef(value: unknown): value is ProfileOpaqueDigestRef {
  return isRecord(value)
    && exactOrderedKeys(value, ["relation", "digest"])
    && isReferenceRelation(value.relation)
    && isDigest(value.digest);
}

function isSortedProfileSemanticEventRefs(value: unknown): value is ProfileSemanticEventRef[] {
  if (!Array.isArray(value) || value.length > 256) return false;
  const refs: ProfileSemanticEventRef[] = [];
  for (const candidate of value) {
    if (!isProfileSemanticEventRef(candidate)) return false;
    refs.push(candidate);
  }
  return isStrictlyOrdered(refs, (left, right) => {
    const relation = asciiCompare(left.relation, right.relation);
    return relation !== 0 ? relation : asciiCompare(left.event_id, right.event_id);
  });
}

function isSortedProfileObjectRefs(value: unknown): value is ProfileObjectRef[] {
  if (!Array.isArray(value) || value.length > 256) return false;
  const refs: ProfileObjectRef[] = [];
  for (const candidate of value) {
    if (!isProfileObjectRef(candidate)) return false;
    refs.push(candidate);
  }
  return isStrictlyOrdered(refs, (left, right) => {
    const relation = asciiCompare(left.relation, right.relation);
    if (relation !== 0) return relation;
    const id = asciiCompare(left.object_id, right.object_id);
    return id !== 0 ? id : asciiCompare(left.object_kind, right.object_kind);
  });
}

function isSortedProfileProviderRefs(value: unknown): value is ProfileProviderRef[] {
  if (!Array.isArray(value) || value.length > MAX_CONTINUITY_V1_PROVIDER_BINDINGS) return false;
  const refs: ProfileProviderRef[] = [];
  for (const candidate of value) {
    if (!isProfileProviderRef(candidate)) return false;
    refs.push(candidate);
  }
  return isStrictlyOrdered(refs, (left, right) => {
    const relation = asciiCompare(left.relation, right.relation);
    if (relation !== 0) return relation;
    const provider = asciiCompare(left.provider_id, right.provider_id);
    return provider !== 0 ? provider : asciiCompare(left.manifest_id ?? "", right.manifest_id ?? "");
  });
}

function isSortedProfileOpaqueDigestRefs(value: unknown): value is ProfileOpaqueDigestRef[] {
  if (!Array.isArray(value) || value.length > 256) return false;
  const refs: ProfileOpaqueDigestRef[] = [];
  for (const candidate of value) {
    if (!isProfileOpaqueDigestRef(candidate)) return false;
    refs.push(candidate);
  }
  return isStrictlyOrdered(refs, (left, right) => {
    const relation = asciiCompare(left.relation, right.relation);
    return relation !== 0 ? relation : asciiCompare(left.digest, right.digest);
  });
}

function parseContinuityV1ExportRequest(value: JsonValue): ContinuityV1ExportRequest {
  if (!isRecord(value)
    || !exactOrderedKeys(value, [
      "schema",
      "anchor_identity_id",
      "seed_event_ids",
      "reverse_lineage_event_ids",
      "selected_profiles",
      "inline_blob_ids",
    ])
    || value.schema !== "ion.continuity-export-request@1"
    || !isDigest(value.anchor_identity_id)
    || !isSortedUniqueDigests(value.seed_event_ids, 1, 32)
    || !isSortedUniqueDigests(value.reverse_lineage_event_ids, 0, 64)
    || !isBoundedSortedTokens(value.selected_profiles, 1, 2)
    || !isSortedUniqueDigests(value.inline_blob_ids, 0, MAX_CONTINUITY_V1_INLINE_BLOBS)) {
    throw new Error("continuity v1 export request violates its closed deterministic schema");
  }
  if (!value.selected_profiles.every(isContinuityV1Profile)) {
    throw new ContinuityV1Failure("profile_version_unsupported");
  }
  return value as ContinuityV1ExportRequest;
}

const CUSTODY_RECURSIVE_RELATIONS = new Set([
  "availability_request",
  "audited_receipt",
  "released_receipt",
  "failed_audit",
  "replacement_receipt",
  "surviving_receipt",
]);
const CUSTODY_REVERSE_RELATIONS = CUSTODY_RECURSIVE_RELATIONS;
const CUSTODY_LEAF_RELATIONS = new Set(["requested_event_object"]);
const MODERATION_RECURSIVE_RELATIONS = new Set([
  "appealed_decision",
  "attestation",
  "policy",
  "reviewed_appeal",
  "reviewed_decision",
]);
const MODERATION_REVERSE_RELATIONS = new Set([
  "appealed_decision",
  "attestation",
  "classified_target",
  "decision_target",
  "policy",
  "reviewed_appeal",
  "reviewed_decision",
]);
const MODERATION_LEAF_RELATIONS = new Set(["classified_target", "decision_target"]);

function continuityRelations(profile: ContinuityV1Profile): {
  recursive: ReadonlySet<string>;
  reverse: ReadonlySet<string>;
  leaf: ReadonlySet<string>;
} {
  return profile === "ion.custody@0.2"
    ? { recursive: CUSTODY_RECURSIVE_RELATIONS, reverse: CUSTODY_REVERSE_RELATIONS, leaf: CUSTODY_LEAF_RELATIONS }
    : { recursive: MODERATION_RECURSIVE_RELATIONS, reverse: MODERATION_REVERSE_RELATIONS, leaf: MODERATION_LEAF_RELATIONS };
}

const CONTINUITY_ROLE_RANK: Readonly<Record<ContinuityV1Role, number>> = {
  semantic: 0,
  chain_witness: 1,
  core_authority: 2,
  referenced_subject: 3,
};

function strongerContinuityRole(
  roles: Map<string, ContinuityV1Role>,
  eventId: string,
  role: ContinuityV1Role,
): boolean {
  const previous = roles.get(eventId);
  if (previous !== undefined && CONTINUITY_ROLE_RANK[previous] <= CONTINUITY_ROLE_RANK[role]) {
    return false;
  }
  roles.set(eventId, role);
  return true;
}

function isBoundedSortedTokens(value: unknown, minimum = 1, maximum = 8): value is string[] {
  return Array.isArray(value)
    && value.length >= minimum
    && value.length <= maximum
    && value.every((item) => typeof item === "string"
      && item.length >= 1
      && item.length <= 96
      && /^[\x21-\x7e]+$/u.test(item)
      && !item.includes("\"")
      && !item.includes("\\"))
    && value.every((item, index) => index === 0 || value[index - 1] < item);
}

function assertJsonValue(value: unknown, depth = 0): asserts value is JsonValue {
  if (depth > MAX_JSON_DEPTH) throw new Error("JSON nesting bound exceeded");
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("JSON number is not a safe integer");
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) assertJsonValue(item, depth + 1);
    return;
  }
  if (isRecord(value)) {
    for (const item of Object.values(value)) assertJsonValue(item, depth + 1);
    return;
  }
  throw new Error("value is outside the JSON data model");
}

/** Reject cross-parser ambiguity before JSON.parse or signature comparison. */
function rejectDuplicateJsonMembers(text: string): void {
  let cursor = 0;
  let depth = 0;
  const whitespace = /[\t\n\r ]/u;
  const fail = (message: string): never => { throw new Error(`${message} at JSON offset ${cursor}`); };
  const skipWhitespace = (): void => {
    while (cursor < text.length && whitespace.test(text[cursor])) cursor += 1;
  };
  const scanString = (): string => {
    const start = cursor;
    if (text[cursor] !== "\"") fail("expected JSON string");
    cursor += 1;
    while (cursor < text.length) {
      const code = text.charCodeAt(cursor);
      if (code === 0x22) {
        cursor += 1;
        return JSON.parse(text.slice(start, cursor)) as string;
      }
      if (code < 0x20) fail("unescaped control character in JSON string");
      if (code === 0x5c) {
        cursor += 1;
        if (cursor >= text.length) fail("truncated JSON escape");
        if (text[cursor] === "u") {
          if (!/^[0-9A-Fa-f]{4}$/u.test(text.slice(cursor + 1, cursor + 5))) {
            fail("invalid Unicode escape");
          }
          cursor += 5;
          continue;
        }
        if (!"\"\\/bfnrt".includes(text[cursor])) fail("invalid JSON escape");
      }
      cursor += 1;
    }
    return fail("unterminated JSON string");
  };
  const scanValue = (): void => {
    skipWhitespace();
    if (depth > MAX_JSON_DEPTH) fail("JSON nesting bound exceeded");
    const token = text[cursor];
    if (token === "\"") { scanString(); return; }
    if (token === "{") {
      depth += 1;
      cursor += 1;
      skipWhitespace();
      const keys = new Set<string>();
      if (text[cursor] === "}") { cursor += 1; depth -= 1; return; }
      for (;;) {
        const key = scanString();
        if (keys.has(key)) fail(`duplicate JSON member ${JSON.stringify(key)}`);
        keys.add(key);
        skipWhitespace();
        if (text[cursor] !== ":") fail("missing colon after JSON member");
        cursor += 1;
        scanValue();
        skipWhitespace();
        if (text[cursor] === "}") { cursor += 1; depth -= 1; return; }
        if (text[cursor] !== ",") fail("missing comma between JSON members");
        cursor += 1;
        skipWhitespace();
      }
    }
    if (token === "[") {
      depth += 1;
      cursor += 1;
      skipWhitespace();
      if (text[cursor] === "]") { cursor += 1; depth -= 1; return; }
      for (;;) {
        scanValue();
        skipWhitespace();
        if (text[cursor] === "]") { cursor += 1; depth -= 1; return; }
        if (text[cursor] !== ",") fail("missing comma between JSON items");
        cursor += 1;
      }
    }
    const remainder = text.slice(cursor);
    const literal = /^(?:true|false|null)/u.exec(remainder)?.[0];
    if (literal !== undefined) { cursor += literal.length; return; }
    const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/u.exec(remainder)?.[0];
    if (number === undefined) return fail("invalid JSON value");
    cursor += number.length;
  };
  scanValue();
  skipWhitespace();
  if (cursor !== text.length) fail("trailing data after JSON value");
}

function parseJson(bytes: Uint8Array): JsonValue {
  const buffer = Buffer.from(bytes);
  const text = buffer.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(buffer)) throw new Error("JSON is not valid UTF-8");
  rejectDuplicateJsonMembers(text);
  const parsed: unknown = JSON.parse(text);
  assertJsonValue(parsed);
  return parsed;
}

function profileReferenceInspection(value: JsonValue): ProfileReferenceInspection {
  if (!isRecord(value) || !exactOrderedKeys(value, [
    "schema",
    "input_label",
    "event_id",
    "wire_version",
    "profile",
    "kind",
    "issuer_identity_id",
    "signing_key_id",
    "signer_sequence",
    "signer_predecessor_event_id",
    "capability_proof_event_ids",
    "semantic_event_refs",
    "object_refs",
    "provider_refs",
    "opaque_digest_refs",
    "authority",
  ])) throw new Error("profile reference inspection has an unexpected shape");
  if (value.schema !== "profile.inspect-references@1"
    || typeof value.input_label !== "string"
    || value.input_label.length < 1
    || value.input_label.length > 96
    || !/^[\x20-\x7e]+$/u.test(value.input_label)
    || !isDigest(value.event_id)
    || value.wire_version !== "0.0"
    || !isInspectedProfile(value.profile)
    || typeof value.kind !== "string"
    || !/^[a-z][a-z0-9._-]{0,95}$/u.test(value.kind)
    || !((value.issuer_identity_id === null && value.signing_key_id === null)
      || (isDigest(value.issuer_identity_id) && isDigest(value.signing_key_id)))
    || !isSafeIntegerWithin(value.signer_sequence, 0, Number.MAX_SAFE_INTEGER)
    || (value.signer_predecessor_event_id !== null && !isDigest(value.signer_predecessor_event_id))
    || !isSortedUniqueDigests(value.capability_proof_event_ids, 0, 256)
    || !isSortedProfileSemanticEventRefs(value.semantic_event_refs)
    || !isSortedProfileObjectRefs(value.object_refs)
    || !isSortedProfileProviderRefs(value.provider_refs)
    || !isSortedProfileOpaqueDigestRefs(value.opaque_digest_refs)
    || value.authority !== "not_evaluated") {
    throw new Error("profile reference inspection fields are invalid");
  }
  if (value.profile !== "ion.core@0.0"
    && (value.issuer_identity_id === null || value.signing_key_id === null)) {
    throw new Error("non-bootstrap inspection omits signer identity material");
  }
  if (value.issuer_identity_id === null
    && (value.kind !== "identity.genesis"
      || value.signer_sequence !== 0
      || value.signer_predecessor_event_id !== null)) {
    throw new Error("bootstrap inspection has invalid signer coordinates");
  }
  return value as ProfileReferenceInspection;
}

function sha256(...parts: readonly Uint8Array[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function contentBytes(value: JsonValue): Uint8Array {
  return Buffer.from(JSON.stringify(value), "utf8");
}

function continuityReferenceLabel(eventId: string): string {
  return `continuity-${eventId}`;
}

function inspectStoredEvent(
  sdk: IonSdk,
  eventId: string,
  bytes: Uint8Array,
): ProfileReferenceInspection {
  if (!isDigest(eventId)
    || bytes.byteLength === 0
    || bytes.byteLength > MAX_EVENT_BYTES
    || sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes) !== eventId) {
    throw new Error("stored event bytes differ from their EventId or event bound");
  }
  const label = continuityReferenceLabel(eventId);
  const inspected = sdk.profile.inspectReferences({
    operation: "profile.inspect-references",
    input: { label, bytes: new Uint8Array(bytes) },
  });
  const parsed = profileReferenceInspection(parseJson(contentBytes(inspected as unknown as JsonValue)));
  if (parsed.input_label !== label || parsed.event_id !== eventId) {
    throw new Error("reference inspector did not preserve the exact input label and EventId");
  }
  return parsed;
}

function v3Metadata(
  inspection: ProfileReferenceInspection,
  projection: {
    identityId: string;
    namespaceId: string | null;
    disposition: Disposition;
    authoritative: boolean;
    predecessorEventId: string | null;
    knownHeadEventIds: string[];
  },
): EventMetadataV3 {
  if (!isDigest(projection.identityId)
    || projection.namespaceId !== null
    || projection.predecessorEventId !== inspection.signer_predecessor_event_id
    || projection.authoritative !== (projection.disposition === "accept_authority_within_scope")
    || !isSortedUniqueDigests(projection.knownHeadEventIds, 1, 256)
    || (inspection.issuer_identity_id !== null
      && inspection.issuer_identity_id !== projection.identityId)) {
    throw new Error("event projection differs from its exact reference inspection");
  }
  return {
    schema: "ion.provider-event-metadata@3",
    event_id: inspection.event_id,
    profile: inspection.profile,
    kind: inspection.kind,
    issuer_identity_id: inspection.issuer_identity_id,
    signing_key_id: inspection.signing_key_id,
    signer_sequence: inspection.signer_sequence,
    signer_predecessor_event_id: inspection.signer_predecessor_event_id,
    reference_index: inspection,
    identity_id: projection.identityId,
    namespace_id: null,
    disposition: projection.disposition,
    authoritative: projection.authoritative,
    predecessor_event_id: projection.predecessorEventId,
    known_head_event_ids: projection.knownHeadEventIds,
  };
}

function upgradeV2Metadata(
  sdk: IonSdk,
  metadata: EventMetadataV2,
  bytes: Uint8Array,
): EventMetadataV2 | EventMetadataV3 {
  if (isDevNamespaceProfile(metadata.profile)) return metadata;
  const inspection = inspectStoredEvent(sdk, metadata.event_id, bytes);
  const expectedProfile = metadata.profile === "ion.custody@0.2"
    ? inspection.profile === "ion.custody@0.2"
    : inspection.profile === "ion.core@0.0" || inspection.profile === "ion.core@0.1";
  if (!expectedProfile) throw new Error("legacy event profile differs from exact reference inspection");
  return v3Metadata(inspection, {
    identityId: metadata.identity_id,
    namespaceId: metadata.namespace_id,
    disposition: metadata.disposition,
    authoritative: metadata.authoritative,
    predecessorEventId: metadata.predecessor_event_id,
    knownHeadEventIds: metadata.known_head_event_ids,
  });
}

/** Minimal deterministic CBOR writer for the one locked Core 0.0 service genesis. */
class CoreGenesisCbor {
  private readonly parts: Uint8Array[] = [];

  private head(major: number, value: number): void {
    if (value < 24) this.parts.push(Uint8Array.of((major << 5) | value));
    else if (value <= 0xff) this.parts.push(Uint8Array.of((major << 5) | 24, value));
    else throw new Error("fixed Core genesis CBOR integer exceeds the supported bound");
  }

  uint(value: number): this { this.head(0, value); return this; }
  negative(value: number): this { this.head(1, -1 - value); return this; }
  array(length: number): this { this.head(4, length); return this; }
  map(length: number): this { this.head(5, length); return this; }
  tag(value: number): this { this.head(6, value); return this; }
  null(): this { this.parts.push(Uint8Array.of(0xf6)); return this; }
  bytes(value: Uint8Array): this {
    this.head(2, value.byteLength);
    this.parts.push(new Uint8Array(value));
    return this;
  }
  text(value: string): this {
    const bytes = Buffer.from(value, "utf8");
    this.head(3, bytes.byteLength);
    this.parts.push(bytes);
    return this;
  }
  finish(): Uint8Array { return Buffer.concat(this.parts); }
}

function coreSignatureStructure(payload: Uint8Array): Uint8Array {
  return new CoreGenesisCbor()
    .array(4)
    .text("Signature1")
    .bytes(Uint8Array.of(0xa1, 0x01, 0x27))
    .bytes(Buffer.from(EVENT_SIGNATURE_DOMAIN, "utf8"))
    .bytes(payload)
    .finish();
}

function providerGenesisPayload(publicKey: Uint8Array): Uint8Array {
  const nonce = Buffer.from(sha256(
    Buffer.from(PROVIDER_IDENTITY_NONCE_DOMAIN, "utf8"),
    publicKey,
  ), "hex");
  const body = new CoreGenesisCbor()
    .map(2)
    .uint(0)
    .map(4)
    .uint(1).uint(1)
    .uint(3).negative(-8)
    .negative(-1).uint(6)
    .negative(-2).bytes(publicKey)
    .uint(1).bytes(nonce)
    .finish();
  return new CoreGenesisCbor()
    .map(14)
    .uint(0).array(2).uint(0).uint(0)
    .uint(1).array(3).text("ion.core").uint(0).uint(0)
    .uint(2).text("identity.genesis")
    .uint(3).null()
    .uint(4).null()
    .uint(5).uint(0)
    .uint(6).null()
    .uint(7).null()
    .uint(8).uint(0)
    .uint(9).bytes(body)
    .uint(10).array(0)
    .uint(11).array(0)
    .uint(12).array(0)
    .uint(13).array(0)
    .finish();
}

function createProviderGenesis(key: ProviderKey): CustodyIdentity {
  const payload = providerGenesisPayload(key.publicKeyBytes);
  const signature = key.signBytes(coreSignatureStructure(payload));
  const genesisBytes = new CoreGenesisCbor()
    .tag(18)
    .array(4)
    .bytes(Uint8Array.of(0xa1, 0x01, 0x27))
    .map(0)
    .bytes(payload)
    .bytes(signature)
    .finish();
  const genesisEventId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), genesisBytes);
  const identityId = sha256(
    Buffer.from(IDENTITY_ID_DOMAIN, "utf8"),
    Buffer.from(genesisEventId, "hex"),
  );
  const rootKeyId = providerRootKeyId(identityId, key.publicKeyBytes);
  return { genesisBytes, genesisEventId, identityId, rootKeyId };
}

function providerRootKeyId(identityId: string, publicKey: Uint8Array): string {
  const descriptor = Buffer.concat([
    Buffer.from("a4010103272006215820", "hex"),
    Buffer.from(publicKey),
  ]);
  const fingerprint = sha256(Buffer.from(KEY_FINGERPRINT_DOMAIN, "utf8"), descriptor);
  return sha256(
    Buffer.from(KEY_ID_DOMAIN, "utf8"),
    Buffer.from(identityId, "hex"),
    Buffer.from(fingerprint, "hex"),
  );
}

function validateProviderGenesis(bytes: Uint8Array, publicKeyHex: string): void {
  const publicKey = Buffer.from(publicKeyHex, "hex");
  const payload = providerGenesisPayload(publicKey);
  const prefix = new CoreGenesisCbor()
    .tag(18)
    .array(4)
    .bytes(Uint8Array.of(0xa1, 0x01, 0x27))
    .map(0)
    .bytes(payload)
    .finish();
  if (bytes.byteLength !== prefix.byteLength + 2 + 64
    || !Buffer.from(bytes.subarray(0, prefix.byteLength)).equals(Buffer.from(prefix))
    || bytes[prefix.byteLength] !== 0x58
    || bytes[prefix.byteLength + 1] !== 0x40
    || !ed25519Verify(
      null,
      Buffer.from(coreSignatureStructure(payload)),
      publicKeyFromRawHex(publicKeyHex),
      Buffer.from(bytes.subarray(prefix.byteLength + 2)),
    )) {
    throw new Error("custody service genesis does not bind the manifest public key and nonce");
  }
}

function jsonResponse(response: any, status: number, value: JsonValue): void {
  const body = contentBytes(value);
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-length": body.byteLength,
    "content-type": "application/json; charset=utf-8",
  });
  response.end(body);
}

function errorResponse(response: any, status: number, message: string): void {
  jsonResponse(response, status, { error: message });
}

function binaryResponse(
  response: any,
  status: number,
  contentType: string,
  body: Uint8Array,
  headers: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-length": body.byteLength,
    "content-type": contentType,
    ...headers,
  });
  response.end(body);
}

async function readRequestBody(request: any, maximum: number): Promise<Uint8Array> {
  const declared = request.headers["content-length"];
  if (declared !== undefined) {
    if (!/^(?:0|[1-9][0-9]*)$/u.test(declared)) throw new HttpFailure(400, "invalid content-length");
    if (Number(declared) > maximum) throw new HttpFailure(413, "request body exceeds route bound");
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += bytes.byteLength;
    if (length > maximum) throw new HttpFailure(413, "request body exceeds route bound");
    chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}

async function atomicWrite(path: string, bytes: Uint8Array): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const temporary = `${path}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  let handle: any;
  try {
    handle = await open(temporary, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporary, path);
  } finally {
    if (handle !== undefined) await handle.close().catch(() => undefined);
    await unlink(temporary).catch(() => undefined);
  }
}

async function lstatIfPresent(path: string): Promise<FileMetadata | null> {
  try {
    return await lstat(path);
  } catch (error) {
    if (isRecord(error) && error.code === "ENOENT") return null;
    throw error;
  }
}

async function boundedRegularSingleLinkBytes(
  path: string,
  initialMetadata: FileMetadata,
  maximum: number,
  exactLength: number | null = null,
): Promise<Uint8Array> {
  if (!initialMetadata.isFile()
    || initialMetadata.isSymbolicLink()
    || initialMetadata.nlink !== 1
    || !Number.isSafeInteger(initialMetadata.size)
    || initialMetadata.size < 0
    || initialMetadata.size > maximum
    || (exactLength !== null && initialMetadata.size !== exactLength)) {
    throw new Error("stored path is not a bounded regular single-link file");
  }
  const handle = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try {
    const openedMetadata = await handle.stat();
    if (!openedMetadata.isFile()
      || openedMetadata.nlink !== 1
      || openedMetadata.dev !== initialMetadata.dev
      || openedMetadata.ino !== initialMetadata.ino
      || openedMetadata.size !== initialMetadata.size) {
      throw new Error("stored path changed during bounded open");
    }
    const expectedLength = Number(openedMetadata.size);
    const collected = Buffer.alloc(expectedLength + 1);
    let length = 0;
    while (length < collected.byteLength) {
      const { bytesRead } = await handle.read(
        collected,
        length,
        collected.byteLength - length,
        null,
      );
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length !== expectedLength) {
      throw new Error("stored path changed outside its byte bound");
    }
    return new Uint8Array(collected.subarray(0, length));
  } finally {
    await handle.close();
  }
}

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, "r");
  try { await handle.sync(); }
  finally { await handle.close(); }
}

async function rollbackFileMutations(mutations: readonly FileMutation[]): Promise<boolean> {
  let complete = true;
  for (const mutation of [...mutations].reverse()) {
    try {
      if (mutation.previous === null) await unlink(mutation.path);
      else await atomicWrite(mutation.path, mutation.previous);
    } catch {
      complete = false;
    }
  }
  return complete;
}

async function directoryBytes(path: string): Promise<number> {
  let total = 0;
  for (const entry of await readdir(path, { withFileTypes: true })) {
    const child = join(path, entry.name);
    if (entry.isDirectory()) total += await directoryBytes(child);
    else if (entry.isFile()) total += Number((await stat(child)).size);
  }
  return total;
}

function eventMetadata(value: JsonValue): EventMetadata {
  if (isRecord(value) && exactKeys(value, [
    "schema_version",
    "event_id",
    "identity_id",
    "predecessor_event_id",
    "known_head_event_ids",
  ])
    && value.schema_version === "ion-node-provider-event-meta/1"
    && isDigest(value.event_id)
    && isDigest(value.identity_id)
    && (value.predecessor_event_id === null || isDigest(value.predecessor_event_id))
    && Array.isArray(value.known_head_event_ids)
    && value.known_head_event_ids.every(isDigest)) {
    return {
      ...value,
      schema_version: "ion-node-provider-event-meta/2",
      profile: "ion.core@0.1",
      namespace_id: null,
      disposition: "preserve_without_semantic_claim",
      authoritative: false,
    } as EventMetadataV2;
  }
  if (isRecord(value) && value.schema === "ion.provider-event-metadata@3") {
    if (!exactOrderedKeys(value, [
      "schema",
      "event_id",
      "profile",
      "kind",
      "issuer_identity_id",
      "signing_key_id",
      "signer_sequence",
      "signer_predecessor_event_id",
      "reference_index",
      "identity_id",
      "namespace_id",
      "disposition",
      "authoritative",
      "predecessor_event_id",
      "known_head_event_ids",
    ])
      || !isDigest(value.event_id)
      || !isInspectedProfile(value.profile)
      || typeof value.kind !== "string"
      || !isRecord(value.reference_index)
      || !isDigest(value.identity_id)
      || value.namespace_id !== null
      || typeof value.disposition !== "string"
      || !STORED_DISPOSITIONS.has(value.disposition as Disposition)
      || typeof value.authoritative !== "boolean"
      || value.authoritative !== (value.disposition === "accept_authority_within_scope")
      || value.predecessor_event_id !== value.signer_predecessor_event_id
      || !Array.isArray(value.known_head_event_ids)
      || !isSortedUniqueDigests(value.known_head_event_ids, 1, 256)) {
      throw new Error("stored v3 event metadata is invalid");
    }
    const inspection = profileReferenceInspection(value.reference_index as JsonValue);
    if (inspection.event_id !== value.event_id
      || inspection.profile !== value.profile
      || inspection.kind !== value.kind
      || inspection.issuer_identity_id !== value.issuer_identity_id
      || inspection.signing_key_id !== value.signing_key_id
      || inspection.signer_sequence !== value.signer_sequence
      || inspection.signer_predecessor_event_id !== value.signer_predecessor_event_id) {
      throw new Error("stored v3 event metadata differs from its reference index");
    }
    return value as EventMetadataV3;
  }
  if (!isRecord(value) || !exactKeys(value, [
    "schema_version",
    "event_id",
    "identity_id",
    "profile",
    "namespace_id",
    "disposition",
    "authoritative",
    "predecessor_event_id",
    "known_head_event_ids",
  ])) throw new Error("stored event metadata has an unexpected shape");
  if (value.schema_version !== "ion-node-provider-event-meta/2"
    || !isDigest(value.event_id)
    || !isDigest(value.identity_id)
    || (value.profile !== "ion.core@0.1"
      && value.profile !== "ion.dev-namespace@0.2"
      && value.profile !== "ion.dev-namespace@0.3"
      && value.profile !== "ion.custody@0.2")
    || (value.namespace_id !== null && !isDigest(value.namespace_id))
    || (!isDevNamespaceProfile(value.profile) && value.namespace_id !== null)
    || typeof value.disposition !== "string"
    || !STORED_DISPOSITIONS.has(value.disposition as Disposition)
    || typeof value.authoritative !== "boolean"
    || value.authoritative !== (value.disposition === "accept_authority_within_scope")
    || (value.predecessor_event_id !== null && !isDigest(value.predecessor_event_id))
    || !Array.isArray(value.known_head_event_ids)
    || !value.known_head_event_ids.every(isDigest)) {
    throw new Error("stored event metadata is invalid");
  }
  return value as EventMetadataV2;
}

/** Closed machine contract: storage preservation is separate from authority. */
function storableCoreEvent(result: Core01EventResult | undefined, eventId: string): result is Core01EventResult & {
  event_id: string;
  identity_id: string;
  kind: string;
} {
  if (result === undefined
    || result.event_id !== eventId
    || !isDigest(result.identity_id)
    || typeof result.kind !== "string"
    || result.kind.length === 0
    || result.missing_dependencies.length !== 0) return false;
  return (
    result.disposition === "accept_authority_within_scope"
    || result.disposition === "accept_without_authority"
    || result.disposition === "preserve_conflict"
  );
}

function classifiableCoreEvent(result: Core01EventResult | undefined, eventId: string): result is Core01EventResult & {
  event_id: string;
  identity_id: string;
  kind: string;
} {
  return result !== undefined
    && result.event_id === eventId
    && isDigest(result.identity_id)
    && typeof result.kind === "string"
    && result.kind.length > 0
    && result.disposition !== "reject_unsupported"
    && result.disposition !== "preserve_without_semantic_claim";
}

function classifiableProfileEvent(
  result: DevNamespaceEventResult | undefined,
  eventId: string,
): result is DevNamespaceEventResult & { event_id: string; identity_id: string; kind: string } {
  return result !== undefined
    && result.event_id === eventId
    && isDigest(result.identity_id)
    && typeof result.kind === "string"
    && result.kind.length > 0
    && result.disposition !== "reject";
}

function devNamespaceIdFromGenesis(profile: DevNamespaceProfile, eventId: string): string {
  if (!isDigest(eventId)) throw new Error("invalid namespace genesis EventId");
  const domain = profile === "ion.dev-namespace@0.2"
    ? DEV_NAMESPACE_0_2_ID_DOMAIN
    : DEV_NAMESPACE_0_3_ID_DOMAIN;
  return sha256(
    Buffer.from(domain, "utf8"),
    Buffer.from(eventId, "hex"),
  );
}

function asDevNamespaceResult(
  value: unknown,
  expectedProfile: DevNamespaceProfile,
): DevNamespaceReconstructionResult {
  if (!isRecord(value) || value.profile !== expectedProfile) {
    throw new Error("profile dispatcher returned the wrong profile result");
  }
  return value as unknown as DevNamespaceReconstructionResult;
}

function reconstructDevNamespace(
  sdk: IonSdk,
  profile: DevNamespaceProfile,
  coreInputs: readonly { label: string; bytes: Uint8Array }[],
  inputs: readonly { label: string; bytes: Uint8Array }[],
): DevNamespaceReconstructionResult {
  return asDevNamespaceResult(sdk.profile.reconstruct({
    operation: "profile.reconstruct",
    profile,
    coreInputs,
    inputs,
  }), profile);
}

function classifyDevNamespace(
  sdk: IonSdk,
  input: { label: string; bytes: Uint8Array },
  eventId: string,
): {
  profile: DevNamespaceProfile;
  reconstruction: DevNamespaceReconstructionResult;
  result: DevNamespaceEventResult & { event_id: string; identity_id: string; kind: string };
} | null {
  let match: {
    profile: DevNamespaceProfile;
    reconstruction: DevNamespaceReconstructionResult;
    result: DevNamespaceEventResult & { event_id: string; identity_id: string; kind: string };
  } | null = null;
  for (const profile of DEV_NAMESPACE_PROFILES) {
    const reconstruction = reconstructDevNamespace(sdk, profile, [], [input]);
    const result = reconstruction.event_results.find((candidate) => candidate.event_id === eventId);
    if (!classifiableProfileEvent(result, eventId)) continue;
    if (match !== null) throw new Error("profile bytes classify under more than one closed version");
    match = { profile, reconstruction, result };
  }
  return match;
}

function storableProfileEvent(
  result: DevNamespaceEventResult | undefined,
  eventId: string,
): result is DevNamespaceEventResult & { event_id: string; identity_id: string; kind: string } {
  return classifiableProfileEvent(result, eventId)
    && (
      result.disposition === "accept_authority_within_scope"
      || result.disposition === "accept_without_authority"
      || result.disposition === "preserve_conflict"
      || result.disposition === "preserve_pending_evidence"
    );
}

function verifiedRelayReceipt(
  value: JsonValue,
  publicKeyHex: string,
  providerId: string,
  eventId: string,
  byteLength: number,
): JsonObject {
  if (!isRecord(value)) throw new Error("relay receipt is not an object");
  const body = verifySignedEnvelope(RECEIPT_DOMAIN, value as JsonObject, publicKeyHex);
  if (!isLowerHex(value.signed_payload_hex)
    || !Buffer.from(value.signed_payload_hex, "hex").equals(Buffer.from(contentBytes(body)))) {
    throw new Error("relay receipt payload is not deterministic JSON");
  }
  if (!exactKeys(body, [
    "receipt_version",
    "transport_status",
    "provider_id",
    "event_id",
    "byte_length",
    "observed_at_ms",
    "statement",
  ])
    || body.receipt_version !== "ion-reference-receipt-v0"
    || body.transport_status !== "provisional"
    || body.provider_id !== providerId
    || body.event_id !== eventId
    || body.byte_length !== byteLength
    || !isSafeIntegerWithin(body.observed_at_ms, 0, Number.MAX_SAFE_INTEGER)
    || body.statement !== "non-authoritative provider observation; no durability or custody promise") {
    throw new Error("relay receipt violates the closed event binding");
  }
  return value as JsonObject;
}

function isBoundedManifestText(value: unknown): value is string {
  return typeof value === "string"
    && value.length >= 1
    && value.length <= 512
    && /^[\x20-\x7e]+$/u.test(value);
}

function isBoundedSortedManifestSet(
  value: unknown,
  minimum = 0,
): value is string[] {
  return Array.isArray(value)
    && value.length >= minimum
    && value.length <= 32
    && value.every(isBoundedManifestText)
    && value.every((item, index) => index === 0 || value[index - 1] < item);
}

function verifiedSourceManifest(value: JsonObject): {
  body: JsonObject;
  providerId: string;
  publicKeyHex: string;
} {
  if (!exactKeys(value, ["body", "signed_payload_hex", "signature_hex"])
    || !isRecord(value.body)
    || !exactKeys(value.body, [
      "manifest_schema", "manifest_version", "previous_manifest_id", "protocol",
      "transport_status", "provider_id", "operator_label", "operator_identity", "endpoint",
      "endpoints", "provider_public_key_hex", "capabilities", "supported_protocol_versions",
      "supported_profiles", "jurisdictions", "content_policies", "storage_implementation",
      "retention", "retention_limits", "quota_or_pricing", "sponsorship_terms",
      "billing_principal", "intermediary_fees", "moderation_policy_references",
      "classifier_references", "appeal_routes", "custody_guarantees",
      "availability_audit_references", "operator_disclosures", "dependencies",
      "upstream_dependencies", "exit_export_route", "exit_and_migration_process", "quotas",
      "authored_event_boundary",
    ])) throw new Error("source manifest violates the closed v0.2 envelope");
  const body = value.body as JsonObject;
  const publicKeyHex = body.provider_public_key_hex;
  const providerId = body.provider_id;
  if (body.manifest_schema !== "ion.provider-manifest@0.2"
    || !isSafeIntegerWithin(body.manifest_version, 1, 65_535)
    || (body.previous_manifest_id !== null && !isDigest(body.previous_manifest_id))
    || body.protocol !== "ion-reference-host-v0"
    || body.transport_status !== "provisional"
    || !isDigest(providerId)
    || !isLowerHex(publicKeyHex, 32)
    || !isBoundedManifestText(body.operator_label)
    || !isBoundedManifestText(body.operator_identity)
    || !isBoundedManifestText(body.endpoint)
    || !isBoundedSortedManifestSet(body.endpoints, 1)
    || !body.endpoints.includes(`ion.transport@0.1=${body.endpoint}`)
    || !isBoundedSortedManifestSet(body.capabilities, 1)
    || !["blob", "continuity", "indexing", "relay", "serving"]
      .every((role) => (body.capabilities as string[]).includes(role))
    || !isBoundedSortedManifestSet(body.supported_protocol_versions, 1)
    || !body.supported_protocol_versions.includes("ion.transport@0.1")
    || !isBoundedSortedManifestSet(body.supported_profiles, 1)
    || !isBoundedSortedManifestSet(body.jurisdictions, 1)
    || !isBoundedSortedManifestSet(body.content_policies, 1)) {
    throw new Error("source manifest violates the closed bounded v0.2 identity fields");
  }
  for (const field of [
    "storage_implementation", "retention", "retention_limits", "quota_or_pricing",
    "sponsorship_terms", "billing_principal", "exit_export_route",
    "exit_and_migration_process", "authored_event_boundary",
  ]) {
    if (!isBoundedManifestText(body[field])) {
      throw new Error(`source manifest field ${field} is invalid`);
    }
  }
  for (const [field, minimum] of [
    ["moderation_policy_references", 0], ["classifier_references", 0],
    ["appeal_routes", 0], ["custody_guarantees", 0],
    ["availability_audit_references", 0], ["operator_disclosures", 1],
    ["dependencies", 1], ["upstream_dependencies", 1],
  ] as const) {
    if (!isBoundedSortedManifestSet(body[field], minimum)) {
      throw new Error(`source manifest field ${field} is not a bounded sorted set`);
    }
  }
  if (!Array.isArray(body.intermediary_fees) || body.intermediary_fees.length > 32) {
    throw new Error("source manifest intermediary fees are invalid");
  }
  let previousIntermediary: string | null = null;
  for (const fee of body.intermediary_fees) {
    if (!isRecord(fee)
      || !exactOrderedKeys(fee, ["intermediary_identity", "fee_basis_points"])
      || !isBoundedManifestText(fee.intermediary_identity)
      || !isSafeIntegerWithin(fee.fee_basis_points, 0, 10_000)
      || (previousIntermediary !== null && previousIntermediary >= fee.intermediary_identity)) {
      throw new Error("source manifest intermediary fees are not exact, bounded, and sorted");
    }
    previousIntermediary = fee.intermediary_identity;
  }
  if (!isRecord(body.quotas) || !exactKeys(body.quotas, [
    "max_events", "max_blobs", "max_event_bytes", "max_blob_bytes", "max_total_data_bytes",
    "max_continuity_bundle_bytes", "max_sse_replay_records", "max_connections",
  ])) throw new Error("source manifest quotas are not exact");
  const quotaBounds = {
    max_events: MAX_EVENTS,
    max_blobs: MAX_BLOBS,
    max_event_bytes: MAX_EVENT_BYTES,
    max_blob_bytes: MAX_BLOB_BYTES,
    max_total_data_bytes: MAX_DATA_BYTES,
    max_continuity_bundle_bytes: MAX_BUNDLE_BYTES,
    max_sse_replay_records: MAX_REPLAY,
    max_connections: MAX_CONNECTIONS,
  } as const;
  for (const [field, maximum] of Object.entries(quotaBounds)) {
    if (!isSafeIntegerWithin(body.quotas[field], 1, maximum)) {
      throw new Error(`source manifest quota ${field} is outside the closed bound`);
    }
  }
  if (Number(body.quotas.max_total_data_bytes) < Number(body.quotas.max_event_bytes)
    || Number(body.quotas.max_total_data_bytes) < Number(body.quotas.max_blob_bytes)) {
    throw new Error("source manifest total quota is smaller than an admitted object");
  }
  verifySignedEnvelope(MANIFEST_DOMAIN, value, publicKeyHex);
  const derived = sha256(Buffer.from(PROVIDER_ID_DOMAIN, "utf8"), Buffer.from(publicKeyHex, "hex"));
  if (derived !== providerId) throw new Error("source manifest provider id mismatch");
  return { body, providerId, publicKeyHex };
}

function ownedCustodyProvider(value: JsonValue): OwnedCustodyProvider {
  if (!isRecord(value)
    || !exactKeys(value, ["schema", "provider_id", "manifest", "identity_genesis_cbor_hex"])
    || value.schema !== CUSTODY_SERVICE_SCHEMA
    || !isDigest(value.provider_id)
    || !isRecord(value.manifest)
    || !isLowerHex(value.identity_genesis_cbor_hex)
    || value.identity_genesis_cbor_hex.length === 0
    || value.identity_genesis_cbor_hex.length > MAX_EVENT_BYTES * 2) {
    throw new Error("custody provider evidence violates its closed envelope");
  }
  const manifest = value.manifest as JsonObject;
  const verified = verifiedSourceManifest(manifest);
  if (verified.providerId !== value.provider_id
    || !Array.isArray(verified.body.capabilities)
    || !verified.body.capabilities.includes("custody")
    || !Array.isArray(verified.body.supported_profiles)
    || !verified.body.supported_profiles.includes("ion.custody@0.2")
    || typeof verified.body.endpoint !== "string") {
    throw new Error("custody provider manifest lacks the exact provider/profile binding");
  }
  const manifestPayload = Buffer.from(String(manifest.signed_payload_hex), "hex");
  const manifestSignature = Buffer.from(String(manifest.signature_hex), "hex");
  const genesisBytes = Buffer.from(value.identity_genesis_cbor_hex, "hex");
  validateProviderGenesis(genesisBytes, verified.publicKeyHex);
  return {
    evidence: value as CustodyServiceEvidence,
    providerId: value.provider_id,
    manifestId: sha256(
      Buffer.from(MANIFEST_ID_DOMAIN, "utf8"),
      manifestPayload,
      manifestSignature,
    ),
    endpoint: verified.body.endpoint,
    publicKey: Buffer.from(verified.publicKeyHex, "hex"),
    manifestPayload,
    manifestSignature,
    genesisBytes,
  };
}

function sameCustodyProvider(left: OwnedCustodyProvider, right: OwnedCustodyProvider): boolean {
  return left.providerId === right.providerId
    && left.manifestId === right.manifestId
    && Buffer.from(left.publicKey).equals(Buffer.from(right.publicKey))
    && Buffer.from(left.manifestPayload).equals(Buffer.from(right.manifestPayload))
    && Buffer.from(left.manifestSignature).equals(Buffer.from(right.manifestSignature))
    && Buffer.from(left.genesisBytes).equals(Buffer.from(right.genesisBytes))
    && left.endpoint === right.endpoint;
}

function mergeCustodyProviders(
  left: readonly OwnedCustodyProvider[],
  right: readonly OwnedCustodyProvider[],
): OwnedCustodyProvider[] {
  const merged = [...left];
  for (const candidate of right) {
    const existing = merged.find((provider) => provider.providerId === candidate.providerId
      && provider.manifestId === candidate.manifestId);
    if (existing !== undefined) {
      if (!sameCustodyProvider(existing, candidate)) {
        throw new Error("custody provider evidence conflicts for one manifest");
      }
    } else merged.push(candidate);
  }
  merged.sort((leftProvider, rightProvider) =>
    `${leftProvider.providerId}:${leftProvider.manifestId}`
      .localeCompare(`${rightProvider.providerId}:${rightProvider.manifestId}`));
  if (merged.length > 32) throw new Error("custody provider evidence exceeds the profile bound");
  return merged;
}

function continuityProviderBinding(provider: OwnedCustodyProvider): ContinuityV1ProviderBinding {
  return {
    provider_id: provider.providerId,
    manifest_id: provider.manifestId,
    signed_manifest_payload_hex: Buffer.from(provider.manifestPayload).toString("hex"),
    manifest_signature_hex: Buffer.from(provider.manifestSignature).toString("hex"),
    identity_genesis_cbor_hex: Buffer.from(provider.genesisBytes).toString("hex"),
  };
}

function sourceManifestId(manifest: JsonObject): string {
  if (!isLowerHex(manifest.signed_payload_hex)
    || !isLowerHex(manifest.signature_hex, 64)) {
    throw new Error("source manifest lacks exact signed bytes");
  }
  return sha256(
    Buffer.from(MANIFEST_ID_DOMAIN, "utf8"),
    Buffer.from(manifest.signed_payload_hex, "hex"),
    Buffer.from(manifest.signature_hex, "hex"),
  );
}

function providerBinding(provider: OwnedCustodyProvider): Custody02ProviderBindingInput {
  return {
    label: provider.manifestId,
    publicKey: provider.publicKey,
    signedManifestPayload: provider.manifestPayload,
    manifestSignature: provider.manifestSignature,
    identityGenesisBytes: provider.genesisBytes,
  };
}

function portableBundle(value: JsonValue): PortableBundle {
  if (!isRecord(value) || !exactKeys(value, [
    "body",
    "source_manifest",
    "signed_payload_hex",
    "signature_hex",
  ])) throw new Error("continuity bundle has an unexpected shape");
  if (!isRecord(value.body)
    || !exactKeys(value.body, ["identity_id", "events", "provider_observed_head_event_ids"])
    || !isDigest(value.body.identity_id)
    || !Array.isArray(value.body.events)
    || value.body.events.length > MAX_IMPORT_EVENTS
    || !Array.isArray(value.body.provider_observed_head_event_ids)
    || !value.body.provider_observed_head_event_ids.every(isDigest)
    || !isRecord(value.source_manifest)
    || !isLowerHex(value.signed_payload_hex)
    || !isLowerHex(value.signature_hex, 64)) {
    throw new Error("continuity bundle fields are invalid");
  }
  for (const candidate of value.body.events) {
    if (!isRecord(candidate) || !exactKeys(candidate, [
      "event_id",
      "event_cbor_hex",
      "predecessor_event_id",
      "source_relay_receipt",
    ])) throw new Error("continuity event has an unexpected shape");
    if (!isDigest(candidate.event_id)
      || !isLowerHex(candidate.event_cbor_hex)
      || candidate.event_cbor_hex.length > MAX_EVENT_BYTES * 2
      || (candidate.predecessor_event_id !== null && !isDigest(candidate.predecessor_event_id))) {
      throw new Error("continuity event fields are invalid");
    }
  }
  return value as PortableBundle;
}

function continuityV1Bundle(value: JsonValue): ContinuityV1Bundle {
  if (!isRecord(value)
    || !exactOrderedKeys(value, ["body", "source_manifest", "signed_payload_hex", "signature_hex"])
    || !isRecord(value.body)
    || !isRecord(value.source_manifest)
    || !isLowerHex(value.signed_payload_hex)
    || !isLowerHex(value.signature_hex, 64)) {
    throw new ContinuityV1Failure("bundle_noncanonical");
  }
  const body = value.body;
  if (body.schema !== "ion.continuity-bundle@1") {
    if (body.schema === undefined && "identity_id" in body) {
      throw new ContinuityV1Failure("downgrade_refused");
    }
    throw new ContinuityV1Failure("bundle_version_unsupported");
  }
  if (!exactOrderedKeys(body, [
    "schema",
    "export_request",
    "events",
    "provider_bindings",
    "blobs",
    "sections",
    "source_manifest_id",
    "completeness",
    "limitations",
  ])
    || !isRecord(body.export_request)
    || !Array.isArray(body.events)
    || !Array.isArray(body.provider_bindings)
    || !Array.isArray(body.blobs)
    || !Array.isArray(body.sections)
    || !isDigest(body.source_manifest_id)
    || body.completeness !== "complete"
    || !isDeepStrictEqual(body.limitations, [
      "chain_witnesses_may_correlate_unrelated_public_claims",
      "not_globally_complete",
    ])) {
    throw new ContinuityV1Failure("bundle_noncanonical");
  }
  let exportRequest: ContinuityV1ExportRequest;
  try { exportRequest = parseContinuityV1ExportRequest(body.export_request as JsonValue); }
  catch (error) {
    if (error instanceof ContinuityV1Failure
      && error.code === "profile_version_unsupported") throw error;
    throw new ContinuityV1Failure("bundle_noncanonical");
  }

  if (body.events.length > MAX_CONTINUITY_V1_PROFILE_EVENTS + MAX_CONTINUITY_V1_CORE_EVENTS) {
    throw new ContinuityV1Failure("closure_bound_exceeded");
  }
  let previousEvent: string | null = null;
  for (const event of body.events) {
    if (!isRecord(event)
      || !exactOrderedKeys(event, ["event_id", "event_cbor_hex", "role", "reference_index"])
      || !isDigest(event.event_id)
      || !isLowerHex(event.event_cbor_hex)
      || event.event_cbor_hex.length === 0
      || event.event_cbor_hex.length > MAX_EVENT_BYTES * 2
      || (event.role !== "semantic"
        && event.role !== "chain_witness"
        && event.role !== "core_authority"
        && event.role !== "referenced_subject")
      || !isRecord(event.reference_index)
      || (previousEvent !== null && asciiCompare(previousEvent, event.event_id) >= 0)) {
      throw new ContinuityV1Failure("bundle_noncanonical");
    }
    try { profileReferenceInspection(event.reference_index as JsonValue); }
    catch { throw new ContinuityV1Failure("bundle_noncanonical"); }
    previousEvent = event.event_id;
  }

  if (body.provider_bindings.length > MAX_CONTINUITY_V1_PROVIDER_BINDINGS) {
    throw new ContinuityV1Failure("closure_bound_exceeded");
  }
  let previousProvider: string | null = null;
  for (const binding of body.provider_bindings) {
    if (!isRecord(binding)
      || !exactOrderedKeys(binding, [
        "provider_id",
        "manifest_id",
        "signed_manifest_payload_hex",
        "manifest_signature_hex",
        "identity_genesis_cbor_hex",
      ])
      || !isDigest(binding.provider_id)
      || !isDigest(binding.manifest_id)
      || !isLowerHex(binding.signed_manifest_payload_hex)
      || binding.signed_manifest_payload_hex.length === 0
      || binding.signed_manifest_payload_hex.length > 65_536 * 2
      || !isLowerHex(binding.manifest_signature_hex, 64)
      || !isLowerHex(binding.identity_genesis_cbor_hex)
      || binding.identity_genesis_cbor_hex.length === 0
      || binding.identity_genesis_cbor_hex.length > MAX_EVENT_BYTES * 2) {
      throw new ContinuityV1Failure("bundle_noncanonical");
    }
    const selector = `${binding.provider_id}:${binding.manifest_id}`;
    if (previousProvider !== null && asciiCompare(previousProvider, selector) >= 0) {
      throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
    }
    previousProvider = selector;
  }

  if (body.blobs.length > MAX_CONTINUITY_V1_BLOBS) {
    throw new ContinuityV1Failure("closure_bound_exceeded");
  }
  let previousBlob: string | null = null;
  let inlineCount = 0;
  let inlineBytes = 0;
  for (const blob of body.blobs) {
    if (!isRecord(blob)
      || !exactOrderedKeys(blob, ["blob_id", "byte_length", "mode", "bytes_hex"])
      || !isDigest(blob.blob_id)
      || !isSafeIntegerWithin(blob.byte_length, 1, MAX_BLOB_BYTES)
      || (blob.mode !== "referenced_only"
        && blob.mode !== "inline_exact"
        && blob.mode !== "unavailable_at_export")
      || (previousBlob !== null && asciiCompare(previousBlob, blob.blob_id) >= 0)) {
      throw new ContinuityV1Failure("bundle_noncanonical");
    }
    if (blob.mode === "inline_exact") {
      if (!isLowerHex(blob.bytes_hex)
        || blob.bytes_hex.length !== blob.byte_length * 2
        || sha256(Buffer.from(blob.bytes_hex, "hex")) !== blob.blob_id) {
        throw new ContinuityV1Failure("blob_invalid_or_unavailable");
      }
      inlineCount += 1;
      inlineBytes += blob.byte_length;
    } else if (blob.bytes_hex !== null) {
      throw new ContinuityV1Failure("bundle_noncanonical");
    }
    previousBlob = blob.blob_id;
  }
  if (inlineCount > MAX_CONTINUITY_V1_INLINE_BLOBS
    || inlineBytes > MAX_CONTINUITY_V1_INLINE_BLOB_BYTES) {
    throw new ContinuityV1Failure("closure_bound_exceeded");
  }

  if (body.sections.length !== exportRequest.selected_profiles.length) {
    throw new ContinuityV1Failure("reconstruction_mismatch");
  }
  for (const [index, section] of body.sections.entries()) {
    if (!isRecord(section)
      || !exactOrderedKeys(section, [
        "profile",
        "semantic_event_ids",
        "chain_witness_event_ids",
        "core_authority_event_ids",
        "involved_identity_ids",
        "provider_binding_refs",
        "object_refs",
      ])
      || section.profile !== exportRequest.selected_profiles[index]
      || !isSortedUniqueDigests(section.semantic_event_ids, 1, MAX_CONTINUITY_V1_PROFILE_EVENTS)
      || !isSortedUniqueDigests(section.chain_witness_event_ids, 0, MAX_CONTINUITY_V1_PROFILE_EVENTS)
      || !isSortedUniqueDigests(
        section.core_authority_event_ids,
        0,
        MAX_CONTINUITY_V1_CORE_EVENTS + MAX_CONTINUITY_V1_PROVIDER_BINDINGS,
      )
      || !isSortedUniqueDigests(section.involved_identity_ids, 1, 512)
      || !Array.isArray(section.provider_binding_refs)
      || section.provider_binding_refs.length > MAX_CONTINUITY_V1_PROVIDER_BINDINGS
      || !Array.isArray(section.object_refs)
      || section.object_refs.length > MAX_CONTINUITY_V1_BLOBS) {
      throw new ContinuityV1Failure("bundle_noncanonical");
    }
    let previousRef: string | null = null;
    for (const reference of section.provider_binding_refs) {
      if (!isRecord(reference)
        || !exactOrderedKeys(reference, ["provider_id", "manifest_id"])
        || !isDigest(reference.provider_id)
        || !isDigest(reference.manifest_id)) {
        throw new ContinuityV1Failure("bundle_noncanonical");
      }
      const selector = `${reference.provider_id}:${reference.manifest_id}`;
      if (previousRef !== null && asciiCompare(previousRef, selector) >= 0) {
        throw new ContinuityV1Failure("bundle_noncanonical");
      }
      previousRef = selector;
    }
    let previousObject: ContinuityV1SectionObjectRef | null = null;
    for (const object of section.object_refs) {
      if (!isRecord(object)
        || !exactOrderedKeys(object, ["object_kind", "object_id", "byte_length"])
        || (object.object_kind !== "event" && object.object_kind !== "blob")
        || !isDigest(object.object_id)
        || !isSafeIntegerWithin(object.byte_length, 1, MAX_BLOB_BYTES)) {
        throw new ContinuityV1Failure("bundle_noncanonical");
      }
      if (previousObject !== null) {
        const kind = continuityObjectKindCompare(previousObject.object_kind, object.object_kind);
        if (kind > 0 || (kind === 0 && asciiCompare(previousObject.object_id, object.object_id) >= 0)) {
          throw new ContinuityV1Failure("bundle_noncanonical");
        }
      }
      previousObject = object as ContinuityV1SectionObjectRef;
    }
  }
  return value as ContinuityV1Bundle;
}

class ProviderKey {
  readonly publicKey: any;
  readonly publicKeyBytes: Uint8Array;
  readonly publicKeyHex: string;
  readonly providerId: string;
  private readonly privateKey: any;
  private readonly seed: Uint8Array;

  constructor(seedHex: string) {
    if (!isLowerHex(seedHex, 32)) throw new Error("ION_NODE_PROVIDER_SECRET_HEX must be 64 lowercase hex characters");
    const seed = Buffer.from(seedHex, "hex");
    this.seed = new Uint8Array(seed);
    this.privateKey = createPrivateKey({
      key: Buffer.concat([Buffer.from(ED25519_PKCS8_PREFIX, "hex"), seed]),
      format: "der",
      type: "pkcs8",
    });
    this.publicKey = createPublicKey(this.privateKey);
    const spki = this.publicKey.export({ format: "der", type: "spki" });
    const prefix = Buffer.from(ED25519_SPKI_PREFIX, "hex");
    if (spki.byteLength !== prefix.byteLength + 32 || !spki.subarray(0, prefix.byteLength).equals(prefix)) {
      throw new Error("Node returned an unexpected Ed25519 public-key encoding");
    }
    this.publicKeyBytes = spki.subarray(prefix.byteLength);
    this.publicKeyHex = Buffer.from(this.publicKeyBytes).toString("hex");
    this.providerId = sha256(Buffer.from(PROVIDER_ID_DOMAIN, "utf8"), this.publicKeyBytes);
  }

  signed<T extends JsonObject>(domain: string, body: T): SignedDocument<T> {
    const payload = contentBytes(body);
    const signed = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from(Uint8Array.of(0)), payload]);
    return {
      body,
      signed_payload_hex: Buffer.from(payload).toString("hex"),
      signature_hex: ed25519Sign(null, signed, this.privateKey).toString("hex"),
    };
  }

  signBytes(bytes: Uint8Array): Uint8Array {
    return ed25519Sign(null, Buffer.from(bytes), this.privateKey);
  }

  seedCopy(): Uint8Array { return new Uint8Array(this.seed); }
}

function publicKeyFromRawHex(keyHex: string): any {
  if (!isLowerHex(keyHex, 32)) throw new Error("invalid provider public key");
  return createPublicKey({
    key: Buffer.concat([Buffer.from(ED25519_SPKI_PREFIX, "hex"), Buffer.from(keyHex, "hex")]),
    format: "der",
    type: "spki",
  });
}

function verifySignedParts(
  domain: string,
  body: JsonValue,
  payloadHex: unknown,
  signatureHex: unknown,
  publicKeyHex: string,
): void {
  if (!isLowerHex(payloadHex) || !isLowerHex(signatureHex, 64)) throw new Error("invalid signed document encoding");
  const payload = Buffer.from(payloadHex, "hex");
  const decoded = parseJson(payload);
  if (!isDeepStrictEqual(decoded, body)) throw new Error("signed payload does not decode to returned body");
  const signed = Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from(Uint8Array.of(0)), payload]);
  if (!ed25519Verify(null, signed, publicKeyFromRawHex(publicKeyHex), Buffer.from(signatureHex, "hex"))) {
    throw new Error("provider signature verification failed");
  }
}

function verifySignedEnvelope(domain: string, value: JsonObject, publicKeyHex: string): JsonObject {
  if (!exactKeys(value, ["body", "signed_payload_hex", "signature_hex"])
    || !isRecord(value.body)) throw new Error("signed document has an unexpected shape");
  verifySignedParts(domain, value.body as JsonObject, value.signed_payload_hex, value.signature_hex, publicKeyHex);
  return value.body as JsonObject;
}

function parseAdmissionBody(value: JsonObject): AdmissionBody {
  if (!exactOrderedKeys(value, [
    "schema",
    "provider_id",
    "identity_id",
    "bearer_secret_sha256",
    "not_before_ms",
    "expires_at_ms",
    "allowed_routes",
    "quota",
    "statement",
  ])
    || value.schema !== "ion.provider-admission@0.1"
    || !isDigest(value.provider_id)
    || !isDigest(value.identity_id)
    || !isDigest(value.bearer_secret_sha256)
    || !isSafeIntegerWithin(value.not_before_ms, 0, Number.MAX_SAFE_INTEGER)
    || !isSafeIntegerWithin(value.expires_at_ms, 0, Number.MAX_SAFE_INTEGER)
    || value.expires_at_ms <= value.not_before_ms
    || value.expires_at_ms - value.not_before_ms > MAX_ADMISSION_LIFETIME_MS
    || !isBoundedSortedTokens(value.allowed_routes, 1, 16)
    || !value.allowed_routes.every((route) =>
      route === "blob.put" || route === "continuity.import" || route === "event.submit")
    || !isRecord(value.quota)
    || !exactOrderedKeys(value.quota, [
      "max_requests_per_window",
      "window_seconds",
      "max_events",
      "max_blobs",
      "max_write_bytes",
    ])
    || !isSafeIntegerWithin(value.quota.max_requests_per_window, 1, 10_000)
    || !isSafeIntegerWithin(value.quota.window_seconds, 1, 3_600)
    || !isSafeIntegerWithin(value.quota.max_events, 1, MAX_EVENTS)
    || !isSafeIntegerWithin(value.quota.max_blobs, 1, MAX_BLOBS)
    || !isSafeIntegerWithin(value.quota.max_write_bytes, 1, MAX_DATA_BYTES)
    || value.statement !== ADMISSION_STATEMENT) {
    throw new Error("admission body violates the closed provider-local profile");
  }
  return value as AdmissionBody;
}

function parseOpsControl(value: JsonValue): OpsControl {
  const revoked = isRecord(value) && Array.isArray(value.revoked_admission_ids)
    ? value.revoked_admission_ids
    : null;
  if (!isRecord(value)
    || !exactKeys(value, ["schema", "mode", "revoked_admission_ids"])
    || value.schema !== "ion.provider-ops-control/1"
    || (value.mode !== "normal" && value.mode !== "read_only" && value.mode !== "draining")
    || revoked === null
    || revoked.length > MAX_REVOCATIONS
    || !revoked.every(isDigest)
    || !revoked.every((item, index) => index === 0 || revoked[index - 1] < item)) {
    throw new Error("operations control violates the closed local profile");
  }
  return value as unknown as OpsControl;
}

function parseUsageRecord(value: JsonValue, admissionId: string): UsageRecord {
  if (!isRecord(value)
    || !exactKeys(value, [
      "schema",
      "admission_id",
      "events",
      "blobs",
      "imports",
      "write_bytes",
      "updated_at_ms",
    ])
    || value.schema !== "ion.provider-admission-usage/1"
    || value.admission_id !== admissionId
    || !isSafeIntegerWithin(value.events, 0, Number.MAX_SAFE_INTEGER)
    || !isSafeIntegerWithin(value.blobs, 0, Number.MAX_SAFE_INTEGER)
    || !isSafeIntegerWithin(value.imports, 0, Number.MAX_SAFE_INTEGER)
    || !isSafeIntegerWithin(value.write_bytes, 0, Number.MAX_SAFE_INTEGER)
    || !isSafeIntegerWithin(value.updated_at_ms, 0, Number.MAX_SAFE_INTEGER)) {
    throw new Error("admission usage record violates the closed local profile");
  }
  return value as UsageRecord;
}

async function ensureManagedStoreDirectory(
  path: string,
  label: string,
  recursive = false,
): Promise<void> {
  try {
    await mkdir(path, recursive ? { recursive: true, mode: 0o700 } : { mode: 0o700 });
  } catch (error) {
    if (!isRecord(error) || error.code !== "EEXIST") throw error;
  }
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error(`provider ${label} must be a real directory`);
  }
}

class FilesystemStore {
  private mutationTail: Promise<void> = Promise.resolve();
  private revision = 0;
  private lifecycleMutationBlocked = false;
  private readonly continuityHiddenPaths = new Set<string>();
  private continuityRecoveryRequired = false;
  private readonly namespaceTransactions: NodeNamespaceTransactionManager;
  readonly root: string;

  constructor(root: string) {
    this.root = root;
    this.namespaceTransactions = new NodeNamespaceTransactionManager(root);
  }

  private continuityTransactionRoot(): string {
    return join(this.root, "continuity", "v1-transactions");
  }

  private continuityTargetPath(relativePath: string): string {
    if (!isContinuityV1TransactionTarget(relativePath)) {
      throw new Error("continuity v1 transaction target is outside the closed store paths");
    }
    const target = resolve(this.root, relativePath);
    const prefix = `${resolve(this.root)}/`;
    if (!target.startsWith(prefix)) {
      throw new Error("continuity v1 transaction target escapes the data root");
    }
    return target;
  }

  private async currentBytes(path: string): Promise<Uint8Array | null> {
    return existsSync(path) ? new Uint8Array(await readFile(path)) : null;
  }

  private sameBytes(left: Uint8Array | null, right: Uint8Array | null): boolean {
    return (left === null && right === null)
      || (left !== null && right !== null && Buffer.from(left).equals(Buffer.from(right)));
  }

  private async syncTransactionTargets(files: readonly ContinuityV1StagedFile[]): Promise<void> {
    const directories = [...new Set(files.map((file) => dirname(file.path)))].sort(asciiCompare);
    for (const directory of directories) await syncDirectory(directory);
  }

  private async rollbackContinuityTransactionFiles(
    files: readonly ContinuityV1StagedFile[],
  ): Promise<boolean> {
    let complete = true;
    const restore = async (file: ContinuityV1StagedFile): Promise<void> => {
      const current = await this.currentBytes(file.path);
      if (this.sameBytes(current, file.previous)) return;
      if (!this.sameBytes(current, file.bytes)) {
        complete = false;
        return;
      }
      try {
        if (file.previous === null) await unlink(file.path);
        else await atomicWrite(file.path, file.previous);
      } catch {
        complete = false;
      }
    };
    const ordinary = [...files].filter((file) => file.commitRank >= 0).reverse();
    for (const file of ordinary) await restore(file);
    if (complete) {
      for (const file of [...files].filter((candidate) => candidate.commitRank === -1).reverse()) {
        await restore(file);
      }
    }
    if (complete) {
      try { await this.syncTransactionTargets(files); }
      catch { complete = false; }
    }
    return complete;
  }

  private journalFiles(journal: ContinuityV1Journal): ContinuityV1StagedFile[] {
    return journal.files.map((file) => ({
      path: this.continuityTargetPath(file.relative_path),
      bytes: new Uint8Array(Buffer.from(file.target_bytes_hex, "hex")),
      previous: file.previous_bytes_hex === null
        ? null
        : new Uint8Array(Buffer.from(file.previous_bytes_hex, "hex")),
      commitRank: file.commit_rank,
    }));
  }

  private async recoverContinuityTransactions(): Promise<void> {
    const transactionRoot = this.continuityTransactionRoot();
    let entries = await readdir(transactionRoot, { withFileTypes: true });
    let removedTemporary = false;
    for (const entry of entries) {
      if (/^[0-9a-f]{64}\.json\.[0-9]+\.[0-9a-f]{16}\.tmp$/u.test(entry.name)
        && entry.isFile()
        && Number((await stat(join(transactionRoot, entry.name))).size)
          <= MAX_CONTINUITY_V1_JOURNAL_BYTES) {
        await unlink(join(transactionRoot, entry.name));
        removedTemporary = true;
      }
    }
    if (removedTemporary) await syncDirectory(transactionRoot);
    entries = await readdir(transactionRoot, { withFileTypes: true });
    if (entries.length > 1) {
      throw new Error("multiple continuity v1 import transactions require recovery");
    }
    for (const entry of entries) {
      const match = /^([0-9a-f]{64})\.json$/u.exec(entry.name);
      if (!entry.isFile() || match === null) {
        throw new Error("continuity v1 import transaction has an invalid journal file");
      }
      const journalPath = join(transactionRoot, entry.name);
      const raw = new Uint8Array(await readFile(journalPath));
      if (raw.byteLength === 0 || raw.byteLength > MAX_CONTINUITY_V1_JOURNAL_BYTES) {
        throw new Error("continuity v1 import transaction journal exceeds its bound");
      }
      const journal = continuityV1Journal(parseJson(raw));
      if (journal.transaction_id !== match[1]
        || !Buffer.from(contentBytes(journal)).equals(Buffer.from(raw))) {
        throw new Error("continuity v1 import transaction journal is noncanonical");
      }
      const files = this.journalFiles(journal);
      const allTargets = (await Promise.all(files.map(async (file) =>
        this.sameBytes(await this.currentBytes(file.path), file.bytes)))).every(Boolean);
      if (!allTargets && !await this.rollbackContinuityTransactionFiles(files)) {
        throw new Error("continuity v1 import transaction rollback is incomplete");
      }
      if (allTargets) await this.syncTransactionTargets(files);
      await unlink(journalPath);
      await syncDirectory(transactionRoot);
    }
  }

  async commitContinuityTransaction(
    transactionId: string,
    inputFiles: readonly ContinuityV1StagedFile[],
  ): Promise<void> {
    if (this.continuityRecoveryRequired || !isDigest(transactionId)) {
      throw new Error("continuity v1 import transaction recovery is required");
    }
    const files = [...inputFiles].sort((left, right) => {
      const rank = left.commitRank - right.commitRank;
      return rank !== 0 ? rank : asciiCompare(left.path, right.path);
    });
    if (files.length < 1 || files.length > MAX_CONTINUITY_V1_JOURNAL_FILES) {
      throw new Error("continuity v1 import transaction file count exceeds its bound");
    }
    const journalFiles: ContinuityV1JournalFile[] = files.map((file) => {
      const rootPrefix = `${resolve(this.root)}/`;
      const absolutePath = resolve(file.path);
      const relativePath = absolutePath.startsWith(rootPrefix)
        ? absolutePath.slice(rootPrefix.length)
        : "";
      if (!isContinuityV1TransactionTarget(relativePath)) {
        throw new Error("continuity v1 import transaction contains an invalid target");
      }
      return {
        relative_path: relativePath,
        previous_bytes_hex: file.previous === null ? null : Buffer.from(file.previous).toString("hex"),
        target_bytes_hex: Buffer.from(file.bytes).toString("hex"),
        commit_rank: file.commitRank,
      };
    });
    const journal: ContinuityV1Journal = {
      schema: "ion.continuity-import-transaction@1",
      transaction_id: transactionId,
      files: journalFiles,
    };
    continuityV1Journal(journal);
    const journalBytes = contentBytes(journal);
    if (journalBytes.byteLength > MAX_CONTINUITY_V1_JOURNAL_BYTES) {
      throw new Error("continuity v1 import transaction journal exceeds its bound");
    }
    const transactionRoot = this.continuityTransactionRoot();
    const journalPath = join(transactionRoot, `${transactionId}.json`);
    if ((await readdir(transactionRoot)).length !== 0 || existsSync(journalPath)) {
      throw new Error("continuity v1 import transaction recovery is required");
    }
    for (const file of files) {
      if (file.previous === null && file.commitRank === 1) {
        this.continuityHiddenPaths.add(file.path);
      }
    }
    try {
      await atomicWrite(journalPath, journalBytes);
      await syncDirectory(transactionRoot);
    } catch (error) {
      this.continuityHiddenPaths.clear();
      throw error;
    }
    this.continuityRecoveryRequired = true;
    try {
      for (const file of files) {
        const current = await this.currentBytes(file.path);
        if (!this.sameBytes(current, file.previous)) {
          throw new Error("continuity v1 import target changed after journal preparation");
        }
        await atomicWrite(file.path, file.bytes);
      }
      await this.syncTransactionTargets(files);
    } catch (error) {
      if (await this.rollbackContinuityTransactionFiles(files)) {
        await unlink(journalPath);
        await syncDirectory(transactionRoot);
        this.continuityRecoveryRequired = false;
        this.continuityHiddenPaths.clear();
      }
      throw error;
    }
    await unlink(journalPath);
    try { await syncDirectory(transactionRoot); }
    finally {
      this.continuityRecoveryRequired = false;
      this.continuityHiddenPaths.clear();
    }
  }

  async prepare(sdk: IonSdk): Promise<void> {
    // Do not create nested state through an existing managed symlink. The data
    // root itself may be new, but every child is created one level at a time
    // and re-inspected before any descendant is touched.
    await ensureManagedStoreDirectory(this.root, "data root", true);
    await ensureManagedStoreDirectory(join(this.root, "events"), "events directory");
    await ensureManagedStoreDirectory(join(this.root, "ops"), "operations directory");
    await ensureManagedStoreDirectory(
      join(this.root, "ops", "namespace-usage"),
      "namespace usage directory",
    );
    // Resolve any namespace transaction before broader startup creates or
    // inspects unrelated state.
    await this.namespaceTransactions.prepare();
    await ensureManagedStoreDirectory(join(this.root, "blobs"), "blobs directory");
    await ensureManagedStoreDirectory(join(this.root, "custody"), "custody directory");
    await ensureManagedStoreDirectory(
      join(this.root, "custody", "providers"),
      "custody providers directory",
    );
    await ensureManagedStoreDirectory(join(this.root, "continuity"), "continuity directory");
    await ensureManagedStoreDirectory(
      join(this.root, "continuity", "v1"),
      "continuity v1 directory",
    );
    await ensureManagedStoreDirectory(
      this.continuityTransactionRoot(),
      "continuity transaction directory",
    );
    await ensureManagedStoreDirectory(join(this.root, "ops", "usage"), "admission usage directory");
    await this.recoverContinuityTransactions();
    // Lifecycle owns both blob and attribution preimages while its journal is
    // present. Startup must not erase an orphan attribution before that
    // journal is recovered inside the host's writer boundary.
    const lifecycleRecoveryPending = existsSync(
      join(this.root, "ops", "lifecycle-journal.json"),
    );
    const eventIds: string[] = [];
    const metadataIds: string[] = [];
    const receiptIds: string[] = [];
    const sourceReceiptIds: string[] = [];
    for (const entry of await readdir(join(this.root, "events"), { withFileTypes: true })) {
      const event = /^([0-9a-f]{64})\.cbor$/u.exec(entry.name);
      const metadata = /^([0-9a-f]{64})\.meta\.json$/u.exec(entry.name);
      const receipt = /^([0-9a-f]{64})\.receipt\.json$/u.exec(entry.name);
      const sourceReceipt = /^([0-9a-f]{64})\.source-receipt(?:\.[0-9a-f]{64})?\.json$/u.exec(
        entry.name,
      );
      const evidence = event ?? metadata ?? receipt ?? sourceReceipt;
      if (evidence === null) continue;
      if (!entry.isFile()) {
        throw new Error("stored event evidence is not a regular file");
      }
      if (event !== null) eventIds.push(event[1]);
      else if (metadata !== null) metadataIds.push(metadata[1]);
      else if (receipt !== null) receiptIds.push(receipt[1]);
      else sourceReceiptIds.push(sourceReceipt![1]);
    }
    eventIds.sort();
    metadataIds.sort();
    receiptIds.sort();
    sourceReceiptIds.sort();
    const committedEventIds = new Set(eventIds);
    if (!isDeepStrictEqual(eventIds, metadataIds)
      || !isDeepStrictEqual(eventIds, receiptIds)
      || sourceReceiptIds.some((eventId) => !committedEventIds.has(eventId))) {
      throw new Error(
        "stored event bytes, metadata, relay receipts, and source receipts do not form a recoverable committed set",
      );
    }
    const blobsDirectory = join(this.root, "blobs");
    let removedOrphanAttribution = false;
    for (const entry of await readdir(blobsDirectory, { withFileTypes: true })) {
      const match = /^([0-9a-f]{64})\.meta\.json$/u.exec(entry.name);
      if (lifecycleRecoveryPending || match === null) continue;
      if (await lstatIfPresent(this.blobPath(match[1])) !== null) continue;
      if (!entry.isFile()) {
        throw new Error("orphan blob attribution is not a regular file");
      }
      await unlink(join(blobsDirectory, entry.name));
      removedOrphanAttribution = true;
    }
    if (removedOrphanAttribution) await syncDirectory(blobsDirectory);
    for (const eventId of eventIds) {
      const eventBytes = new Uint8Array(await readFile(this.eventPath(eventId)));
      const metadataPath = this.metadataPath(eventId);
      const encoded = new Uint8Array(await readFile(metadataPath));
      const metadata = eventMetadata(parseJson(encoded));
      if (metadata.event_id !== eventId) {
        throw new Error("stored event metadata filename differs from its EventId");
      }
      if (isEventMetadataV3(metadata)) {
        const inspection = inspectStoredEvent(sdk, eventId, eventBytes);
        if (!isDeepStrictEqual(metadata.reference_index, inspection)) {
          throw new Error("stored v3 metadata reference cache differs from exact event bytes");
        }
        if (!Buffer.from(encoded).equals(Buffer.from(contentBytes(metadata)))) {
          throw new Error("stored v3 event metadata is not deterministic JSON");
        }
        continue;
      }
      const upgraded = upgradeV2Metadata(sdk, metadata, eventBytes);
      const desired = contentBytes(upgraded);
      if (!Buffer.from(encoded).equals(Buffer.from(desired))) {
        await atomicWrite(metadataPath, desired);
      }
    }
    for (const entry of await readdir(join(this.root, "continuity", "v1"), { withFileTypes: true })) {
      const match = /^([0-9a-f]{64})\.json$/u.exec(entry.name);
      if (!entry.isFile() || match === null) {
        throw new Error("stored continuity v1 attribution has an invalid filename");
      }
      const bytes = new Uint8Array(await readFile(join(this.root, "continuity", "v1", entry.name)));
      if (bytes.byteLength === 0 || bytes.byteLength > MAX_BUNDLE_BYTES || sha256(bytes) !== match[1]) {
        throw new Error("stored continuity v1 attribution differs from its exact bytes");
      }
    }
  }

  eventPath(id: string): string { return join(this.root, "events", `${id}.cbor`); }
  metadataPath(id: string): string { return join(this.root, "events", `${id}.meta.json`); }
  receiptPath(id: string): string { return join(this.root, "events", `${id}.receipt.json`); }
  sourceReceiptPath(id: string, providerId: string): string {
    return join(this.root, "events", `${id}.source-receipt.${providerId}.json`);
  }
  blobPath(id: string): string { return join(this.root, "blobs", id); }
  blobMetadataPath(id: string): string { return join(this.root, "blobs", `${id}.meta.json`); }

  async eventIds(): Promise<string[]> {
    const ids: string[] = [];
    for (const entry of await readdir(join(this.root, "events"), { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".cbor")) continue;
      const id = entry.name.slice(0, -5);
      if (isDigest(id) && !this.isTransactionPathHidden(this.eventPath(id))) ids.push(id);
    }
    return ids.sort();
  }

  async metadata(id: string): Promise<EventMetadata> {
    return eventMetadata(parseJson(await readFile(this.metadataPath(id))));
  }

  blockLifecycleMutations(): void {
    this.lifecycleMutationBlocked = true;
  }

  currentRevision(): number {
    return this.revision;
  }

  transactionRecoveryRequired(): boolean {
    return this.continuityRecoveryRequired || this.namespaceTransactions.recoveryRequired;
  }

  isTransactionPathHidden(path: string): boolean {
    return this.continuityHiddenPaths.has(path) || this.namespaceTransactions.isPathHidden(path);
  }

  async commitNamespaceTransaction(
    intent: NodeNamespaceTransactionIntent,
    intentId: string,
    files: readonly NodeNamespaceTransactionFile[],
  ): Promise<void> {
    await this.namespaceTransactions.commit(intent, intentId, files);
  }

  async observe<T>(operation: () => Promise<T>): Promise<T> {
    let release = (): void => undefined;
    const previous = this.mutationTail;
    this.mutationTail = new Promise<void>((resolvePromise) => { release = resolvePromise; });
    await previous;
    try {
      if (this.transactionRecoveryRequired()) {
        throw new NodeNamespaceTransactionError(
          "provider transaction recovery is required",
          true,
        );
      }
      return await operation();
    }
    finally { release(); }
  }

  async mutate<T>(operation: () => Promise<T>, lifecyclePass = false): Promise<T> {
    let release = (): void => undefined;
    const previous = this.mutationTail;
    this.mutationTail = new Promise<void>((resolvePromise) => { release = resolvePromise; });
    await previous;
    this.revision += 1;
    try {
      if (this.lifecycleMutationBlocked && !lifecyclePass) {
        throw new Error("provider lifecycle scheduler failed; mutations are disabled");
      }
      if (this.transactionRecoveryRequired()) {
        throw new Error("provider transaction recovery is required");
      }
      return await operation();
    } finally {
      this.revision += 1;
      release();
    }
  }
}

class NodeReferenceProvider {
  private readonly recent: string[] = [];
  private readonly waiters = new Map<number, (eventId: string | null) => void>();
  private nextWaiter = 0;
  private activeRequests = 0;
  private readonly rateWindows = new Map<string, {
    windowStartedMs: number;
    requestCount: number;
    lastSeenMs: number;
    expiresAtMs: number;
    windowMs: number;
  }>();
  private readonly store: FilesystemStore;
  private readonly sdk: IonSdk;
  private readonly key: ProviderKey;
  private readonly operatorLabel: string;
  private readonly publicEndpoint: string;
  private readonly listen: string;
  private readonly admissionRequired: boolean;
  private readonly namespaceAllocationRequired: boolean;
  private readonly lifecycleSchedulerEnabled: boolean;
  private lifecycleSchedulerFailed = false;
  private lifecycleSchedulerAbort: AbortController | null = null;
  private lifecycleSchedulerDone: Promise<void> | null = null;
  private continuityV1ExportActive = false;
  private continuityV1ExportNextMs = 0;
  private chronologicalWatcher: FSWatcher | null = null;
  private chronologicalWatchEpoch = 0;
  private chronologicalWatcherFailed = false;
  private chronologicalCache: VerifiedChronologicalCache | null = null;
  private chronologicalRefresh: Promise<void> | null = null;
  private chronologicalFailure: {
    storeRevision: number;
    watchEpoch: number;
    failedAtMs: number;
  } | null = null;
  private readonly chronologicalGate = new ChronologicalRequestGate(
    MAX_CHRONOLOGICAL_REQUESTS_PER_MINUTE,
    60_000,
    MAX_CONCURRENT_CHRONOLOGICAL_REQUESTS,
  );

  private constructor(
    store: FilesystemStore,
    sdk: IonSdk,
    key: ProviderKey,
    operatorLabel: string,
    publicEndpoint: string,
    listen: string,
    admissionRequired: boolean,
    namespaceAllocationRequired: boolean,
    lifecycleSchedulerEnabled: boolean,
  ) {
    this.store = store;
    this.sdk = sdk;
    this.key = key;
    this.operatorLabel = operatorLabel;
    this.publicEndpoint = publicEndpoint;
    this.listen = listen;
    this.admissionRequired = admissionRequired;
    this.namespaceAllocationRequired = namespaceAllocationRequired;
    this.lifecycleSchedulerEnabled = lifecycleSchedulerEnabled;
  }

  static async create(): Promise<NodeReferenceProvider> {
    const serviceRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
    const dataRoot = resolve(process.env.ION_NODE_REFERENCE_DATA ?? join(serviceRoot, "data"));
    const bindingPath = resolve(
      process.env.ION_NODE_WASM_BINDING ?? join(serviceRoot, "runtime/ion-wasm/ion_wasm.js"),
    );
    if (!existsSync(bindingPath)) {
      throw new Error(`Ion Core WASM binding not found at ${bindingPath}; run the service build:wasm command`);
    }
    const operatorLabel = process.env.ION_NODE_OPERATOR_LABEL ?? "local Node development operator";
    if (operatorLabel.length === 0 || operatorLabel.length > 128 || !/^[\x20-\x7e]+$/u.test(operatorLabel)) {
      throw new Error("ION_NODE_OPERATOR_LABEL must be 1-128 printable ASCII characters");
    }
    const listen = process.env.ION_NODE_REFERENCE_LISTEN ?? "127.0.0.1:8082";
    if (!/^(?:127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}$/u.test(listen)) {
      throw new Error("ION_NODE_REFERENCE_LISTEN must be an explicit loopback host and port");
    }
    const admissionMode = process.env.ION_NODE_PREVIEW_ADMISSION ?? "open";
    if (admissionMode !== "open" && admissionMode !== "required") {
      throw new Error("ION_NODE_PREVIEW_ADMISSION must be open or required");
    }
    const namespaceAllocationMode = process.env.ION_NODE_NAMESPACE_ALLOCATION ?? "optional";
    if (namespaceAllocationMode !== "optional" && namespaceAllocationMode !== "required") {
      throw new Error("ION_NODE_NAMESPACE_ALLOCATION must be optional or required");
    }
    const lifecycleObservedAt = parseNodeLifecycleObservedAt(
      process.env.ION_NODE_LIFECYCLE_OBSERVED_AT_MS,
    );
    const lifecycleSchedulerEnabled = parseNodeLifecycleSchedulerEnabled(
      process.env.ION_NODE_LIFECYCLE_SCHEDULER,
    );
    const store = new FilesystemStore(dataRoot);
    const loaded = createRequire(import.meta.url)(bindingPath) as IonWasmBinding;
    const sdk = createIonSdk(loaded);
    await store.prepare(sdk);
    const key = new ProviderKey(process.env.ION_NODE_PROVIDER_SECRET_HEX ?? "");
    const provider = new NodeReferenceProvider(
      store,
      sdk,
      key,
      operatorLabel,
      process.env.ION_NODE_PUBLIC_ENDPOINT ?? `http://${listen}`,
      listen,
      admissionMode === "required",
      namespaceAllocationMode === "required",
      lifecycleSchedulerEnabled,
    );
    await provider.loadNamespacePolicy();
    if (lifecycleObservedAt === null) {
      if (lifecycleSchedulerEnabled) {
        let report: NodeLifecycleReport;
        try { report = await provider.runLifecyclePass(Date.now()); }
        catch { throw new Error("provider lifecycle scheduler initial pass failed"); }
        provider.logLifecyclePass("initial", report, null);
      } else if (await hasNodeLifecycleJournal(dataRoot)) {
        throw new Error("provider lifecycle recovery requires an explicit startup pass");
      }
    } else {
      let report: NodeLifecycleReport;
      try { report = await provider.runLifecyclePass(lifecycleObservedAt); }
      catch { throw new Error("provider lifecycle startup pass failed"); }
      provider.logLifecyclePass("startup", report, null);
    }
    if (await hasNodeLifecycleJournal(dataRoot)) {
      throw new Error("provider lifecycle startup pass left recovery pending");
    }
    await provider.initializeChronologicalIndex();
    return provider;
  }

  private manifest(): SignedDocument<JsonObject> {
    return this.key.signed(MANIFEST_DOMAIN, {
      manifest_schema: "ion.provider-manifest@0.2",
      manifest_version: 1,
      previous_manifest_id: null,
      protocol: "ion-reference-host-v0",
      transport_status: "provisional",
      provider_id: this.key.providerId,
      operator_label: this.operatorLabel,
      operator_identity: this.operatorLabel,
      endpoint: this.publicEndpoint,
      endpoints: [`ion.transport@0.1=${this.publicEndpoint}`],
      provider_public_key_hex: this.key.publicKeyHex,
      capabilities: ["blob", "continuity", "custody", "indexing", "relay", "serving"],
      supported_protocol_versions: ["ion.transport@0.1"],
      supported_profiles: [
        "ion.core@0.0",
        "ion.core@0.1",
        "ion.custody@0.2",
        "ion.dev-namespace@0.2",
        "ion.dev-namespace@0.3",
        "ion.moderation@0.2",
      ],
      jurisdictions: ["local-development-unspecified"],
      content_policies: ["public-development-only"],
      storage_implementation: "local filesystem (separate same-project Node.js host)",
      retention: "operator-managed development storage; per-request custody promises are attributable but unenforced",
      retention_limits: "no durability commitment; bounded development store",
      quota_or_pricing: "no charge; fixed development quotas",
      sponsorship_terms: "none",
      billing_principal: "direct provider; no intermediary billing principal",
      intermediary_fees: [],
      moderation_policy_references: [],
      classifier_references: [],
      appeal_routes: [],
      custody_guarantees: [
        "ion.custody@0.2 signed promise only; no elapsed-retention guarantee",
      ],
      availability_audit_references: [
        "POST /v0/custody/audits (complete EVENT EventId or BLOB SHA-256; loopback Preview)",
      ],
      operator_disclosures: [
        "self-asserted local development operator; organisational independence unverified",
      ],
      dependencies: ["@ion-protocol/sdk", "Ion Core WASM", "Node.js built-ins"],
      upstream_dependencies: ["Node.js runtime", "local filesystem", "local operating system"],
      exit_export_route: "GET /v0/continuity/{identity_id}",
      exit_and_migration_process:
        "signed continuity export; user may import exact bytes into another compatible host",
      quotas: {
        max_events: MAX_EVENTS,
        max_blobs: MAX_BLOBS,
        max_event_bytes: MAX_EVENT_BYTES,
        max_blob_bytes: MAX_BLOB_BYTES,
        max_total_data_bytes: MAX_DATA_BYTES,
        max_continuity_bundle_bytes: MAX_BUNDLE_BYTES,
        max_sse_replay_records: MAX_REPLAY,
        max_connections: MAX_CONNECTIONS,
      },
      authored_event_boundary: "provider metadata is excluded from authored CBOR event bytes",
    });
  }

  private custodyIdentity(): CustodyIdentity {
    return createProviderGenesis(this.key);
  }

  private custodyServiceEvidence(): CustodyServiceEvidence {
    const identity = this.custodyIdentity();
    return {
      schema: CUSTODY_SERVICE_SCHEMA,
      provider_id: this.key.providerId,
      manifest: this.manifest() as unknown as JsonObject,
      identity_genesis_cbor_hex: Buffer.from(identity.genesisBytes).toString("hex"),
    };
  }

  /** One provider-clock pass, held behind the same writer queue as every host mutation. */
  private async runLifecyclePass(observedAtMs: number): Promise<NodeLifecycleReport> {
    return this.store.mutate(async () => {
      try {
        const manifestId = sourceManifestId(this.manifest() as unknown as JsonObject);
        return await runNodeLifecyclePass({
          dataRoot: this.store.root,
          observedAtMs,
          providerId: this.key.providerId,
          manifestId,
          sdk: this.sdk,
          loadProviderBindings: async () => {
            const selfProvider = ownedCustodyProvider(this.custodyServiceEvidence());
            const providers = mergeCustodyProviders(
              await this.localCustodyProviders(),
              [selfProvider],
            );
            return providers.map((provider): NodeLifecycleProviderBinding => ({
              providerId: provider.providerId,
              manifestId: provider.manifestId,
              binding: providerBinding(provider),
            }));
          },
        });
      } catch (error) {
        this.lifecycleSchedulerFailed = true;
        this.store.blockLifecycleMutations();
        throw error;
      }
    }, true);
  }

  private logLifecyclePass(
    phase: "initial" | "startup" | "recurring",
    report: NodeLifecycleReport,
    delayMs: number | null,
  ): void {
    const delay = delayMs === null ? "none" : String(delayMs);
    process.stderr.write(
      `provider lifecycle ${phase} pass complete mode=${report.mode} control_status=${report.control_status} recovery_status=${report.recovery_status} managed=${report.managed} checked=${report.checked} integrity_failed=${report.integrity_failed} purge_eligible=${report.purge_eligible} purged=${report.purged} scheduled_after_ms=${delay}\n`,
    );
  }

  private startLifecycleScheduler(): void {
    if (!this.lifecycleSchedulerEnabled || this.lifecycleSchedulerAbort !== null) return;
    const abort = new AbortController();
    this.lifecycleSchedulerAbort = abort;
    process.stderr.write("provider lifecycle scheduler enabled (provider-local; no elapsed-retention proof)\n");
    const done = runNodeLifecycleSchedulerLoop({
      nowMs: () => Date.now(),
      nextDelayMs: () => nodeLifecycleScheduleDelay(this.store.root),
      wait: (delayMs) => waitForNodeLifecycleDelay(delayMs, abort.signal),
      runPass: (observedAtMs) => this.runLifecyclePass(observedAtMs),
      onPass: (report, delayMs) => this.logLifecyclePass("recurring", report, delayMs),
      onFailure: () => {
        this.lifecycleSchedulerFailed = true;
        this.store.blockLifecycleMutations();
        process.stderr.write("provider lifecycle scheduler failed closed; writes disabled and exact reads remain available\n");
      },
    });
    const completed = done.finally(() => {
      if (this.lifecycleSchedulerAbort === abort) this.lifecycleSchedulerAbort = null;
      if (this.lifecycleSchedulerDone === completed) this.lifecycleSchedulerDone = null;
    });
    this.lifecycleSchedulerDone = completed;
  }

  private async stopLifecycleScheduler(): Promise<void> {
    const abort = this.lifecycleSchedulerAbort;
    const done = this.lifecycleSchedulerDone;
    if (abort === null && done === null) return;
    abort?.abort();
    await done;
    process.stderr.write("provider lifecycle scheduler stopped cleanly\n");
  }

  private async opsControl(): Promise<OpsControl> {
    const path = join(this.store.root, "ops", "control.json");
    try {
      return parseOpsControl(parseJson(await readFile(path)));
    } catch (error) {
      if (isRecord(error) && error.code === "ENOENT") {
        return {
          schema: "ion.provider-ops-control/1",
          mode: "normal",
          revoked_admission_ids: [],
        };
      }
      throw new HttpFailure(503, "provider operations control is unavailable");
    }
  }

  private enforceRate(admissionId: string, body: AdmissionBody, now: number): void {
    for (const [id, entry] of this.rateWindows) {
      const idleTtl = Math.max(entry.windowMs * 2, 60_000);
      if (now >= entry.expiresAtMs || now - entry.lastSeenMs >= idleTtl) this.rateWindows.delete(id);
    }
    let entry = this.rateWindows.get(admissionId);
    if (entry === undefined) {
      if (this.rateWindows.size >= MAX_RATE_ENTRIES) {
        throw new HttpFailure(503, "provider admission rate state is at capacity");
      }
      entry = {
        windowStartedMs: now,
        requestCount: 0,
        lastSeenMs: now,
        expiresAtMs: body.expires_at_ms,
        windowMs: body.quota.window_seconds * 1_000,
      };
      this.rateWindows.set(admissionId, entry);
    }
    if (now >= entry.windowStartedMs + entry.windowMs) {
      entry.windowStartedMs = now;
      entry.requestCount = 0;
    }
    entry.lastSeenMs = now;
    if (entry.requestCount >= body.quota.max_requests_per_window) {
      throw new HttpFailure(429, "admission request rate exceeded");
    }
    entry.requestCount += 1;
  }

  private async authorizeWrite(
    request: any,
    routeToken: "blob.put" | "continuity.import" | "event.submit"
      | readonly ["event.submit" | "continuity.import", "blob.put"],
  ): Promise<{ admission: AdmissionContext | null; control: OpsControl }> {
    const requiredRoutes: readonly ("blob.put" | "continuity.import" | "event.submit")[] =
      typeof routeToken === "string" ? [routeToken] : routeToken;
    let admission: AdmissionContext | null = null;
    if (this.admissionRequired) {
      const authorizationValues = request.headersDistinct?.authorization;
      const header = Array.isArray(authorizationValues) && authorizationValues.length === 1
        ? authorizationValues[0]
        : undefined;
      if (typeof header !== "string"
        || Buffer.from(header, "utf8").byteLength > MAX_ADMISSION_HEADER_BYTES
        || !/^Ion-Admission [A-Za-z0-9_-]+$/u.test(header)) {
        throw new HttpFailure(401, "valid Ion admission is required");
      }
      try {
        const encoded = header.slice("Ion-Admission ".length);
        const tokenBytes = Buffer.from(encoded, "base64url");
        if (tokenBytes.byteLength === 0 || tokenBytes.toString("base64url") !== encoded) {
          throw new Error("non-canonical base64url admission token");
        }
        const token = parseJson(tokenBytes);
        if (!isRecord(token)
          || !exactOrderedKeys(token, ["admission", "bearer_secret_hex"])
          || !isRecord(token.admission)
          || !isLowerHex(token.bearer_secret_hex, 32)) {
          throw new Error("admission token violates the closed profile");
        }
        const admissionEnvelope = token.admission;
        const deterministicToken = contentBytes({
          admission: admissionEnvelope as JsonObject,
          bearer_secret_hex: token.bearer_secret_hex,
        });
        if (!Buffer.from(deterministicToken).equals(tokenBytes)
          || !exactOrderedKeys(admissionEnvelope, ["body", "signed_payload_hex", "signature_hex"])) {
          throw new Error("admission token is not deterministic JSON");
        }
        const rawBody = verifySignedEnvelope(ADMISSION_DOMAIN, admissionEnvelope, this.key.publicKeyHex);
        if (!isLowerHex(admissionEnvelope.signed_payload_hex)
          || !Buffer.from(admissionEnvelope.signed_payload_hex, "hex").equals(Buffer.from(contentBytes(rawBody)))) {
          throw new Error("admission signed payload is not deterministic JSON");
        }
        const body = parseAdmissionBody(rawBody);
        const now = Date.now();
        if (body.provider_id !== this.key.providerId
          || now < body.not_before_ms
          || now >= body.expires_at_ms
          || !requiredRoutes.every((required) => body.allowed_routes.includes(required))) {
          throw new Error("admission is not valid for this provider, time, or route");
        }
        const expectedSecretHash = Buffer.from(body.bearer_secret_sha256, "hex");
        const actualSecretHash = Buffer.from(sha256(Buffer.from(token.bearer_secret_hex, "hex")), "hex");
        if (!timingSafeEqual(actualSecretHash, expectedSecretHash)) {
          throw new Error("admission bearer secret mismatch");
        }
        const payload = Buffer.from(admissionEnvelope.signed_payload_hex, "hex");
        const signature = Buffer.from(admissionEnvelope.signature_hex as string, "hex");
        const admissionId = sha256(Buffer.from(ADMISSION_ID_DOMAIN, "utf8"), payload, signature);
        admission = { admissionId, body };
      } catch (error) {
        if (error instanceof HttpFailure) throw error;
        throw new HttpFailure(401, "valid Ion admission is required");
      }
    }
    const control = await this.opsControl();
    if (this.lifecycleSchedulerFailed) {
      throw new HttpFailure(503, "provider lifecycle scheduler failed; writes are disabled");
    }
    if (admission !== null && control.revoked_admission_ids.includes(admission.admissionId)) {
      throw new HttpFailure(403, "Ion admission has been revoked by this provider");
    }
    if (control.mode !== "normal") {
      throw new HttpFailure(503, `provider is ${control.mode} and is not accepting writes`);
    }
    await this.preflightPersistentQuota(admission, requiredRoutes);
    if (admission !== null) this.enforceRate(admission.admissionId, admission.body, Date.now());
    return { admission, control };
  }

  private namespaceAllocationFailure(error: unknown): never {
    if (!(error instanceof NodeNamespaceAllocationError)) throw error;
    if (error.code === "namespace_unallocated") {
      throw new HttpFailure(403, error.message);
    }
    if (error.code === "namespace_quota_exceeded") {
      throw new HttpFailure(429, error.message);
    }
    throw new HttpFailure(503, error.message);
  }

  private async loadNamespacePolicy(): Promise<NodeNamespacePolicy | null> {
    try {
      return await loadNodeNamespacePolicy(
        this.store.root,
        this.key.publicKeyHex,
        this.namespaceAllocationRequired,
        { maxEvents: MAX_EVENTS, maxTotalDataBytes: MAX_DATA_BYTES },
      );
    } catch (error) {
      this.namespaceAllocationFailure(error);
    }
  }

  private async prepareNamespaceUsage(
    charges: readonly NodeNamespaceCharge[],
  ): Promise<readonly PreparedNodeNamespaceUsage[]> {
    if (charges.length === 0) return [];
    try {
      return await prepareNodeNamespaceUsage(
        this.store.root,
        await this.loadNamespacePolicy(),
        charges,
      );
    } catch (error) {
      this.namespaceAllocationFailure(error);
    }
  }

  private async loadUsage(admission: AdmissionContext): Promise<UsageRecord> {
    const path = join(this.store.root, "ops", "usage", `${admission.admissionId}.json`);
    if (!existsSync(path)) {
      return {
        schema: "ion.provider-admission-usage/1",
        admission_id: admission.admissionId,
        events: 0,
        blobs: 0,
        imports: 0,
        write_bytes: 0,
        updated_at_ms: Date.now(),
      };
    }
    try {
      return parseUsageRecord(parseJson(await readFile(path)), admission.admissionId);
    } catch {
      throw new HttpFailure(503, "provider admission usage is unavailable");
    }
  }

  private async preflightPersistentQuota(
    admission: AdmissionContext | null,
    routeTokens: readonly ("blob.put" | "continuity.import" | "event.submit")[],
  ): Promise<void> {
    if (admission === null) return;
    const usage = await this.loadUsage(admission);
    const eventExhausted = routeTokens.some((route) => route !== "blob.put")
      && usage.events >= admission.body.quota.max_events;
    const blobExhausted = routeTokens.includes("blob.put")
      && usage.blobs >= admission.body.quota.max_blobs;
    if (eventExhausted
      || blobExhausted
      || usage.write_bytes >= admission.body.quota.max_write_bytes) {
      throw new HttpFailure(429, "admission persistent write quota exceeded");
    }
  }

  /** Called only while holding FilesystemStore.mutate's single-writer boundary. */
  private async prepareUsageUpdate(
    admission: AdmissionContext | null,
    added: { events: number; blobs: number; imports: number; writeBytes: number },
  ): Promise<{ path: string; bytes: Uint8Array } | null> {
    if (admission === null) return null;
    const path = join(this.store.root, "ops", "usage", `${admission.admissionId}.json`);
    const current = await this.loadUsage(admission);
    const next: UsageRecord = {
      ...current,
      events: current.events + added.events,
      blobs: current.blobs + added.blobs,
      imports: current.imports + added.imports,
      write_bytes: current.write_bytes + added.writeBytes,
      updated_at_ms: Date.now(),
    };
    if (!Number.isSafeInteger(next.events)
      || !Number.isSafeInteger(next.blobs)
      || !Number.isSafeInteger(next.imports)
      || !Number.isSafeInteger(next.write_bytes)
      || next.events > admission.body.quota.max_events
      || next.blobs > admission.body.quota.max_blobs
      || next.write_bytes > admission.body.quota.max_write_bytes) {
      throw new HttpFailure(429, "admission persistent write quota exceeded");
    }
    return { path, bytes: contentBytes(next) };
  }

  /** Reserve usage before object files so a crash can over-count, not bypass quota. */
  private async reserveUsageUpdate(
    update: { path: string; bytes: Uint8Array } | null,
  ): Promise<UsageReservation | null> {
    if (update === null) return null;
    const previous = existsSync(update.path)
      ? new Uint8Array(await readFile(update.path))
      : null;
    await atomicWrite(update.path, update.bytes);
    // The admission reservation must reach its parent directory before any
    // object transaction begins. A late sync failure leaves conservative usage
    // in place and returns before the caller can commit an event.
    await syncDirectory(dirname(update.path));
    return { path: update.path, previous };
  }

  private async rollbackUsageReservation(reservation: UsageReservation | null): Promise<void> {
    if (reservation === null) return;
    if (reservation.previous === null) {
      try {
        await unlink(reservation.path);
        await syncDirectory(dirname(reservation.path));
      } catch {
        // A failed rollback retains conservative usage; callers never treat it
        // as evidence that quota was released.
      }
    } else {
      try {
        await atomicWrite(reservation.path, reservation.previous);
        await syncDirectory(dirname(reservation.path));
      } catch {
        // A failed rollback remains conservative.
      }
    }
  }

  private async localCustodyProviders(): Promise<OwnedCustodyProvider[]> {
    const directory = join(this.store.root, "custody", "providers");
    const entries: import("node:fs").Dirent[] = [];
    const handle = await opendir(directory);
    try {
      for await (const entry of handle) {
        if (entries.length >= 32) {
          throw new Error("stored custody provider evidence exceeds the profile bound");
        }
        entries.push(entry);
      }
    } finally {
      await handle.close().catch(() => undefined);
    }
    const providers: OwnedCustodyProvider[] = [];
    for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
      const match = /^([0-9a-f]{64})\.json$/u.exec(entry.name);
      if (!entry.isFile() || match === null) {
        throw new Error("stored custody provider evidence has an invalid file");
      }
      const bytes = await readFile(join(directory, entry.name));
      if (bytes.byteLength === 0 || bytes.byteLength > 196_608) {
        throw new Error("stored custody provider evidence violates its byte bound");
      }
      const provider = ownedCustodyProvider(parseJson(bytes));
      if (provider.manifestId !== match[1]) {
        throw new Error("stored custody provider evidence filename differs");
      }
      providers.push(provider);
    }
    return mergeCustodyProviders([], providers);
  }

  private async localCustodyEvents(): Promise<Uint8Array[]> {
    const events: Uint8Array[] = [];
    for (const eventId of await this.store.eventIds()) {
      const metadata = await this.store.metadata(eventId);
      const bytes = new Uint8Array(await readFile(this.store.eventPath(eventId)));
      if (sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes) !== eventId) {
        throw new Error("stored custody event bytes or filename are invalid");
      }
      const probe = this.sdk.profile.reconstruct({
        operation: "profile.reconstruct",
        profile: "ion.custody@0.2",
        coreInputs: [],
        inputs: [{ label: `stored-${eventId}`, bytes }],
        providerBindings: [],
      }) as Custody02ReconstructionResult;
      const result = probe.event_results.find((candidate) => candidate.event_id === eventId);
      const parsedCustody = result !== undefined && result.identity_id !== null && result.kind !== null;
      if (parsedCustody !== (metadata.profile === "ion.custody@0.2")) {
        throw new Error("stored event bytes differ from their custody profile metadata");
      }
      if (!parsedCustody || result === undefined) continue;
      if (!isEventMetadataV3(metadata)
        || metadata.event_id !== eventId
        || metadata.identity_id !== result.identity_id
        || metadata.profile !== "ion.custody@0.2"
        || metadata.namespace_id !== null
        || metadata.predecessor_event_id !== result.signer_previous
        || metadata.reference_index.event_id !== eventId
        || !isDeepStrictEqual(metadata.known_head_event_ids, [eventId])) {
        throw new Error("stored custody event bytes differ from their metadata");
      }
      verifiedRelayReceipt(
        parseJson(await readFile(this.store.receiptPath(eventId))),
        this.key.publicKeyHex,
        this.key.providerId,
        eventId,
        bytes.byteLength,
      );
      events.push(bytes);
    }
    if (events.length > 256) throw new Error("stored custody event count exceeds the profile bound");
    return events;
  }

  /** Scan bounded metadata first, then materialise only the requested closure. */
  private async continuityV1Snapshot(
    request: ContinuityV1ExportRequest,
  ): Promise<ContinuityV1Snapshot> {
    const indexed = new Map<string, { metadata: EventMetadataV3; encoded: Uint8Array }>();
    for (const eventId of await this.store.eventIds()) {
      const encoded = new Uint8Array(await readFile(this.store.metadataPath(eventId)));
      const metadata = eventMetadata(parseJson(encoded));
      if (isEventMetadataV3(metadata)) indexed.set(eventId, { metadata, encoded });
    }
    const inspection = (eventId: string, code: ContinuityV1ErrorCode): ProfileReferenceInspection => {
      const row = indexed.get(eventId);
      if (row === undefined) throw new ContinuityV1Failure(code);
      return row.metadata.reference_index;
    };
    const semantic = new Set(request.seed_event_ids);
    const referenced = new Set<string>();
    const reverse = new Set(request.reverse_lineage_event_ids);
    const processed = new Set<string>();
    for (const eventId of semantic) {
      const profile = inspection(eventId, "event_unavailable").profile;
      if (!isContinuityV1Profile(profile) || !request.selected_profiles.includes(profile)) {
        throw new ContinuityV1Failure("profile_version_unsupported");
      }
    }
    for (const eventId of reverse) {
      const profile = inspection(eventId, "event_unavailable").profile;
      if (!isContinuityV1Profile(profile) || !request.selected_profiles.includes(profile)) {
        throw new ContinuityV1Failure("profile_version_unsupported");
      }
    }
    for (;;) {
      let progressed = false;
      for (;;) {
        const next = [...semantic].filter((eventId) => !processed.has(eventId)).sort(asciiCompare)[0];
        if (next === undefined) break;
        processed.add(next);
        progressed = true;
        const current = inspection(next, "evidence_incomplete");
        if (!isContinuityV1Profile(current.profile)
          || !request.selected_profiles.includes(current.profile)) {
          throw new ContinuityV1Failure("profile_version_unsupported");
        }
        const relations = continuityRelations(current.profile);
        for (const reference of current.semantic_event_refs) {
          if (relations.recursive.has(reference.relation)) {
            const dependency = inspection(reference.event_id, "evidence_incomplete");
            if (dependency.profile !== current.profile) {
              throw new ContinuityV1Failure("profile_version_unsupported");
            }
            semantic.add(reference.event_id);
          } else if (relations.leaf.has(reference.relation)) referenced.add(reference.event_id);
          else throw new ContinuityV1Failure("reference_inspection_failed");
        }
        for (const object of current.object_refs) {
          if (object.object_kind === "event") referenced.add(object.object_id);
        }
      }
      for (const eventId of [...reverse].sort(asciiCompare)) {
        const current = inspection(eventId, "event_unavailable");
        if (!isContinuityV1Profile(current.profile)) {
          throw new ContinuityV1Failure("profile_version_unsupported");
        }
        const reverseRelations = continuityRelations(current.profile).reverse;
        if (!current.semantic_event_refs.some((reference) =>
          reverseRelations.has(reference.relation)
            && semantic.has(reference.event_id)
            && inspection(reference.event_id, "evidence_incomplete").profile === current.profile)) continue;
        semantic.add(eventId);
        reverse.delete(eventId);
        progressed = true;
      }
      if (!progressed) break;
    }
    if (reverse.size !== 0) throw new ContinuityV1Failure("reverse_lineage_unconnected");

    const signerPairs = new Set<string>();
    for (const eventId of semantic) {
      const current = inspection(eventId, "evidence_incomplete");
      if (current.issuer_identity_id === null || current.signing_key_id === null) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
      signerPairs.add(`${current.profile}:${current.issuer_identity_id}:${current.signing_key_id}`);
    }
    const witnesses = new Set<string>();
    for (const [eventId, row] of indexed) {
      const current = row.metadata.reference_index;
      if (current.issuer_identity_id !== null && current.signing_key_id !== null
        && signerPairs.has(`${current.profile}:${current.issuer_identity_id}:${current.signing_key_id}`)
        && !semantic.has(eventId)) witnesses.add(eventId);
    }

    const providers = await this.localCustodyProviders();
    const providerKeys = new Set<string>();
    const involvedIdentities = new Set<string>();
    for (const eventId of [...semantic, ...witnesses]) {
      const current = inspection(eventId, "evidence_incomplete");
      if (current.issuer_identity_id !== null) involvedIdentities.add(current.issuer_identity_id);
      if (current.profile === "ion.moderation@0.2" && current.provider_refs.length !== 0) {
        throw new ContinuityV1Failure("reference_inspection_failed");
      }
      for (const reference of current.provider_refs) {
        if (reference.manifest_id !== null) {
          providerKeys.add(`${reference.provider_id}:${reference.manifest_id}`);
        }
      }
    }
    for (const provider of providers) {
      if (!providerKeys.has(`${provider.providerId}:${provider.manifestId}`)) continue;
      const genesisId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), provider.genesisBytes);
      const replay = this.sdk.core01.reconstruct({
        operation: "core01.reconstruct",
        inputs: [{ label: `snapshot-provider-${genesisId}`, bytes: provider.genesisBytes }],
      });
      const result = replay.event_results.find((candidate) => candidate.event_id === genesisId);
      if (result?.kind !== "identity.genesis" || result.identity_id === null) {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      involvedIdentities.add(result.identity_id);
    }

    const candidates = new Set([...semantic, ...witnesses]);
    for (const eventId of referenced) {
      if (indexed.has(eventId)) candidates.add(eventId);
    }
    for (const [eventId, row] of indexed) {
      if ((row.metadata.profile === "ion.core@0.0" || row.metadata.profile === "ion.core@0.1")
        && involvedIdentities.has(row.metadata.identity_id)) candidates.add(eventId);
    }
    let profileCount = 0;
    let coreCount = 0;
    let profileBytes = 0;
    let coreBytes = 0;
    for (const eventId of candidates) {
      const row = indexed.get(eventId);
      if (row === undefined) throw new ContinuityV1Failure("evidence_incomplete");
      const size = (await stat(this.store.eventPath(eventId))).size;
      const core = row.metadata.profile === "ion.core@0.0" || row.metadata.profile === "ion.core@0.1";
      if (core) { coreCount += 1; coreBytes += size; }
      else { profileCount += 1; profileBytes += size; }
      if (coreCount > MAX_CONTINUITY_V1_CORE_EVENTS || coreBytes > MAX_CONTINUITY_V1_CORE_BYTES
        || profileCount > MAX_CONTINUITY_V1_PROFILE_EVENTS
        || profileBytes > MAX_CONTINUITY_V1_PROFILE_BYTES) {
        throw new ContinuityV1Failure("closure_bound_exceeded");
      }
    }

    const events = new Map<string, ContinuityV1SnapshotEvent>();
    for (const eventId of [...candidates].sort(asciiCompare)) {
      const row = indexed.get(eventId)!;
      const bytes = new Uint8Array(await readFile(this.store.eventPath(eventId)));
      const encodedAfter = new Uint8Array(await readFile(this.store.metadataPath(eventId)));
      if (!Buffer.from(encodedAfter).equals(Buffer.from(row.encoded))) {
        throw new ContinuityV1Failure("metadata_upgrade_required");
      }
      const inspected = inspectStoredEvent(this.sdk, eventId, bytes);
      if (!isDeepStrictEqual(row.metadata.reference_index, inspected)) {
        throw new ContinuityV1Failure("metadata_upgrade_required");
      }
      events.set(eventId, {
        eventId,
        bytes,
        inspection: inspected,
        identityId: row.metadata.identity_id,
        storedMetadata: row.metadata,
      });
    }
    const blobs = new Map<string, Uint8Array>();
    let inlineBytes = 0;
    for (const blobId of request.inline_blob_ids) {
      const path = this.store.blobPath(blobId);
      if (!existsSync(path)) continue;
      const bytes = new Uint8Array(await readFile(path));
      inlineBytes += bytes.byteLength;
      if (bytes.byteLength > MAX_BLOB_BYTES || inlineBytes > MAX_CONTINUITY_V1_INLINE_BLOB_BYTES
        || sha256(bytes) !== blobId) {
        throw new ContinuityV1Failure("blob_invalid_or_unavailable");
      }
      blobs.set(blobId, bytes);
    }
    return { events, providers, blobs };
  }

  private continuityV1SnapshotEvent(
    snapshot: ContinuityV1Snapshot,
    eventId: string,
    unavailableCode: ContinuityV1ErrorCode,
  ): ContinuityV1SnapshotEvent {
    const event = snapshot.events.get(eventId);
    if (event === undefined) throw new ContinuityV1Failure(unavailableCode);
    return event;
  }

  private addProfileSemanticEvent(
    snapshot: ContinuityV1Snapshot,
    roles: Map<string, ContinuityV1Role>,
    semantic: Set<string>,
    referencedSubjects: Set<string>,
    eventId: string,
    profile: ContinuityV1Profile,
  ): boolean {
    const event = this.continuityV1SnapshotEvent(snapshot, eventId, "evidence_incomplete");
    if (event.inspection.profile !== profile) {
      throw new ContinuityV1Failure("profile_version_unsupported");
    }
    const added = !semantic.has(eventId);
    semantic.add(eventId);
    referencedSubjects.delete(eventId);
    strongerContinuityRole(roles, eventId, "semantic");
    return added;
  }

  private resolveCustodyObjectRefs(
    semantic: readonly ContinuityV1SnapshotEvent[],
  ): ContinuityV1SectionObjectRef[] {
    const byId = new Map(semantic.map((event) => [event.eventId, event.inspection]));
    const resolved = new Map<string, ContinuityV1SectionObjectRef>();
    const resolveRequestObject = (eventId: string, visited = new Set<string>()): ProfileObjectRef => {
      if (visited.has(eventId)) throw new ContinuityV1Failure("evidence_incomplete");
      visited.add(eventId);
      const inspection = byId.get(eventId);
      if (inspection === undefined) throw new ContinuityV1Failure("evidence_incomplete");
      const direct = inspection.object_refs.find((item) => item.relation === "custodied_object");
      if (direct !== undefined && direct.object_kind !== "dependency_typed") return direct;
      const relation = inspection.semantic_event_refs.find((item) =>
        item.relation === "audited_receipt"
          || item.relation === "failed_audit"
          || item.relation === "replacement_receipt"
          || item.relation === "surviving_receipt"
          || item.relation === "released_receipt");
      if (relation === undefined) throw new ContinuityV1Failure("evidence_incomplete");
      return resolveRequestObject(relation.event_id, visited);
    };
    for (const event of semantic) {
      const inspected = event.inspection;
      const object = inspected.object_refs.find((item) => item.relation === "custodied_object");
      if (object === undefined) continue;
      const exact = object.object_kind === "dependency_typed"
        ? resolveRequestObject(event.eventId)
        : object;
      if (exact.byte_length === null || exact.object_kind === "dependency_typed") {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
      if (exact.object_id !== object.object_id || exact.byte_length !== object.byte_length) {
        throw new ContinuityV1Failure("reconstruction_mismatch");
      }
      const key = `${exact.object_kind}:${exact.object_id}`;
      const value: ContinuityV1SectionObjectRef = {
        object_kind: exact.object_kind,
        object_id: exact.object_id,
        byte_length: exact.byte_length,
      };
      const previous = resolved.get(key);
      if (previous !== undefined && !isDeepStrictEqual(previous, value)) {
        throw new ContinuityV1Failure("reconstruction_mismatch");
      }
      resolved.set(key, value);
    }
    return [...resolved.values()].sort((left, right) => {
      const kind = continuityObjectKindCompare(left.object_kind, right.object_kind);
      return kind !== 0 ? kind : asciiCompare(left.object_id, right.object_id);
    });
  }

  private continuityCustodyProviders(
    snapshot: ContinuityV1Snapshot,
    semantic: readonly ContinuityV1SnapshotEvent[],
    witnesses: readonly ContinuityV1SnapshotEvent[],
  ): OwnedCustodyProvider[] {
    const paired = new Map<string, ContinuityV1SectionProviderRef>();
    const unpaired = new Set<string>();
    for (const event of semantic) {
      for (const reference of event.inspection.provider_refs) {
        if (reference.manifest_id === null) unpaired.add(reference.provider_id);
        else paired.set(`${reference.provider_id}:${reference.manifest_id}`, {
          provider_id: reference.provider_id,
          manifest_id: reference.manifest_id,
        });
      }
    }
    for (const event of witnesses) {
      for (const reference of event.inspection.provider_refs) {
        if (reference.manifest_id === null) {
          throw new ContinuityV1Failure("checkpoint_required");
        }
        paired.set(`${reference.provider_id}:${reference.manifest_id}`, {
          provider_id: reference.provider_id,
          manifest_id: reference.manifest_id,
        });
      }
    }
    for (const event of semantic) {
      if (event.inspection.kind !== "custody.audit") continue;
      const receiptId = event.inspection.semantic_event_refs.find(
        (reference) => reference.relation === "audited_receipt",
      )?.event_id;
      const receipt = receiptId === undefined ? undefined : semantic.find((item) => item.eventId === receiptId);
      const binding = receipt?.inspection.provider_refs.find(
        (reference) => reference.relation === "receipt_provider" && reference.manifest_id !== null,
      );
      const custodian = event.inspection.provider_refs.find(
        (reference) => reference.relation === "audited_custodian" && reference.manifest_id === null,
      );
      if (binding === undefined || binding.manifest_id === null || custodian === undefined
        || custodian.provider_id !== binding.provider_id) {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      paired.set(`${binding.provider_id}:${binding.manifest_id}`, {
        provider_id: binding.provider_id,
        manifest_id: binding.manifest_id,
      });
      unpaired.delete(binding.provider_id);
    }
    if (unpaired.size !== 0) {
      throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
    }
    const selected: OwnedCustodyProvider[] = [];
    for (const reference of [...paired.values()].sort((left, right) => {
      const provider = asciiCompare(left.provider_id, right.provider_id);
      return provider !== 0 ? provider : asciiCompare(left.manifest_id, right.manifest_id);
    })) {
      const candidates = snapshot.providers.filter((provider) =>
        provider.providerId === reference.provider_id && provider.manifestId === reference.manifest_id);
      if (candidates.length !== 1) {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      selected.push(candidates[0]);
    }
    if (selected.length > MAX_CONTINUITY_V1_PROVIDER_BINDINGS) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    return selected;
  }

  private continuityCustodySignerWitnesses(
    snapshot: ContinuityV1Snapshot,
    semantic: readonly ContinuityV1SnapshotEvent[],
    roles: Map<string, ContinuityV1Role>,
  ): ContinuityV1SnapshotEvent[] {
    const witnesses = new Map<string, ContinuityV1SnapshotEvent>();
    const signerPairs = new Map<string, { profile: InspectedProfile; identity: string; key: string }>();
    for (const event of semantic) {
      const inspection = event.inspection;
      if (inspection.issuer_identity_id === null || inspection.signing_key_id === null) continue;
      signerPairs.set(`${inspection.profile}:${inspection.issuer_identity_id}:${inspection.signing_key_id}`, {
        profile: inspection.profile,
        identity: inspection.issuer_identity_id,
        key: inspection.signing_key_id,
      });
    }
    for (const signer of signerPairs.values()) {
      const local = [...snapshot.events.values()].filter((event) =>
        event.inspection.profile === signer.profile
          && event.inspection.issuer_identity_id === signer.identity
          && event.inspection.signing_key_id === signer.key);
      if (local.length === 0) throw new ContinuityV1Failure("evidence_incomplete");
      for (const event of local) {
        if (!semantic.some((candidate) => candidate.eventId === event.eventId)) {
          witnesses.set(event.eventId, event);
          strongerContinuityRole(roles, event.eventId, "chain_witness");
        }
      }
    }
    return [...witnesses.values()].sort((left, right) => asciiCompare(left.eventId, right.eventId));
  }

  private validateContinuityCustodySignerChains(
    snapshot: ContinuityV1Snapshot,
    events: readonly ContinuityV1SnapshotEvent[],
    providers: readonly OwnedCustodyProvider[],
  ): void {
    const providerRoots = new Map<string, { identityId: string; keyId: string }>();
    for (const provider of providers) {
      const genesisId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), provider.genesisBytes);
      const replay = this.sdk.core01.reconstruct({
        operation: "core01.reconstruct",
        inputs: [{ label: `provider-root-${genesisId}`, bytes: provider.genesisBytes }],
      });
      const result = replay.event_results.find((candidate) => candidate.event_id === genesisId);
      if (result?.kind !== "identity.genesis" || result.identity_id === null
        || result.disposition === "reject" || result.disposition === "reject_unsupported") {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      providerRoots.set(genesisId, {
        identityId: result.identity_id,
        keyId: providerRootKeyId(result.identity_id, provider.publicKey),
      });
    }
    for (const event of events) {
      const inspection = event.inspection;
      const identity = inspection.issuer_identity_id;
      const key = inspection.signing_key_id;
      if (identity === null || key === null) throw new ContinuityV1Failure("evidence_incomplete");
      const previousId = inspection.signer_predecessor_event_id;
      if (previousId === null) {
        if (inspection.signer_sequence !== 0) throw new ContinuityV1Failure("evidence_incomplete");
        continue;
      }
      const previous = snapshot.events.get(previousId);
      if (previous !== undefined) {
        if (previous.inspection.profile !== inspection.profile
          || previous.inspection.issuer_identity_id !== identity
          || previous.inspection.signing_key_id !== key
          || previous.inspection.signer_sequence + 1 !== inspection.signer_sequence) {
          throw new ContinuityV1Failure("evidence_incomplete");
        }
        continue;
      }
      const root = providerRoots.get(previousId);
      if (inspection.signer_sequence !== 1 || root?.identityId !== identity || root.keyId !== key) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
    }
  }

  private buildCustodyContinuityV1Closure(
    snapshot: ContinuityV1Snapshot,
    request: ContinuityV1ExportRequest,
  ): ContinuityV1Closure {
    if (!isDeepStrictEqual(request.selected_profiles, ["ion.custody@0.2"])) {
      throw new ContinuityV1Failure("profile_version_unsupported");
    }
    const roles = new Map<string, ContinuityV1Role>();
    const semantic = new Set<string>();
    const referencedSubjects = new Set<string>();
    for (const eventId of request.seed_event_ids) {
      if (!snapshot.events.has(eventId)) throw new ContinuityV1Failure("event_unavailable");
      this.addProfileSemanticEvent(
        snapshot, roles, semantic, referencedSubjects, eventId, "ion.custody@0.2",
      );
    }
    const reverseRemaining = new Set(request.reverse_lineage_event_ids);
    for (const eventId of reverseRemaining) {
      const event = this.continuityV1SnapshotEvent(snapshot, eventId, "event_unavailable");
      if (event.inspection.profile !== "ion.custody@0.2") {
        throw new ContinuityV1Failure("profile_version_unsupported");
      }
    }
    const processed = new Set<string>();
    for (;;) {
      let progressed = false;
      for (;;) {
        const next = [...semantic].filter((eventId) => !processed.has(eventId)).sort(asciiCompare)[0];
        if (next === undefined) break;
        processed.add(next);
        progressed = true;
        const event = snapshot.events.get(next)!;
        for (const reference of event.inspection.semantic_event_refs) {
          if (CUSTODY_RECURSIVE_RELATIONS.has(reference.relation)) {
            this.addProfileSemanticEvent(
              snapshot,
              roles,
              semantic,
              referencedSubjects,
              reference.event_id,
              "ion.custody@0.2",
            );
          } else if (CUSTODY_LEAF_RELATIONS.has(reference.relation)) {
            if (!semantic.has(reference.event_id)) {
              referencedSubjects.add(reference.event_id);
              strongerContinuityRole(roles, reference.event_id, "referenced_subject");
            }
          } else {
            throw new ContinuityV1Failure("reference_inspection_failed");
          }
        }
        for (const reference of event.inspection.object_refs) {
          if (reference.object_kind !== "event") continue;
          if (!semantic.has(reference.object_id)) {
            referencedSubjects.add(reference.object_id);
            strongerContinuityRole(roles, reference.object_id, "referenced_subject");
          }
        }
      }
      for (const eventId of [...reverseRemaining].sort(asciiCompare)) {
        const event = snapshot.events.get(eventId)!;
        const connected = event.inspection.semantic_event_refs.some((reference) =>
          CUSTODY_REVERSE_RELATIONS.has(reference.relation) && semantic.has(reference.event_id));
        if (!connected) continue;
        this.addProfileSemanticEvent(
          snapshot, roles, semantic, referencedSubjects, eventId, "ion.custody@0.2",
        );
        reverseRemaining.delete(eventId);
        progressed = true;
      }
      if (!progressed) break;
    }
    if (reverseRemaining.size !== 0) {
      throw new ContinuityV1Failure("reverse_lineage_unconnected");
    }
    const semanticEvents = [...semantic].sort(asciiCompare).map((eventId) => snapshot.events.get(eventId)!);
    const witnesses = this.continuityCustodySignerWitnesses(
      snapshot,
      semanticEvents,
      roles,
    );
    const providers = this.continuityCustodyProviders(snapshot, semanticEvents, witnesses);
    this.validateContinuityCustodySignerChains(
      snapshot,
      [...semanticEvents, ...witnesses],
      providers,
    );

    const providerGenesis = new Map<string, Uint8Array>();
    for (const provider of providers) {
      providerGenesis.set(
        sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), provider.genesisBytes),
        provider.genesisBytes,
      );
    }
    for (const eventId of [...referencedSubjects]) {
      if (providerGenesis.has(eventId)) {
        referencedSubjects.delete(eventId);
        roles.delete(eventId);
        continue;
      }
      const leaf = this.continuityV1SnapshotEvent(snapshot, eventId, "evidence_incomplete");
      if (!isInspectedProfile(leaf.inspection.profile)) {
        throw new ContinuityV1Failure("profile_version_unsupported");
      }
    }

    const objectRefs = this.resolveCustodyObjectRefs(semanticEvents);
    for (const object of objectRefs.filter((candidate) => candidate.object_kind === "event")) {
      const virtualProviderGenesis = providerGenesis.get(object.object_id);
      if (virtualProviderGenesis !== undefined) {
        if (virtualProviderGenesis.byteLength !== object.byte_length) {
          throw new ContinuityV1Failure("reconstruction_mismatch");
        }
        referencedSubjects.delete(object.object_id);
        roles.delete(object.object_id);
        continue;
      }
      const leaf = this.continuityV1SnapshotEvent(snapshot, object.object_id, "evidence_incomplete");
      if (leaf.bytes.byteLength !== object.byte_length) {
        throw new ContinuityV1Failure("reconstruction_mismatch");
      }
      if (!isInspectedProfile(leaf.inspection.profile)) {
        throw new ContinuityV1Failure("profile_version_unsupported");
      }
      if (!semantic.has(object.object_id)) {
        referencedSubjects.add(object.object_id);
        strongerContinuityRole(roles, object.object_id, "referenced_subject");
      }
    }

    const involvedIdentities = new Set<string>();
    for (const event of [...semanticEvents, ...witnesses]) {
      if (event.inspection.issuer_identity_id === null) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
      involvedIdentities.add(event.inspection.issuer_identity_id);
    }
    const providerGenesisIds = new Set<string>();
    for (const provider of providers) {
      const genesisId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), provider.genesisBytes);
      const replay = this.sdk.core01.reconstruct({
        operation: "core01.reconstruct",
        inputs: [{ label: `continuity-provider-${genesisId}`, bytes: provider.genesisBytes }],
      });
      const result = replay.event_results.find((candidate) => candidate.event_id === genesisId);
      if (result?.kind !== "identity.genesis" || result.identity_id === null) {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      involvedIdentities.add(result.identity_id);
      providerGenesisIds.add(genesisId);
    }

    const coreEvents = [...snapshot.events.values()]
      .filter((event) => (event.inspection.profile === "ion.core@0.0"
        || event.inspection.profile === "ion.core@0.1")
          && involvedIdentities.has(event.identityId)
          && !providerGenesisIds.has(event.eventId))
      .sort((left, right) => asciiCompare(left.eventId, right.eventId));
    const coreBytes = coreEvents.reduce((total, event) => total + event.bytes.byteLength, 0);
    if (coreEvents.length > MAX_CONTINUITY_V1_CORE_EVENTS || coreBytes > MAX_CONTINUITY_V1_CORE_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    for (const event of coreEvents) strongerContinuityRole(roles, event.eventId, "core_authority");
    const coreIds = new Set(coreEvents.map((event) => event.eventId));
    for (const event of [...semanticEvents, ...witnesses]) {
      for (const proof of event.inspection.capability_proof_event_ids) {
        if (!coreIds.has(proof)) throw new ContinuityV1Failure("evidence_incomplete");
      }
    }
    const coreReplay = this.sdk.core01.reconstruct({
      operation: "core01.reconstruct",
      inputs: coreEvents.map((event) => ({
        label: `continuity-core-${event.eventId}`,
        bytes: event.bytes,
      })),
    });
    for (const event of coreEvents) {
      const result = coreReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
      if (result === undefined
        || result.identity_id !== event.identityId
        || result.kind !== event.inspection.kind
        || result.disposition === "reject"
        || result.disposition === "reject_unsupported"
        || result.missing_dependencies.length !== 0) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
    }

    const custodyReplay = this.custodyReconstruct(
      [...semanticEvents, ...witnesses].map((event) => event.bytes),
      coreEvents.map((event) => event.bytes),
      providers,
    );
    for (const event of semanticEvents) {
      const result = custodyReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
      if (result === undefined
        || result.identity_id !== event.inspection.issuer_identity_id
        || result.kind !== event.inspection.kind
        || result.disposition === "reject"
        || result.disposition === "reject_unsupported"
        || result.missing_dependencies.length !== 0) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
    }
    for (const event of witnesses) {
      const result = custodyReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
      if (result === undefined
        || result.identity_id !== event.inspection.issuer_identity_id
        || result.kind !== event.inspection.kind
        || result.disposition === "reject"
        || result.disposition === "reject_unsupported"
        || result.missing_dependencies.length !== 0) {
        throw new ContinuityV1Failure("checkpoint_required");
      }
    }

    const blobRefs = objectRefs.filter((object) => object.object_kind === "blob");
    const referencedBlobIds = new Set(blobRefs.map((object) => object.object_id));
    if (request.inline_blob_ids.some((blobId) => !referencedBlobIds.has(blobId))) {
      throw new ContinuityV1Failure("blob_invalid_or_unavailable");
    }
    let inlineBytes = 0;
    const blobs: ContinuityV1Blob[] = blobRefs.map((object) => {
      const exact = snapshot.blobs.get(object.object_id);
      if (exact !== undefined
        && (exact.byteLength !== object.byte_length || sha256(exact) !== object.object_id)) {
        throw new ContinuityV1Failure("blob_invalid_or_unavailable");
      }
      if (request.inline_blob_ids.includes(object.object_id) && exact !== undefined) {
        inlineBytes += exact.byteLength;
        return {
          blob_id: object.object_id,
          byte_length: object.byte_length,
          mode: "inline_exact",
          bytes_hex: Buffer.from(exact).toString("hex"),
        };
      }
      return {
        blob_id: object.object_id,
        byte_length: object.byte_length,
        mode: request.inline_blob_ids.includes(object.object_id)
          ? "unavailable_at_export"
          : "referenced_only",
        bytes_hex: null,
      };
    });
    if (blobs.length > MAX_CONTINUITY_V1_BLOBS
      || inlineBytes > MAX_CONTINUITY_V1_INLINE_BLOB_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    const selectedEvents = new Map<string, ContinuityV1SnapshotEvent>();
    for (const eventId of roles.keys()) {
      selectedEvents.set(eventId, this.continuityV1SnapshotEvent(snapshot, eventId, "evidence_incomplete"));
    }
    const profileEvents = [...selectedEvents.values()].filter((event) =>
      event.inspection.profile !== "ion.core@0.0" && event.inspection.profile !== "ion.core@0.1");
    const emittedCoreEvents = [...selectedEvents.values()].filter((event) =>
      event.inspection.profile === "ion.core@0.0" || event.inspection.profile === "ion.core@0.1");
    const profileBytes = profileEvents.reduce((total, event) => total + event.bytes.byteLength, 0);
    const emittedCoreBytes = emittedCoreEvents.reduce(
      (total, event) => total + event.bytes.byteLength,
      0,
    );
    if (profileEvents.length > MAX_CONTINUITY_V1_PROFILE_EVENTS
      || profileBytes > MAX_CONTINUITY_V1_PROFILE_BYTES
      || emittedCoreEvents.length > MAX_CONTINUITY_V1_CORE_EVENTS
      || emittedCoreBytes > MAX_CONTINUITY_V1_CORE_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    const metadata = new Map<string, EventMetadataV3>();
    for (const event of selectedEvents.values()) {
      const role = roles.get(event.eventId)!;
      let identityId = event.identityId;
      let disposition: Disposition = "preserve_without_semantic_claim";
      let authoritative = false;
      if (role === "core_authority") {
        const result = coreReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
        if (result?.identity_id === null || result?.identity_id === undefined) {
          throw new ContinuityV1Failure("evidence_incomplete");
        }
        identityId = result.identity_id;
        disposition = result.disposition;
        authoritative = result.authoritative;
      } else if (role === "semantic" || role === "chain_witness") {
        const result = custodyReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
        if (result?.identity_id === null || result?.identity_id === undefined) {
          throw new ContinuityV1Failure(
            role === "chain_witness" ? "checkpoint_required" : "evidence_incomplete",
          );
        }
        identityId = result.identity_id;
        disposition = result.disposition;
        authoritative = result.authoritative;
      }
      metadata.set(event.eventId, v3Metadata(event.inspection, {
        identityId,
        namespaceId: null,
        disposition,
        authoritative,
        predecessorEventId: event.inspection.signer_predecessor_event_id,
        knownHeadEventIds: [event.eventId],
      }));
    }
    const providerRefs = providers.map((provider) => ({
      provider_id: provider.providerId,
      manifest_id: provider.manifestId,
    })).sort((left, right) => {
      const provider = asciiCompare(left.provider_id, right.provider_id);
      return provider !== 0 ? provider : asciiCompare(left.manifest_id, right.manifest_id);
    });
    return {
      request,
      roles,
      events: selectedEvents,
      providers,
      blobs,
      sections: [{
        profile: "ion.custody@0.2",
        semantic_event_ids: [...semantic].sort(asciiCompare),
        chain_witness_event_ids: witnesses
          .filter((event) => roles.get(event.eventId) === "chain_witness")
          .map((event) => event.eventId)
          .sort(asciiCompare),
        core_authority_event_ids: [...coreEvents.map((event) => event.eventId), ...providerGenesisIds]
          .sort(asciiCompare),
        involved_identity_ids: [...involvedIdentities].sort(asciiCompare),
        provider_binding_refs: providerRefs,
        object_refs: objectRefs,
      }],
      metadata,
    };
  }

  private buildModerationContinuityV1Closure(
    snapshot: ContinuityV1Snapshot,
    request: ContinuityV1ExportRequest,
  ): ContinuityV1Closure {
    if (!isDeepStrictEqual(request.selected_profiles, ["ion.moderation@0.2"])
      || request.inline_blob_ids.length !== 0) {
      throw new ContinuityV1Failure("profile_version_unsupported");
    }
    const profile: ContinuityV1Profile = "ion.moderation@0.2";
    const roles = new Map<string, ContinuityV1Role>();
    const semantic = new Set<string>();
    const referencedSubjects = new Set<string>();
    for (const eventId of request.seed_event_ids) {
      if (!snapshot.events.has(eventId)) throw new ContinuityV1Failure("event_unavailable");
      this.addProfileSemanticEvent(snapshot, roles, semantic, referencedSubjects, eventId, profile);
    }
    const reverseRemaining = new Set(request.reverse_lineage_event_ids);
    for (const eventId of reverseRemaining) {
      if (this.continuityV1SnapshotEvent(snapshot, eventId, "event_unavailable").inspection.profile
        !== profile) throw new ContinuityV1Failure("profile_version_unsupported");
    }
    const processed = new Set<string>();
    for (;;) {
      let progressed = false;
      for (;;) {
        const next = [...semantic].filter((eventId) => !processed.has(eventId)).sort(asciiCompare)[0];
        if (next === undefined) break;
        processed.add(next);
        progressed = true;
        const event = this.continuityV1SnapshotEvent(snapshot, next, "evidence_incomplete");
        if (event.inspection.provider_refs.length !== 0 || event.inspection.object_refs.length !== 0) {
          throw new ContinuityV1Failure("reference_inspection_failed");
        }
        for (const reference of event.inspection.semantic_event_refs) {
          if (MODERATION_RECURSIVE_RELATIONS.has(reference.relation)) {
            this.addProfileSemanticEvent(
              snapshot, roles, semantic, referencedSubjects, reference.event_id, profile,
            );
          } else if (MODERATION_LEAF_RELATIONS.has(reference.relation)) {
            if (!semantic.has(reference.event_id)) {
              referencedSubjects.add(reference.event_id);
              strongerContinuityRole(roles, reference.event_id, "referenced_subject");
            }
          } else {
            throw new ContinuityV1Failure("reference_inspection_failed");
          }
        }
      }
      for (const eventId of [...reverseRemaining].sort(asciiCompare)) {
        const event = this.continuityV1SnapshotEvent(snapshot, eventId, "event_unavailable");
        const connected = event.inspection.semantic_event_refs.some((reference) =>
          MODERATION_REVERSE_RELATIONS.has(reference.relation) && semantic.has(reference.event_id));
        if (!connected) continue;
        this.addProfileSemanticEvent(
          snapshot, roles, semantic, referencedSubjects, eventId, profile,
        );
        reverseRemaining.delete(eventId);
        progressed = true;
      }
      if (!progressed) break;
    }
    if (reverseRemaining.size !== 0) {
      throw new ContinuityV1Failure("reverse_lineage_unconnected");
    }

    const semanticEvents = [...semantic].sort(asciiCompare)
      .map((eventId) => this.continuityV1SnapshotEvent(snapshot, eventId, "evidence_incomplete"));
    const witnesses = this.continuityCustodySignerWitnesses(snapshot, semanticEvents, roles);
    if ([...semanticEvents, ...witnesses].some((event) =>
      event.inspection.profile !== profile
        || event.inspection.provider_refs.length !== 0
        || event.inspection.object_refs.length !== 0)) {
      throw new ContinuityV1Failure("reference_inspection_failed");
    }
    this.validateContinuityCustodySignerChains(snapshot, [...semanticEvents, ...witnesses], []);

    for (const eventId of referencedSubjects) {
      const leaf = this.continuityV1SnapshotEvent(snapshot, eventId, "evidence_incomplete");
      if (!isInspectedProfile(leaf.inspection.profile)) {
        throw new ContinuityV1Failure("profile_version_unsupported");
      }
    }
    const involvedIdentities = new Set<string>();
    for (const event of [...semanticEvents, ...witnesses]) {
      if (event.inspection.issuer_identity_id === null) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
      involvedIdentities.add(event.inspection.issuer_identity_id);
    }
    const coreEvents = [...snapshot.events.values()]
      .filter((event) => (event.inspection.profile === "ion.core@0.0"
        || event.inspection.profile === "ion.core@0.1")
          && involvedIdentities.has(event.identityId))
      .sort((left, right) => asciiCompare(left.eventId, right.eventId));
    const coreBytes = coreEvents.reduce((total, event) => total + event.bytes.byteLength, 0);
    if (coreEvents.length > MAX_CONTINUITY_V1_CORE_EVENTS
      || coreBytes > MAX_CONTINUITY_V1_CORE_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    for (const event of coreEvents) strongerContinuityRole(roles, event.eventId, "core_authority");
    const coreIds = new Set(coreEvents.map((event) => event.eventId));
    for (const event of [...semanticEvents, ...witnesses]) {
      for (const proof of event.inspection.capability_proof_event_ids) {
        if (!coreIds.has(proof)) throw new ContinuityV1Failure("evidence_incomplete");
      }
    }
    const coreReplay = this.sdk.core01.reconstruct({
      operation: "core01.reconstruct",
      inputs: coreEvents.map((event) => ({
        label: `continuity-core-${event.eventId}`,
        bytes: event.bytes,
      })),
    });
    for (const event of coreEvents) {
      const result = coreReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
      if (result === undefined || result.identity_id !== event.identityId
        || result.kind !== event.inspection.kind
        || result.disposition === "reject" || result.disposition === "reject_unsupported"
        || result.missing_dependencies.length !== 0) {
        throw new ContinuityV1Failure("evidence_incomplete");
      }
    }
    const moderationReplay = this.moderationReconstruct(
      [...semanticEvents, ...witnesses].map((event) => event.bytes),
      coreEvents.map((event) => event.bytes),
    );
    const requireResult = (event: ContinuityV1SnapshotEvent, code: ContinuityV1ErrorCode) => {
      const result = moderationReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
      if (result === undefined
        || result.identity_id !== event.inspection.issuer_identity_id
        || result.kind !== event.inspection.kind
        || result.disposition === "reject" || result.disposition === "reject_unsupported"
        || result.missing_dependencies.length !== 0) throw new ContinuityV1Failure(code);
      return result;
    };
    for (const event of semanticEvents) requireResult(event, "evidence_incomplete");
    for (const event of witnesses) requireResult(event, "checkpoint_required");

    for (const eventId of referencedSubjects) {
      if (!semantic.has(eventId)) strongerContinuityRole(roles, eventId, "referenced_subject");
    }
    const selectedEvents = new Map<string, ContinuityV1SnapshotEvent>();
    for (const eventId of roles.keys()) {
      selectedEvents.set(
        eventId,
        this.continuityV1SnapshotEvent(snapshot, eventId, "evidence_incomplete"),
      );
    }
    const profileEvents = [...selectedEvents.values()].filter((event) =>
      event.inspection.profile !== "ion.core@0.0" && event.inspection.profile !== "ion.core@0.1");
    const emittedCoreEvents = [...selectedEvents.values()].filter((event) =>
      event.inspection.profile === "ion.core@0.0" || event.inspection.profile === "ion.core@0.1");
    if (profileEvents.length > MAX_CONTINUITY_V1_PROFILE_EVENTS
      || profileEvents.reduce((total, event) => total + event.bytes.byteLength, 0)
        > MAX_CONTINUITY_V1_PROFILE_BYTES
      || emittedCoreEvents.length > MAX_CONTINUITY_V1_CORE_EVENTS
      || emittedCoreEvents.reduce((total, event) => total + event.bytes.byteLength, 0)
        > MAX_CONTINUITY_V1_CORE_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    const metadata = new Map<string, EventMetadataV3>();
    for (const event of selectedEvents.values()) {
      const role = roles.get(event.eventId)!;
      let identityId = event.identityId;
      let disposition: Disposition = "preserve_without_semantic_claim";
      let authoritative = false;
      if (role === "core_authority") {
        const result = coreReplay.event_results.find((candidate) => candidate.event_id === event.eventId);
        if (result?.identity_id === null || result?.identity_id === undefined) {
          throw new ContinuityV1Failure("evidence_incomplete");
        }
        identityId = result.identity_id;
        disposition = result.disposition;
        authoritative = result.authoritative;
      } else if (role === "semantic" || role === "chain_witness") {
        const result = requireResult(
          event,
          role === "chain_witness" ? "checkpoint_required" : "evidence_incomplete",
        );
        identityId = result.identity_id!;
        disposition = result.disposition;
        authoritative = result.profile_authoritative;
      }
      metadata.set(event.eventId, v3Metadata(event.inspection, {
        identityId,
        namespaceId: null,
        disposition,
        authoritative,
        predecessorEventId: event.inspection.signer_predecessor_event_id,
        knownHeadEventIds: [event.eventId],
      }));
    }
    return {
      request,
      roles,
      events: selectedEvents,
      providers: [],
      blobs: [],
      sections: [{
        profile,
        semantic_event_ids: [...semantic].sort(asciiCompare),
        chain_witness_event_ids: witnesses
          .filter((event) => roles.get(event.eventId) === "chain_witness")
          .map((event) => event.eventId)
          .sort(asciiCompare),
        core_authority_event_ids: coreEvents.map((event) => event.eventId),
        involved_identity_ids: [...involvedIdentities].sort(asciiCompare),
        provider_binding_refs: [],
        object_refs: [],
      }],
      metadata,
    };
  }

  private buildContinuityV1Closure(
    snapshot: ContinuityV1Snapshot,
    request: ContinuityV1ExportRequest,
  ): ContinuityV1Closure {
    const closures: ContinuityV1Closure[] = [];
    for (const profile of request.selected_profiles) {
      const profileOf = (eventId: string): InspectedProfile =>
        this.continuityV1SnapshotEvent(snapshot, eventId, "event_unavailable").inspection.profile;
      const subrequest: ContinuityV1ExportRequest = {
        schema: request.schema,
        anchor_identity_id: request.anchor_identity_id,
        seed_event_ids: request.seed_event_ids.filter((eventId) => profileOf(eventId) === profile),
        reverse_lineage_event_ids: request.reverse_lineage_event_ids
          .filter((eventId) => profileOf(eventId) === profile),
        selected_profiles: [profile],
        inline_blob_ids: profile === "ion.custody@0.2" ? request.inline_blob_ids : [],
      };
      if (subrequest.seed_event_ids.length === 0) {
        throw new ContinuityV1Failure("request_invalid", 400);
      }
      closures.push(profile === "ion.custody@0.2"
        ? this.buildCustodyContinuityV1Closure(snapshot, subrequest)
        : this.buildModerationContinuityV1Closure(snapshot, subrequest));
    }
    const roles = new Map<string, ContinuityV1Role>();
    const events = new Map<string, ContinuityV1SnapshotEvent>();
    const metadata = new Map<string, EventMetadataV3>();
    for (const closure of closures) {
      for (const [eventId, role] of closure.roles) {
        const event = closure.events.get(eventId)!;
        const existing = events.get(eventId);
        if (existing !== undefined && (!Buffer.from(existing.bytes).equals(Buffer.from(event.bytes))
          || !isDeepStrictEqual(existing.inspection, event.inspection))) {
          throw new ContinuityV1Failure("reconstruction_mismatch");
        }
        if (strongerContinuityRole(roles, eventId, role)) {
          events.set(eventId, event);
          metadata.set(eventId, closure.metadata.get(eventId)!);
        }
      }
    }
    const profileEvents = [...events.values()].filter((event) =>
      event.inspection.profile !== "ion.core@0.0" && event.inspection.profile !== "ion.core@0.1");
    const coreEvents = [...events.values()].filter((event) =>
      event.inspection.profile === "ion.core@0.0" || event.inspection.profile === "ion.core@0.1");
    if (profileEvents.length > MAX_CONTINUITY_V1_PROFILE_EVENTS
      || profileEvents.reduce((total, event) => total + event.bytes.byteLength, 0)
        > MAX_CONTINUITY_V1_PROFILE_BYTES
      || coreEvents.length > MAX_CONTINUITY_V1_CORE_EVENTS
      || coreEvents.reduce((total, event) => total + event.bytes.byteLength, 0)
        > MAX_CONTINUITY_V1_CORE_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    const custody = closures.find((closure) => closure.sections[0]?.profile === "ion.custody@0.2");
    return {
      request,
      roles,
      events,
      providers: custody?.providers ?? [],
      blobs: custody?.blobs ?? [],
      sections: closures.flatMap((closure) => closure.sections)
        .sort((left, right) => asciiCompare(left.profile, right.profile)),
      metadata,
    };
  }

  private moderationReconstruct(
    events: readonly Uint8Array[],
    coreEvents: readonly Uint8Array[],
  ): Moderation02ReconstructionResult {
    const unique = (values: readonly Uint8Array[]) => {
      const byId = new Map<string, Uint8Array>();
      for (const bytes of values) {
        const eventId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes);
        const existing = byId.get(eventId);
        if (existing !== undefined && !Buffer.from(existing).equals(Buffer.from(bytes))) {
          throw new ContinuityV1Failure("reconstruction_mismatch");
        }
        byId.set(eventId, bytes);
      }
      return [...byId.entries()].sort(([left], [right]) => asciiCompare(left, right));
    };
    return this.sdk.profile.reconstruct({
      operation: "profile.reconstruct",
      profile: "ion.moderation@0.2",
      coreInputs: unique(coreEvents).map(([eventId, bytes]) => ({
        label: `core-${eventId}`,
        bytes,
      })),
      inputs: unique(events).map(([eventId, bytes]) => ({
        label: `moderation-${eventId}`,
        bytes,
      })),
    }) as Moderation02ReconstructionResult;
  }

  private custodyReconstruct(
    events: readonly Uint8Array[],
    coreEvents: readonly Uint8Array[],
    providers: readonly OwnedCustodyProvider[],
  ): Custody02ReconstructionResult {
    const unique = (values: readonly Uint8Array[], label: string) => {
      const byId = new Map<string, Uint8Array>();
      for (const bytes of values) {
        const eventId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes);
        const existing = byId.get(eventId);
        if (existing !== undefined && !Buffer.from(existing).equals(Buffer.from(bytes))) {
          throw new Error(`${label} has conflicting EventId bytes`);
        }
        byId.set(eventId, bytes);
      }
      return [...byId.entries()].sort(([left], [right]) => left.localeCompare(right));
    };
    const profileInputs = unique(events, "custody evidence");
    const coreInputs = unique([
      ...coreEvents,
      ...providers.map((provider) => provider.genesisBytes),
    ], "custody Core evidence");
    return this.sdk.profile.reconstruct({
      operation: "profile.reconstruct",
      profile: "ion.custody@0.2",
      coreInputs: coreInputs.map(([eventId, bytes]) => ({ label: `core-${eventId}`, bytes })),
      inputs: profileInputs.map(([eventId, bytes]) => ({ label: `custody-${eventId}`, bytes })),
      providerBindings: providers.map(providerBinding),
    }) as Custody02ReconstructionResult;
  }

  private async custodyChainPosition(
    additionalEvents: readonly Uint8Array[],
    providers: readonly OwnedCustodyProvider[],
  ): Promise<{ sequence: number; predecessor: string }> {
    const identity = this.custodyIdentity();
    const reconstruction = this.custodyReconstruct(
      [...await this.localCustodyEvents(), ...additionalEvents],
      [identity.genesisBytes],
      providers,
    );
    const links = new Map<string, string[]>();
    const all = new Set<string>();
    for (const result of reconstruction.event_results) {
      if (result.event_id === null
        || result.identity_id !== identity.identityId
        || result.signing_key_ref !== identity.rootKeyId
        || result.kind === null
        || !["custody.receipt", "custody.audit", "custody.release", "custody.repair"].includes(result.kind)) continue;
      if (result.disposition === "reject" || result.disposition === "reject_unsupported") {
        throw new Error("stored provider custody event is invalid");
      }
      if (result.signer_sequence === null) throw new Error("custody event lacks a signer sequence");
      const selector = `${result.signer_sequence}:${result.signer_previous ?? "null"}`;
      const values = links.get(selector) ?? [];
      values.push(result.event_id);
      links.set(selector, values);
      all.add(result.event_id);
    }
    let sequence = 1;
    let predecessor = identity.genesisEventId;
    const visited = new Set<string>();
    for (;;) {
      const candidates = links.get(`${sequence}:${predecessor}`) ?? [];
      if (candidates.length === 0) break;
      if (candidates.length !== 1) throw new Error("provider custody signer chain is forked");
      predecessor = candidates[0];
      visited.add(predecessor);
      sequence += 1;
      if (!Number.isSafeInteger(sequence)) throw new Error("provider custody signer sequence overflow");
    }
    if (visited.size !== all.size) throw new Error("provider custody signer chain has unconnected history");
    return { sequence, predecessor };
  }

  private signCustody(body: Custody02Body, sequence: number, predecessor: string) {
    const identity = this.custodyIdentity();
    return this.sdk.profile.sign({
      operation: "profile.sign",
      profile: "ion.custody@0.2",
      signingSeed: this.key.seedCopy(),
      draft: {
        issuer_identity: identity.identityId,
        signing_key_ref: identity.rootKeyId,
        signer_sequence: sequence,
        signer_previous: predecessor,
        authored_at_ms: Date.now(),
        capability_proofs: [],
        body,
      },
    });
  }

  private async rollbackCustodyFiles(written: readonly CustodyStagedFile[]): Promise<boolean> {
    let complete = true;
    for (const file of [...written].reverse()) {
      try {
        await unlink(file.path);
      } catch {
        complete = false;
      }
    }
    return complete;
  }

  private async commitCustody(
    staged: readonly CustodyStagedFile[],
    admission: AdmissionContext | null,
    added: { events: number; blobs: number; providers: number; writeBytes: number },
  ): Promise<void> {
    const addedBytes = staged.reduce((total, file) => total + file.bytes.byteLength, 0);
    if ((await this.store.eventIds()).length + added.events > MAX_EVENTS) {
      throw new HttpFailure(429, "event quota exceeded");
    }
    const currentBlobs = (await readdir(join(this.store.root, "blobs"), { withFileTypes: true }))
      .filter((entry) => entry.isFile() && isDigest(entry.name)).length;
    if (currentBlobs + added.blobs > MAX_BLOBS) throw new HttpFailure(429, "blob quota exceeded");
    if ((await this.localCustodyProviders()).length + added.providers > 32) {
      throw new HttpFailure(429, "custody provider evidence quota exceeded");
    }
    if ((await directoryBytes(this.store.root)) + addedBytes > MAX_DATA_BYTES) {
      throw new HttpFailure(429, "data quota exceeded");
    }
    const usage = await this.prepareUsageUpdate(admission, {
      events: added.events,
      blobs: added.blobs,
      imports: 0,
      writeBytes: added.writeBytes,
    });
    const reservation = await this.reserveUsageUpdate(usage);
    const written: CustodyStagedFile[] = [];
    try {
      for (const marker of [false, true]) {
        for (const file of staged.filter((candidate) => candidate.commitMarker === marker)) {
          if (existsSync(file.path)) throw new Error("custody storage changed during transaction commit");
          await atomicWrite(file.path, file.bytes);
          written.push(file);
        }
      }
    } catch (error) {
      if (await this.rollbackCustodyFiles(written)) await this.rollbackUsageReservation(reservation);
      throw error;
    }
  }

  private async stageCustodyProvider(
    files: Map<string, CustodyStagedFile>,
    provider: OwnedCustodyProvider,
  ): Promise<number> {
    const path = join(this.store.root, "custody", "providers", `${provider.manifestId}.json`);
    const bytes = contentBytes(provider.evidence);
    if (existsSync(path)) {
      if (!Buffer.from(await readFile(path)).equals(Buffer.from(bytes))) {
        throw new Error("stored custody provider evidence conflicts");
      }
      return 0;
    }
    const existing = files.get(path);
    if (existing !== undefined && !Buffer.from(existing.bytes).equals(Buffer.from(bytes))) {
      throw new Error("custody operation stages conflicting provider evidence");
    }
    files.set(path, { path, bytes, commitMarker: false });
    return existing === undefined ? 1 : 0;
  }

  private async stageCustodyEvent(
    files: Map<string, CustodyStagedFile>,
    bytes: Uint8Array,
    result: Custody02EventResult,
  ): Promise<{ added: number; relayReceipt: JsonObject }> {
    if (result.event_id === null || result.identity_id === null || result.kind === null) {
      throw new Error("custody event lacks a closed storage result");
    }
    const eventId = result.event_id;
    const metadata = this.metadataForVerified(bytes, {
      eventId,
      identityId: result.identity_id,
      profile: "ion.custody@0.2",
      namespaceId: null,
      disposition: result.disposition,
      authoritative: result.authoritative,
      knownHeadEventIds: [eventId],
    }, result.signer_previous);
    const eventPath = this.store.eventPath(eventId);
    if (existsSync(eventPath)) {
      if (!Buffer.from(await readFile(eventPath)).equals(Buffer.from(bytes))) {
        throw new Error("stored custody EventId differs from generated evidence");
      }
      const storedMetadata = eventMetadata(parseJson(await readFile(this.store.metadataPath(eventId))));
      if (!isDeepStrictEqual(storedMetadata, metadata)) {
        throw new Error("stored custody metadata differs from reconstruction");
      }
      return {
        added: 0,
        relayReceipt: verifiedRelayReceipt(
          parseJson(await readFile(this.store.receiptPath(eventId))),
          this.key.publicKeyHex,
          this.key.providerId,
          eventId,
          bytes.byteLength,
        ),
      };
    }
    const relayReceipt = this.receipt(eventId, bytes.byteLength) as unknown as JsonObject;
    for (const file of [
      { path: this.store.metadataPath(eventId), bytes: contentBytes(metadata), commitMarker: false },
      { path: this.store.receiptPath(eventId), bytes: contentBytes(relayReceipt), commitMarker: false },
      { path: eventPath, bytes, commitMarker: true },
    ]) {
      const existing = files.get(file.path);
      if (existing !== undefined && !Buffer.from(existing.bytes).equals(Buffer.from(file.bytes))) {
        throw new Error("custody operation stages conflicting EventId files");
      }
      files.set(file.path, file);
    }
    return { added: 1, relayReceipt };
  }

  private async stageCustodyBlob(
    files: Map<string, CustodyStagedFile>,
    objectId: string,
    bytes: Uint8Array,
    admission: AdmissionContext | null,
  ): Promise<number> {
    if (!isDigest(objectId)
      || bytes.byteLength < 1
      || bytes.byteLength > MAX_BLOB_BYTES
      || sha256(bytes) !== objectId) {
      throw new Error("repaired blob bytes fail their signed identifier or bound");
    }
    const path = this.store.blobPath(objectId);
    const metadataPath = this.store.blobMetadataPath(objectId);
    const metadata: JsonObject = {
      schema: "ion.provider-blob-attribution/0.1",
      blob_digest: objectId,
      provider_admission_id: admission?.admissionId ?? "open",
    };
    const metadataBytes = contentBytes(metadata);
    if (existsSync(path)) {
      if (!Buffer.from(await readFile(path)).equals(Buffer.from(bytes))) {
        throw new Error("stored repair target differs from exact surviving bytes");
      }
      if (existsSync(metadataPath)) {
        const stored = parseJson(await readFile(metadataPath));
        if (!isRecord(stored)
          || !exactKeys(stored, ["schema", "blob_digest", "provider_admission_id"])
          || stored.schema !== "ion.provider-blob-attribution/0.1"
          || stored.blob_digest !== objectId
          || (stored.provider_admission_id !== "open" && !isDigest(stored.provider_admission_id))) {
          throw new Error("stored repair target attribution is invalid");
        }
      } else {
        files.set(metadataPath, { path: metadataPath, bytes: metadataBytes, commitMarker: false });
      }
      return 0;
    }
    files.set(metadataPath, { path: metadataPath, bytes: metadataBytes, commitMarker: false });
    files.set(path, { path, bytes, commitMarker: true });
    return 1;
  }

  private async stageCoreEvent(
    files: Map<string, CustodyStagedFile>,
    bytes: Uint8Array,
    result: Core01EventResult,
  ): Promise<number> {
    if (result.event_id === null
      || result.identity_id === null
      || result.kind === null
      || !STORED_DISPOSITIONS.has(result.disposition)
      || result.missing_dependencies.length !== 0) {
      throw new Error("custody Core evidence is not storable settled history");
    }
    const eventId = result.event_id;
    const metadata = this.metadataForVerified(bytes, {
      eventId,
      identityId: result.identity_id,
      profile: "ion.core@0.1",
      namespaceId: null,
      disposition: result.disposition,
      authoritative: result.authoritative,
      knownHeadEventIds: [eventId],
    }, result.signer_previous);
    const eventPath = this.store.eventPath(eventId);
    if (existsSync(eventPath)) {
      if (!Buffer.from(await readFile(eventPath)).equals(Buffer.from(bytes))) {
        throw new Error("stored Core EventId differs from custody evidence");
      }
      const storedMetadata = eventMetadata(parseJson(await readFile(this.store.metadataPath(eventId))));
      if (!isDeepStrictEqual(storedMetadata, metadata)) {
        throw new Error("stored Core metadata differs from custody reconstruction");
      }
      verifiedRelayReceipt(
        parseJson(await readFile(this.store.receiptPath(eventId))),
        this.key.publicKeyHex,
        this.key.providerId,
        eventId,
        bytes.byteLength,
      );
      return 0;
    }
    const relayReceipt = this.receipt(eventId, bytes.byteLength) as unknown as JsonObject;
    for (const file of [
      { path: this.store.metadataPath(eventId), bytes: contentBytes(metadata), commitMarker: false },
      { path: this.store.receiptPath(eventId), bytes: contentBytes(relayReceipt), commitMarker: false },
      { path: eventPath, bytes, commitMarker: true },
    ]) {
      const existing = files.get(file.path);
      if (existing !== undefined && !Buffer.from(existing.bytes).equals(Buffer.from(file.bytes))) {
        throw new Error("custody operation stages conflicting Core files");
      }
      files.set(file.path, file);
    }
    return 1;
  }

  private async stageCustodyCoreEvidence(
    files: Map<string, CustodyStagedFile>,
    coreEvents: readonly Uint8Array[],
  ): Promise<{ events: number; writeBytes: number }> {
    if (coreEvents.length === 0) return { events: 0, writeBytes: 0 };
    const reconstruction = this.sdk.core01.reconstruct({
      operation: "core01.reconstruct",
      inputs: coreEvents.map((bytes, index) => ({ label: `custody-core-${index}`, bytes })),
    });
    let events = 0;
    let writeBytes = 0;
    for (const bytes of coreEvents) {
      const eventId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes);
      const result = reconstruction.event_results.find((candidate) => candidate.event_id === eventId);
      if (result === undefined) throw new Error("custody Core evidence is absent from reconstruction");
      const added = await this.stageCoreEvent(files, bytes, result);
      events += added;
      writeBytes += added * bytes.byteLength;
    }
    return { events, writeBytes };
  }

  private async parseCustodyJson(request: any): Promise<JsonValue> {
    const contentType = request.headers["content-type"];
    if (typeof contentType !== "string" || contentType.split(";", 1)[0] !== "application/json") {
      throw new HttpFailure(400, "custody request must be application/json");
    }
    const raw = await readRequestBody(request, MAX_CUSTODY_REQUEST_BYTES);
    if (raw.byteLength === 0) throw new HttpFailure(422, "custody request must not be empty");
    try { return parseJson(raw); } catch (error) {
      throw new HttpFailure(422, error instanceof Error ? error.message : "invalid custody JSON");
    }
  }

  private async custodyReceiptRoute(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    const input = parseCustodyReceiptRequest(await this.parseCustodyJson(request));
    const requestEvent = decodeCustodyEvent("request_event_cbor_hex", input.request_event_cbor_hex);
    const coreEvents = decodeCustodyCoreEvidence(input.core_evidence_cbor_hex);
    await this.store.mutate(async () => {
      const selfProvider = ownedCustodyProvider(this.custodyServiceEvidence());
      const providers = mergeCustodyProviders(await this.localCustodyProviders(), [selfProvider]);
      const initial = this.custodyReconstruct(
        [...await this.localCustodyEvents(), requestEvent.bytes],
        coreEvents,
        providers,
      );
      const projection = custodyRequestProjection(initial, requestEvent.eventId);
      if (admission !== null && admission.body.identity_id !== projection.requester_identity) {
        throw new HttpFailure(403, "custody request identity differs from Ion admission identity");
      }
      const objectPath = projection.object_kind === "event"
        ? this.store.eventPath(projection.object_id)
        : this.store.blobPath(projection.object_id);
      await readLocalCustodyObject(
        this.sdk,
        objectPath,
        projection.object_kind,
        projection.object_id,
        projection.byte_length,
      );
      const chain = await this.custodyChainPosition([requestEvent.bytes], providers);
      const now = Date.now();
      const retentionEnd = now + projection.retention_duration_ms;
      if (!Number.isSafeInteger(retentionEnd)) throw new Error("custody receipt term overflows");
      const signed = this.signCustody({
        kind: "custody.receipt",
        request_event_id: requestEvent.eventId,
        provider_id: selfProvider.providerId,
        manifest_id: selfProvider.manifestId,
        object_kind: projection.object_kind,
        object_id: projection.object_id,
        byte_length: projection.byte_length,
        retention_start_ms: now,
        retention_end_ms: retentionEnd,
        service_class: "preview-exact-byte",
        operator_disclosure: this.operatorLabel,
        upstream_disclosures: ["local filesystem", "local operating system"],
        funding_reference: null,
        limitation: CUSTODY_INDEPENDENCE_LIMITATION,
      }, chain.sequence, chain.predecessor);
      const reconstruction = this.custodyReconstruct(
        [...await this.localCustodyEvents(), requestEvent.bytes, signed.bytes],
        coreEvents,
        providers,
      );
      const files = new Map<string, CustodyStagedFile>();
      const addedProviders = await this.stageCustodyProvider(files, selfProvider);
      const coreStored = await this.stageCustodyCoreEvidence(files, coreEvents);
      const requestStored = await this.stageCustodyEvent(
        files,
        requestEvent.bytes,
        custodyEventResult(reconstruction, requestEvent.eventId),
      );
      const receiptStored = await this.stageCustodyEvent(
        files,
        signed.bytes,
        custodyEventResult(reconstruction, signed.event_id),
      );
      const addedEvents = coreStored.events + requestStored.added + receiptStored.added;
      await this.commitCustody([...files.values()], admission, {
        events: addedEvents,
        blobs: 0,
        providers: addedProviders,
        writeBytes: coreStored.writeBytes
          + (requestStored.added * requestEvent.bytes.byteLength)
          + (receiptStored.added * signed.bytes.byteLength),
      });
      for (const eventId of [requestEvent.eventId, signed.event_id]) this.notify(eventId);
      jsonResponse(response, 201, {
        schema: "ion.custody-operation-result@0.2",
        operation: "custody.receipt",
        request_event_id: requestEvent.eventId,
        custody_event_cbor_hex: Buffer.from(signed.bytes).toString("hex"),
        custody_event_id: signed.event_id,
        provider_evidence: selfProvider.evidence,
        relay_receipt: receiptStored.relayReceipt,
        reconstruction: reconstruction as unknown as JsonValue,
        limitation: "signed current-byte promise; no elapsed-retention or organisational-independence proof",
      });
    });
  }

  private async custodyReleaseRoute(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    const input = parseCustodyReleaseRequest(await this.parseCustodyJson(request));
    const requestEvent = decodeCustodyEvent("request_event_cbor_hex", input.request_event_cbor_hex);
    const receiptEvent = decodeCustodyEvent("receipt_event_cbor_hex", input.receipt_event_cbor_hex);
    const coreEvents = decodeCustodyCoreEvidence(input.core_evidence_cbor_hex);
    await this.store.mutate(async () => {
      const selfProvider = ownedCustodyProvider(this.custodyServiceEvidence());
      const providers = mergeCustodyProviders(await this.localCustodyProviders(), [selfProvider]);
      const inputs = [requestEvent.bytes, receiptEvent.bytes];
      const initial = this.custodyReconstruct(
        [...await this.localCustodyEvents(), ...inputs],
        coreEvents,
        providers,
      );
      const projection = custodyRequestProjection(initial, requestEvent.eventId);
      if (admission !== null && admission.body.identity_id !== projection.requester_identity) {
        throw new HttpFailure(403, "custody request identity differs from Ion admission identity");
      }
      const receipt = initial.receipts.find((candidate) => candidate.event_id === receiptEvent.eventId);
      custodyEventResult(initial, receiptEvent.eventId);
      if (receipt === undefined
        || receipt.request_event_id !== requestEvent.eventId
        || receipt.provider_id !== selfProvider.providerId
        || receipt.manifest_id !== selfProvider.manifestId) {
        throw new Error("custody release may only close this provider's exact receipt");
      }
      const chain = await this.custodyChainPosition(inputs, providers);
      const signed = this.signCustody({
        kind: "custody.release",
        receipt_event_id: receiptEvent.eventId,
        provider_id: selfProvider.providerId,
        manifest_id: selfProvider.manifestId,
        released_at_ms: Date.now(),
        reason: input.reason,
      }, chain.sequence, chain.predecessor);
      const reconstruction = this.custodyReconstruct(
        [...await this.localCustodyEvents(), ...inputs, signed.bytes],
        coreEvents,
        providers,
      );
      const files = new Map<string, CustodyStagedFile>();
      const addedProviders = await this.stageCustodyProvider(files, selfProvider);
      const coreStored = await this.stageCustodyCoreEvidence(files, coreEvents);
      let addedEvents = coreStored.events;
      let writeBytes = coreStored.writeBytes;
      for (const item of [requestEvent, receiptEvent]) {
        const stored = await this.stageCustodyEvent(
          files,
          item.bytes,
          custodyEventResult(reconstruction, item.eventId),
        );
        addedEvents += stored.added;
        writeBytes += stored.added * item.bytes.byteLength;
      }
      const releaseStored = await this.stageCustodyEvent(
        files,
        signed.bytes,
        custodyEventResult(reconstruction, signed.event_id),
      );
      addedEvents += releaseStored.added;
      writeBytes += releaseStored.added * signed.bytes.byteLength;
      await this.commitCustody([...files.values()], admission, {
        events: addedEvents,
        blobs: 0,
        providers: addedProviders,
        writeBytes,
      });
      if (releaseStored.added > 0) this.notify(signed.event_id);
      jsonResponse(response, 201, {
        schema: "ion.custody-operation-result@0.2",
        operation: "custody.release",
        request_event_id: requestEvent.eventId,
        receipt_event_id: receiptEvent.eventId,
        custody_event_cbor_hex: Buffer.from(signed.bytes).toString("hex"),
        custody_event_id: signed.event_id,
        provider_evidence: selfProvider.evidence,
        relay_receipt: releaseStored.relayReceipt,
        reconstruction: reconstruction as unknown as JsonValue,
        limitation: "release closes a provider claim; it does not erase prior evidence or shared object bytes",
      });
    });
  }

  private async custodyAuditContext(
    requestEvent: { eventId: string; bytes: Uint8Array },
    receiptEvent: { eventId: string; bytes: Uint8Array },
    coreEvents: readonly Uint8Array[],
    custodianEvidence: CustodyServiceEvidence,
    admission: AdmissionContext | null,
  ) {
    const custodian = ownedCustodyProvider(custodianEvidence);
    const selfProvider = ownedCustodyProvider(this.custodyServiceEvidence());
    const providers = mergeCustodyProviders(
      await this.localCustodyProviders(),
      [custodian, selfProvider],
    );
    const reconstruction = this.custodyReconstruct(
      [...await this.localCustodyEvents(), requestEvent.bytes, receiptEvent.bytes],
      coreEvents,
      providers,
    );
    const projection = custodyRequestProjection(reconstruction, requestEvent.eventId);
    if (admission !== null && admission.body.identity_id !== projection.requester_identity) {
      throw new HttpFailure(403, "custody request identity differs from Ion admission identity");
    }
    const receipt = reconstruction.receipts.find((candidate) => candidate.event_id === receiptEvent.eventId);
    custodyEventResult(reconstruction, receiptEvent.eventId);
    if (receipt === undefined
      || receipt.request_event_id !== requestEvent.eventId
      || receipt.provider_id !== custodian.providerId
      || receipt.manifest_id !== custodian.manifestId
      || receipt.object_id !== projection.object_id
      || receipt.byte_length !== projection.byte_length
      || custodian.providerId === selfProvider.providerId) {
      throw new Error("custody audit receipt/provider/request binding differs");
    }
    return { custodian, selfProvider, providers, projection };
  }

  private async custodyAuditRoute(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    const input = parseCustodyAuditRequest(await this.parseCustodyJson(request));
    const requestEvent = decodeCustodyEvent("request_event_cbor_hex", input.request_event_cbor_hex);
    const receiptEvent = decodeCustodyEvent("receipt_event_cbor_hex", input.receipt_event_cbor_hex);
    const coreEvents = decodeCustodyCoreEvidence(input.core_evidence_cbor_hex);
    const preliminary = await this.custodyAuditContext(
      requestEvent,
      receiptEvent,
      coreEvents,
      input.custodian_provider_evidence,
      admission,
    );
    let fetched: Uint8Array | null = null;
    try {
      fetched = await fetchLoopbackCustodyObject(
        this.sdk,
        preliminary.custodian.endpoint,
        preliminary.projection.object_kind,
        preliminary.projection.object_id,
        preliminary.projection.byte_length,
      );
    } catch {
      fetched = null;
    }
    const observedAt = Date.now();
    await this.store.mutate(async () => {
      const context = await this.custodyAuditContext(
        requestEvent,
        receiptEvent,
        coreEvents,
        input.custodian_provider_evidence,
        admission,
      );
      const chain = await this.custodyChainPosition(
        [requestEvent.bytes, receiptEvent.bytes],
        context.providers,
      );
      const passed = fetched !== null;
      const signed = this.signCustody({
        kind: "custody.audit",
        receipt_event_id: receiptEvent.eventId,
        custodian_provider_id: context.custodian.providerId,
        auditor_provider_id: context.selfProvider.providerId,
        auditor_manifest_id: context.selfProvider.manifestId,
        object_id: context.projection.object_id,
        byte_length: context.projection.byte_length,
        challenge_nonce: input.challenge_nonce_hex,
        outcome: passed ? "passed" : "failed",
        observed_object_id: passed ? context.projection.object_id : null,
        observed_byte_length: passed ? context.projection.byte_length : 0,
        observed_at_ms: observedAt,
      }, chain.sequence, chain.predecessor);
      const reconstruction = this.custodyReconstruct(
        [...await this.localCustodyEvents(), requestEvent.bytes, receiptEvent.bytes, signed.bytes],
        coreEvents,
        context.providers,
      );
      const files = new Map<string, CustodyStagedFile>();
      let addedProviders = 0;
      addedProviders += await this.stageCustodyProvider(files, context.custodian);
      addedProviders += await this.stageCustodyProvider(files, context.selfProvider);
      const coreStored = await this.stageCustodyCoreEvidence(files, coreEvents);
      let addedEvents = coreStored.events;
      let writeBytes = coreStored.writeBytes;
      let auditReceipt: JsonObject | null = null;
      for (const item of [
        requestEvent,
        receiptEvent,
        { eventId: signed.event_id, bytes: signed.bytes },
      ]) {
        const stored = await this.stageCustodyEvent(
          files,
          item.bytes,
          custodyEventResult(reconstruction, item.eventId),
        );
        addedEvents += stored.added;
        writeBytes += stored.added * item.bytes.byteLength;
        if (item.eventId === signed.event_id) auditReceipt = stored.relayReceipt;
      }
      if (auditReceipt === null) throw new Error("custody audit relay receipt is unavailable");
      await this.commitCustody([...files.values()], admission, {
        events: addedEvents,
        blobs: 0,
        providers: addedProviders,
        writeBytes,
      });
      this.notify(signed.event_id);
      jsonResponse(response, 201, {
        schema: "ion.custody-operation-result@0.2",
        operation: "custody.audit",
        request_event_id: requestEvent.eventId,
        receipt_event_id: receiptEvent.eventId,
        custody_event_cbor_hex: Buffer.from(signed.bytes).toString("hex"),
        custody_event_id: signed.event_id,
        retrieval_status: passed ? "passed" : "failed",
        provider_evidence: context.selfProvider.evidence,
        relay_receipt: auditReceipt,
        reconstruction: reconstruction as unknown as JsonValue,
        limitation: "complete-object loopback observation; no schedule or organisational-independence proof",
      });
    });
  }

  private async custodyRepairContext(
    requestEvent: { eventId: string; bytes: Uint8Array },
    failedReceiptEvent: { eventId: string; bytes: Uint8Array },
    survivingReceiptEvent: { eventId: string; bytes: Uint8Array },
    failedAuditEvent: { eventId: string; bytes: Uint8Array },
    coreEvents: readonly Uint8Array[],
    evidence: {
      failed: CustodyServiceEvidence;
      surviving: CustodyServiceEvidence;
      auditor: CustodyServiceEvidence;
    },
    admission: AdmissionContext | null,
  ) {
    const failed = ownedCustodyProvider(evidence.failed);
    const surviving = ownedCustodyProvider(evidence.surviving);
    const auditor = ownedCustodyProvider(evidence.auditor);
    const selfProvider = ownedCustodyProvider(this.custodyServiceEvidence());
    const providers = mergeCustodyProviders(
      await this.localCustodyProviders(),
      [failed, surviving, auditor, selfProvider],
    );
    const inputs = [
      requestEvent.bytes,
      failedReceiptEvent.bytes,
      survivingReceiptEvent.bytes,
      failedAuditEvent.bytes,
    ];
    const reconstruction = this.custodyReconstruct(
      [...await this.localCustodyEvents(), ...inputs],
      coreEvents,
      providers,
    );
    const projection = custodyRequestProjection(reconstruction, requestEvent.eventId);
    if (admission !== null && admission.body.identity_id !== projection.requester_identity) {
      throw new HttpFailure(403, "custody request identity differs from Ion admission identity");
    }
    if (projection.object_kind !== "blob") {
      throw new Error(
        "EVENT custody repair is unsupported in ion.custody@0.2: "
        + "the request lacks dependency and provider-metadata closure",
      );
    }
    const failedReceipt = reconstruction.receipts.find(
      (candidate) => candidate.event_id === failedReceiptEvent.eventId,
    );
    const survivingReceipt = reconstruction.receipts.find(
      (candidate) => candidate.event_id === survivingReceiptEvent.eventId,
    );
    const failedAudit = reconstruction.audits.find(
      (candidate) => candidate.event_id === failedAuditEvent.eventId,
    );
    for (const eventId of [
      failedReceiptEvent.eventId,
      survivingReceiptEvent.eventId,
      failedAuditEvent.eventId,
    ]) custodyEventResult(reconstruction, eventId);
    if (failedReceipt === undefined
      || survivingReceipt === undefined
      || failedAudit === undefined
      || failedReceipt.request_event_id !== requestEvent.eventId
      || survivingReceipt.request_event_id !== requestEvent.eventId
      || failedReceipt.provider_id !== failed.providerId
      || failedReceipt.manifest_id !== failed.manifestId
      || survivingReceipt.provider_id !== surviving.providerId
      || survivingReceipt.manifest_id !== surviving.manifestId
      || failedAudit.receipt_event_id !== failedReceiptEvent.eventId
      || failedAudit.custodian_provider_id !== failed.providerId
      || failedAudit.auditor_provider_id !== auditor.providerId
      || failedAudit.auditor_manifest_id !== auditor.manifestId
      || failedAudit.outcome !== "failed"
      || failedReceipt.object_id !== projection.object_id
      || survivingReceipt.object_id !== projection.object_id
      || failedReceipt.byte_length !== projection.byte_length
      || survivingReceipt.byte_length !== projection.byte_length
      || failed.providerId === surviving.providerId
      || failed.providerId === selfProvider.providerId
      || surviving.providerId === selfProvider.providerId) {
      throw new Error("custody repair lineage/provider/object binding differs");
    }
    return { failed, surviving, auditor, selfProvider, providers, projection, inputs };
  }

  private async custodyRepairRoute(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    const input = parseCustodyRepairRequest(await this.parseCustodyJson(request));
    const requestEvent = decodeCustodyEvent("request_event_cbor_hex", input.request_event_cbor_hex);
    const failedReceiptEvent = decodeCustodyEvent(
      "failed_receipt_event_cbor_hex",
      input.failed_receipt_event_cbor_hex,
    );
    const survivingReceiptEvent = decodeCustodyEvent(
      "surviving_receipt_event_cbor_hex",
      input.surviving_receipt_event_cbor_hex,
    );
    const failedAuditEvent = decodeCustodyEvent(
      "failed_audit_event_cbor_hex",
      input.failed_audit_event_cbor_hex,
    );
    const coreEvents = decodeCustodyCoreEvidence(input.core_evidence_cbor_hex);
    const providerEvidence = {
      failed: input.failed_provider_evidence,
      surviving: input.surviving_provider_evidence,
      auditor: input.auditor_provider_evidence,
    };
    const preliminary = await this.custodyRepairContext(
      requestEvent,
      failedReceiptEvent,
      survivingReceiptEvent,
      failedAuditEvent,
      coreEvents,
      providerEvidence,
      admission,
    );
    const survivingBytes = await fetchLoopbackCustodyObject(
      this.sdk,
      preliminary.surviving.endpoint,
      preliminary.projection.object_kind,
      preliminary.projection.object_id,
      preliminary.projection.byte_length,
    );
    await this.store.mutate(async () => {
      const context = await this.custodyRepairContext(
        requestEvent,
        failedReceiptEvent,
        survivingReceiptEvent,
        failedAuditEvent,
        coreEvents,
        providerEvidence,
        admission,
      );
      if (sha256(survivingBytes) !== context.projection.object_id
        || survivingBytes.byteLength !== context.projection.byte_length) {
        throw new Error("surviving custody bytes changed before repair signing");
      }
      const chain = await this.custodyChainPosition(context.inputs, context.providers);
      const now = Date.now();
      const retentionEnd = now + context.projection.retention_duration_ms;
      if (!Number.isSafeInteger(retentionEnd)) throw new Error("custody replacement term overflows");
      const replacement = this.signCustody({
        kind: "custody.receipt",
        request_event_id: requestEvent.eventId,
        provider_id: context.selfProvider.providerId,
        manifest_id: context.selfProvider.manifestId,
        object_kind: context.projection.object_kind,
        object_id: context.projection.object_id,
        byte_length: context.projection.byte_length,
        retention_start_ms: now,
        retention_end_ms: retentionEnd,
        service_class: "preview-repaired-exact-byte",
        operator_disclosure: this.operatorLabel,
        upstream_disclosures: ["local filesystem", "local operating system"],
        funding_reference: null,
        limitation: CUSTODY_INDEPENDENCE_LIMITATION,
      }, chain.sequence, chain.predecessor);
      const repair = this.signCustody({
        kind: "custody.repair",
        failed_audit_event_id: failedAuditEvent.eventId,
        surviving_receipt_event_id: survivingReceiptEvent.eventId,
        replacement_receipt_event_id: replacement.event_id,
        coordinator_provider_id: context.selfProvider.providerId,
        coordinator_manifest_id: context.selfProvider.manifestId,
        object_id: context.projection.object_id,
        byte_length: context.projection.byte_length,
        repaired_at_ms: Date.now(),
        limitation: CUSTODY_INDEPENDENCE_LIMITATION,
      }, chain.sequence + 1, replacement.event_id);
      const reconstruction = this.custodyReconstruct(
        [
          ...await this.localCustodyEvents(),
          ...context.inputs,
          replacement.bytes,
          repair.bytes,
        ],
        coreEvents,
        context.providers,
      );
      const files = new Map<string, CustodyStagedFile>();
      let addedProviders = 0;
      for (const provider of [
        context.failed,
        context.surviving,
        context.auditor,
        context.selfProvider,
      ]) addedProviders += await this.stageCustodyProvider(files, provider);
      const coreStored = await this.stageCustodyCoreEvidence(files, coreEvents);
      let addedEvents = coreStored.events;
      let writeBytes = coreStored.writeBytes;
      let replacementRelay: JsonObject | null = null;
      let repairRelay: JsonObject | null = null;
      const eventItems = [
        requestEvent,
        failedReceiptEvent,
        survivingReceiptEvent,
        failedAuditEvent,
        { eventId: replacement.event_id, bytes: replacement.bytes },
        { eventId: repair.event_id, bytes: repair.bytes },
      ];
      for (const item of eventItems) {
        const stored = await this.stageCustodyEvent(
          files,
          item.bytes,
          custodyEventResult(reconstruction, item.eventId),
        );
        addedEvents += stored.added;
        writeBytes += stored.added * item.bytes.byteLength;
        if (item.eventId === replacement.event_id) replacementRelay = stored.relayReceipt;
        if (item.eventId === repair.event_id) repairRelay = stored.relayReceipt;
      }
      const addedBlobs = await this.stageCustodyBlob(
        files,
        context.projection.object_id,
        survivingBytes,
        admission,
      );
      writeBytes += addedBlobs * survivingBytes.byteLength;
      if (replacementRelay === null || repairRelay === null) {
        throw new Error("custody repair relay receipts are unavailable");
      }
      await this.commitCustody([...files.values()], admission, {
        events: addedEvents,
        blobs: addedBlobs,
        providers: addedProviders,
        writeBytes,
      });
      this.notify(replacement.event_id);
      this.notify(repair.event_id);
      jsonResponse(response, 201, {
        schema: "ion.custody-operation-result@0.2",
        operation: "custody.repair",
        request_event_id: requestEvent.eventId,
        failed_audit_event_id: failedAuditEvent.eventId,
        surviving_receipt_event_id: survivingReceiptEvent.eventId,
        replacement_receipt_event_cbor_hex: Buffer.from(replacement.bytes).toString("hex"),
        replacement_receipt_event_id: replacement.event_id,
        replacement_relay_receipt: replacementRelay,
        custody_event_cbor_hex: Buffer.from(repair.bytes).toString("hex"),
        custody_event_id: repair.event_id,
        provider_evidence: context.selfProvider.evidence,
        relay_receipt: repairRelay,
        reconstruction: reconstruction as unknown as JsonValue,
        limitation: "one exact local repair; no scheduled operation, elapsed retention, or organisational-independence proof",
      });
    });
  }

  private async status(): Promise<{ statusCode: number; document: SignedDocument<JsonObject> }> {
    let control: OpsControl;
    let statusCode = 200;
    let controlInvalid = false;
    try {
      control = await this.opsControl();
    } catch {
      control = {
        schema: "ion.provider-ops-control/1",
        mode: "read_only",
        revoked_admission_ids: [],
      };
      statusCode = 503;
      controlInvalid = true;
    }
    const lifecycleSchedulerFailed = this.lifecycleSchedulerFailed;
    if (lifecycleSchedulerFailed) {
      control = { ...control, mode: control.mode === "normal" ? "read_only" : control.mode };
      statusCode = 503;
    }
    const observedAt = Date.now();
    const manifest = this.manifest();
    const blobCount = (await readdir(join(this.store.root, "blobs"), { withFileTypes: true }))
      .filter((entry) => entry.isFile()
        && isDigest(entry.name)
        && !this.store.isTransactionPathHidden(this.store.blobPath(entry.name))).length;
    const usageCount = (await readdir(join(this.store.root, "ops", "usage"), { withFileTypes: true }))
      .filter((entry) => entry.isFile() && /^[0-9a-f]{64}\.json$/u.test(entry.name)).length;
    const limitations = [
      "coarse local counts are not independently audited",
      ...(lifecycleSchedulerFailed ? ["lifecycle scheduler failed; writes fail closed"] : []),
      ...(controlInvalid ? ["operator control is invalid; writes fail closed"] : []),
      "retention enforcement is not implemented",
      "status is a short-lived provider assertion",
    ];
    return { statusCode, document: this.key.signed(STATUS_DOMAIN, {
      schema: "ion.provider-status@0.1",
      provider_id: this.key.providerId,
      provider_manifest_payload_sha256: sha256(Buffer.from(manifest.signed_payload_hex, "hex")),
      mode: control.mode,
      ready: !controlInvalid && control.mode !== "draining",
      accepting_writes: !controlInvalid && control.mode === "normal",
      admission_required: this.admissionRequired,
      counts: {
        events: (await this.store.eventIds()).length,
        blobs: blobCount,
        admission_usage_records: usageCount,
      },
      capacity: {
        max_events: MAX_EVENTS,
        max_blob_bytes: MAX_BLOB_BYTES,
        max_total_data_bytes: MAX_DATA_BYTES,
        max_connections: MAX_CONNECTIONS,
      },
      retention_enforcement: "not_implemented",
      last_catastrophic_exit_drill: null,
      limitations,
      observed_at_ms: observedAt,
      expires_at_ms: observedAt + STATUS_TTL_MS,
    }) };
  }

  private async negotiate(request: any, response: any): Promise<void> {
    const contentType = request.headers["content-type"];
    if (typeof contentType !== "string" || !contentType.startsWith("application/json")) {
      throw new HttpFailure(400, "negotiation request must be application/json");
    }
    const raw = await readRequestBody(request, 8_192);
    let parsed: JsonValue;
    try {
      parsed = parseJson(raw);
    } catch (error) {
      throw new HttpFailure(422, error instanceof Error ? error.message : "invalid negotiation JSON");
    }
    if (!isRecord(parsed)
      || !Buffer.from(contentBytes(parsed)).equals(Buffer.from(raw))
      || !exactKeys(parsed, [
        "schema",
        "acceptable_protocol_versions",
        "required_profiles",
        "required_properties",
        "nonce_hex",
      ])
      || parsed.schema !== "ion.protocol-negotiation-request@0.1"
      || !isBoundedSortedTokens(parsed.acceptable_protocol_versions)
      || !isBoundedSortedTokens(parsed.required_profiles)
      || !isBoundedSortedTokens(parsed.required_properties)
      || !isDigest(parsed.nonce_hex)) {
      throw new HttpFailure(422, "negotiation request violates the closed canonical profile");
    }
    const supportedVersions = ["ion.transport@0.1"];
    const supportedProfiles = [
      "ion.core@0.0",
      "ion.core@0.1",
      "ion.custody@0.2",
      "ion.dev-namespace@0.2",
      "ion.dev-namespace@0.3",
      "ion.moderation@0.2",
    ];
    const supportedProperties = [
      "continuity-export",
      "exact-event-bytes",
      "signed-provider-manifest",
      "signed-relay-receipts",
    ];
    const selectedVersion = [...parsed.acceptable_protocol_versions]
      .reverse()
      .find((version) => supportedVersions.includes(version));
    const supported = selectedVersion !== undefined
      && parsed.required_profiles.every((profile) => supportedProfiles.includes(profile))
      && parsed.required_properties.every((property) => supportedProperties.includes(property));
    const manifest = this.manifest();
    jsonResponse(response, 200, this.key.signed(NEGOTIATION_DOMAIN, {
      schema: "ion.protocol-negotiation-response@0.1",
      provider_id: this.key.providerId,
      provider_manifest_payload_sha256: sha256(Buffer.from(manifest.signed_payload_hex, "hex")),
      request_sha256: sha256(raw),
      selected_protocol_version: supported ? selectedVersion ?? null : null,
      selected_profiles: supported ? parsed.required_profiles : [],
      accepted_properties: supported ? parsed.required_properties : [],
      status: supported ? "accepted" : "rejected",
    }) as unknown as JsonObject);
  }

  private receipt(eventId: string, byteLength: number): SignedDocument<JsonObject> {
    return this.key.signed(RECEIPT_DOMAIN, {
      receipt_version: "ion-reference-receipt-v0",
      transport_status: "provisional",
      provider_id: this.key.providerId,
      event_id: eventId,
      byte_length: byteLength,
      observed_at_ms: Date.now(),
      statement: "non-authoritative provider observation; no durability or custody promise",
    });
  }

  private metadataForVerified(
    bytes: Uint8Array,
    verified: VerifiedEvent,
    predecessor: string | null,
  ): EventMetadata {
    if (isDevNamespaceProfile(verified.profile)) {
      return {
        schema_version: "ion-node-provider-event-meta/2",
        event_id: verified.eventId,
        identity_id: verified.identityId,
        profile: verified.profile,
        namespace_id: verified.namespaceId,
        disposition: verified.disposition,
        authoritative: verified.authoritative,
        predecessor_event_id: predecessor,
        known_head_event_ids: verified.knownHeadEventIds,
      };
    }
    const inspection = inspectStoredEvent(this.sdk, verified.eventId, bytes);
    const profileMatches = verified.profile === "ion.core@0.1"
      ? inspection.profile === "ion.core@0.0" || inspection.profile === "ion.core@0.1"
      : inspection.profile === verified.profile;
    if (!profileMatches) throw new Error("verified profile differs from exact reference inspection");
    return v3Metadata(inspection, {
      identityId: verified.identityId,
      namespaceId: verified.namespaceId,
      disposition: verified.disposition,
      authoritative: verified.authoritative,
      predecessorEventId: predecessor,
      knownHeadEventIds: verified.knownHeadEventIds,
    });
  }

  private async verifyEvent(
    bytes: Uint8Array,
    predecessor: string | null,
  ): Promise<VerifiedEvent> {
    const eventId = sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), bytes);
    const candidateInput = { label: `candidate-${eventId.slice(0, 12)}`, bytes };
    const coreCandidate = this.sdk.core01.reconstruct({
      operation: "core01.reconstruct",
      inputs: [candidateInput],
    }).event_results.find((result) => result.event_id === eventId);
    if (classifiableCoreEvent(coreCandidate, eventId)) {
      if (predecessor !== null && !existsSync(this.store.eventPath(predecessor))) {
        throw new HttpFailure(422, "predecessor bytes are not available for Core reconstruction");
      }
      const coreEvidence = new Map<string, Uint8Array>();
      for (const storedId of await this.store.eventIds()) {
        const metadata = await this.store.metadata(storedId).catch(() => null);
        if (metadata !== null && isCoreMetadata(metadata)
          && metadata.identity_id === coreCandidate.identity_id) {
          coreEvidence.set(storedId, new Uint8Array(await readFile(this.store.eventPath(storedId))));
        }
      }
      coreEvidence.set(eventId, bytes);
      const coreInputs = [...coreEvidence.entries()].map(([id, eventBytes], index) => ({
        label: `provider-core-${index}-${id.slice(0, 12)}`,
        bytes: eventBytes,
      }));
      const aggregate = coreInputs.reduce((sum, input) => sum + input.bytes.byteLength, 0);
      if (coreInputs.length > MAX_IMPORT_EVENTS || aggregate > MAX_IMPORT_EVENT_BYTES) {
        throw new HttpFailure(422, "identity evidence exceeds the bounded Core reconstruction view");
      }
      const reconstruction = this.sdk.core01.reconstruct({
        operation: "core01.reconstruct",
        inputs: coreInputs,
      });
      const subject = reconstruction.event_results.find((result) => result.event_id === eventId);
      if (storableCoreEvent(subject, eventId)) {
        if (subject.signer_previous !== predecessor) {
          throw new HttpFailure(422, "transport predecessor differs from the signed Core predecessor");
        }
        return {
          eventId,
          identityId: subject.identity_id,
          profile: "ion.core@0.1",
          namespaceId: null,
          disposition: subject.disposition,
          authoritative: subject.authoritative,
          knownHeadEventIds: [eventId],
        };
      }
    }

    let moderationInspection: ProfileReferenceInspection | null = null;
    try {
      const inspected = inspectStoredEvent(this.sdk, eventId, bytes);
      if (inspected.profile === "ion.moderation@0.2") moderationInspection = inspected;
    } catch {
      moderationInspection = null;
    }
    if (moderationInspection !== null) {
      const indexed = new Map<string, EventMetadataV3>();
      for (const storedId of await this.store.eventIds()) {
        const metadata = await this.store.metadata(storedId);
        if (isEventMetadataV3(metadata)) indexed.set(storedId, metadata);
      }
      const semanticInspections = new Map<string, ProfileReferenceInspection>([
        [eventId, moderationInspection],
      ]);
      const queue = [eventId];
      for (let cursor = 0; cursor < queue.length; cursor += 1) {
        const current = semanticInspections.get(queue[cursor])!;
        for (const reference of current.semantic_event_refs) {
          if (MODERATION_LEAF_RELATIONS.has(reference.relation)) continue;
          if (!MODERATION_RECURSIVE_RELATIONS.has(reference.relation)) {
            throw new HttpFailure(422, "moderation reference inspection is outside the closed profile");
          }
          if (semanticInspections.has(reference.event_id)) continue;
          const dependency = indexed.get(reference.event_id);
          if (dependency === undefined) continue;
          if (dependency.profile !== "ion.moderation@0.2") {
            throw new HttpFailure(422, "moderation semantic dependency has the wrong profile");
          }
          semanticInspections.set(reference.event_id, dependency.reference_index);
          queue.push(reference.event_id);
        }
      }
      const signerPairs = new Set<string>();
      const relevantIdentities = new Set<string>();
      for (const inspection of semanticInspections.values()) {
        if (inspection.issuer_identity_id === null || inspection.signing_key_id === null) {
          throw new HttpFailure(422, "moderation evidence omits signer identity material");
        }
        signerPairs.add(`${inspection.issuer_identity_id}:${inspection.signing_key_id}`);
        relevantIdentities.add(inspection.issuer_identity_id);
      }
      const selectedProfileIds = new Set(semanticInspections.keys());
      for (const [storedId, metadata] of indexed) {
        if (metadata.profile !== "ion.moderation@0.2"
          || metadata.issuer_identity_id === null || metadata.signing_key_id === null
          || !signerPairs.has(`${metadata.issuer_identity_id}:${metadata.signing_key_id}`)) continue;
        selectedProfileIds.add(storedId);
        relevantIdentities.add(metadata.issuer_identity_id);
      }
      if (selectedProfileIds.size > MAX_CONTINUITY_V1_PROFILE_EVENTS) {
        throw new HttpFailure(422, "moderation evidence exceeds the bounded reconstruction view");
      }
      const profileEvents = new Map<string, Uint8Array>([[eventId, bytes]]);
      let profileBytes = bytes.byteLength;
      for (const selectedId of [...selectedProfileIds].sort(asciiCompare)) {
        if (selectedId === eventId) continue;
        const exact = new Uint8Array(await readFile(this.store.eventPath(selectedId)));
        const inspected = inspectStoredEvent(this.sdk, selectedId, exact);
        if (!isDeepStrictEqual(indexed.get(selectedId)?.reference_index, inspected)) {
          throw new HttpFailure(422, "stored moderation bytes differ from their reference metadata");
        }
        profileBytes += exact.byteLength;
        profileEvents.set(selectedId, exact);
      }
      if (profileBytes > MAX_CONTINUITY_V1_PROFILE_BYTES) {
        throw new HttpFailure(422, "moderation evidence exceeds the bounded reconstruction view");
      }
      const coreIds = [...indexed]
        .filter(([, metadata]) => isCoreMetadata(metadata)
          && relevantIdentities.has(metadata.identity_id))
        .map(([storedId]) => storedId)
        .sort(asciiCompare);
      if (coreIds.length > MAX_CONTINUITY_V1_CORE_EVENTS) {
        throw new HttpFailure(422, "Core authority exceeds the bounded moderation view");
      }
      let coreBytes = 0;
      for (const storedId of coreIds) {
        const size = Number((await stat(this.store.eventPath(storedId))).size);
        coreBytes += size;
        if (!Number.isSafeInteger(coreBytes) || coreBytes > MAX_CONTINUITY_V1_CORE_BYTES) {
          throw new HttpFailure(422, "Core authority exceeds the bounded moderation view");
        }
      }
      const coreEvents: Uint8Array[] = [];
      for (const storedId of coreIds) {
        coreEvents.push(new Uint8Array(await readFile(this.store.eventPath(storedId))));
      }
      const reconstruction = this.moderationReconstruct([...profileEvents.values()], coreEvents);
      const subject: Moderation02EventResult | undefined = reconstruction.event_results.find(
        (result) => result.event_id === eventId,
      );
      if (subject === undefined || subject.identity_id === null || subject.kind === null
        || !STORED_DISPOSITIONS.has(subject.disposition)
        || subject.disposition === "preserve_without_semantic_claim") {
        throw new HttpFailure(422, "moderation reconstruction did not yield storable evidence");
      }
      if (subject.signer_previous !== predecessor) {
        throw new HttpFailure(422, "transport predecessor differs from the signed moderation predecessor");
      }
      return {
        eventId,
        identityId: subject.identity_id,
        profile: "ion.moderation@0.2",
        namespaceId: null,
        disposition: subject.disposition,
        authoritative: subject.profile_authoritative,
        knownHeadEventIds: [eventId],
      };
    }

    let classifiedProfile: ReturnType<typeof classifyDevNamespace>;
    try {
      classifiedProfile = classifyDevNamespace(this.sdk, candidateInput, eventId);
    } catch {
      throw new HttpFailure(422, "event is neither storable Core nor valid dev-namespace evidence");
    }
    if (classifiedProfile === null) {
      throw new HttpFailure(422, "event is neither storable Core nor valid dev-namespace evidence");
    }
    const { profile, result: profileCandidate } = classifiedProfile;
    const namespaceSelector = isDigest(profileCandidate.namespace_id)
      ? profileCandidate.namespace_id
      : profileCandidate.kind === "namespace.genesis"
        ? devNamespaceIdFromGenesis(profile, eventId)
        : null;
    if (namespaceSelector === null) {
      throw new HttpFailure(422, "profile event lacks a namespace selector");
    }
    const profileEvidence = new Map<string, Uint8Array>();
    const relevantIdentities = new Set<string>([profileCandidate.identity_id]);
    const storedMetadata = new Map<string, EventMetadata>();
    for (const storedId of await this.store.eventIds()) {
      const metadata = await this.store.metadata(storedId).catch(() => null);
      if (metadata === null) continue;
      storedMetadata.set(storedId, metadata);
      if (metadata.profile === profile
        && metadata.namespace_id === namespaceSelector) {
        profileEvidence.set(storedId, new Uint8Array(await readFile(this.store.eventPath(storedId))));
        relevantIdentities.add(metadata.identity_id);
      }
    }
    profileEvidence.set(eventId, bytes);
    const coreInputs = [];
    for (const [storedId, metadata] of storedMetadata) {
      if (isCoreMetadata(metadata) && relevantIdentities.has(metadata.identity_id)) {
        coreInputs.push({
          label: `provider-authority-${storedId.slice(0, 12)}`,
          bytes: new Uint8Array(await readFile(this.store.eventPath(storedId))),
        });
      }
    }
    const profileInputs = [...profileEvidence.entries()].map(([id, eventBytes]) => ({
      label: `provider-namespace-${id.slice(0, 12)}`,
      bytes: eventBytes,
    }));
    const reconstruction = reconstructDevNamespace(
      this.sdk,
      profile,
      coreInputs,
      profileInputs,
    );
    const subject = reconstruction.event_results.find((result) => result.event_id === eventId);
    if (!storableProfileEvent(subject, eventId)) {
      throw new HttpFailure(
        422,
        `dev-namespace reconstruction did not yield a storable disposition (${subject?.status ?? "absent"}/${subject?.disposition ?? "absent"})`,
      );
    }
    if (subject.signer_previous !== predecessor) {
      throw new HttpFailure(422, "transport predecessor differs from the signed profile predecessor");
    }
    if ((subject.namespace_id !== null && !isDigest(subject.namespace_id))
      || (reconstruction.namespace_id !== null && !isDigest(reconstruction.namespace_id))) {
      throw new HttpFailure(422, "reconstructed namespace selector is invalid");
    }
    const reconstructedSelector = isDigest(subject.namespace_id)
      ? subject.namespace_id
      : subject.kind === "namespace.genesis" && isDigest(reconstruction.namespace_id)
        ? reconstruction.namespace_id
        : null;
    if (reconstructedSelector !== null && reconstructedSelector !== namespaceSelector) {
      throw new HttpFailure(422, "classified and reconstructed namespace selectors differ");
    }
    return {
      eventId,
      identityId: subject.identity_id,
      profile,
      // The selector was already derived from the closed classifier: signed
      // NamespaceId for ordinary events, or the profile's genesis derivation.
      // Authority/disposition can be pending or non-authoritative without
      // erasing the provider-local namespace routing selector.
      namespaceId: namespaceSelector,
      disposition: subject.disposition,
      authoritative: subject.authoritative,
      knownHeadEventIds: [eventId],
    };
  }

  private notify(eventId: string): void {
    this.recent.push(eventId);
    if (this.recent.length > MAX_REPLAY) this.recent.shift();
    for (const waiter of this.waiters.values()) waiter(eventId);
    this.waiters.clear();
  }

  /** Called only while holding FilesystemStore.mutate's single-writer boundary. */
  private async namespaceChargeForVerifiedUnlocked(
    bytes: Uint8Array,
    verified: VerifiedEvent,
    predecessor: string | null,
    sourceReceipt: SourceReceiptContext | null,
  ): Promise<NodeNamespaceCharge | null> {
    if (!isDevNamespaceProfile(verified.profile)) return null;
    if (verified.namespaceId === null || !isDigest(verified.namespaceId)) {
      throw new HttpFailure(503, "verified namespace selector is unavailable");
    }
    const eventPath = this.store.eventPath(verified.eventId);
    if (!existsSync(eventPath)) {
      let retainedBytes: number;
      try {
        const metadataBytes = contentBytes(this.metadataForVerified(bytes, verified, predecessor));
        const receiptBytes = contentBytes(
          this.receipt(verified.eventId, bytes.byteLength) as unknown as JsonValue,
        );
        const sourceBytes = sourceReceipt === null ? 0 : contentBytes(sourceReceipt.receipt).byteLength;
        retainedBytes = bytes.byteLength + metadataBytes.byteLength + receiptBytes.byteLength + sourceBytes;
      } catch {
        throw new HttpFailure(503, "namespace retained-byte accounting preparation failed");
      }
      return {
        profileId: verified.profile,
        namespaceId: verified.namespaceId,
        events: 1,
        retainedBytes,
      };
    }

    let retainedBytes = 0;
    try {
      const existing = await readFile(eventPath);
      if (!existing.equals(Buffer.from(bytes))) throw new HttpFailure(409, "stored EventId bytes differ");
      const metadataPath = this.store.metadataPath(verified.eventId);
      const previousMetadata = await readFile(metadataPath);
      const desiredMetadata = contentBytes(this.metadataForVerified(bytes, verified, predecessor));
      retainedBytes += Math.max(0, desiredMetadata.byteLength - previousMetadata.byteLength);
      if (sourceReceipt !== null
        && !existsSync(this.store.sourceReceiptPath(verified.eventId, sourceReceipt.providerId))) {
        retainedBytes += contentBytes(sourceReceipt.receipt).byteLength;
      }
    } catch (error) {
      if (error instanceof HttpFailure) throw error;
      throw new HttpFailure(503, "stored event sidecars are unavailable or inconsistent");
    }
    if (retainedBytes === 0) return null;
    return {
      profileId: verified.profile,
      namespaceId: verified.namespaceId,
      events: 0,
      retainedBytes,
    };
  }

  /** Called only while holding FilesystemStore.mutate's single-writer boundary. */
  private async prepareVerifiedUnlocked(
    bytes: Uint8Array,
    verified: VerifiedEvent,
    predecessor: string | null,
    sourceReceipt: SourceReceiptContext | null = null,
  ): Promise<{ created: boolean; receipt: JsonObject; files: PreparedEventMutation[] }> {
    const path = this.store.eventPath(verified.eventId);
    if (existsSync(path)) {
      const existing = await readFile(path);
      if (!existing.equals(Buffer.from(bytes))) throw new HttpFailure(409, "stored EventId bytes differ");
      const files: PreparedEventMutation[] = [];
      try {
        const metadataPath = this.store.metadataPath(verified.eventId);
        const previousMetadataBytes = await readFile(metadataPath);
        const metadata = eventMetadata(parseJson(previousMetadataBytes));
        if (metadata.event_id !== verified.eventId
          || metadata.identity_id !== verified.identityId
          || !metadataProfileMatches(metadata, verified.profile)
          || (metadata.namespace_id !== null && metadata.namespace_id !== verified.namespaceId)
          || metadata.predecessor_event_id !== predecessor
          || !isDeepStrictEqual(metadata.known_head_event_ids, verified.knownHeadEventIds)) {
          throw new Error("stored metadata does not bind the verified event");
        }
        const desiredMetadata = this.metadataForVerified(bytes, verified, predecessor);
        const receipt = verifiedRelayReceipt(
          parseJson(await readFile(this.store.receiptPath(verified.eventId))),
          this.key.publicKeyHex,
          this.key.providerId,
          verified.eventId,
          bytes.byteLength,
        );
        const desiredMetadataBytes = contentBytes(desiredMetadata);
        if (!Buffer.from(previousMetadataBytes).equals(Buffer.from(desiredMetadataBytes))) {
          const growth = Math.max(0, desiredMetadataBytes.byteLength - previousMetadataBytes.byteLength);
          if ((await directoryBytes(this.store.root)) + growth > MAX_DATA_BYTES) {
            throw new HttpFailure(429, "data quota exceeded");
          }
          files.push({
            path: metadataPath,
            previous: previousMetadataBytes,
            bytes: desiredMetadataBytes,
            commitRank: 1,
          });
        }
        if (sourceReceipt !== null) {
          const sourcePath = this.store.sourceReceiptPath(verified.eventId, sourceReceipt.providerId);
          if (existsSync(sourcePath)) {
            verifiedRelayReceipt(
              parseJson(await readFile(sourcePath)),
              sourceReceipt.publicKeyHex,
              sourceReceipt.providerId,
              verified.eventId,
              bytes.byteLength,
            );
          } else {
            const sourceBytes = contentBytes(sourceReceipt.receipt);
            if ((await directoryBytes(this.store.root)) + sourceBytes.byteLength > MAX_DATA_BYTES) {
              throw new HttpFailure(429, "data quota exceeded");
            }
            files.push({
              path: sourcePath,
              previous: null,
              bytes: sourceBytes,
              commitRank: 1,
            });
          }
        }
        return { created: false, receipt, files };
      } catch (error) {
        if (error instanceof HttpFailure) throw error;
        throw new HttpFailure(503, "stored event sidecars are unavailable or inconsistent");
      }
    }
    if ((await this.store.eventIds()).length >= MAX_EVENTS) throw new HttpFailure(429, "event quota exceeded");
    const metadata = this.metadataForVerified(bytes, verified, predecessor);
    const receipt = this.receipt(verified.eventId, bytes.byteLength) as SignedDocument<JsonObject>;
    const metadataBytes = contentBytes(metadata);
    const receiptBytes = contentBytes(receipt as unknown as JsonValue);
    const sourceBytes = sourceReceipt === null ? null : contentBytes(sourceReceipt.receipt);
    const added = bytes.byteLength + metadataBytes.byteLength + receiptBytes.byteLength + (sourceBytes?.byteLength ?? 0);
    if ((await directoryBytes(this.store.root)) + added > MAX_DATA_BYTES) throw new HttpFailure(429, "data quota exceeded");
    const files: PreparedEventMutation[] = [{
      path: this.store.metadataPath(verified.eventId),
      previous: null,
      bytes: metadataBytes,
      commitRank: 1,
    }, {
      path: this.store.receiptPath(verified.eventId),
      previous: null,
      bytes: receiptBytes,
      commitRank: 1,
    }];
    if (sourceBytes !== null) {
      files.push({
        path: this.store.sourceReceiptPath(verified.eventId, sourceReceipt!.providerId),
        previous: null,
        bytes: sourceBytes,
        commitRank: 1,
      });
    }
    // Exact event bytes are the final commit marker. Readers and indexes only key off .cbor.
    files.push({ path, previous: null, bytes, commitRank: 2 });
    return { created: true, receipt: receipt as unknown as JsonObject, files };
  }

  /** Commit event files without the namespace journal when no policy counter changes. */
  private async commitPreparedEventMutations(
    mutations: readonly PreparedEventMutation[],
  ): Promise<void> {
    const ordered = [...mutations].sort((left, right) => left.commitRank - right.commitRank
      || (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
    const written: FileMutation[] = [];
    try {
      for (const mutation of ordered) {
        const current = existsSync(mutation.path)
          ? new Uint8Array(await readFile(mutation.path))
          : null;
        const unchanged = (current === null && mutation.previous === null)
          || (current !== null
            && mutation.previous !== null
            && Buffer.from(current).equals(Buffer.from(mutation.previous)));
        if (!unchanged) {
          throw new HttpFailure(503, "event target changed after persistence preparation");
        }
        await atomicWrite(mutation.path, mutation.bytes);
        written.push({ path: mutation.path, previous: mutation.previous });
      }
    } catch (error) {
      if (!(await rollbackFileMutations(written))) {
        throw new ObjectRollbackIncomplete(
          "event persistence rollback is incomplete and quota reservations remain",
        );
      }
      throw error;
    }
  }

  /** Enforce the global event/data envelope once over the whole staged change. */
  private async enforcePreparedEventCapacity(
    eventMutations: readonly PreparedEventMutation[],
    newEventCount: number,
    namespaceUsage: readonly PreparedNodeNamespaceUsage[],
    admissionUsage: { path: string; bytes: Uint8Array } | null,
  ): Promise<void> {
    const storedEventCount = (await this.store.eventIds()).length;
    if (!Number.isSafeInteger(newEventCount)
      || newEventCount < 0
      || storedEventCount + newEventCount > MAX_EVENTS) {
      throw new HttpFailure(429, "event quota exceeded");
    }
    const paths = new Set<string>();
    let netDelta = 0;
    const include = (path: string, previousLength: number, targetLength: number): void => {
      if (paths.has(path)) throw new HttpFailure(503, "staged persistence targets are not unique");
      paths.add(path);
      netDelta += targetLength - previousLength;
      if (!Number.isSafeInteger(netDelta)) {
        throw new HttpFailure(429, "data quota exceeded");
      }
    };
    for (const mutation of eventMutations) {
      include(mutation.path, mutation.previous?.byteLength ?? 0, mutation.bytes.byteLength);
    }
    for (const mutation of namespaceUsage) {
      include(mutation.path, mutation.previous?.byteLength ?? 0, mutation.bytes.byteLength);
    }
    if (admissionUsage !== null) {
      const previousLength = existsSync(admissionUsage.path)
        ? (await readFile(admissionUsage.path)).byteLength
        : 0;
      include(admissionUsage.path, previousLength, admissionUsage.bytes.byteLength);
    }
    const currentBytes = await directoryBytes(this.store.root);
    if (currentBytes + netDelta > MAX_DATA_BYTES) {
      throw new HttpFailure(429, "data quota exceeded");
    }
  }

  private async storeVerified(
    bytes: Uint8Array,
    verified: VerifiedEvent,
    predecessor: string | null,
    admission: AdmissionContext | null,
    sourceReceipt: SourceReceiptContext | null = null,
  ): Promise<{ created: boolean; receipt: JsonObject }> {
    return this.store.mutate(async () => {
      const isNew = !existsSync(this.store.eventPath(verified.eventId));
      const namespaceCharge = await this.namespaceChargeForVerifiedUnlocked(
        bytes,
        verified,
        predecessor,
        sourceReceipt,
      );
      const namespaceUsage = await this.prepareNamespaceUsage(
        namespaceCharge === null ? [] : [namespaceCharge],
      );
      const usage = await this.prepareUsageUpdate(isNew ? admission : null, {
        events: isNew ? 1 : 0,
        blobs: 0,
        imports: 0,
        writeBytes: isNew ? bytes.byteLength : 0,
      });
      const stored = await this.prepareVerifiedUnlocked(bytes, verified, predecessor, sourceReceipt);
      await this.enforcePreparedEventCapacity(
        stored.files,
        stored.created ? 1 : 0,
        namespaceUsage,
        usage,
      );
      const usageReservation = await this.reserveUsageUpdate(usage);
      try {
        if (namespaceUsage.length === 0) {
          await this.commitPreparedEventMutations(stored.files);
        } else {
          await this.store.commitNamespaceTransaction(
            "event.submit",
            verified.eventId,
            [
              ...namespaceUsage.map((mutation): NodeNamespaceTransactionFile => ({
                ...mutation,
                commitRank: 0,
              })),
              ...stored.files,
            ],
          );
        }
        return { created: stored.created, receipt: stored.receipt };
      } catch (error) {
        if (error instanceof ObjectRollbackIncomplete) throw error;
        if (error instanceof NodeNamespaceTransactionError && error.recoveryRequired) {
          throw new ObjectRollbackIncomplete(
            "event transaction recovery is required and quota reservations remain",
          );
        }
        await this.rollbackUsageReservation(usageReservation);
        if (error instanceof NodeNamespaceTransactionError) {
          throw new HttpFailure(503, error.message);
        }
        throw error;
      }
    });
  }

  private async submitEvent(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    const contentType = request.headers["content-type"];
    if (typeof contentType !== "string" || !contentType.startsWith("application/ion-event+cbor")) {
      throw new HttpFailure(400, "event body must be application/ion-event+cbor");
    }
    const bytes = await readRequestBody(request, MAX_EVENT_BYTES);
    if (bytes.byteLength === 0) throw new HttpFailure(413, "event must be 1..65536 bytes");
    const predecessorHeader = request.headers["ion-predecessor-event-id"];
    if (predecessorHeader !== undefined && !isDigest(predecessorHeader)) {
      throw new HttpFailure(400, "invalid predecessor selector");
    }
    const predecessor = predecessorHeader ?? null;
    const verified = await this.verifyEvent(bytes, predecessor);
    if (admission !== null && verified.identityId !== admission.body.identity_id) {
      throw new HttpFailure(403, "verified event identity differs from the provider admission identity");
    }
    const stored = await this.storeVerified(bytes, verified, predecessor, admission);
    if (stored.created) this.notify(verified.eventId);
    jsonResponse(response, 201, {
      event_id: verified.eventId,
      profile: verified.profile,
      namespace_id: verified.namespaceId,
      disposition: verified.disposition,
      authoritative: verified.authoritative,
      verification: "verified_by_ion_wasm_through_typescript_sdk",
      receipt: stored.receipt,
    });
  }

  private async eventRoute(suffix: string, response: any): Promise<void> {
    const receipt = suffix.endsWith("/receipt");
    const id = receipt ? suffix.slice(0, -8) : suffix;
    if (!isDigest(id)) throw new HttpFailure(400, "invalid event identifier");
    const path = receipt ? this.store.receiptPath(id) : this.store.eventPath(id);
    if (this.store.isTransactionPathHidden(this.store.eventPath(id)) || !existsSync(path)) {
      throw new HttpFailure(404, receipt ? "receipt not found" : "event not found");
    }
    const bytes = await readFile(path);
    if (this.store.isTransactionPathHidden(this.store.eventPath(id))) {
      throw new HttpFailure(404, receipt ? "receipt not found" : "event not found");
    }
    binaryResponse(
      response,
      200,
      receipt ? "application/json; charset=utf-8" : "application/ion-event+cbor",
      bytes,
    );
  }

  private async identityRoute(suffix: string, response: any): Promise<void> {
    const split = suffix.split("/");
    if (split.length !== 2 || !isDigest(split[0]) || (split[1] !== "events" && split[1] !== "heads")) {
      throw new HttpFailure(split.length === 2 ? 400 : 404, "identity route not found");
    }
    const [identityId, query] = split;
    const eventIds: string[] = [];
    const evidence: JsonObject[] = [];
    const heads = new Set<string>();
    for (const id of await this.store.eventIds()) {
      try {
        const metadata = await this.store.metadata(id);
        if (metadata.identity_id !== identityId) continue;
        eventIds.push(id);
        evidence.push({
          event_id: id,
          profile: metadata.profile,
          namespace_id: metadata.namespace_id,
          disposition: metadata.disposition,
          authoritative: metadata.authoritative,
        });
        heads.add(id);
      } catch {
        // Corrupt local metadata is omitted, never promoted to protocol truth.
      }
    }
    for (const id of eventIds) {
      const metadata = await this.store.metadata(id).catch(() => null);
      if (metadata?.predecessor_event_id !== null && metadata?.predecessor_event_id !== undefined) {
        heads.delete(metadata.predecessor_event_id);
      }
    }
    if (query === "events") {
      jsonResponse(response, 200, {
        identity_id: identityId,
        event_ids: eventIds,
        evidence,
        transport_status: "provisional",
        limitation: "selected-provider fetch selectors only; omitted identity events remain unknown; every absence-sensitive reconstruction state is relative to the exact events supplied by this provider; identity_id is the signed issuer/derived Core identity selector; only authoritative=true with accept_authority_within_scope may be applied as authority",
      });
    } else {
      const headEvidence = evidence.filter((entry) => heads.has(String(entry.event_id)));
      jsonResponse(response, 200, {
        identity_id: identityId,
        head_event_ids: [...heads].sort(),
        head_evidence: headEvidence,
        transport_status: "provisional",
        limitation: "heads are stored evidence lineages, not verified identity authority; inspect each disposition and authoritative flag",
      });
    }
  }

  private chronologicalToken(): { storeRevision: number; watchEpoch: number } {
    return {
      storeRevision: this.store.currentRevision(),
      watchEpoch: this.chronologicalWatchEpoch,
    };
  }

  private chronologicalTokenMatches(
    token: { storeRevision: number; watchEpoch: number },
  ): boolean {
    return token.storeRevision === this.store.currentRevision()
      && token.watchEpoch === this.chronologicalWatchEpoch;
  }

  private async initializeChronologicalIndex(): Promise<void> {
    try {
      this.chronologicalWatcher = watch(
        join(this.store.root, "events"),
        { persistent: false },
        () => { this.chronologicalWatchEpoch += 1; },
      );
      this.chronologicalWatcher.on("error", () => {
        this.chronologicalWatcherFailed = true;
        this.chronologicalCache = null;
      });
      await this.refreshChronologicalIndex();
    } catch (error) {
      this.stopChronologicalIndex();
      throw error;
    }
  }

  private stopChronologicalIndex(): void {
    this.chronologicalWatcher?.close();
    this.chronologicalWatcher = null;
  }

  private async chronologicalCandidate(
    eventId: string,
  ): Promise<VerifiedChronologicalCandidate | null> {
    const eventBytes = await readBoundedRegularFile(
      this.store.eventPath(eventId),
      MAX_EVENT_BYTES,
      "chronological index event bytes",
    );
    if (sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), eventBytes) !== eventId) {
      throw new Error("chronological index event bytes differ from their EventId");
    }
    const metadataBytes = await readBoundedRegularFile(
      this.store.metadataPath(eventId),
      MAX_PROVIDER_EVENT_METADATA_BYTES,
      "chronological index event metadata",
    );
    const metadata = eventMetadata(parseJson(metadataBytes));
    if (metadata.event_id !== eventId) {
      throw new Error("chronological index metadata differs from its EventId");
    }
    if (isEventMetadataV3(metadata)) {
      const inspection = inspectStoredEvent(this.sdk, eventId, eventBytes);
      if (!Buffer.from(metadataBytes).equals(Buffer.from(contentBytes(metadata)))) {
        throw new Error("chronological index metadata is not deterministic JSON");
      }
      if (!isDeepStrictEqual(metadata.reference_index, inspection)) {
        throw new Error("chronological index metadata differs from exact event bytes");
      }
    }
    if (!isEventMetadataV3(metadata)
      || metadata.profile !== "ion.core@0.1"
      || metadata.kind !== "content.text.publish") return null;
    const receiptBytes = await readBoundedRegularFile(
      this.store.receiptPath(eventId),
      MAX_PROVIDER_SERVICE_DOCUMENT_BYTES,
      "chronological index relay receipt",
    );
    const parsedReceipt = parseJson(receiptBytes);
    if (!Buffer.from(receiptBytes).equals(Buffer.from(contentBytes(parsedReceipt)))) {
      throw new Error("chronological index relay receipt is not deterministic JSON");
    }
    const receipt = verifiedRelayReceipt(
      parsedReceipt,
      this.key.publicKeyHex,
      this.key.providerId,
      eventId,
      eventBytes.byteLength,
    );
    const body = receipt.body;
    if (!isRecord(body)
      || !isSafeIntegerWithin(body.observed_at_ms, 0, Number.MAX_SAFE_INTEGER)) {
      throw new Error("chronological index relay receipt omits observed time");
    }
    return {
      eventId,
      observedAtMs: body.observed_at_ms,
      receipt,
    };
  }

  private async chronologicalCandidates(): Promise<VerifiedChronologicalCandidate[]> {
    const candidates: VerifiedChronologicalCandidate[] = [];
    const eventIds = await this.store.eventIds();
    if (eventIds.length > MAX_EVENTS) {
      throw new Error("chronological index exceeds the disclosed event quota");
    }
    const entries = await readdir(join(this.store.root, "events"), { withFileTypes: true });
    const committedEventIds: string[] = [];
    const metadataIds: string[] = [];
    const receiptIds: string[] = [];
    const sourceReceiptIds: string[] = [];
    for (const entry of entries) {
      const event = /^([0-9a-f]{64})\.cbor$/u.exec(entry.name);
      const metadata = /^([0-9a-f]{64})\.meta\.json$/u.exec(entry.name);
      const receipt = /^([0-9a-f]{64})\.receipt\.json$/u.exec(entry.name);
      const sourceReceipt = /^([0-9a-f]{64})\.source-receipt(?:\.[0-9a-f]{64})?\.json$/u.exec(
        entry.name,
      );
      const evidence = event ?? metadata ?? receipt ?? sourceReceipt;
      if (evidence === null) continue;
      if (!entry.isFile()) throw new Error("chronological index evidence is not a regular file");
      if (event !== null) committedEventIds.push(event[1]);
      else if (metadata !== null) metadataIds.push(metadata[1]);
      else if (receipt !== null) receiptIds.push(receipt[1]);
      else sourceReceiptIds.push(sourceReceipt![1]);
    }
    committedEventIds.sort();
    metadataIds.sort();
    receiptIds.sort();
    sourceReceiptIds.sort();
    const committedEventIdSet = new Set(eventIds);
    if (!isDeepStrictEqual(eventIds, committedEventIds)
      || !isDeepStrictEqual(eventIds, metadataIds)
      || !isDeepStrictEqual(eventIds, receiptIds)
      || sourceReceiptIds.some((eventId) => !committedEventIdSet.has(eventId))) {
      throw new Error("event bytes, metadata, and relay receipts do not form an exact committed set");
    }
    for (const eventId of eventIds) {
      const candidate = await this.chronologicalCandidate(eventId);
      if (candidate !== null) candidates.push(candidate);
    }
    return candidates;
  }

  private async refreshChronologicalIndex(): Promise<void> {
    if (this.chronologicalRefresh !== null) return this.chronologicalRefresh;
    // Startup calls this before serving; live refreshes are held inside the
    // route's store.observe boundary so page verification sees one snapshot.
    const refresh = (async () => {
      const candidates = await this.chronologicalCandidates();
      candidates.sort(compareChronologicalCandidatesNewestFirst);
      const token = this.chronologicalToken();
      this.chronologicalCache = {
        ...token,
        verifiedAtMs: Date.now(),
        candidates,
      };
      this.chronologicalFailure = null;
    })();
    this.chronologicalRefresh = refresh;
    try {
      await refresh;
    } catch (error) {
      this.chronologicalCache = null;
      this.chronologicalFailure = {
        ...this.chronologicalToken(),
        failedAtMs: Date.now(),
      };
      throw error;
    } finally {
      if (this.chronologicalRefresh === refresh) this.chronologicalRefresh = null;
    }
  }

  private async currentChronologicalIndex(): Promise<VerifiedChronologicalCache> {
    if (this.chronologicalWatcherFailed) {
      throw new Error("chronological index invalidation watcher failed");
    }
    const now = Date.now();
    const cacheAge = this.chronologicalCache === null
      ? MAX_CHRONOLOGICAL_SNAPSHOT_AGE_MS
      : now - this.chronologicalCache.verifiedAtMs;
    if (this.chronologicalCache !== null
      && cacheAge >= 0
      && cacheAge < MAX_CHRONOLOGICAL_SNAPSHOT_AGE_MS
      && this.chronologicalTokenMatches(this.chronologicalCache)) {
      return this.chronologicalCache;
    }
    const failureAge = this.chronologicalFailure === null
      ? MAX_CHRONOLOGICAL_SNAPSHOT_AGE_MS
      : now - this.chronologicalFailure.failedAtMs;
    if (this.chronologicalFailure !== null
      && failureAge >= 0
      && failureAge < MAX_CHRONOLOGICAL_SNAPSHOT_AGE_MS
      && this.chronologicalTokenMatches(this.chronologicalFailure)) {
      throw new Error("chronological index rebuild remains failed for the unchanged store");
    }
    await this.refreshChronologicalIndex();
    if (this.chronologicalCache === null
      || !this.chronologicalTokenMatches(this.chronologicalCache)) {
      throw new Error("chronological index changed while its cache was rebuilt");
    }
    return this.chronologicalCache;
  }

  private async chronologicalIndexRoute(rawPath: string, response: any): Promise<void> {
    const admission = this.chronologicalGate.tryAcquire();
    if (!admission.accepted) {
      throw new HttpFailure(
        429,
        "chronological index request quota exceeded",
        admission.retryAfterSeconds,
      );
    }
    try {
      let query: ReturnType<typeof parseChronologicalIndexQuery>;
      try { query = parseChronologicalIndexQuery(rawPath); }
      catch (error) {
        throw new HttpFailure(
          400,
          error instanceof Error ? error.message : "invalid chronological index query",
        );
      }
      let cache: VerifiedChronologicalCache;
      try { cache = await this.currentChronologicalIndex(); }
      catch { throw new HttpFailure(503, "chronological index is unavailable"); }
      const page = chronologicalIndexPageFromOrdered(cache.candidates, query);
      try {
        for (const item of page.items) {
          const current = await this.chronologicalCandidate(item.eventId);
          if (current === null || !isDeepStrictEqual(current, item)) {
            throw new Error("chronological index cached candidate changed");
          }
        }
        const cacheAge = Date.now() - cache.verifiedAtMs;
        if (cacheAge < 0
          || cacheAge >= MAX_CHRONOLOGICAL_SNAPSHOT_AGE_MS
          || !this.chronologicalTokenMatches(cache)) {
          throw new Error("chronological index changed while its page was verified");
        }
      } catch {
        this.chronologicalWatchEpoch += 1;
        this.chronologicalCache = null;
        throw new HttpFailure(503, "chronological index is unavailable");
      }
      const manifest = this.manifest() as unknown as JsonObject;
      const document: JsonObject = {
        schema: "ion.provider-chronological-index@0.1",
        provider_id: this.key.providerId,
        provider_manifest_id: sourceManifestId(manifest),
        order: "provider_receipt_observed_at_desc_event_id_desc",
        items: page.items.map((item) => ({
          event_id: item.eventId,
          receipt: item.receipt,
        })),
        next_before: page.nextBefore === null ? null : {
          observed_at_ms: page.nextBefore.observedAtMs,
          event_id: page.nextBefore.eventId,
        },
        transport_status: "provisional",
        limitations: [...CHRONOLOGICAL_INDEX_LIMITATIONS],
      };
      const bytes = contentBytes(document);
      if (bytes.byteLength > MAX_PROVIDER_SERVICE_DOCUMENT_BYTES) {
        throw new HttpFailure(500, "chronological index exceeds its response bound");
      }
      binaryResponse(response, 200, "application/json; charset=utf-8", bytes);
    } finally {
      admission.release();
    }
  }

  private async blobRoute(
    method: string,
    id: string,
    request: any,
    response: any,
    admission: AdmissionContext | null = null,
  ): Promise<void> {
    if (!isDigest(id)) throw new HttpFailure(400, "invalid blob digest");
    const path = this.store.blobPath(id);
    if (method === "PUT") {
      const bytes = await readRequestBody(request, MAX_BLOB_BYTES);
      if (sha256(bytes) !== id) throw new HttpFailure(422, "blob digest mismatch");
      await this.store.mutate(async () => {
        const metadataPath = this.store.blobMetadataPath(id);
        let blobMetadata: FileMetadata | null;
        try {
          blobMetadata = await lstatIfPresent(path);
        } catch {
          throw new HttpFailure(409, "stored blob bytes differ or are unavailable");
        }
        if (blobMetadata !== null) {
          let storedBytes: Uint8Array;
          try {
            storedBytes = await boundedRegularSingleLinkBytes(
              path,
              blobMetadata,
              MAX_BLOB_BYTES,
              bytes.byteLength,
            );
          } catch {
            throw new HttpFailure(409, "stored blob bytes differ or are unavailable");
          }
          if (!Buffer.from(storedBytes).equals(Buffer.from(bytes))) {
            throw new HttpFailure(409, "stored blob bytes differ or are unavailable");
          }
          let attributionMetadata: FileMetadata | null;
          try {
            attributionMetadata = await lstatIfPresent(metadataPath);
          } catch {
            throw new HttpFailure(503, "stored blob attribution is unavailable or inconsistent");
          }
          if (attributionMetadata === null) {
            throw new HttpFailure(503, "stored blob attribution is unavailable or inconsistent");
          }
          let storedAttribution: JsonValue;
          try {
            storedAttribution = parseJson(await boundedRegularSingleLinkBytes(
              metadataPath,
              attributionMetadata,
              MAX_BLOB_ATTRIBUTION_BYTES,
            ));
          } catch {
            throw new HttpFailure(503, "stored blob attribution is unavailable or inconsistent");
          }
          if (!isRecord(storedAttribution)
            || !exactKeys(storedAttribution, ["schema", "blob_digest", "provider_admission_id"])
            || storedAttribution.schema !== "ion.provider-blob-attribution/0.1"
            || storedAttribution.blob_digest !== id
            || (storedAttribution.provider_admission_id !== "open"
              && !isDigest(storedAttribution.provider_admission_id))) {
            throw new HttpFailure(503, "stored blob attribution is unavailable or inconsistent");
          }
          return;
        }
        let orphanAttribution: FileMetadata | null;
        try {
          orphanAttribution = await lstatIfPresent(metadataPath);
        } catch {
          throw new HttpFailure(503, "stored blob attribution is unavailable or inconsistent");
        }
        if (orphanAttribution !== null) {
          throw new HttpFailure(503, "stored blob attribution exists without its blob commit marker");
        }
        const blobCount = (await readdir(join(this.store.root, "blobs"), { withFileTypes: true }))
          .filter((entry) => entry.isFile() && isDigest(entry.name)).length;
        if (blobCount >= MAX_BLOBS) throw new HttpFailure(429, "blob quota exceeded");
        // This sidecar is provider-local admission provenance only. It conveys
        // no namespace, ownership, membership, custody, or protocol authority.
        const attribution = contentBytes({
          schema: "ion.provider-blob-attribution/0.1",
          blob_digest: id,
          provider_admission_id: admission?.admissionId ?? "open",
        });
        const usage = await this.prepareUsageUpdate(admission, {
          events: 0,
          blobs: 1,
          imports: 0,
          writeBytes: bytes.byteLength,
        });
        const usageReservation = await this.reserveUsageUpdate(usage);
        const persistedBytes = bytes.byteLength + attribution.byteLength;
        if ((await directoryBytes(this.store.root)) + persistedBytes > MAX_DATA_BYTES) {
          await this.rollbackUsageReservation(usageReservation);
          throw new HttpFailure(429, "data quota exceeded");
        }
        const blobsDirectory = dirname(path);
        let attributionCommitted = false;
        let blobCommitted = false;
        try {
          await atomicWrite(metadataPath, attribution);
          attributionCommitted = true;
          await syncDirectory(blobsDirectory);
          // Exact blob bytes are the commit marker; public reads key only off this path.
          await atomicWrite(path, bytes);
          blobCommitted = true;
          await syncDirectory(blobsDirectory);
        } catch (error) {
          // Once the blob path is installed, a failed directory sync leaves its
          // durability ambiguous. Preserve both files and conservative usage.
          if (!blobCommitted) {
            let cleanupDurable = !attributionCommitted;
            if (attributionCommitted) {
              try {
                await unlink(metadataPath);
                await syncDirectory(blobsDirectory);
                cleanupDurable = true;
              } catch {
                // An orphan sidecar and conservative usage are safer than an
                // unaccounted mutation after ambiguous cleanup durability.
              }
            }
            if (cleanupDurable) await this.rollbackUsageReservation(usageReservation);
          }
          throw error;
        }
      });
      jsonResponse(response, 201, { blob_digest: id, byte_length: bytes.byteLength, transport_status: "provisional" });
      return;
    }
    if (this.store.isTransactionPathHidden(path)) throw new HttpFailure(404, "blob not found");
    let blobMetadata: FileMetadata | null;
    try {
      blobMetadata = await lstatIfPresent(path);
    } catch {
      throw new HttpFailure(503, "stored blob bytes are unavailable or inconsistent");
    }
    if (blobMetadata === null) throw new HttpFailure(404, "blob not found");
    let bytes: Uint8Array;
    try {
      bytes = await boundedRegularSingleLinkBytes(path, blobMetadata, MAX_BLOB_BYTES);
    } catch {
      throw new HttpFailure(503, "stored blob bytes are unavailable or inconsistent");
    }
    if (sha256(bytes) !== id) {
      throw new HttpFailure(503, "stored blob bytes are unavailable or inconsistent");
    }
    if (this.store.isTransactionPathHidden(path)) throw new HttpFailure(404, "blob not found");
    if (method === "HEAD") {
      response.writeHead(200, {
        "cache-control": "no-store",
        "content-length": "0",
        "content-type": "application/octet-stream",
        "x-ion-blob-length": String(bytes.byteLength),
      });
      response.end();
      return;
    }
    binaryResponse(response, 200, "application/octet-stream", bytes);
  }

  private async subscription(): Promise<Uint8Array> {
    if (this.waiters.size >= MAX_CONNECTIONS) throw new HttpFailure(429, "subscription quota exceeded");
    const replay = this.recent.slice(-MAX_REPLAY);
    const waiterId = this.nextWaiter;
    this.nextWaiter += 1;
    const next = await new Promise<string | null>((resolvePromise) => {
      const timeout = setTimeout(() => {
        this.waiters.delete(waiterId);
        resolvePromise(null);
      }, SUBSCRIPTION_WAIT_MS);
      this.waiters.set(waiterId, (eventId) => {
        clearTimeout(timeout);
        resolvePromise(eventId);
      });
    });
    let body = ": provisional subscription; event ids only\n\n";
    for (const eventId of replay) {
      body += `event: ion-event\ndata: ${JSON.stringify({ event_id: eventId, transport_status: "provisional" })}\n\n`;
    }
    if (next === null) body += ": keepalive timeout; reconnect\n\n";
    else body += `event: ion-event\ndata: ${JSON.stringify({ event_id: next, transport_status: "provisional" })}\n\n`;
    return Buffer.from(body, "utf8");
  }

  private async exportContinuityV1(request: any, response: any): Promise<void> {
    if (this.continuityV1ExportActive || Date.now() < this.continuityV1ExportNextMs) {
      throw new ContinuityV1Failure("closure_bound_exceeded", 429);
    }
    this.continuityV1ExportActive = true;
    try {
    if (request.headers["content-type"] !== "application/json") {
      throw new ContinuityV1Failure("request_invalid", 400);
    }
    const raw = await readRequestBody(request, 8_192).catch(() => {
      throw new ContinuityV1Failure("request_invalid", 400);
    });
    let parsed: ContinuityV1ExportRequest;
    try {
      const value = parseJson(raw);
      parsed = parseContinuityV1ExportRequest(value);
      if (!Buffer.from(contentBytes(parsed)).equals(Buffer.from(raw))) {
        throw new Error("continuity v1 request is not canonical JSON");
      }
    } catch (error) {
      if (error instanceof ContinuityV1Failure
        && error.code === "profile_version_unsupported") throw error;
      throw new ContinuityV1Failure("request_invalid", 400);
    }
    const snapshot = await this.continuityV1Snapshot(parsed);
    const closure = this.buildContinuityV1Closure(snapshot, parsed);
    const events: ContinuityV1Event[] = [...closure.events.values()]
      .sort((left, right) => asciiCompare(left.eventId, right.eventId))
      .map((event) => ({
        event_id: event.eventId,
        event_cbor_hex: Buffer.from(event.bytes).toString("hex"),
        role: closure.roles.get(event.eventId)!,
        reference_index: event.inspection,
      }));
    const sourceManifest = this.manifest() as unknown as JsonObject;
    const body: ContinuityV1Body = {
      schema: "ion.continuity-bundle@1",
      export_request: parsed,
      events,
      provider_bindings: closure.providers.map(continuityProviderBinding),
      blobs: closure.blobs,
      sections: closure.sections,
      source_manifest_id: sourceManifestId(sourceManifest),
      completeness: "complete",
      limitations: [
        "chain_witnesses_may_correlate_unrelated_public_claims",
        "not_globally_complete",
      ],
    };
    const signed = this.key.signed(CONTINUITY_V1_DOMAIN, body);
    const bundle: ContinuityV1Bundle = {
      body,
      source_manifest: sourceManifest,
      signed_payload_hex: signed.signed_payload_hex,
      signature_hex: signed.signature_hex,
    };
    const bytes = contentBytes(bundle);
    if (bytes.byteLength > MAX_BUNDLE_BYTES) {
      throw new ContinuityV1Failure("closure_bound_exceeded");
    }
    binaryResponse(response, 200, CONTINUITY_V1_MEDIA_TYPE, bytes);
    } finally {
      this.continuityV1ExportActive = false;
      this.continuityV1ExportNextMs = Date.now() + 100;
    }
  }

  private decodeContinuityV1Snapshot(bundle: ContinuityV1Bundle): ContinuityV1Snapshot {
    const events = new Map<string, ContinuityV1SnapshotEvent>();
    for (const encoded of bundle.body.events) {
      const bytes = new Uint8Array(Buffer.from(encoded.event_cbor_hex, "hex"));
      const inspection = inspectStoredEvent(this.sdk, encoded.event_id, bytes);
      if (!isDeepStrictEqual(inspection, encoded.reference_index)) {
        throw new ContinuityV1Failure("reconstruction_mismatch");
      }
      let identityId = inspection.issuer_identity_id;
      if (identityId === null) {
        const replay = this.sdk.core01.reconstruct({
          operation: "core01.reconstruct",
          inputs: [{ label: `continuity-bootstrap-${encoded.event_id}`, bytes }],
        });
        const result = replay.event_results.find((candidate) => candidate.event_id === encoded.event_id);
        if (result?.kind !== "identity.genesis" || result.identity_id === null) {
          throw new ContinuityV1Failure("reconstruction_mismatch");
        }
        identityId = result.identity_id;
      }
      events.set(encoded.event_id, {
        eventId: encoded.event_id,
        bytes,
        inspection,
        identityId,
        storedMetadata: null,
      });
    }
    const providers: OwnedCustodyProvider[] = [];
    for (const binding of bundle.body.provider_bindings) {
      const manifestPayload = new Uint8Array(Buffer.from(binding.signed_manifest_payload_hex, "hex"));
      const manifestBody = parseJson(manifestPayload);
      if (!isRecord(manifestBody)
        || !Buffer.from(contentBytes(manifestBody as JsonObject)).equals(Buffer.from(manifestPayload))) {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      const manifest: JsonObject = {
        body: manifestBody as JsonObject,
        signed_payload_hex: binding.signed_manifest_payload_hex,
        signature_hex: binding.manifest_signature_hex,
      };
      let provider: OwnedCustodyProvider;
      try {
        provider = ownedCustodyProvider({
          schema: CUSTODY_SERVICE_SCHEMA,
          provider_id: binding.provider_id,
          manifest,
          identity_genesis_cbor_hex: binding.identity_genesis_cbor_hex,
        });
      } catch {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      if (provider.manifestId !== binding.manifest_id
        || !isDeepStrictEqual(continuityProviderBinding(provider), binding)) {
        throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
      }
      providers.push(provider);
    }
    const blobs = new Map<string, Uint8Array>();
    for (const blob of bundle.body.blobs) {
      if (blob.mode === "inline_exact" && blob.bytes_hex !== null) {
        blobs.set(blob.blob_id, new Uint8Array(Buffer.from(blob.bytes_hex, "hex")));
      }
    }
    return { events, providers, blobs };
  }

  private verifyContinuityV1Closure(
    bundle: ContinuityV1Bundle,
    snapshot: ContinuityV1Snapshot,
  ): ContinuityV1Closure {
    const closure = this.buildContinuityV1Closure(snapshot, bundle.body.export_request);
    const expectedEvents: ContinuityV1Event[] = [...closure.events.values()]
      .sort((left, right) => asciiCompare(left.eventId, right.eventId))
      .map((event) => ({
        event_id: event.eventId,
        event_cbor_hex: Buffer.from(event.bytes).toString("hex"),
        role: closure.roles.get(event.eventId)!,
        reference_index: event.inspection,
      }));
    const expectedProviders = closure.providers.map(continuityProviderBinding);
    if (!isDeepStrictEqual(bundle.body.events, expectedEvents)
      || !isDeepStrictEqual(bundle.body.provider_bindings, expectedProviders)
      || !isDeepStrictEqual(bundle.body.blobs, closure.blobs)
      || !isDeepStrictEqual(bundle.body.sections, closure.sections)) {
      throw new ContinuityV1Failure("reconstruction_mismatch");
    }
    return closure;
  }

  private async persistContinuityV1(
    raw: Uint8Array,
    closure: ContinuityV1Closure,
    admission: AdmissionContext | null,
  ): Promise<{ eventIds: string[]; importedBlobs: number }> {
    return this.store.mutate(async () => {
      const staged = new Map<string, ContinuityV1StagedFile>();
      const notifications: string[] = [];
      let addedEvents = 0;
      let addedBlobs = 0;
      let addedProviders = 0;
      const stage = async (path: string, bytes: Uint8Array, commitRank: 0 | 1 | 2): Promise<boolean> => {
        const already = staged.get(path);
        if (already !== undefined) {
          if (!Buffer.from(already.bytes).equals(Buffer.from(bytes))) {
            throw new ContinuityV1Failure("persistence_failed", 503);
          }
          return false;
        }
        const previous = existsSync(path) ? new Uint8Array(await readFile(path)) : null;
        if (previous !== null && Buffer.from(previous).equals(Buffer.from(bytes))) return false;
        staged.set(path, { path, bytes, previous, commitRank });
        return previous === null;
      };

      for (const event of [...closure.events.values()].sort((left, right) =>
        asciiCompare(left.eventId, right.eventId))) {
        const eventPath = this.store.eventPath(event.eventId);
        if (existsSync(eventPath)) {
          if (!Buffer.from(await readFile(eventPath)).equals(Buffer.from(event.bytes))) {
            throw new ContinuityV1Failure("persistence_failed", 409);
          }
          const stored = await this.store.metadata(event.eventId);
          if (!isEventMetadataV3(stored)
            || !isDeepStrictEqual(stored.reference_index, event.inspection)) {
            throw new ContinuityV1Failure("metadata_upgrade_required", 503);
          }
          verifiedRelayReceipt(
            parseJson(await readFile(this.store.receiptPath(event.eventId))),
            this.key.publicKeyHex,
            this.key.providerId,
            event.eventId,
            event.bytes.byteLength,
          );
          continue;
        }
        const inspectedMetadata = closure.metadata.get(event.eventId);
        if (inspectedMetadata === undefined) throw new ContinuityV1Failure("persistence_failed", 503);
        const metadata = v3Metadata(event.inspection, {
          identityId: inspectedMetadata.identity_id,
          namespaceId: null,
          disposition: "preserve_without_semantic_claim",
          authoritative: false,
          predecessorEventId: event.inspection.signer_predecessor_event_id,
          knownHeadEventIds: [event.eventId],
        });
        addedEvents += 1;
        notifications.push(event.eventId);
        await stage(this.store.metadataPath(event.eventId), contentBytes(metadata), 0);
        await stage(
          this.store.receiptPath(event.eventId),
          contentBytes(this.receipt(event.eventId, event.bytes.byteLength) as unknown as JsonValue),
          0,
        );
        await stage(eventPath, event.bytes, 1);
      }

      for (const provider of closure.providers) {
        const path = join(this.store.root, "custody", "providers", `${provider.manifestId}.json`);
        const bytes = contentBytes(provider.evidence);
        if (existsSync(path)) {
          if (!Buffer.from(await readFile(path)).equals(Buffer.from(bytes))) {
            throw new ContinuityV1Failure("provider_evidence_invalid_or_conflicting");
          }
        } else {
          addedProviders += 1;
          await stage(path, bytes, 0);
        }
      }

      for (const blob of closure.blobs.filter((candidate) => candidate.mode === "inline_exact")) {
        if (blob.bytes_hex === null) throw new ContinuityV1Failure("blob_invalid_or_unavailable");
        const bytes = new Uint8Array(Buffer.from(blob.bytes_hex, "hex"));
        if (bytes.byteLength !== blob.byte_length || sha256(bytes) !== blob.blob_id) {
          throw new ContinuityV1Failure("blob_invalid_or_unavailable");
        }
        const path = this.store.blobPath(blob.blob_id);
        const metadataPath = this.store.blobMetadataPath(blob.blob_id);
        const metadata = contentBytes({
          schema: "ion.provider-blob-attribution/0.1",
          blob_digest: blob.blob_id,
          provider_admission_id: admission?.admissionId ?? "open",
        });
        if (existsSync(path)) {
          if (!Buffer.from(await readFile(path)).equals(Buffer.from(bytes))) {
            throw new ContinuityV1Failure("persistence_failed", 409);
          }
          if (existsSync(metadataPath)) {
            const stored = parseJson(await readFile(metadataPath));
            if (!isRecord(stored)
              || !exactOrderedKeys(stored, ["schema", "blob_digest", "provider_admission_id"])
              || stored.schema !== "ion.provider-blob-attribution/0.1"
              || stored.blob_digest !== blob.blob_id
              || (stored.provider_admission_id !== "open"
                && !isDigest(stored.provider_admission_id))) {
              throw new ContinuityV1Failure("persistence_failed", 503);
            }
          } else await stage(metadataPath, metadata, 0);
        } else {
          addedBlobs += 1;
          await stage(metadataPath, metadata, 0);
          await stage(path, bytes, 1);
        }
      }

      const bundleId = sha256(raw);
      const bundlePath = join(this.store.root, "continuity", "v1", `${bundleId}.json`);
      const bundleExisted = existsSync(bundlePath);
      if (bundleExisted && !Buffer.from(await readFile(bundlePath)).equals(Buffer.from(raw))) {
        throw new ContinuityV1Failure("persistence_failed", 409);
      }
      if (bundleExisted && (addedEvents !== 0 || addedBlobs !== 0)) {
        throw new ContinuityV1Failure("persistence_failed", 503);
      }
      if (!bundleExisted) await stage(bundlePath, raw, 2);

      if ((await this.store.eventIds()).length + addedEvents > MAX_EVENTS) {
        throw new ContinuityV1Failure("persistence_failed", 429);
      }
      const localBlobCount = (await readdir(join(this.store.root, "blobs"), { withFileTypes: true }))
        .filter((entry) => entry.isFile() && isDigest(entry.name)).length;
      if (localBlobCount + addedBlobs > MAX_BLOBS) {
        throw new ContinuityV1Failure("persistence_failed", 429);
      }
      if ((await this.localCustodyProviders()).length + addedProviders
        > MAX_CONTINUITY_V1_PROVIDER_BINDINGS) {
        throw new ContinuityV1Failure("persistence_failed", 429);
      }
      let growth = 0;
      for (const file of staged.values()) {
        growth += file.previous === null
          ? file.bytes.byteLength
          : Math.max(0, file.bytes.byteLength - file.previous.byteLength);
        if (!Number.isSafeInteger(growth)) throw new ContinuityV1Failure("persistence_failed", 429);
      }
      if ((await directoryBytes(this.store.root)) + growth > MAX_DATA_BYTES) {
        throw new ContinuityV1Failure("persistence_failed", 429);
      }
      const usage = await this.prepareUsageUpdate(admission, {
        events: addedEvents,
        blobs: addedBlobs,
        imports: bundleExisted ? 0 : 1,
        writeBytes: growth,
      });
      if (usage !== null) {
        const previous = existsSync(usage.path) ? new Uint8Array(await readFile(usage.path)) : null;
        staged.set(usage.path, {
          path: usage.path,
          bytes: usage.bytes,
          previous,
          commitRank: -1,
        });
      }
      if (staged.size !== 0) {
        await this.store.commitContinuityTransaction(bundleId, [...staged.values()]);
      }
      return { eventIds: notifications, importedBlobs: addedBlobs };
    });
  }

  private async importContinuityV1(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    if (request.headers["content-type"] !== CONTINUITY_V1_MEDIA_TYPE) {
      throw new ContinuityV1Failure("request_invalid", 400);
    }
    const raw = await readRequestBody(request, MAX_BUNDLE_BYTES).catch(() => {
      throw new ContinuityV1Failure("bundle_noncanonical", 400);
    });
    let bundle: ContinuityV1Bundle;
    try {
      const value = parseJson(raw);
      bundle = continuityV1Bundle(value);
      if (!Buffer.from(contentBytes(bundle)).equals(Buffer.from(raw))) {
        throw new ContinuityV1Failure("bundle_noncanonical");
      }
    } catch (error) {
      if (error instanceof ContinuityV1Failure) throw error;
      throw new ContinuityV1Failure("bundle_noncanonical");
    }
    let source: ReturnType<typeof verifiedSourceManifest>;
    try {
      source = verifiedSourceManifest(bundle.source_manifest);
      if (sourceManifestId(bundle.source_manifest) !== bundle.body.source_manifest_id) {
        throw new Error("source manifest identifier mismatch");
      }
      verifySignedParts(
        CONTINUITY_V1_DOMAIN,
        bundle.body,
        bundle.signed_payload_hex,
        bundle.signature_hex,
        source.publicKeyHex,
      );
      if (!Buffer.from(bundle.signed_payload_hex, "hex")
        .equals(Buffer.from(contentBytes(bundle.body)))) {
        throw new Error("continuity v1 signed body is not canonical JSON");
      }
    } catch {
      throw new ContinuityV1Failure("source_attribution_invalid");
    }
    if (admission !== null
      && admission.body.identity_id !== bundle.body.export_request.anchor_identity_id) {
      throw new ContinuityV1Failure("persistence_failed", 403);
    }
    let snapshot: ContinuityV1Snapshot;
    try { snapshot = this.decodeContinuityV1Snapshot(bundle); }
    catch (error) { throw continuityV1Failure(error, "reference_inspection_failed"); }
    const closure = this.verifyContinuityV1Closure(bundle, snapshot);
    const persisted = await this.persistContinuityV1(raw, closure, admission);
    for (const eventId of persisted.eventIds) this.notify(eventId);
    jsonResponse(response, 201, {
      schema: "ion.continuity-import-result@1",
      imported_events: persisted.eventIds.length,
      imported_blobs: persisted.importedBlobs,
      verification: "source attribution verified; closure re-inspected and independently reconstructed",
      transport_status: "provisional",
    });
  }

  private async exportContinuity(identityId: string, response: any): Promise<void> {
    if (!isDigest(identityId)) throw new HttpFailure(400, "invalid identity identifier");
    const metadataById = new Map<string, EventMetadata>();
    for (const id of await this.store.eventIds()) {
      const metadata = await this.store.metadata(id).catch(() => null);
      if (metadata !== null) metadataById.set(id, metadata);
    }
    const includedIdentities = new Set<string>([identityId]);
    const includedNamespaceViews = new Set<string>();
    for (const metadata of metadataById.values()) {
      if (metadata.identity_id === identityId
        && isDevNamespaceProfile(metadata.profile)
        && metadata.namespace_id !== null) {
        includedNamespaceViews.add(namespaceViewKey(metadata.profile, metadata.namespace_id));
      }
    }
    for (const metadata of metadataById.values()) {
      if (isDevNamespaceProfile(metadata.profile)
        && metadata.namespace_id !== null
        && includedNamespaceViews.has(namespaceViewKey(metadata.profile, metadata.namespace_id))) {
        includedIdentities.add(metadata.identity_id);
      }
    }
    const events: PortableEvent[] = [];
    const heads = new Set<string>();
    for (const [id, metadata] of metadataById) {
      const included = isCoreMetadata(metadata)
        ? includedIdentities.has(metadata.identity_id)
        : isDevNamespaceProfile(metadata.profile)
          && (metadata.identity_id === identityId
            || (metadata.namespace_id !== null
              && includedNamespaceViews.has(namespaceViewKey(metadata.profile, metadata.namespace_id))));
      if (!included) continue;
      const sourceReceipt = parseJson(await readFile(this.store.receiptPath(id)));
      events.push({
        event_id: id,
        event_cbor_hex: (await readFile(this.store.eventPath(id))).toString("hex"),
        predecessor_event_id: metadata.predecessor_event_id,
        source_relay_receipt: sourceReceipt,
      });
      heads.add(id);
    }
    for (const event of events) {
      if (event.predecessor_event_id !== null) heads.delete(event.predecessor_event_id);
    }
    const body: PortableBundleBody = {
      identity_id: identityId,
      events,
      provider_observed_head_event_ids: [...heads].sort(),
    };
    const signed = this.key.signed(CONTINUITY_DOMAIN, body);
    const bundle: PortableBundle = {
      body,
      source_manifest: this.manifest() as unknown as JsonObject,
      signed_payload_hex: signed.signed_payload_hex,
      signature_hex: signed.signature_hex,
    };
    const bytes = contentBytes(bundle);
    if (bytes.byteLength > MAX_BUNDLE_BYTES) throw new HttpFailure(413, "continuity bundle exceeds 64 MiB bound");
    binaryResponse(response, 200, "application/vnd.ion.continuity-bundle+json", bytes);
  }

  private async importContinuity(
    request: any,
    response: any,
    admission: AdmissionContext | null,
  ): Promise<void> {
    const bytes = await readRequestBody(request, MAX_BUNDLE_BYTES);
    if (bytes.byteLength === 0) throw new HttpFailure(422, "invalid or empty continuity bundle");
    let bundle: PortableBundle;
    try { bundle = portableBundle(parseJson(bytes)); } catch (error) {
      throw new HttpFailure(422, error instanceof Error ? error.message : "invalid continuity bundle");
    }
    if (!Buffer.from(contentBytes(bundle)).equals(Buffer.from(bytes))) {
      throw new HttpFailure(422, "continuity bundle is not deterministic JSON");
    }
    const manifest = bundle.source_manifest;
    let publicKeyHex: string;
    let sourceProviderId: string;
    try {
      ({ publicKeyHex, providerId: sourceProviderId } = verifiedSourceManifest(manifest));
      verifySignedParts(
        CONTINUITY_DOMAIN,
        bundle.body,
        bundle.signed_payload_hex,
        bundle.signature_hex,
        publicKeyHex,
      );
      if (!Buffer.from(bundle.signed_payload_hex, "hex")
        .equals(Buffer.from(contentBytes(bundle.body)))) {
        throw new Error("continuity payload is not deterministic JSON");
      }
    } catch (error) {
      throw new HttpFailure(422, error instanceof Error ? error.message : "continuity signature failure");
    }
    const prepared: PreparedImport[] = [];
    const seen = new Set<string>();
    let aggregate = 0;
    const coreItems: Array<{ event: PortableEvent; bytes: Uint8Array }> = [];
    const profileGroups = new Map<string, {
      profile: DevNamespaceProfile;
      namespaceId: string;
      items: Array<{ event: PortableEvent; bytes: Uint8Array }>;
    }>();
    const relevantIdentities = new Set<string>();
    const relevantNamespaceViews = new Set<string>();
    for (const event of bundle.body.events) {
      if (seen.has(event.event_id)) throw new HttpFailure(422, "duplicate continuity event identifier");
      seen.add(event.event_id);
      const eventBytes = Buffer.from(event.event_cbor_hex, "hex");
      aggregate += eventBytes.byteLength;
      if (aggregate > MAX_IMPORT_EVENT_BYTES) throw new HttpFailure(422, "continuity event aggregate exceeds 16 MiB");
      if (sha256(Buffer.from(EVENT_ID_DOMAIN, "utf8"), eventBytes) !== event.event_id) {
        throw new HttpFailure(422, "continuity event identifier mismatch");
      }
      const coreCandidate = this.sdk.core01.reconstruct({
        operation: "core01.reconstruct",
        inputs: [{ label: `classify-core-${event.event_id.slice(0, 12)}`, bytes: eventBytes }],
      }).event_results.find((result) => result.event_id === event.event_id);
      if (classifiableCoreEvent(coreCandidate, event.event_id)) {
        coreItems.push({ event, bytes: eventBytes });
        relevantIdentities.add(coreCandidate.identity_id);
        continue;
      }
      let classifiedProfile: ReturnType<typeof classifyDevNamespace>;
      try {
        classifiedProfile = classifyDevNamespace(this.sdk, {
          label: `classify-profile-${event.event_id.slice(0, 12)}`,
          bytes: eventBytes,
        }, event.event_id);
      } catch (error) {
        throw new HttpFailure(
          422,
          error instanceof Error ? error.message : "continuity profile classification failed",
        );
      }
      if (classifiedProfile === null) {
        throw new HttpFailure(422, "continuity event is outside the closed supported profile registry");
      }
      const { profile, result: profileCandidate } = classifiedProfile;
      relevantIdentities.add(profileCandidate.identity_id);
      const namespaceSelector = isDigest(profileCandidate.namespace_id)
        ? profileCandidate.namespace_id
        : profileCandidate.kind === "namespace.genesis"
          ? devNamespaceIdFromGenesis(profile, event.event_id)
          : null;
      if (namespaceSelector === null) {
        throw new HttpFailure(422, "continuity profile event lacks a namespace selector");
      }
      const viewKey = namespaceViewKey(profile, namespaceSelector);
      relevantNamespaceViews.add(viewKey);
      let group = profileGroups.get(viewKey);
      if (group === undefined) {
        group = { profile, namespaceId: namespaceSelector, items: [] };
        profileGroups.set(viewKey, group);
      }
      group.items.push({ event, bytes: eventBytes });
    }
    const bundleIds = new Set(bundle.body.events.map((event) => event.event_id));
    let coreReconstruction: Core01ReconstructionResult | null = null;
    const coreView = new Map(coreItems.map((item) => [item.event.event_id, item.bytes]));
    const profileViews = new Map<string, Map<string, Uint8Array>>(
      [...profileGroups].map(([viewKey, group]) => [
        viewKey,
        new Map(group.items.map((item) => [item.event.event_id, item.bytes])),
      ]),
    );
    const storedMetadata = new Map<string, EventMetadata>();
    for (const storedId of await this.store.eventIds()) {
      const metadata = await this.store.metadata(storedId).catch(() => null);
      if (metadata === null) continue;
      storedMetadata.set(storedId, metadata);
      if (isDevNamespaceProfile(metadata.profile)
        && metadata.namespace_id !== null
        && relevantNamespaceViews.has(namespaceViewKey(metadata.profile, metadata.namespace_id))) {
        const profileView = profileViews.get(namespaceViewKey(metadata.profile, metadata.namespace_id))!;
        if (!profileView.has(storedId)) {
          profileView.set(storedId, new Uint8Array(await readFile(this.store.eventPath(storedId))));
        }
        relevantIdentities.add(metadata.identity_id);
      }
    }
    for (const [storedId, metadata] of storedMetadata) {
      if (isCoreMetadata(metadata) && relevantIdentities.has(metadata.identity_id)
        && !coreView.has(storedId)) {
        coreView.set(storedId, new Uint8Array(await readFile(this.store.eventPath(storedId))));
      }
    }
    if (coreItems.length > 0) {
      try {
        coreReconstruction = this.sdk.core01.reconstruct({
          operation: "core01.reconstruct",
          inputs: [...coreView.entries()].map(([id, evidenceBytes], index) => ({
            label: `continuity-core-${index}-${id.slice(0, 12)}`,
            bytes: evidenceBytes,
          })),
        });
      } catch (error) {
        throw new HttpFailure(422, error instanceof Error ? error.message : "continuity Core events fail WASM replay");
      }
    }
    const profileReconstructions = new Map<string, DevNamespaceReconstructionResult>();
    const continuityCoreInputs = [...coreView.entries()].map(([id, evidenceBytes], index) => ({
      label: `continuity-authority-${index}-${id.slice(0, 12)}`,
      bytes: evidenceBytes,
    }));
    for (const [viewKey, group] of profileGroups) {
      try {
        profileReconstructions.set(viewKey, reconstructDevNamespace(
          this.sdk,
          group.profile,
          continuityCoreInputs,
          [...profileViews.get(viewKey)!.entries()].map(([id, evidenceBytes], index) => ({
            label: `continuity-${group.profile.slice(-3)}-${index}-${id.slice(0, 12)}`,
            bytes: evidenceBytes,
          })),
        ));
      } catch (error) {
        throw new HttpFailure(
          422,
          error instanceof Error ? error.message : `continuity ${group.profile} events fail WASM replay`,
        );
      }
    }
    for (const item of coreItems) {
      const result = coreReconstruction?.event_results.find(
        (candidate) => candidate.event_id === item.event.event_id,
      );
      if (!storableCoreEvent(result, item.event.event_id)) {
        throw new HttpFailure(422, "continuity event is not Core-valid storable history");
      }
      if (result.signer_previous !== item.event.predecessor_event_id) {
        throw new HttpFailure(422, "continuity predecessor differs from the signed Core predecessor");
      }
      prepared.push({
        event: item.event,
        bytes: item.bytes,
        verified: {
          eventId: item.event.event_id,
          identityId: result.identity_id,
          profile: "ion.core@0.1",
          namespaceId: null,
          disposition: result.disposition,
          authoritative: result.authoritative,
          knownHeadEventIds: [item.event.event_id],
        },
      });
    }
    for (const [viewKey, group] of profileGroups) {
      const reconstruction = profileReconstructions.get(viewKey);
      if (reconstruction !== undefined
        && reconstruction.namespace_id !== null
        && reconstruction.namespace_id !== group.namespaceId) {
        throw new HttpFailure(
          422,
          "continuity classified and reconstructed namespace selectors differ",
        );
      }
      for (const item of group.items) {
        const result = reconstruction?.event_results.find(
          (candidate) => candidate.event_id === item.event.event_id,
        );
        if (!storableProfileEvent(result, item.event.event_id)) {
          throw new HttpFailure(422, `continuity event is not storable ${group.profile} history`);
        }
        if (result.signer_previous !== item.event.predecessor_event_id) {
          throw new HttpFailure(422, "continuity predecessor differs from the signed profile predecessor");
        }
        if (result.namespace_id !== null && result.namespace_id !== group.namespaceId) {
          throw new HttpFailure(
            422,
            "continuity classified and reconstructed namespace selectors differ",
          );
        }
        const missingPredecessor = item.event.predecessor_event_id !== null
          && !bundleIds.has(item.event.predecessor_event_id)
          && !existsSync(this.store.eventPath(item.event.predecessor_event_id));
        if (missingPredecessor
          && (result.disposition !== "preserve_pending_evidence"
            || !result.missing_dependencies.includes(item.event.predecessor_event_id!))) {
          throw new HttpFailure(422, "absent profile predecessor is not exact pending evidence");
        }
        prepared.push({
          event: item.event,
          bytes: item.bytes,
          verified: {
            eventId: item.event.event_id,
            identityId: result.identity_id,
            profile: group.profile,
            namespaceId: group.namespaceId,
            disposition: result.disposition,
            authoritative: result.authoritative,
            knownHeadEventIds: [item.event.event_id],
          },
        });
      }
    }
    for (const item of prepared) {
      try {
        verifiedRelayReceipt(
          item.event.source_relay_receipt,
          publicKeyHex,
          sourceProviderId,
          item.event.event_id,
          item.bytes.byteLength,
        );
      } catch (error) {
        throw new HttpFailure(422, error instanceof Error ? error.message : "source relay receipt verification failed");
      }
    }
    if (!prepared.some((item) => item.verified.identityId === bundle.body.identity_id)) {
      throw new HttpFailure(422, "continuity bundle lacks evidence for its subject identity");
    }
    if (admission !== null && bundle.body.identity_id !== admission.body.identity_id) {
      throw new HttpFailure(403, "continuity subject identity differs from the provider admission identity");
    }
    const createdEventIds: string[] = [];
    await this.store.mutate(async () => {
      const newItems = prepared.filter((item) => !existsSync(this.store.eventPath(item.verified.eventId)));
      const namespaceCharges: NodeNamespaceCharge[] = [];
      for (const item of prepared) {
        const charge = await this.namespaceChargeForVerifiedUnlocked(
          item.bytes,
          item.verified,
          item.event.predecessor_event_id,
          {
            receipt: item.event.source_relay_receipt,
            providerId: sourceProviderId,
            publicKeyHex,
          },
        );
        if (charge !== null) namespaceCharges.push(charge);
      }
      const namespaceUsage = await this.prepareNamespaceUsage(namespaceCharges);
      const usage = await this.prepareUsageUpdate(admission, {
        events: newItems.length,
        blobs: 0,
        imports: 1,
        writeBytes: newItems.reduce((sum, item) => sum + item.bytes.byteLength, 0),
      });
      const eventMutations: PreparedEventMutation[] = [];
      const newlyCreated: string[] = [];
      for (const item of prepared) {
        const stored = await this.prepareVerifiedUnlocked(
          item.bytes,
          item.verified,
          item.event.predecessor_event_id,
          {
            receipt: item.event.source_relay_receipt,
            providerId: sourceProviderId,
            publicKeyHex,
          },
        );
        eventMutations.push(...stored.files);
        if (stored.created) newlyCreated.push(item.verified.eventId);
      }
      await this.enforcePreparedEventCapacity(
        eventMutations,
        newlyCreated.length,
        namespaceUsage,
        usage,
      );
      const usageReservation = await this.reserveUsageUpdate(usage);
      try {
        if (namespaceUsage.length === 0) {
          await this.commitPreparedEventMutations(eventMutations);
        } else {
          await this.store.commitNamespaceTransaction(
            "continuity.import",
            sha256(bytes),
            [
              ...namespaceUsage.map((mutation): NodeNamespaceTransactionFile => ({
                ...mutation,
                commitRank: 0,
              })),
              ...eventMutations,
            ],
          );
        }
        createdEventIds.push(...newlyCreated);
      } catch (error) {
        createdEventIds.length = 0;
        if (error instanceof ObjectRollbackIncomplete) {
          throw new ObjectRollbackIncomplete(
            "continuity import rollback is incomplete and quota reservations remain",
          );
        }
        if (error instanceof NodeNamespaceTransactionError && error.recoveryRequired) {
          throw new ObjectRollbackIncomplete(
            "continuity import transaction recovery is required and quota reservations remain",
          );
        }
        await this.rollbackUsageReservation(usageReservation);
        if (error instanceof NodeNamespaceTransactionError) {
          throw new HttpFailure(503, error.message);
        }
        throw error;
      }
    });
    for (const eventId of createdEventIds) this.notify(eventId);
    jsonResponse(response, 201, {
      imported_events: prepared.length,
      verification: "source signatures verified and all event bytes replayed through the TypeScript SDK and closed Core/profile WASM registry",
      transport_status: "provisional",
    });
  }

  private async route(request: any, response: any): Promise<void> {
    const method = request.method;
    const rawPath = request.url;
    if (typeof method !== "string" || typeof rawPath !== "string") throw new HttpFailure(400, "invalid request");
    const path = rawPath.split("?", 1)[0];
    if (this.store.transactionRecoveryRequired()) {
      if (method === "GET" && path === "/healthz") {
        jsonResponse(response, 200, { status: "alive", transport_status: "provisional" });
        return;
      }
      if (method === "GET" && path === "/readyz") {
        jsonResponse(response, 503, {
          status: "not_ready",
          mode: "transaction_recovery_required",
          transport_status: "provisional",
        });
        return;
      }
      throw new HttpFailure(503, "provider transaction recovery is required");
    }
    const needsStableRead = ((method === "GET" || method === "HEAD")
      && path !== "/healthz"
      && path !== "/readyz"
      && path !== "/v0/subscribe")
      || (method === "POST" && (path === "/v0/negotiate" || path === "/v1/continuity/export"));
    if (needsStableRead) {
      try {
        await this.store.observe(async () => {
          await this.routeUnlocked(request, response, method, rawPath, path);
        });
      } catch (error) {
        if (error instanceof NodeNamespaceTransactionError && error.recoveryRequired) {
          throw new HttpFailure(503, "provider transaction recovery is required");
        }
        throw error;
      }
      return;
    }
    await this.routeUnlocked(request, response, method, rawPath, path);
  }

  private async routeUnlocked(
    request: any,
    response: any,
    method: string,
    rawPath: string,
    path: string,
  ): Promise<void> {
    if (method === "GET" && path === "/healthz") {
      jsonResponse(response, 200, { status: "alive", transport_status: "provisional" });
    } else if (method === "GET" && path === "/readyz") {
      const control = await this.opsControl();
      if (this.store.transactionRecoveryRequired()) {
        jsonResponse(response, 503, {
          status: "not_ready",
          mode: "transaction_recovery_required",
          transport_status: "provisional",
        });
        return;
      }
      const mode = this.lifecycleSchedulerFailed && control.mode === "normal"
        ? "read_only"
        : control.mode;
      jsonResponse(response, mode === "draining" ? 503 : 200, {
        status: control.mode === "draining" ? "not_ready" : "ready_for_reads",
        mode,
        transport_status: "provisional",
      });
    } else if (method === "GET" && path === "/v0/manifest") {
      jsonResponse(response, 200, this.manifest() as unknown as JsonObject);
    } else if (method === "GET" && path === "/v0/custody/service") {
      const evidence = this.custodyServiceEvidence();
      const identity = this.custodyIdentity();
      const replay = this.sdk.core01.reconstruct({
        operation: "core01.reconstruct",
        inputs: [{ label: "provider-service-genesis", bytes: identity.genesisBytes }],
      });
      const result = replay.event_results.find((candidate) => candidate.event_id === identity.genesisEventId);
      if (result?.kind !== "identity.genesis" || result.identity_id !== identity.identityId) {
        throw new HttpFailure(503, "provider custody service identity failed Core replay");
      }
      jsonResponse(response, 200, evidence);
    } else if (method === "GET" && path === "/v0/status") {
      const status = await this.status();
      jsonResponse(response, status.statusCode, status.document as unknown as JsonObject);
    } else if (method === "GET" && path === CHRONOLOGICAL_INDEX_PATH) {
      await this.chronologicalIndexRoute(rawPath, response);
    } else if (method === "POST" && path === "/v0/negotiate") {
      await this.negotiate(request, response);
    } else if (method === "POST" && path === "/v0/custody/receipts") {
      const access = await this.authorizeWrite(request, "event.submit");
      try { await this.custodyReceiptRoute(request, response, access.admission); }
      catch (error) { throw custodyFailure(error); }
    } else if (method === "POST" && path === "/v0/custody/audits") {
      const access = await this.authorizeWrite(request, "event.submit");
      try { await this.custodyAuditRoute(request, response, access.admission); }
      catch (error) { throw custodyFailure(error); }
    } else if (method === "POST" && path === "/v0/custody/releases") {
      const access = await this.authorizeWrite(request, "event.submit");
      try { await this.custodyReleaseRoute(request, response, access.admission); }
      catch (error) { throw custodyFailure(error); }
    } else if (method === "POST" && path === "/v0/custody/repairs") {
      const access = await this.authorizeWrite(request, ["event.submit", "blob.put"] as const);
      try { await this.custodyRepairRoute(request, response, access.admission); }
      catch (error) { throw custodyFailure(error); }
    } else if (method === "POST" && path === "/v0/events") {
      const access = await this.authorizeWrite(request, "event.submit");
      await this.submitEvent(request, response, access.admission);
    } else if (method === "GET" && path.startsWith("/v0/events/")) {
      await this.eventRoute(path.slice("/v0/events/".length), response);
    } else if (method === "GET" && path.startsWith("/v0/identities/")) {
      await this.identityRoute(path.slice("/v0/identities/".length), response);
    } else if ((method === "PUT" || method === "GET" || method === "HEAD") && path.startsWith("/v0/blobs/")) {
      const admission = method === "PUT"
        ? (await this.authorizeWrite(request, "blob.put")).admission
        : null;
      await this.blobRoute(method, path.slice("/v0/blobs/".length), request, response, admission);
    } else if (method === "GET" && path === "/v0/subscribe") {
      const subscription = await this.subscription();
      if (this.store.transactionRecoveryRequired()) {
        throw new HttpFailure(503, "provider transaction recovery is required");
      }
      binaryResponse(response, 200, "text/event-stream; charset=utf-8", subscription);
    } else if (method === "GET" && path.startsWith("/v0/continuity/")) {
      await this.exportContinuity(path.slice("/v0/continuity/".length), response);
    } else if (method === "POST" && path === "/v0/continuity/import") {
      const access = await this.authorizeWrite(request, "continuity.import");
      await this.importContinuity(request, response, access.admission);
    } else if (method === "POST" && path === "/v1/continuity/export") {
      try {
        await this.exportContinuityV1(request, response);
      } catch (error) {
        continuityV1ErrorResponse(
          response,
          continuityV1Failure(error, "reference_inspection_failed"),
        );
      }
    } else if (method === "POST" && path === "/v1/continuity/import") {
      try {
        const access = await this.authorizeWrite(
          request,
          ["continuity.import", "blob.put"] as const,
        );
        await this.importContinuityV1(request, response, access.admission);
      } catch (error) {
        continuityV1ErrorResponse(
          response,
          continuityV1Failure(error, "persistence_failed"),
        );
      }
    } else {
      throw new HttpFailure(404, "route not found");
    }
  }

  serve(): void {
    const server = createServer((request, response) => {
      response.setHeader("x-content-type-options", "nosniff");
      this.activeRequests += 1;
      if (this.activeRequests > MAX_CONNECTIONS) {
        this.activeRequests -= 1;
        response.setHeader("retry-after", "1");
        errorResponse(response, 429, "connection quota exceeded");
        return;
      }
      this.route(request, response)
        .catch((error: unknown) => {
          if (response.headersSent) {
            response.destroy();
            return;
          }
          if (error instanceof HttpFailure) {
            if (error.status === 429) {
              response.setHeader("retry-after", String(error.retryAfterSeconds ?? 1));
            }
            errorResponse(response, error.status, error.message);
          }
          else {
            process.stderr.write(`request failed: ${error instanceof Error ? error.message : "unknown error"}\n`);
            errorResponse(response, 500, "internal provider error");
          }
        })
        .finally(() => { this.activeRequests -= 1; });
    });
    server.maxConnections = MAX_CONNECTIONS;
    const lastColon = this.listen.lastIndexOf(":");
    const host = this.listen.slice(0, lastColon).replace(/^\[|\]$/gu, "");
    const port = Number(this.listen.slice(lastColon + 1));
    let shutdownStarted = false;
    const shutdown = (): void => {
      if (shutdownStarted) return;
      shutdownStarted = true;
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      this.stopChronologicalIndex();
      void this.stopLifecycleScheduler()
        .catch(() => {
          process.stderr.write("provider lifecycle scheduler shutdown failed\n");
          process.exitCode = 1;
        })
        .finally(() => {
          server.close(() => {
            process.stderr.write("ion Node reference host stopped cleanly\n");
          });
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    server.listen(port, host, () => {
      process.stderr.write(`ion Node reference host (provisional) listening on ${this.listen}\n`);
      this.startLifecycleScheduler();
    });
  }
}

try {
  const provider = await NodeReferenceProvider.create();
  provider.serve();
} catch (error) {
  process.stderr.write(`provider startup failed: ${error instanceof Error ? error.message : "unknown error"}\n`);
  process.exitCode = 1;
}
