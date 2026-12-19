import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as ed25519Sign,
} from "node:crypto";
import { loadIonSdk } from "@ion-protocol/sdk/node";
import {
  MANIFEST_DOMAIN,
  MAX_EVENT_BYTES,
  MAX_BLOB_BYTES,
  RECEIPT_DOMAIN,
  deriveEvidenceViewId,
  deriveProviderId,
  startMockIonProvider,
  verifySignedProviderDocument,
} from "./provider.mjs";

const EVENT_ID_DOMAIN = Buffer.from("ion:event:id:v0\0", "ascii");
const IDENTITY_ID_DOMAIN = Buffer.from("ion:identity:id:v0\0", "ascii");
const KEY_FINGERPRINT_DOMAIN = Buffer.from("ion:key:fingerprint:v0\0", "ascii");
const KEY_ID_DOMAIN = Buffer.from("ion:key:id:v0\0", "ascii");
const EVENT_SIGNATURE_DOMAIN = Buffer.from("ion:event:signature:v0\0", "ascii");
const NAMESPACE_ID_DOMAIN = Buffer.from("ion:namespace:id:v0.2\0", "ascii");
const AUTHOR_IDENTITY_NONCE_DOMAIN = Buffer.from("ion:byo-author:identity-nonce:v0\0", "ascii");
const AUTHOR_NAMESPACE_NONCE_DOMAIN = Buffer.from("ion:byo-author:namespace-nonce:v0\0", "ascii");
const AUTHOR_GRANT_NONCE_DOMAIN = Buffer.from("ion:byo-author:grant-nonce:v0\0", "ascii");
const AUTHOR_CONSTITUTION_DOMAIN = Buffer.from("ion:byo-author:constitution:v0\0", "ascii");
const REAL_MANIFEST_DOMAIN = "ion:provider-manifest:v0";
const DEV_NAMESPACE_PROFILE = "ion.dev-namespace@0.2";
const DEV_NAMESPACE_REQUIRED_LABEL =
  "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.";
const AUTHOR_ATTRIBUTION = "BYO author synthetic founder controller";
const AUTHOR_SCOPE_PATH = Object.freeze(["byo", "publications"]);
const ED25519_PKCS8_PREFIX = "302e020100300506032b657004220420";
const ED25519_SPKI_PREFIX = "302a300506032b6570032100";
const COSE_PROTECTED = Buffer.from([0xa1, 0x01, 0x27]);
const DIGEST = /^[0-9a-f]{64}$/u;
const MAX_TEXT_BYTES = 4_096;
const MAX_MANIFEST_RESPONSE_BYTES = 65_536;
const MAX_SUBMISSION_RESPONSE_BYTES = 65_536;
const ADMITTED_EVENT_DISPOSITIONS = new Set([
  "accept_authority_within_scope",
  "accept_without_authority",
  "preserve_conflict",
  "preserve_pending_evidence",
  "preserve_without_semantic_claim",
]);
const REAL_MANIFEST_FIELDS = Object.freeze([
  "manifest_schema", "manifest_version", "previous_manifest_id", "protocol", "transport_status",
  "provider_id", "operator_label", "operator_identity", "endpoint", "endpoints",
  "provider_public_key_hex", "capabilities", "supported_protocol_versions", "supported_profiles",
  "jurisdictions", "content_policies", "storage_implementation", "retention", "retention_limits",
  "quota_or_pricing", "sponsorship_terms", "billing_principal", "intermediary_fees",
  "moderation_policy_references", "classifier_references", "appeal_routes", "custody_guarantees",
  "availability_audit_references", "operator_disclosures", "dependencies", "upstream_dependencies",
  "exit_export_route", "exit_and_migration_process", "quotas", "authored_event_boundary",
]);
const PIN_BRAND = Symbol("ion.pinned-provider");

function digest(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function digestBuffer(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
}

function requireCondition(condition, message) {
  if (!condition) throw new Error(message);
}

function requireDigest(value, label) {
  requireCondition(typeof value === "string" && DIGEST.test(value), `${label} must be a 64-character lowercase digest`);
}

function requireSafeInteger(value, label) {
  requireCondition(Number.isSafeInteger(value) && value >= 0, `${label} must be a safe non-negative integer`);
}

class DeterministicCbor {
  constructor() {
    this.parts = [];
  }

  head(major, value) {
    if (value < 24) this.parts.push(Buffer.from([(major << 5) | value]));
    else if (value <= 0xff) this.parts.push(Buffer.from([(major << 5) | 24, value]));
    else if (value <= 0xffff) {
      const encoded = Buffer.alloc(3);
      encoded[0] = (major << 5) | 25;
      encoded.writeUInt16BE(value, 1);
      this.parts.push(encoded);
    } else if (value <= 0xffff_ffff) {
      const encoded = Buffer.alloc(5);
      encoded[0] = (major << 5) | 26;
      encoded.writeUInt32BE(value, 1);
      this.parts.push(encoded);
    } else if (value <= Number.MAX_SAFE_INTEGER) {
      const encoded = Buffer.alloc(9);
      encoded[0] = (major << 5) | 27;
      encoded.writeBigUInt64BE(BigInt(value), 1);
      this.parts.push(encoded);
    } else throw new Error("deterministic CBOR integer exceeds the fixed authoring bound");
  }

  uint(value) { this.head(0, value); return this; }
  negative(value) { this.head(1, -1 - value); return this; }
  array(length) { this.head(4, length); return this; }
  map(length) { this.head(5, length); return this; }
  tag(value) { this.head(6, value); return this; }
  null() { this.parts.push(Buffer.from([0xf6])); return this; }
  bytes(value) { this.head(2, value.byteLength); this.parts.push(Buffer.from(value)); return this; }
  text(value) {
    const bytes = Buffer.from(value, "utf8");
    this.head(3, bytes.byteLength);
    this.parts.push(bytes);
    return this;
  }

  finish() {
    return Buffer.concat(this.parts);
  }
}

function authorKeyDescriptor(publicKey) {
  return Buffer.concat([Buffer.from("a4010103272006215820", "hex"), publicKey]);
}

function authorRootKeyId(identityId, publicKey) {
  const fingerprint = digestBuffer(
    KEY_FINGERPRINT_DOMAIN,
    authorKeyDescriptor(publicKey),
  );
  return digest(KEY_ID_DOMAIN, Buffer.from(identityId, "hex"), fingerprint);
}

function coreSignatureStructure(payload) {
  return new DeterministicCbor()
    .array(4)
    .text("Signature1")
    .bytes(COSE_PROTECTED)
    .bytes(EVENT_SIGNATURE_DOMAIN)
    .bytes(payload)
    .finish();
}

function coreGenesisPayload(publicKey, authoredAtMs) {
  const nonce = digestBuffer(AUTHOR_IDENTITY_NONCE_DOMAIN, publicKey);
  const body = new DeterministicCbor()
    .map(2)
    .uint(0)
    .map(4)
    .uint(1).uint(1)
    .uint(3).negative(-8)
    .negative(-1).uint(6)
    .negative(-2).bytes(publicKey)
    .uint(1).bytes(nonce)
    .finish();
  return new DeterministicCbor()
    .map(14)
    .uint(0).array(2).uint(0).uint(0)
    .uint(1).array(3).text("ion.core").uint(0).uint(0)
    .uint(2).text("identity.genesis")
    .uint(3).null()
    .uint(4).null()
    .uint(5).uint(0)
    .uint(6).null()
    .uint(7).null()
    .uint(8).uint(authoredAtMs)
    .uint(9).bytes(body)
    .uint(10).array(0)
    .uint(11).array(0)
    .uint(12).array(0)
    .uint(13).array(0)
    .finish();
}

function verifyStandaloneEvent(sdk, requestLabel, bytes) {
  return sdk.event.verify({
    operation: "event.verify",
    requestLabel,
    input: { label: `${requestLabel}-input`, bytes: new Uint8Array(bytes) },
    evidenceViewId: { type: "evidence_view_id", hex: deriveEvidenceViewId([bytes]) },
  });
}

export function createByoAuthorCustody({ seed } = {}) {
  const seedBytes = seed === undefined
    ? randomBytes(32)
    : Buffer.from(seed);
  requireCondition(
    Buffer.isBuffer(seedBytes) || seedBytes instanceof Uint8Array,
    "custody seed must be a 32-byte Uint8Array",
  );
  requireCondition(seedBytes.byteLength === 32, "custody seed must be exactly 32 bytes");
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from(ED25519_PKCS8_PREFIX, "hex"), Buffer.from(seedBytes)]),
    format: "der",
    type: "pkcs8",
  });
  const publicKeyDer = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const prefix = Buffer.from(ED25519_SPKI_PREFIX, "hex");
  requireCondition(
    publicKeyDer.byteLength === prefix.byteLength + 32
      && publicKeyDer.subarray(0, prefix.byteLength).equals(prefix),
    "unexpected Ed25519 public key encoding",
  );
  const publicKey = publicKeyDer.subarray(prefix.byteLength);
  const custody = Object.freeze({
    publicKeyHex: publicKey.toString("hex"),
    signBytes(bytes) {
      return ed25519Sign(null, Buffer.from(bytes), privateKey);
    },
    signingSeed() {
      return new Uint8Array(Buffer.from(seedBytes));
    },
  });
  return custody;
}

export function authorCoreIdentityGenesis(custody, { authoredAtMs }) {
  requireCondition(custody !== null && typeof custody === "object", "custody is required");
  requireSafeInteger(authoredAtMs, "authoredAtMs");
  const publicKey = Buffer.from(custody.publicKeyHex, "hex");
  const payload = coreGenesisPayload(publicKey, authoredAtMs);
  const genesisBytes = new DeterministicCbor()
    .tag(18)
    .array(4)
    .bytes(COSE_PROTECTED)
    .map(0)
    .bytes(payload)
    .bytes(custody.signBytes(coreSignatureStructure(payload)))
    .finish();
  const eventId = digest(EVENT_ID_DOMAIN, genesisBytes);
  const identityId = digest(IDENTITY_ID_DOMAIN, Buffer.from(eventId, "hex"));
  const rootKeyId = authorRootKeyId(identityId, publicKey);
  const sdk = loadIonSdk();
  const result = verifyStandaloneEvent(sdk, "byo-author-core-genesis", genesisBytes);
  requireCondition(
    result.disposition === "accept_without_authority"
      && result.computed_identifiers.event_id === eventId,
    "authored Core identity genesis did not verify through the public SDK as accepted-without-authority",
  );
  return Object.freeze({
    kind: "identity.genesis",
    bytes: genesisBytes,
    event_id: eventId,
    identity_id: identityId,
    root_key_id: rootKeyId,
    disposition: result.disposition,
  });
}

function profileSign(sdk, custody, draft) {
  return sdk.profile.sign({
    operation: "profile.sign",
    profile: DEV_NAMESPACE_PROFILE,
    signingSeed: custody.signingSeed(),
    draft,
  });
}

function requireProfilePendingResult(result, signed, label) {
  requireCondition(
    result.disposition === "preserve_pending_evidence"
      && result.computed_identifiers.event_id === signed.event_id,
    `authored ${label} event did not verify through the public SDK as preserved pending evidence`,
  );
}

export function authorPublication({ custody, coreGenesis, text, authoredAtMs }) {
  requireCondition(custody !== null && typeof custody === "object", "custody is required");
  requireCondition(
    coreGenesis !== null && typeof coreGenesis === "object"
      && typeof coreGenesis.event_id === "string" && typeof coreGenesis.identity_id === "string"
      && typeof coreGenesis.root_key_id === "string",
    "an authored Core identity genesis is required",
  );
  requireCondition(typeof text === "string" && text.length >= 1, "publication text must be a non-empty string");
  const textBytes = Buffer.from(text, "utf8");
  requireCondition(textBytes.byteLength >= 1 && textBytes.byteLength <= MAX_TEXT_BYTES,
    `publication text must contain 1..${MAX_TEXT_BYTES} UTF-8 bytes`);
  requireSafeInteger(authoredAtMs, "authoredAtMs");

  const sdk = loadIonSdk();
  const publicKey = Buffer.from(custody.publicKeyHex, "hex");
  const namespaceGenesis = profileSign(sdk, custody, {
    issuer_identity: coreGenesis.identity_id,
    signing_key_ref: coreGenesis.root_key_id,
    signer_sequence: 0,
    signer_previous: null,
    namespace_id: null,
    authored_at_ms: authoredAtMs,
    capability_proofs: [coreGenesis.event_id],
    body: {
      kind: "namespace.genesis",
      nonce: digest(AUTHOR_NAMESPACE_NONCE_DOMAIN, publicKey),
      constitution_digest: digest(AUTHOR_CONSTITUTION_DOMAIN),
      controller_key_ref: coreGenesis.root_key_id,
      controller_attribution: AUTHOR_ATTRIBUTION,
      mandatory_label: DEV_NAMESPACE_REQUIRED_LABEL,
    },
  });
  requireProfilePendingResult(
    verifyStandaloneEvent(sdk, "byo-author-namespace-genesis", namespaceGenesis.bytes),
    namespaceGenesis,
    "namespace.genesis",
  );
  const namespaceId = digest(NAMESPACE_ID_DOMAIN, Buffer.from(namespaceGenesis.event_id, "hex"));

  const grant = profileSign(sdk, custody, {
    issuer_identity: coreGenesis.identity_id,
    signing_key_ref: coreGenesis.root_key_id,
    signer_sequence: 1,
    signer_previous: namespaceGenesis.event_id,
    namespace_id: namespaceId,
    authored_at_ms: authoredAtMs,
    capability_proofs: [coreGenesis.event_id],
    body: {
      kind: "capability.grant",
      grant_nonce: digest(AUTHOR_GRANT_NONCE_DOMAIN, publicKey),
      grantee_identity: coreGenesis.identity_id,
      grantee_key_ref: coreGenesis.root_key_id,
      action: "publish",
      scope_path: [...AUTHOR_SCOPE_PATH],
      controller_attribution: AUTHOR_ATTRIBUTION,
      constitution_event_id: namespaceGenesis.event_id,
    },
  });
  requireProfilePendingResult(
    verifyStandaloneEvent(sdk, "byo-author-capability-grant", grant.bytes),
    grant,
    "capability.grant",
  );

  const textSha256 = digest(textBytes);
  const proofs = [coreGenesis.event_id, grant.event_id].sort();
  const exercise = profileSign(sdk, custody, {
    issuer_identity: coreGenesis.identity_id,
    signing_key_ref: coreGenesis.root_key_id,
    signer_sequence: 2,
    signer_previous: grant.event_id,
    namespace_id: namespaceId,
    authored_at_ms: authoredAtMs,
    capability_proofs: proofs,
    body: {
      kind: "capability.exercise",
      grant_event_id: grant.event_id,
      action: "publish",
      scope_path: [...AUTHOR_SCOPE_PATH],
      subject: textSha256,
    },
  });
  requireProfilePendingResult(
    verifyStandaloneEvent(sdk, "byo-author-capability-exercise", exercise.bytes),
    exercise,
    "capability.exercise",
  );

  return Object.freeze({
    events: Object.freeze([
      Object.freeze({
        kind: "namespace.genesis",
        event_id: namespaceGenesis.event_id,
        bytes: namespaceGenesis.bytes,
        signer_previous: null,
      }),
      Object.freeze({
        kind: "capability.grant",
        event_id: grant.event_id,
        bytes: grant.bytes,
        signer_previous: namespaceGenesis.event_id,
      }),
      Object.freeze({
        kind: "capability.exercise",
        event_id: exercise.event_id,
        bytes: exercise.bytes,
        signer_previous: grant.event_id,
      }),
    ]),
    namespace_id: namespaceId,
    text_sha256: textSha256,
    text_bytes: textBytes,
  });
}

function requireBoundedTextSet(value, label, minimum) {
  requireCondition(Array.isArray(value) && value.length >= minimum && value.length <= 64, `${label} must be a bounded array`);
  let previous = null;
  for (const entry of value) {
    requireCondition(
      typeof entry === "string" && entry.length >= 1 && entry.length <= 256,
      `${label} entries must be bounded text`,
    );
    requireCondition(previous === null || previous < entry, `${label} must be sorted and unique`);
    previous = entry;
  }
}

function verifyRealManifestBody(body, endpoint, expectedProviderId) {
  const keys = Object.keys(body);
  requireCondition(
    keys.length === REAL_MANIFEST_FIELDS.length
      && REAL_MANIFEST_FIELDS.every((field) => keys.includes(field)),
    "ion.provider-manifest@0.2 body has an unexpected closed field set",
  );
  requireCondition(body.manifest_schema === "ion.provider-manifest@0.2", "manifest schema mismatch");
  requireCondition(
    Number.isInteger(body.manifest_version) && body.manifest_version >= 1 && body.manifest_version <= 65_535,
    "manifest version is outside the closed bound",
  );
  requireCondition(
    body.previous_manifest_id === null || (typeof body.previous_manifest_id === "string" && DIGEST.test(body.previous_manifest_id)),
    "previous manifest identifier must be null or an exact digest",
  );
  requireCondition(body.protocol === "ion-reference-host-v0", "manifest protocol is not the closed reference host protocol");
  requireCondition(body.transport_status === "provisional", "manifest transport status is not provisional");
  requireCondition(typeof body.provider_public_key_hex === "string" && /^[0-9a-f]{64}$/u.test(body.provider_public_key_hex),
    "manifest public key must be 32-byte lowercase hex");
  for (const field of [
    "operator_label", "operator_identity", "endpoint", "storage_implementation", "retention",
    "retention_limits", "quota_or_pricing", "sponsorship_terms", "billing_principal",
    "exit_export_route", "exit_and_migration_process", "authored_event_boundary",
  ]) {
    requireCondition(typeof body[field] === "string" && body[field].length >= 1 && body[field].length <= 256,
      `manifest field ${field} must be bounded text`);
  }
  requireBoundedTextSet(body.endpoints, "manifest endpoints", 1);
  requireCondition(body.endpoints.includes(`ion.transport@0.1=${endpoint}`),
    "manifest endpoints do not declare the pinned endpoint");
  requireBoundedTextSet(body.capabilities, "manifest capabilities", 1);
  for (const role of ["blob", "relay", "serving"]) {
    requireCondition(body.capabilities.includes(role), `manifest capabilities omit the required ${role} role`);
  }
  requireBoundedTextSet(body.supported_protocol_versions, "manifest supported protocol versions", 1);
  requireCondition(body.supported_protocol_versions.includes("ion.transport@0.1"),
    "manifest does not support the required transport version");
  requireBoundedTextSet(body.supported_profiles, "manifest supported profiles", 1);
  requireBoundedTextSet(body.jurisdictions, "manifest jurisdictions", 1);
  requireBoundedTextSet(body.content_policies, "manifest content policies", 1);
  for (const field of [
    "moderation_policy_references", "classifier_references", "appeal_routes", "custody_guarantees",
    "availability_audit_references", "operator_disclosures", "dependencies", "upstream_dependencies",
  ]) {
    requireBoundedTextSet(body[field], `manifest ${field}`, field === "operator_disclosures" || field === "dependencies"
      || field === "upstream_dependencies" ? 1 : 0);
  }
  requireCondition(Array.isArray(body.intermediary_fees) && body.intermediary_fees.length <= 32,
    "manifest intermediary fees must be a bounded array");
  let previousIntermediary = null;
  for (const fee of body.intermediary_fees) {
    requireCondition(
      fee !== null && typeof fee === "object" && !Array.isArray(fee)
        && Object.keys(fee).length === 2
        && typeof fee.intermediary_identity === "string" && fee.intermediary_identity.length >= 1
        && fee.intermediary_identity.length <= 256
        && Number.isInteger(fee.fee_basis_points) && fee.fee_basis_points >= 0 && fee.fee_basis_points <= 10_000,
      "manifest intermediary fee must be bounded and exact",
    );
    requireCondition(
      previousIntermediary === null || previousIntermediary < fee.intermediary_identity,
      "manifest intermediary fees must be sorted and unique",
    );
    previousIntermediary = fee.intermediary_identity;
  }
  requireCondition(body.quotas !== null && typeof body.quotas === "object"
    && Object.keys(body.quotas).length === 8
    && ["max_events", "max_blobs", "max_event_bytes", "max_blob_bytes", "max_total_data_bytes",
      "max_continuity_bundle_bytes", "max_sse_replay_records", "max_connections"]
      .every((field) => Number.isInteger(body.quotas[field]) && body.quotas[field] >= 1),
    "manifest quotas must be the exact closed positive set");
  requireCondition(
    body.quotas.max_total_data_bytes >= body.quotas.max_event_bytes
      && body.quotas.max_total_data_bytes >= body.quotas.max_blob_bytes,
    "manifest total quota is smaller than an admitted object",
  );
  requireCondition(body.endpoint === endpoint, "manifest declares a different endpoint than the pinned target");
  requireDigest(body.provider_id, "manifest provider_id");
  requireCondition(
    deriveProviderId(body.provider_public_key_hex) === body.provider_id,
    "manifest provider identifier is not derived from its public key",
  );
  requireCondition(body.provider_id === expectedProviderId,
    "manifest provider identity differs from the pinned expected provider");
}

function verifyMockManifestBody(body, endpoint, expectedProviderId) {
  requireCondition(body.endpoint === endpoint, "manifest declares a different endpoint than the pinned target");
  requireCondition(
    deriveProviderId(body.provider_public_key_hex) === body.provider_id,
    "manifest provider identifier is not derived from its public key",
  );
  requireCondition(body.provider_id === expectedProviderId,
    "manifest provider identity differs from the pinned expected provider");
  for (const role of ["blob", "relay", "serving"]) {
    requireCondition(Array.isArray(body.capabilities) && body.capabilities.includes(role),
      `manifest capabilities omit the required ${role} role`);
  }
  requireCondition(
    Array.isArray(body.supported_protocol_versions) && body.supported_protocol_versions.includes("ion.transport@0.1"),
    "manifest does not support the required transport version",
  );
}

function requireEndpointShape(endpoint) {
  requireCondition(typeof endpoint === "string", "endpoint must be a string");
  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new Error("endpoint must be an absolute http or https URL");
  }
  requireCondition(
    (parsed.protocol === "http:" || parsed.protocol === "https:")
      && parsed.search === "" && parsed.hash === "" && parsed.username === "" && parsed.password === "",
    "endpoint must be a bare http or https URL without credentials, query, or fragment",
  );
  return parsed;
}

async function boundedResponse(response, maximumBytes, label) {
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.byteLength;
    if (total > maximumBytes) {
      response.body.destroy();
      throw new Error(`${label} response exceeds its disclosed bound`);
    }
    chunks.push(Buffer.from(chunk));
  }
  const declaredLength = Number(response.headers.get("content-length"));
  if (response.headers.get("content-encoding") === null) {
    requireCondition(
      Number.isSafeInteger(declaredLength) && declaredLength >= 0 && declaredLength <= maximumBytes,
      `${label} response length is missing or exceeds the disclosed bound`,
    );
    requireCondition(total === declaredLength, `${label} response length differs from its headers`);
  }
  return Buffer.concat(chunks, total);
}

export async function resolvePinnedProvider({ endpoint, expectedProviderId, fetchImpl = fetch }) {
  requireEndpointShape(endpoint);
  requireDigest(expectedProviderId, "expectedProviderId");
  requireCondition(typeof fetchImpl === "function", "fetchImpl must be a function");
  const response = await fetchImpl(`${endpoint}/v0/manifest`, { redirect: "error" });
  requireCondition(response.status === 200, `manifest request returned HTTP ${response.status}`);
  const manifestBytes = await boundedResponse(response, MAX_MANIFEST_RESPONSE_BYTES, "manifest");
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  const schema = manifest?.body?.manifest_schema;
  let domain;
  if (schema === "ion.provider-manifest@0.2") {
    domain = REAL_MANIFEST_DOMAIN;
  } else if (schema === "ion.mock-provider-manifest@0.1") {
    domain = MANIFEST_DOMAIN;
  } else {
    throw new Error("manifest schema is outside the closed supported set");
  }
  const body = verifySignedProviderDocument(domain, manifest, manifest.body.provider_public_key_hex);
  if (schema === "ion.provider-manifest@0.2") {
    verifyRealManifestBody(body, endpoint, expectedProviderId);
  } else {
    verifyMockManifestBody(body, endpoint, expectedProviderId);
  }
  return Object.freeze({
    [PIN_BRAND]: true,
    endpoint,
    provider_id: expectedProviderId,
    public_key_hex: body.provider_public_key_hex,
    capabilities: Object.freeze([...body.capabilities]),
    max_event_bytes: Math.min(body.quotas.max_event_bytes, MAX_EVENT_BYTES),
    max_blob_bytes: Math.min(body.quotas.max_blob_bytes, MAX_BLOB_BYTES),
    transport: fetchImpl,
  });
}

function requirePinned(pinned) {
  requireCondition(
    pinned !== null && typeof pinned === "object" && pinned[PIN_BRAND] === true,
    "a pinned provider from resolvePinnedProvider is required before any submission",
  );
}

function submissionHeaders(pinned, authorizationHeader, contentType) {
  const headers = { "content-type": contentType };
  if (authorizationHeader !== undefined) {
    requireCondition(
      typeof authorizationHeader === "string"
        && authorizationHeader.length >= 1 && authorizationHeader.length <= 24_576,
      "authorization header must be bounded text",
    );
    headers.authorization = authorizationHeader;
  }
  return headers;
}

export async function submitPinnedEvent(
  pinned,
  eventBytes,
  { authorizationHeader, allowAuthoritative, predecessorEventId } = {},
) {
  requirePinned(pinned);
  const bytes = Buffer.from(eventBytes);
  requireCondition(bytes.byteLength >= 1, "event bytes must contain at least one byte");
  requireCondition(bytes.byteLength <= pinned.max_event_bytes,
    "event bytes exceed the provider's signed event bound");
  const eventId = digest(EVENT_ID_DOMAIN, bytes);
  const headers = submissionHeaders(pinned, authorizationHeader, "application/ion-event+cbor");
  if (predecessorEventId !== undefined) {
    requireDigest(predecessorEventId, "predecessorEventId");
    headers["ion-predecessor-event-id"] = predecessorEventId;
  }
  const response = await pinned.transport(`${pinned.endpoint}/v0/events`, {
    method: "POST",
    headers,
    body: bytes,
    redirect: "error",
  });
  requireCondition(response.status === 201 || response.status === 200,
    `event submission returned HTTP ${response.status}`);
  const parsed = JSON.parse(
    (await boundedResponse(response, MAX_SUBMISSION_RESPONSE_BYTES, "event submission")).toString("utf8"),
  );
  requireCondition(
    parsed !== null && typeof parsed === "object" && typeof parsed.event_id === "string"
      && typeof parsed.disposition === "string" && typeof parsed.authoritative === "boolean"
      && parsed.receipt !== null && typeof parsed.receipt === "object",
    "event submission response has an unexpected shape",
  );
  requireCondition(parsed.event_id === eventId, "submission response names a different EventId");
  requireCondition(ADMITTED_EVENT_DISPOSITIONS.has(parsed.disposition),
    "submission response disposition is outside the closed admission set");
  if (allowAuthoritative === true) {
    const consistent = (parsed.disposition === "accept_authority_within_scope"
      && parsed.authoritative === true)
      || (parsed.disposition === "accept_without_authority" && parsed.authoritative === false);
    if (!consistent) {
      throw new Error(
        "self-authoritative event received an inconsistent disposition and authority flag pair",
      );
    }
  } else if (parsed.authoritative !== false) {
    throw new Error("provider claimed authority over an authored client event");
  }
  const receiptBody = verifySignedProviderDocument(RECEIPT_DOMAIN, parsed.receipt, pinned.public_key_hex);
  requireCondition(
    receiptBody.provider_id === pinned.provider_id
      && receiptBody.event_id === eventId
      && receiptBody.byte_length === bytes.byteLength,
    "relay receipt does not bind the pinned provider, event, and exact byte length",
  );
  return Object.freeze({
    event_id: eventId,
    disposition: parsed.disposition,
    authoritative: parsed.authoritative,
    receipt: parsed.receipt,
  });
}

export async function putPinnedBlob(pinned, blobBytes, { authorizationHeader } = {}) {
  requirePinned(pinned);
  const bytes = Buffer.from(blobBytes);
  requireCondition(bytes.byteLength >= 1, "blob bytes must contain at least one byte");
  requireCondition(bytes.byteLength <= pinned.max_blob_bytes,
    "blob bytes exceed the provider's signed blob bound");
  const blobDigest = digest(bytes);
  const response = await pinned.transport(`${pinned.endpoint}/v0/blobs/${blobDigest}`, {
    method: "PUT",
    headers: submissionHeaders(pinned, authorizationHeader, "application/octet-stream"),
    body: bytes,
    redirect: "error",
  });
  requireCondition(response.status === 201 || response.status === 200,
    `blob upload returned HTTP ${response.status}`);
  const parsed = JSON.parse(
    (await boundedResponse(response, MAX_SUBMISSION_RESPONSE_BYTES, "blob upload")).toString("utf8"),
  );
  requireCondition(
    parsed !== null && typeof parsed === "object" && parsed.blob_digest === blobDigest
      && parsed.byte_length === bytes.byteLength,
    "blob upload response does not bind the exact bytes",
  );
  return Object.freeze({ blob_digest: blobDigest, byte_length: bytes.byteLength });
}

export async function getPinnedEvent(pinned, eventId) {
  requirePinned(pinned);
  requireDigest(eventId, "eventId");
  const response = await pinned.transport(`${pinned.endpoint}/v0/events/${eventId}`, { redirect: "error" });
  requireCondition(response.status === 200, `event retrieval returned HTTP ${response.status}`);
  const bytes = await boundedResponse(response, pinned.max_event_bytes, "event retrieval");
  requireCondition(digest(EVENT_ID_DOMAIN, bytes) === eventId, "retrieved event bytes do not rederive the EventId");
  return bytes;
}

export async function getPinnedBlob(pinned, blobDigest) {
  requirePinned(pinned);
  requireDigest(blobDigest, "blobDigest");
  const response = await pinned.transport(`${pinned.endpoint}/v0/blobs/${blobDigest}`, { redirect: "error" });
  requireCondition(response.status === 200, `blob retrieval returned HTTP ${response.status}`);
  const bytes = await boundedResponse(response, pinned.max_blob_bytes, "blob retrieval");
  requireCondition(digest(bytes) === blobDigest, "retrieved blob bytes do not rederive the pinned digest");
  return bytes;
}

export async function runByoAuthorCeremony(options) {
  const {
    seed,
    text,
    authoredAtMs,
    expectedProviderId,
    authorizationHeader,
    fetchImpl = fetch,
  } = options ?? {};
  requireCondition(
    (options?.port === undefined) !== (options?.endpoint === undefined),
    "exactly one of port (in-process mock) or endpoint (remote provider) is required",
  );
  requireSafeInteger(authoredAtMs, "authoredAtMs");
  requireCondition(typeof text === "string" && text.length >= 1,
    "publication text must be a non-empty string");
  requireCondition(Buffer.byteLength(text, "utf8") <= MAX_TEXT_BYTES,
    `publication text must contain 1..${MAX_TEXT_BYTES} UTF-8 bytes`);

  let provider = null;
  let pinned;
  try {
    if (options.port !== undefined) {
      provider = await startMockIonProvider({ port: options.port });
      pinned = await resolvePinnedProvider({
        endpoint: provider.endpoint,
        expectedProviderId: provider.providerId,
      });
    } else {
      pinned = await resolvePinnedProvider({
        endpoint: options.endpoint,
        expectedProviderId,
        fetchImpl,
      });
    }

    const custody = createByoAuthorCustody({ seed });
    const coreGenesis = authorCoreIdentityGenesis(custody, { authoredAtMs });
    const coreSubmission = await submitPinnedEvent(pinned, coreGenesis.bytes, {
      authorizationHeader,
      allowAuthoritative: true,
    });

    const publication = authorPublication({
      custody,
      coreGenesis,
      text,
      authoredAtMs,
    });
    const profileSubmissions = [];
    for (const event of publication.events) {
      profileSubmissions.push(await submitPinnedEvent(pinned, event.bytes, {
        authorizationHeader,
        predecessorEventId: event.signer_previous === null
          ? undefined
          : event.signer_previous,
      }));
    }
    await putPinnedBlob(pinned, publication.text_bytes, { authorizationHeader });

    const retrievedCore = await getPinnedEvent(pinned, coreGenesis.event_id);
    requireCondition(retrievedCore.equals(coreGenesis.bytes), "retrieved Core genesis bytes changed");
    for (const event of publication.events) {
      const retrieved = await getPinnedEvent(pinned, event.event_id);
      requireCondition(retrieved.equals(event.bytes), `retrieved ${event.kind} bytes changed`);
    }
    const retrievedBlob = await getPinnedBlob(pinned, publication.text_sha256);
    requireCondition(retrievedBlob.equals(publication.text_bytes), "retrieved publication text bytes changed");

    const submitted = [
      {
        kind: coreGenesis.kind,
        event_id: coreGenesis.event_id,
        disposition: coreSubmission.disposition,
        authoritative: coreSubmission.authoritative,
      },
      ...publication.events.map((event, index) => ({
        kind: event.kind,
        event_id: event.event_id,
        disposition: profileSubmissions[index].disposition,
        authoritative: profileSubmissions[index].authoritative,
      })),
    ];
    const stableEvidence = {
      provider_id: pinned.provider_id,
      core_genesis_event_id: coreGenesis.event_id,
      identity_id: coreGenesis.identity_id,
      namespace_id: publication.namespace_id,
      namespace_genesis_event_id: publication.events[0].event_id,
      capability_grant_event_id: publication.events[1].event_id,
      capability_exercise_event_id: publication.events[2].event_id,
      text_sha256: publication.text_sha256,
      text_byte_length: publication.text_bytes.byteLength,
      submitted,
    };
    return {
      schema: "ion.byo-author-ceremony@0.1",
      result: "pass",
      endpoint: pinned.endpoint,
      ...stableEvidence,
      evidence_sha256: digest(Buffer.from(JSON.stringify(stableEvidence))),
      checks: [
        "root custody created a Core 0.0 identity genesis verified through the public SDK",
        "publication authored through the public SDK profile signing as pending, never authoritative",
        "provider manifest signature, derived identity, endpoint, and transport verified before submission",
        "each submission verified a provider-signed relay receipt binding the exact event and length",
        "every submitted event and the publication text retrieved byte-for-byte",
      ],
      limitation: "same-project loopback mock evidence only; authored profile events are pending evidence, never authority; no durability, independence, production, or Gate claim",
    };
  } finally {
    await provider?.close();
  }
}
