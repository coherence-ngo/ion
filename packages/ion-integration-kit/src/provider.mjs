import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as ed25519Sign,
  verify as ed25519Verify,
} from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { loadIonSdk } from "@ion-protocol/sdk/node";

export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 42_111;
export const FIXED_OBSERVED_AT_MS = 1_700_000_000_000;
export const MAX_EVENT_BYTES = 65_536;
export const MAX_BLOB_BYTES = 1_048_576;
export const MAX_EVENTS = 16;
export const MAX_BLOBS = 16;
export const MAX_CONNECTIONS = 16;

export const MANIFEST_DOMAIN = "ion:mock-provider-manifest:v0";
export const RECEIPT_DOMAIN = "ion:relay-receipt:v0";
const PROVIDER_ID_DOMAIN = "ion:provider-id:v0\0";
const EVIDENCE_VIEW_ID_DOMAIN = Buffer.from("ion:conformance:evidence-view:v0\0", "ascii");
const PROVIDER_SEED_HEX = "7a".repeat(32);
const ED25519_PKCS8_PREFIX = "302e020100300506032b657004220420";
const ED25519_SPKI_PREFIX = "302a300506032b6570032100";
const DIGEST = /^[0-9a-f]{64}$/u;

function sha256(...chunks) {
  const hash = createHash("sha256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest("hex");
}

function sha256Buffer(...chunks) {
  const hash = createHash("sha256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
}

export function deriveEvidenceViewId(inputs) {
  if (!Array.isArray(inputs) || inputs.length < 1) {
    throw new Error("evidence view inputs must be a non-empty array");
  }
  const records = inputs.map((input) => {
    const bytes = Buffer.from(input);
    if (bytes.byteLength < 1) throw new Error("evidence view inputs must contain at least one byte");
    return { digest: sha256Buffer(bytes), length: bytes.byteLength };
  });
  records.sort((left, right) =>
    Buffer.compare(left.digest, right.digest) || left.length - right.length);
  const hash = createHash("sha256");
  hash.update(EVIDENCE_VIEW_ID_DOMAIN);
  const count = Buffer.alloc(4);
  count.writeUInt32BE(records.length, 0);
  hash.update(count);
  for (const record of records) {
    const length = Buffer.alloc(8);
    length.writeUInt32BE(record.length, 4);
    hash.update(length);
    hash.update(record.digest);
  }
  return hash.digest("hex");
}

function jsonBytes(value) {
  return Buffer.from(JSON.stringify(value), "utf8");
}

function publicKeyFromHex(publicKeyHex) {
  if (!DIGEST.test(publicKeyHex)) throw new Error("provider public key must be 32-byte lowercase hex");
  return createPublicKey({
    key: Buffer.concat([
      Buffer.from(ED25519_SPKI_PREFIX, "hex"),
      Buffer.from(publicKeyHex, "hex"),
    ]),
    format: "der",
    type: "spki",
  });
}

export function deriveProviderId(publicKeyHex) {
  if (!DIGEST.test(publicKeyHex)) throw new Error("provider public key must be 32-byte lowercase hex");
  return sha256(
    Buffer.from(PROVIDER_ID_DOMAIN, "utf8"),
    Buffer.from(publicKeyHex, "hex"),
  );
}

export function verifySignedProviderDocument(domain, envelope, publicKeyHex) {
  if (envelope === null || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new Error("signed provider document must be an object");
  }
  const keys = Object.keys(envelope).sort();
  if (!isDeepStrictEqual(keys, ["body", "signature_hex", "signed_payload_hex"])) {
    throw new Error("signed provider document has an unexpected shape");
  }
  if (typeof envelope.signed_payload_hex !== "string"
    || !/^(?:[0-9a-f]{2})+$/u.test(envelope.signed_payload_hex)
    || typeof envelope.signature_hex !== "string"
    || !/^[0-9a-f]{128}$/u.test(envelope.signature_hex)) {
    throw new Error("signed provider document has invalid hexadecimal evidence");
  }
  const payload = Buffer.from(envelope.signed_payload_hex, "hex");
  const decoded = JSON.parse(payload.toString("utf8"));
  if (!isDeepStrictEqual(decoded, envelope.body) || !jsonBytes(decoded).equals(payload)) {
    throw new Error("signed payload is not the exact deterministic JSON body");
  }
  const message = Buffer.concat([
    Buffer.from(domain, "utf8"),
    Buffer.from([0]),
    payload,
  ]);
  if (!ed25519Verify(
    null,
    message,
    publicKeyFromHex(publicKeyHex),
    Buffer.from(envelope.signature_hex, "hex"),
  )) {
    throw new Error("provider signature verification failed");
  }
  return decoded;
}

class ProviderSigner {
  constructor() {
    const seed = Buffer.from(PROVIDER_SEED_HEX, "hex");
    this.privateKey = createPrivateKey({
      key: Buffer.concat([Buffer.from(ED25519_PKCS8_PREFIX, "hex"), seed]),
      format: "der",
      type: "pkcs8",
    });
    const publicKey = createPublicKey(this.privateKey);
    const encoded = publicKey.export({ format: "der", type: "spki" });
    const prefix = Buffer.from(ED25519_SPKI_PREFIX, "hex");
    if (!encoded.subarray(0, prefix.byteLength).equals(prefix)
      || encoded.byteLength !== prefix.byteLength + 32) {
      throw new Error("unexpected Ed25519 public key encoding");
    }
    this.publicKeyHex = encoded.subarray(prefix.byteLength).toString("hex");
    this.providerId = deriveProviderId(this.publicKeyHex);
  }

  sign(domain, body) {
    const payload = jsonBytes(body);
    const message = Buffer.concat([
      Buffer.from(domain, "utf8"),
      Buffer.from([0]),
      payload,
    ]);
    return {
      body,
      signed_payload_hex: payload.toString("hex"),
      signature_hex: ed25519Sign(null, message, this.privateKey).toString("hex"),
    };
  }
}

class HttpFailure extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function writeJson(response, status, value) {
  const bytes = jsonBytes(value);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": bytes.byteLength,
  });
  response.end(bytes);
}

function writeBytes(response, status, mediaType, bytes, head = false) {
  response.writeHead(status, {
    "content-type": mediaType,
    "content-length": bytes.byteLength,
  });
  response.end(head ? undefined : bytes);
}

async function readBoundedBody(request, maximumBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of request) {
    total += chunk.byteLength;
    if (total > maximumBytes) throw new HttpFailure(413, "request body exceeds the disclosed bound");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

async function loadFixtures() {
  const document = JSON.parse(await readFile(
    new URL("../fixtures/public-fixtures.json", import.meta.url),
    "utf8",
  ));
  if (document?.schema !== "ion.mock-fixtures@0.1"
    || !Array.isArray(document.fixtures)
    || !Array.isArray(document.limitations)) {
    throw new Error("mock fixture document has an unexpected shape");
  }
  const fixtures = new Map();
  let previousId = "";
  for (const fixture of document.fixtures) {
    if (fixture === null || typeof fixture !== "object" || Array.isArray(fixture)
      || typeof fixture.id !== "string" || !/^[a-z0-9-]{1,64}$/u.test(fixture.id)
      || fixture.id <= previousId || (fixture.kind !== "event" && fixture.kind !== "blob")
      || typeof fixture.media_type !== "string"
      || !Number.isSafeInteger(fixture.byte_length) || fixture.byte_length < 1
      || !DIGEST.test(fixture.sha256)
      || typeof fixture.bytes_hex !== "string" || !/^(?:[0-9a-f]{2})+$/u.test(fixture.bytes_hex)) {
      throw new Error("mock fixture is not closed, sorted, and bounded");
    }
    const bytes = Buffer.from(fixture.bytes_hex, "hex");
    const maximum = fixture.kind === "event" ? MAX_EVENT_BYTES : MAX_BLOB_BYTES;
    if (bytes.byteLength !== fixture.byte_length || bytes.byteLength > maximum
      || sha256(bytes) !== fixture.sha256) {
      throw new Error(`mock fixture ${fixture.id} bytes differ from its metadata`);
    }
    if (fixture.kind === "event"
      && (!DIGEST.test(fixture.event_id) || !DIGEST.test(fixture.evidence_view_id))) {
      throw new Error(`mock event fixture ${fixture.id} lacks exact identifiers`);
    }
    if (fixture.kind === "blob"
      && (fixture.event_id !== null || fixture.evidence_view_id !== null)) {
      throw new Error(`mock blob fixture ${fixture.id} contains event-only metadata`);
    }
    fixtures.set(fixture.id, { ...fixture, bytes });
    previousId = fixture.id;
  }
  return { fixtures, limitations: [...document.limitations] };
}

export class MockIonProvider {
  constructor({ port = DEFAULT_PORT } = {}) {
    if (!Number.isSafeInteger(port) || port < 0 || port > 65_535) {
      throw new Error("mock provider port must be an integer from 0 through 65535");
    }
    this.port = port;
    this.sdk = loadIonSdk();
    this.signer = new ProviderSigner();
    this.events = new Map();
    this.blobs = new Map();
    this.activeRequests = 0;
    this.server = null;
    this.endpoint = null;
    this.fixtures = null;
  }

  get providerId() {
    return this.signer.providerId;
  }

  get publicKeyHex() {
    return this.signer.publicKeyHex;
  }

  manifest() {
    if (this.endpoint === null) throw new Error("mock provider is not listening");
    return this.signer.sign(MANIFEST_DOMAIN, {
      manifest_schema: "ion.mock-provider-manifest@0.1",
      manifest_version: 1,
      previous_manifest_id: null,
      protocol: "ion-mock-provider-v0",
      transport_status: "provisional",
      provider_id: this.providerId,
      operator_label: "deterministic local mock operator",
      operator_identity: "synthetic same-project fixture operator; no legal identity claim",
      endpoint: this.endpoint,
      endpoints: [`ion.transport@0.1=${this.endpoint}`],
      provider_public_key_hex: this.publicKeyHex,
      capabilities: ["blob", "relay", "serving"],
      supported_protocol_versions: ["ion.transport@0.1"],
      supported_profiles: ["ion.core@0.0"],
      jurisdictions: ["local-development-unspecified"],
      content_policies: ["synthetic-public-fixtures-only"],
      storage_implementation: "volatile bounded in-memory mock store",
      retention: "none; all records disappear when the process exits",
      retention_limits: "current process only; no durability or deletion guarantee",
      quota_or_pricing: "no charge; fixed local mock limits",
      sponsorship_terms: "none",
      billing_principal: "none",
      intermediary_fees: [],
      moderation_policy_references: [],
      classifier_references: [],
      appeal_routes: [],
      custody_guarantees: [],
      availability_audit_references: [],
      operator_disclosures: [
        "fixed public synthetic provider seed; signatures are test attribution only",
        "fixed synthetic observation time; receipts do not assert current time",
        "same-project SDK and fixtures; no independent or production claim",
        "signed profile events without in-view Core authority evidence are stored as pending evidence only; never authoritative",
      ],
      dependencies: ["@ion-protocol/sdk", "Ion Core WASM", "Node.js built-ins"],
      upstream_dependencies: ["local Node.js runtime"],
      exit_export_route: "exact GET event and blob routes only; continuity bundles are not implemented",
      exit_and_migration_process: "download exact bytes before stopping the volatile mock process",
      quotas: {
        max_events: MAX_EVENTS,
        max_blobs: MAX_BLOBS,
        max_event_bytes: MAX_EVENT_BYTES,
        max_blob_bytes: MAX_BLOB_BYTES,
        max_total_data_bytes: (MAX_EVENTS * MAX_EVENT_BYTES) + (MAX_BLOBS * MAX_BLOB_BYTES),
        max_continuity_bundle_bytes: 0,
        max_sse_replay_records: 0,
        max_connections: MAX_CONNECTIONS,
      },
      authored_event_boundary: "provider and fixture metadata are excluded from exact authored CBOR bytes",
    });
  }

  receipt(eventId, byteLength) {
    return this.signer.sign(RECEIPT_DOMAIN, {
      receipt_version: "ion-reference-receipt-v0",
      transport_status: "provisional",
      provider_id: this.providerId,
      event_id: eventId,
      byte_length: byteLength,
      observed_at_ms: FIXED_OBSERVED_AT_MS,
      statement: "non-authoritative provider observation; no durability or custody promise",
    });
  }

  fixtureCatalog() {
    return {
      schema: "ion.mock-fixture-catalog@0.1",
      fixtures: [...this.fixtures.fixtures.values()].map((fixture) => ({
        id: fixture.id,
        kind: fixture.kind,
        media_type: fixture.media_type,
        byte_length: fixture.byte_length,
        sha256: fixture.sha256,
        event_id: fixture.event_id,
        evidence_view_id: fixture.evidence_view_id,
        source: fixture.source,
        route: `/v0/fixtures/${fixture.id}`,
      })),
      limitations: this.fixtures.limitations,
    };
  }

  async submitEvent(request, response) {
    if (!String(request.headers["content-type"] ?? "")
      .startsWith("application/ion-event+cbor")) {
      throw new HttpFailure(400, "event body must be application/ion-event+cbor");
    }
    const bytes = await readBoundedBody(request, MAX_EVENT_BYTES);
    if (bytes.byteLength === 0) throw new HttpFailure(413, "event must contain 1..65536 bytes");
    const result = this.sdk.event.verify({
      operation: "event.verify",
      requestLabel: "mock-provider-event-submit",
      input: { label: "submitted-event", bytes: new Uint8Array(bytes) },
      evidenceViewId: { type: "evidence_view_id", hex: deriveEvidenceViewId([bytes]) },
    });
    const eventId = result.computed_identifiers.event_id;
    if ((result.disposition !== "accept_without_authority"
      && result.disposition !== "accept_authority_within_scope"
      && result.disposition !== "preserve_pending_evidence")
      || eventId === null || !DIGEST.test(eventId)) {
      writeJson(response, 422, {
        error: "event_rejected",
        disposition: result.disposition,
        primary_verdict: result.primary_verdict,
        primary_reason_code: result.primary_reason_code,
      });
      return;
    }
    const existing = this.events.get(eventId);
    if (existing !== undefined && !existing.bytes.equals(bytes)) {
      throw new HttpFailure(409, "stored event identifier is bound to different bytes");
    }
    if (existing === undefined && this.events.size >= MAX_EVENTS) {
      throw new HttpFailure(429, "mock event quota exceeded");
    }
    const receipt = existing?.receipt ?? this.receipt(eventId, bytes.byteLength);
    if (existing === undefined) this.events.set(eventId, { bytes: Buffer.from(bytes), receipt });
    writeJson(response, 201, {
      schema: "ion.mock-event-submit-result@0.1",
      event_id: eventId,
      disposition: result.disposition,
      authoritative: result.authority.state === "authoritative_within_scope",
      verification: "same_project_sdk_local_only",
      receipt,
    });
  }

  async blobRoute(method, digest, request, response) {
    if (!DIGEST.test(digest)) throw new HttpFailure(400, "invalid blob digest");
    if (method === "PUT") {
      const bytes = await readBoundedBody(request, MAX_BLOB_BYTES);
      if (bytes.byteLength === 0) throw new HttpFailure(413, "blob must contain 1..1048576 bytes");
      if (sha256(bytes) !== digest) {
        throw new HttpFailure(422, "blob digest differs from exact submitted bytes");
      }
      const existing = this.blobs.get(digest);
      if (existing !== undefined && !existing.equals(bytes)) {
        throw new HttpFailure(409, "stored blob digest is bound to different bytes");
      }
      if (existing === undefined && this.blobs.size >= MAX_BLOBS) {
        throw new HttpFailure(429, "mock blob quota exceeded");
      }
      if (existing === undefined) this.blobs.set(digest, Buffer.from(bytes));
      writeJson(response, 201, {
        schema: "ion.mock-blob-put-result@0.1",
        blob_digest: digest,
        byte_length: bytes.byteLength,
        storage: "volatile_local_mock",
      });
      return;
    }
    const bytes = this.blobs.get(digest);
    if (bytes === undefined) throw new HttpFailure(404, "blob not found");
    writeBytes(response, 200, "application/octet-stream", bytes, method === "HEAD");
  }

  async route(request, response) {
    const url = new URL(request.url ?? "/", this.endpoint);
    if (url.search !== "") throw new HttpFailure(400, "query parameters are outside the mock contract");
    const method = request.method ?? "GET";
    if (method === "GET" && url.pathname === "/healthz") {
      writeJson(response, 200, {
        schema: "ion.mock-health@0.1",
        live: true,
        persistence: "none",
      });
    } else if (method === "GET" && url.pathname === "/v0/manifest") {
      writeJson(response, 200, this.manifest());
    } else if (method === "GET" && url.pathname === "/v0/fixtures") {
      writeJson(response, 200, this.fixtureCatalog());
    } else if (method === "GET" && url.pathname.startsWith("/v0/fixtures/")) {
      const id = url.pathname.slice("/v0/fixtures/".length);
      const fixture = this.fixtures.fixtures.get(id);
      if (fixture === undefined) throw new HttpFailure(404, "fixture not found");
      writeBytes(response, 200, fixture.media_type, fixture.bytes);
    } else if (method === "POST" && url.pathname === "/v0/events") {
      await this.submitEvent(request, response);
    } else if (method === "GET" && url.pathname.startsWith("/v0/events/")) {
      const suffix = url.pathname.slice("/v0/events/".length);
      const wantsReceipt = suffix.endsWith("/receipt");
      const eventId = wantsReceipt ? suffix.slice(0, -8) : suffix;
      if (!DIGEST.test(eventId)) throw new HttpFailure(400, "invalid event identifier");
      const record = this.events.get(eventId);
      if (record === undefined) throw new HttpFailure(404, wantsReceipt ? "receipt not found" : "event not found");
      if (wantsReceipt) writeJson(response, 200, record.receipt);
      else writeBytes(response, 200, "application/ion-event+cbor", record.bytes);
    } else if (["PUT", "GET", "HEAD"].includes(method)
      && url.pathname.startsWith("/v0/blobs/")) {
      await this.blobRoute(
        method,
        url.pathname.slice("/v0/blobs/".length),
        request,
        response,
      );
    } else {
      throw new HttpFailure(404, "route not found");
    }
  }

  async start() {
    if (this.server !== null) throw new Error("mock provider is already started");
    this.fixtures = await loadFixtures();
    this.server = createServer((request, response) => {
      response.setHeader("x-content-type-options", "nosniff");
      this.activeRequests += 1;
      if (this.activeRequests > MAX_CONNECTIONS) {
        this.activeRequests -= 1;
        response.setHeader("retry-after", "1");
        writeJson(response, 429, { error: "connection quota exceeded" });
        return;
      }
      this.route(request, response)
        .catch((error) => {
          if (response.headersSent) {
            response.destroy();
            return;
          }
          const status = error instanceof HttpFailure ? error.status : 500;
          const message = error instanceof HttpFailure ? error.message : "internal mock provider error";
          writeJson(response, status, { error: message });
        })
        .finally(() => { this.activeRequests -= 1; });
    });
    this.server.maxConnections = MAX_CONNECTIONS;
    await new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.port, DEFAULT_HOST, () => {
        this.server.off("error", reject);
        resolve();
      });
    });
    const address = this.server.address();
    if (address === null || typeof address === "string" || address.address !== DEFAULT_HOST) {
      await this.close();
      throw new Error("mock provider did not bind the required IPv4 loopback address");
    }
    this.port = address.port;
    this.endpoint = `http://${DEFAULT_HOST}:${this.port}`;
    return this;
  }

  async close() {
    if (this.server === null) return;
    const server = this.server;
    this.server = null;
    await new Promise((resolve, reject) => {
      server.close((error) => error === undefined ? resolve() : reject(error));
    });
  }
}

export async function startMockIonProvider(options) {
  return new MockIonProvider(options).start();
}
