#!/usr/bin/env node

import {
  createHash,
  randomBytes,
} from "node:crypto";
import { constants as fsConstants } from "node:fs";
import {
  chmod,
  mkdir,
  open,
  readFile,
  rename,
  unlink,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import {
  negotiationRequestBytes,
  parseDeterministicJsonBytes,
  signDocument,
  signedDocumentId,
  signingKeyFromSeed,
  verifyNegotiation,
  verifyProviderManifest,
  verifySignedDocument,
} from "../ion-transparency/index.mjs";
import {
  POLICY_DOMAIN as NAMESPACE_POLICY_DOMAIN,
  partitionId as namespacePartitionId,
  verifyPolicy as verifyNamespacePolicy,
} from "../ion-provider-namespace-boundary/index.mjs";

const ADMISSION_DOMAIN = "ion:provider-admission:v0";
const STATUS_DOMAIN = "ion:provider-status:v0";
const CONTINUITY_DOMAIN = "ion:continuity-bundle:v0";
const RELAY_RECEIPT_DOMAIN = "ion:relay-receipt:v0";
const PROVIDER_ID_DOMAIN = Buffer.from("ion:provider-id:v0\0", "utf8");
const EVENT_ID_DOMAIN = Buffer.from("ion:event:id:v0\0", "utf8");
const EXIT_PROBE_ID = digest(Buffer.from("ion:provider-doctor:exit-probe:v0\0", "utf8"));
const ADMISSION_STATEMENT =
  "provider-local/no identity membership capability validity authority";
const RELAY_RECEIPT_STATEMENT =
  "non-authoritative provider observation; no durability or custody promise";
const MAX_ADMISSION_LIFETIME_MS = 30 * 24 * 60 * 60 * 1_000;
const MAX_DOCUMENT_BYTES = 1024 * 1024;
const MAX_DIAGNOSTIC_BODY_BYTES = 64 * 1024;
const MAX_MONITOR_EXPECTATION_BYTES = 8 * 1024;
const CONTROL_SCHEMA = "ion.provider-ops-control/1";
const MONITOR_EXPECTATION_SCHEMA = "ion.provider-monitor-expectation@0.1";
const MONITOR_SAMPLE_SCHEMA = "ion.provider-monitor-sample@0.1";
const MODES = Object.freeze(["normal", "read_only", "draining"]);
const DEFAULT_ROUTES = Object.freeze(["blob.put", "continuity.import", "event.submit"]);
const DOCTOR_PROTOCOL = "ion.transport@0.1";
const DOCTOR_PROFILES = Object.freeze(["ion.core@0.1"]);
const DOCTOR_PROPERTIES = Object.freeze([
  "continuity-export",
  "exact-event-bytes",
  "signed-provider-manifest",
  "signed-relay-receipts",
]);
const DEFAULT_QUOTA = Object.freeze({
  max_requests_per_window: 1_000,
  window_seconds: 60,
  max_events: 10_000,
  max_blobs: 10_000,
  max_write_bytes: 1024 * 1024 * 1024,
});

function fail(message) {
  throw new Error(message);
}

function digest(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value, expected) {
  return isObject(value)
    && isDeepStrictEqual(Object.keys(value).sort(), [...expected].sort());
}

function lowerHex(value, bytes, label) {
  if (typeof value !== "string"
      || value.length !== bytes * 2
      || !/^[0-9a-f]+$/u.test(value)) {
    fail(`${label}: ${bytes}-byte lowercase hex required`);
  }
  return value;
}

function safeInteger(value, label, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail(`${label}: integer in ${minimum}..${maximum} required`);
  }
  return value;
}

function parseDecimal(value, label, minimum, maximum) {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    fail(`${label}: unsigned decimal integer required`);
  }
  return safeInteger(Number(value), label, minimum, maximum);
}

function parseFlags(argumentsList, allowed) {
  const flags = new Map();
  for (let index = 0; index < argumentsList.length; index += 2) {
    const name = argumentsList[index];
    const value = argumentsList[index + 1];
    if (typeof name !== "string" || !name.startsWith("--") || value === undefined) {
      fail("options must be --name VALUE pairs");
    }
    if (!allowed.includes(name)) fail(`unknown option: ${name}`);
    if (flags.has(name)) fail(`duplicate option: ${name}`);
    flags.set(name, value);
  }
  return flags;
}

function requiredFlag(flags, name) {
  const value = flags.get(name);
  if (value === undefined || value.length === 0) fail(`missing required option: ${name}`);
  return value;
}

function quotaFlag(flags, name, property, minimum, maximum) {
  const value = flags.get(name);
  return value === undefined
    ? DEFAULT_QUOTA[property]
    : parseDecimal(value, name, minimum, maximum);
}

async function writePrivateNewFile(path, bytes) {
  let handle;
  try {
    handle = await open(path, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
  } catch (error) {
    if (handle !== undefined) await unlink(path).catch(() => {});
    throw error;
  } finally {
    await handle?.close();
  }
  await chmod(path, 0o600);
}

async function issue(argumentsList) {
  const flags = parseFlags(argumentsList, [
    "--provider-secret-file",
    "--identity-id",
    "--output",
    "--expires-at-ms",
    "--max-requests-per-window",
    "--window-seconds",
    "--max-events",
    "--max-blobs",
    "--max-write-bytes",
  ]);
  const secretPath = requiredFlag(flags, "--provider-secret-file");
  const identityId = lowerHex(requiredFlag(flags, "--identity-id"), 32, "identity id");
  const outputPath = requiredFlag(flags, "--output");
  const now = Date.now();
  const expiresAtMs = parseDecimal(
    requiredFlag(flags, "--expires-at-ms"),
    "--expires-at-ms",
    now + 1,
    now + MAX_ADMISSION_LIFETIME_MS,
  );
  const seed = await readFile(secretPath);
  if (seed.length !== 32) fail("provider secret file must contain exactly 32 raw seed bytes");
  const signingKey = signingKeyFromSeed(seed.toString("hex"));
  const providerId = digest(PROVIDER_ID_DOMAIN, Buffer.from(signingKey.publicKeyHex, "hex"));
  const bearerSecret = randomBytes(32);
  const body = {
    schema: "ion.provider-admission@0.1",
    provider_id: providerId,
    identity_id: identityId,
    bearer_secret_sha256: digest(bearerSecret),
    not_before_ms: now,
    expires_at_ms: expiresAtMs,
    allowed_routes: [...DEFAULT_ROUTES],
    quota: {
      max_requests_per_window: quotaFlag(
        flags,
        "--max-requests-per-window",
        "max_requests_per_window",
        1,
        10_000,
      ),
      window_seconds: quotaFlag(flags, "--window-seconds", "window_seconds", 1, 3_600),
      max_events: quotaFlag(flags, "--max-events", "max_events", 1, 10_000),
      max_blobs: quotaFlag(flags, "--max-blobs", "max_blobs", 1, 10_000),
      max_write_bytes: quotaFlag(
        flags,
        "--max-write-bytes",
        "max_write_bytes",
        1,
        1024 * 1024 * 1024,
      ),
    },
    statement: ADMISSION_STATEMENT,
  };
  const admission = signDocument(ADMISSION_DOMAIN, body, signingKey);
  const token = {
    admission,
    bearer_secret_hex: bearerSecret.toString("hex"),
  };
  await writePrivateNewFile(outputPath, Buffer.from(JSON.stringify(token), "utf8"));
  process.stdout.write(`${JSON.stringify({
    admission_id: signedDocumentId(ADMISSION_DOMAIN, admission),
    provider_id: providerId,
    identity_id: identityId,
    expires_at_ms: expiresAtMs,
    output: resolve(outputPath),
  }, null, 2)}\n`);
}

async function issueNamespacePolicy(argumentsList) {
  const flags = parseFlags(argumentsList, [
    "--provider-secret-file",
    "--allocation-file",
    "--output",
  ]);
  const secretPath = requiredFlag(flags, "--provider-secret-file");
  const allocationPath = requiredFlag(flags, "--allocation-file");
  const outputPath = requiredFlag(flags, "--output");
  const seed = await readFile(secretPath);
  if (seed.length !== 32) fail("provider secret file must contain exactly 32 raw seed bytes");
  const signingKey = signingKeyFromSeed(seed.toString("hex"));
  seed.fill(0);
  const providerId = digest(PROVIDER_ID_DOMAIN, Buffer.from(signingKey.publicKeyHex, "hex"));
  const allocationBytes = await readFile(allocationPath);
  if (allocationBytes.byteLength === 0 || allocationBytes.byteLength > 64 * 1024) {
    fail("namespace allocation input violates its 64 KiB bound");
  }
  const input = parseDeterministicJsonBytes(allocationBytes, "namespace allocation input");
  if (!exactKeys(input, ["allocations"]) || !Array.isArray(input.allocations)) {
    fail("namespace allocation input has an unsupported shape");
  }
  const allocations = input.allocations.map((allocation, index) => {
    if (!exactKeys(allocation, [
      "profile_id", "namespace_id", "max_events", "max_retained_bytes",
    ])) {
      fail(`namespace allocation ${index} has an unsupported shape`);
    }
    lowerHex(allocation.namespace_id, 32, `namespace allocation ${index} namespace id`);
    safeInteger(allocation.max_events, `namespace allocation ${index} max events`, 1, 10_000);
    safeInteger(
      allocation.max_retained_bytes,
      `namespace allocation ${index} max retained bytes`,
      1,
      1024 * 1024 * 1024,
    );
    return {
      profile_id: allocation.profile_id,
      namespace_id: allocation.namespace_id,
      max_events: allocation.max_events,
      max_retained_bytes: allocation.max_retained_bytes,
      partition_id: namespacePartitionId(
        providerId,
        allocation.profile_id,
        allocation.namespace_id,
      ),
    };
  });
  const policy = signDocument(NAMESPACE_POLICY_DOMAIN, {
    schema: "ion.provider-namespace-allocation@0.1",
    provider_id: providerId,
    policy_nonce_hex: randomBytes(32).toString("hex"),
    previous_policy_id: null,
    allocations,
    statement:
      "provider-local namespace service allocation; no identity membership capability validity custody or authority",
  }, signingKey);
  const verified = verifyNamespacePolicy(
    policy,
    signingKey.publicKeyHex,
    { max_events: 10_000, max_total_data_bytes: 1024 * 1024 * 1024 },
  );
  await writePrivateNewFile(outputPath, Buffer.from(JSON.stringify(policy), "utf8"));
  process.stdout.write(`${JSON.stringify({
    provider_id: providerId,
    policy_id: verified.policyId,
    namespace_allocations: verified.allocations.length,
    output: resolve(outputPath),
  }, null, 2)}\n`);
}

function emptyControl() {
  return {
    schema: CONTROL_SCHEMA,
    mode: "normal",
    revoked_admission_ids: [],
  };
}

function validateControl(value) {
  if (!exactKeys(value, ["schema", "mode", "revoked_admission_ids"])
      || value.schema !== CONTROL_SCHEMA
      || !MODES.includes(value.mode)
      || !Array.isArray(value.revoked_admission_ids)
      || value.revoked_admission_ids.length > 512
      || !value.revoked_admission_ids.every((entry) =>
        typeof entry === "string" && /^[0-9a-f]{64}$/u.test(entry))
      || !value.revoked_admission_ids.every((entry, index, entries) =>
        index === 0 || entries[index - 1] < entry)) {
    fail("operations control violates the closed local profile");
  }
  return value;
}

async function readControl(opsDirectory) {
  try {
    const bytes = await readFile(join(opsDirectory, "control.json"));
    if (bytes.length === 0 || bytes.length > 65_536) fail("operations control byte bound violated");
    return validateControl(parseDeterministicJsonBytes(bytes, "operations control"));
  } catch (error) {
    if (error?.code === "ENOENT") return emptyControl();
    throw error;
  }
}

async function writeControl(opsDirectory, control) {
  await mkdir(opsDirectory, { recursive: true, mode: 0o700 });
  await chmod(opsDirectory, 0o700);
  const destination = join(opsDirectory, "control.json");
  const temporary = join(
    opsDirectory,
    `.control.json.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  let temporaryCreated = false;
  try {
    const handle = await open(temporary, "wx", 0o600);
    temporaryCreated = true;
    try {
      await handle.writeFile(Buffer.from(JSON.stringify(validateControl(control)), "utf8"));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, destination);
    temporaryCreated = false;
    await chmod(destination, 0o600);
    const directoryHandle = await open(opsDirectory, "r");
    try {
      await directoryHandle.sync();
    } finally {
      await directoryHandle.close();
    }
  } finally {
    if (temporaryCreated) await unlink(temporary).catch(() => {});
  }
}

function admissionIdFromToken(raw) {
  const token = parseDeterministicJsonBytes(raw, "admission token");
  if (!exactKeys(token, ["admission", "bearer_secret_hex"])
      || !exactKeys(token.admission, ["body", "signed_payload_hex", "signature_hex"])) {
    fail("admission token has an unexpected shape");
  }
  lowerHex(token.bearer_secret_hex, 32, "admission bearer secret");
  lowerHex(token.admission.signature_hex, 64, "admission signature");
  const payloadHex = token.admission.signed_payload_hex;
  if (typeof payloadHex !== "string" || payloadHex.length === 0 || payloadHex.length % 2 !== 0
      || !/^[0-9a-f]+$/u.test(payloadHex)) fail("admission payload: lowercase hex required");
  const body = parseDeterministicJsonBytes(Buffer.from(payloadHex, "hex"), "admission payload");
  if (!isDeepStrictEqual(body, token.admission.body)
      || body.schema !== "ion.provider-admission@0.1") {
    fail("admission body differs from its signed payload or uses another schema");
  }
  return signedDocumentId(ADMISSION_DOMAIN, token.admission);
}

async function revoke(argumentsList) {
  const flags = parseFlags(argumentsList, ["--ops-directory", "--admission-file"]);
  const opsDirectory = requiredFlag(flags, "--ops-directory");
  const admissionId = admissionIdFromToken(
    await readFile(requiredFlag(flags, "--admission-file")),
  );
  const control = await readControl(opsDirectory);
  const revoked = [...new Set([...control.revoked_admission_ids, admissionId])].sort();
  await writeControl(opsDirectory, { ...control, revoked_admission_ids: revoked });
  process.stdout.write(`${JSON.stringify({
    admission_id: admissionId,
    revoked: true,
    control: resolve(opsDirectory, "control.json"),
  }, null, 2)}\n`);
}

async function setMode(argumentsList) {
  const flags = parseFlags(argumentsList, ["--ops-directory", "--set"]);
  const opsDirectory = requiredFlag(flags, "--ops-directory");
  const mode = requiredFlag(flags, "--set");
  if (!MODES.includes(mode)) fail("--set must be normal, read_only, or draining");
  const control = await readControl(opsDirectory);
  await writeControl(opsDirectory, { ...control, mode });
  process.stdout.write(`${JSON.stringify({
    mode,
    revoked_admissions: control.revoked_admission_ids.length,
    control: resolve(opsDirectory, "control.json"),
  }, null, 2)}\n`);
}

function providerEndpoint(providerUrl, path) {
  let base;
  try {
    base = new URL(providerUrl);
  } catch {
    fail("--provider-url must be an absolute HTTP(S) URL");
  }
  if (!["http:", "https:"].includes(base.protocol)
      || base.username !== "" || base.password !== ""
      || base.pathname !== "/" || base.search !== "" || base.hash !== "") {
    fail("--provider-url must be a credential-free HTTP(S) origin without path, query, or fragment");
  }
  return new URL(path, base.origin);
}

async function responseBytes(response, label, maximum = MAX_DOCUMENT_BYTES) {
  const reader = response.body?.getReader();
  if (reader === undefined) fail(`${label}: response body required`);
  const chunks = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > maximum) {
      await reader.cancel();
      fail(`${label}: response exceeds ${maximum} bytes`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, length);
}

async function fetchResponse(url, label, {
  method = "GET",
  headers = {},
  body = undefined,
  allowedStatuses = [200],
  maximumBytes = MAX_DOCUMENT_BYTES,
} = {}) {
  const response = await fetch(url, {
    method,
    headers,
    body,
    redirect: "error",
    signal: AbortSignal.timeout(5_000),
  });
  const bytes = await responseBytes(response, label, maximumBytes);
  if (!allowedStatuses.includes(response.status)) {
    fail(`${label}: provider returned HTTP ${response.status}`);
  }
  return { response, bytes };
}

function mediaType(response) {
  return (response.headers.get("content-type") ?? "").split(";", 1)[0].trim().toLowerCase();
}

async function fetchDocument(url, label, allowedStatuses) {
  const result = await fetchResponse(url, label, {
    headers: { accept: "application/json" },
    allowedStatuses,
  });
  const { response, bytes } = result;
  if (mediaType(response) !== "application/json") {
    fail(`${label}: application/json response required`);
  }
  return {
    document: parseDeterministicJsonBytes(bytes, label),
    status: response.status,
  };
}

function verifyStatus(provider, status) {
  const { body } = verifySignedDocument(
    STATUS_DOMAIN,
    status,
    provider.publicKeyHex,
    "provider status",
  );
  if (!exactKeys(body, [
    "schema",
    "provider_id",
    "provider_manifest_payload_sha256",
    "mode",
    "ready",
    "accepting_writes",
    "admission_required",
    "counts",
    "capacity",
    "retention_enforcement",
    "last_catastrophic_exit_drill",
    "limitations",
    "observed_at_ms",
    "expires_at_ms",
  ])
      || body.schema !== "ion.provider-status@0.1"
      || body.provider_id !== provider.providerId
      || body.provider_manifest_payload_sha256 !== provider.payloadSha256
      || !MODES.includes(body.mode)
      || typeof body.ready !== "boolean"
      || typeof body.accepting_writes !== "boolean"
      || typeof body.admission_required !== "boolean"
      || body.accepting_writes !== (body.mode === "normal")
      || (body.mode === "normal" && !body.ready)
      || (body.mode === "draining" && body.ready)
      || !exactKeys(body.counts, ["events", "blobs", "admission_usage_records"])
      || !exactKeys(body.capacity, [
        "max_events",
        "max_blob_bytes",
        "max_total_data_bytes",
        "max_connections",
      ])) {
    fail("provider status: attribution, manifest binding, or operational state mismatch");
  }
  for (const [name, value] of Object.entries(body.counts)) {
    safeInteger(value, `provider status counts/${name}`, 0, Number.MAX_SAFE_INTEGER);
  }
  for (const [name, value] of Object.entries(body.capacity)) {
    safeInteger(value, `provider status capacity/${name}`, 1, Number.MAX_SAFE_INTEGER);
  }
  if (body.retention_enforcement !== "not_implemented"
      || body.last_catastrophic_exit_drill !== null
      || !Array.isArray(body.limitations)
      || !body.limitations.every((entry, index, entries) =>
        typeof entry === "string" && entry.length > 0 && entry.length <= 512
        && (index === 0 || entries[index - 1] < entry))) {
    fail("provider status: retention, drill, or sorted limitations disclosure invalid");
  }
  safeInteger(body.observed_at_ms, "provider status observed_at_ms", 0, Number.MAX_SAFE_INTEGER);
  safeInteger(body.expires_at_ms, "provider status expires_at_ms", 0, Number.MAX_SAFE_INTEGER);
  const now = Date.now();
  if (body.expires_at_ms <= body.observed_at_ms
      || body.expires_at_ms - body.observed_at_ms > 5 * 60 * 1_000
      || body.observed_at_ms > now + 5 * 60 * 1_000
      || now >= body.expires_at_ms) {
    fail("provider status: stale or invalid validity window");
  }
  return body;
}

async function inspect(argumentsList) {
  const flags = parseFlags(argumentsList, ["--provider-url"]);
  const providerUrl = requiredFlag(flags, "--provider-url");
  const { document: manifest } = await fetchDocument(
    providerEndpoint(providerUrl, "/v0/manifest"),
    "provider manifest",
    [200],
  );
  const provider = verifyProviderManifest(manifest);
  const { document: status } = await fetchDocument(
    providerEndpoint(providerUrl, "/v0/status"),
    "provider status",
    [200, 503],
  );
  const body = verifyStatus(provider, status);
  process.stdout.write(`${JSON.stringify({
    schema: "ion.provider-inspection@0.1",
    verified: true,
    provider_id: provider.providerId,
    operator_label: provider.body.operator_label,
    endpoint: provider.body.endpoint,
    manifest_id: provider.manifestId,
    manifest_version: provider.body.manifest_version,
    mode: body.mode,
    ready: body.ready,
    accepting_writes: body.accepting_writes,
    admission_required: body.admission_required,
    counts: body.counts,
    capacity: body.capacity,
    retention_enforcement: body.retention_enforcement,
    last_catastrophic_exit_drill: body.last_catastrophic_exit_drill,
    limitations: body.limitations,
    status_observed_at_ms: body.observed_at_ms,
    status_expires_at_ms: body.expires_at_ms,
  }, null, 2)}\n`);
}

function verifyEndpointBinding(providerUrl, provider) {
  const requested = providerEndpoint(providerUrl, "/");
  let advertised;
  try {
    advertised = new URL(provider.body.endpoint);
  } catch {
    fail("provider manifest: primary endpoint must be an absolute URL");
  }
  if (!["http:", "https:"].includes(advertised.protocol)
      || advertised.username !== "" || advertised.password !== ""
      || advertised.pathname !== "/" || advertised.search !== "" || advertised.hash !== ""
      || advertised.origin !== requested.origin) {
    fail("provider manifest: primary endpoint is not bound to the requested provider origin");
  }
}

async function verifyLiveness(providerUrl) {
  const { response, bytes } = await fetchResponse(
    providerEndpoint(providerUrl, "/healthz"),
    "provider liveness",
    {
      headers: { accept: "application/json" },
      allowedStatuses: [200],
      maximumBytes: MAX_DIAGNOSTIC_BODY_BYTES,
    },
  );
  if (mediaType(response) !== "application/json") {
    fail("provider liveness: application/json response required");
  }
  const body = parseDeterministicJsonBytes(bytes, "provider liveness");
  if (!exactKeys(body, ["status", "transport_status"])
      || body.status !== "alive"
      || body.transport_status !== "provisional") {
    fail("provider liveness: unexpected response");
  }
}

async function verifyReadiness(providerUrl, signedStatus) {
  const { response, bytes } = await fetchResponse(
    providerEndpoint(providerUrl, "/readyz"),
    "provider readiness",
    {
      headers: { accept: "application/json, text/plain;q=0.5" },
      allowedStatuses: [200, 503],
      maximumBytes: MAX_DIAGNOSTIC_BODY_BYTES,
    },
  );
  const endpointReady = response.status === 200;
  if (endpointReady !== signedStatus.ready) {
    fail("provider readiness: endpoint and signed status disagree");
  }
  if (response.status === 200 || mediaType(response) === "application/json") {
    if (mediaType(response) !== "application/json") {
      fail("provider readiness: successful response must be application/json");
    }
    const body = parseDeterministicJsonBytes(bytes, "provider readiness");
    const expectedStates = response.status === 200 ? ["ready", "ready_for_reads"] : ["not_ready"];
    if (!exactKeys(body, ["status", "mode", "transport_status"])
        || !expectedStates.includes(body.status)
        || body.mode !== signedStatus.mode
        || body.transport_status !== "provisional") {
      fail("provider readiness: endpoint body and signed status disagree");
    }
  } else if (response.status !== 503 || bytes.length === 0) {
    fail("provider readiness: bounded failure reason required");
  }
  return response.status;
}

async function verifyProtocolNegotiation(providerUrl, manifest) {
  const requestBytes = negotiationRequestBytes({
    acceptableProtocolVersions: [DOCTOR_PROTOCOL],
    requiredProfiles: [...DOCTOR_PROFILES],
    requiredProperties: [...DOCTOR_PROPERTIES],
    nonceHex: randomBytes(32).toString("hex"),
  });
  const { response, bytes } = await fetchResponse(
    providerEndpoint(providerUrl, "/v0/negotiate"),
    "provider negotiation",
    {
      method: "POST",
      headers: {
        accept: "application/json",
        "content-type": "application/json",
      },
      body: requestBytes,
      allowedStatuses: [200],
      maximumBytes: MAX_DIAGNOSTIC_BODY_BYTES,
    },
  );
  if (mediaType(response) !== "application/json") {
    fail("provider negotiation: application/json response required");
  }
  return verifyNegotiation({
    manifest,
    requestBytes,
    responseBytes: bytes,
    requiredProtocolVersion: DOCTOR_PROTOCOL,
    requiredProfiles: [...DOCTOR_PROFILES],
    requiredProperties: [...DOCTOR_PROPERTIES],
  });
}

function eventBytesFromHex(value, maximumBytes, label) {
  if (typeof value !== "string" || value.length === 0 || value.length % 2 !== 0
      || value.length > maximumBytes * 2 || !/^[0-9a-f]+$/u.test(value)) {
    fail(`${label}: bounded lowercase hex required`);
  }
  return Buffer.from(value, "hex");
}

async function readBoundedRegularFile(path, maximumBytes, label) {
  let handle;
  try {
    handle = await open(
      path,
      fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
    );
  } catch (error) {
    if (error?.code === "ELOOP") fail(`${label}: symbolic links are not accepted`);
    throw error;
  }
  try {
    const before = await handle.stat();
    if (!before.isFile()) fail(`${label}: regular file required`);
    if (!Number.isSafeInteger(before.size) || before.size < 1 || before.size > maximumBytes) {
      fail(`${label}: file must contain 1..${maximumBytes} bytes`);
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const result = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (result.bytesRead === 0) fail(`${label}: file changed while being read`);
      offset += result.bytesRead;
    }
    const trailing = Buffer.alloc(1);
    const after = await handle.stat();
    const extra = await handle.read(trailing, 0, 1, bytes.length);
    if (extra.bytesRead !== 0
        || after.size !== before.size
        || after.dev !== before.dev
        || after.ino !== before.ino) {
      fail(`${label}: file changed while being read`);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

function verifyRelayReceipt(receipt, provider, eventId, byteLength) {
  const { body } = verifySignedDocument(
    RELAY_RECEIPT_DOMAIN,
    receipt,
    provider.publicKeyHex,
    `continuity event ${eventId} receipt`,
  );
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
      || body.provider_id !== provider.providerId
      || body.event_id !== eventId
      || body.byte_length !== byteLength
      || body.statement !== RELAY_RECEIPT_STATEMENT) {
    fail(`continuity event ${eventId}: relay receipt binding mismatch`);
  }
  safeInteger(
    body.observed_at_ms,
    `continuity event ${eventId} receipt observed_at_ms`,
    0,
    Number.MAX_SAFE_INTEGER,
  );
}

function verifyContinuityBundle(bytes, manifest, provider, identityId) {
  const bundle = parseDeterministicJsonBytes(bytes, "continuity bundle");
  if (!exactKeys(bundle, ["body", "source_manifest", "signed_payload_hex", "signature_hex"])
      || !isDeepStrictEqual(bundle.source_manifest, manifest)) {
    fail("continuity bundle: source manifest is absent or differs from the fetched manifest");
  }
  const { body } = verifySignedDocument(
    CONTINUITY_DOMAIN,
    {
      body: bundle.body,
      signed_payload_hex: bundle.signed_payload_hex,
      signature_hex: bundle.signature_hex,
    },
    provider.publicKeyHex,
    "continuity bundle",
  );
  if (!exactKeys(body, ["identity_id", "events", "provider_observed_head_event_ids"])
      || body.identity_id !== identityId
      || !Array.isArray(body.events)
      || body.events.length > provider.body.quotas.max_events
      || !Array.isArray(body.provider_observed_head_event_ids)) {
    fail("continuity bundle: selector, events, or observed heads violate the closed profile");
  }
  const events = new Map();
  const predecessors = new Set();
  for (const [index, event] of body.events.entries()) {
    const label = `continuity event ${index}`;
    if (!exactKeys(event, [
      "event_id",
      "event_cbor_hex",
      "predecessor_event_id",
      "source_relay_receipt",
    ])) fail(`${label}: unexpected shape`);
    const eventId = lowerHex(event.event_id, 32, `${label} id`);
    if (events.has(eventId)) fail(`${label}: duplicate event id`);
    const eventBytes = eventBytesFromHex(
      event.event_cbor_hex,
      provider.body.quotas.max_event_bytes,
      `${label} bytes`,
    );
    if (digest(EVENT_ID_DOMAIN, eventBytes) !== eventId) {
      fail(`${label}: event id does not bind the exact bytes`);
    }
    if (event.predecessor_event_id !== null) {
      predecessors.add(lowerHex(event.predecessor_event_id, 32, `${label} predecessor`));
    }
    verifyRelayReceipt(event.source_relay_receipt, provider, eventId, eventBytes.length);
    events.set(eventId, eventBytes);
  }
  for (const predecessor of predecessors) {
    if (!events.has(predecessor)) {
      fail("continuity bundle: predecessor closure is incomplete");
    }
  }
  const advertisedHeads = body.provider_observed_head_event_ids.map((entry, index) =>
    lowerHex(entry, 32, `continuity head ${index}`));
  if (!isDeepStrictEqual(advertisedHeads, [...new Set(advertisedHeads)].sort())) {
    fail("continuity bundle: observed heads must be unique and sorted");
  }
  const derivedHeads = [...events.keys()].filter((eventId) => !predecessors.has(eventId)).sort();
  if (!isDeepStrictEqual(advertisedHeads, derivedHeads)) {
    fail("continuity bundle: observed heads do not match the exact event graph");
  }
  return { events, heads: derivedHeads };
}

async function verifyDoctor(argumentsList) {
  const flags = parseFlags(argumentsList, [
    "--provider-url",
    "--identity-id",
    "--event-id",
    "--event-file",
  ]);
  const providerUrl = requiredFlag(flags, "--provider-url");
  const identityWasSupplied = flags.has("--identity-id");
  const identityId = identityWasSupplied
    ? lowerHex(requiredFlag(flags, "--identity-id"), 32, "identity id")
    : EXIT_PROBE_ID;
  const eventIdWasSupplied = flags.has("--event-id");
  const eventFileWasSupplied = flags.has("--event-file");
  if (eventIdWasSupplied !== eventFileWasSupplied || (eventIdWasSupplied && !identityWasSupplied)) {
    fail("--event-id and --event-file must be supplied together with --identity-id");
  }

  const { document: manifest } = await fetchDocument(
    providerEndpoint(providerUrl, "/v0/manifest"),
    "provider manifest",
    [200],
  );
  const provider = verifyProviderManifest(manifest);
  verifyEndpointBinding(providerUrl, provider);
  if (!DOCTOR_PROFILES.every((profile) => provider.body.supported_profiles.includes(profile))) {
    fail("provider manifest: required presentation profile is not advertised");
  }
  if (provider.body.exit_export_route !== "GET /v0/continuity/{identity_id}") {
    fail("provider manifest: exact credential-free exit route is not advertised");
  }

  await verifyLiveness(providerUrl);
  const statusResult = await fetchDocument(
    providerEndpoint(providerUrl, "/v0/status"),
    "provider status",
    [200, 503],
  );
  const status = verifyStatus(provider, statusResult.document);
  if (statusResult.status !== (status.ready ? 200 : 503)) {
    fail("provider status: HTTP status and signed read readiness disagree");
  }
  const readinessStatus = await verifyReadiness(providerUrl, status);
  const negotiation = await verifyProtocolNegotiation(providerUrl, manifest);

  const continuityResult = await fetchResponse(
    providerEndpoint(providerUrl, `/v0/continuity/${identityId}`),
    "continuity exit",
    {
      headers: { accept: "application/vnd.ion.continuity-bundle+json" },
      allowedStatuses: [200],
      maximumBytes: Math.min(
        MAX_DOCUMENT_BYTES,
        provider.body.quotas.max_continuity_bundle_bytes,
      ),
    },
  );
  if (mediaType(continuityResult.response) !== "application/vnd.ion.continuity-bundle+json") {
    fail("continuity exit: signed bundle media type required");
  }
  const continuity = verifyContinuityBundle(
    continuityResult.bytes,
    manifest,
    provider,
    identityId,
  );

  let canary = { requested: false, verified: false };
  if (eventIdWasSupplied) {
    const eventId = lowerHex(requiredFlag(flags, "--event-id"), 32, "event id");
    const expectedBytes = await readBoundedRegularFile(
      requiredFlag(flags, "--event-file"),
      provider.body.quotas.max_event_bytes,
      "event canary",
    );
    if (digest(EVENT_ID_DOMAIN, expectedBytes) !== eventId) {
      fail("event canary: event id does not bind the supplied exact bytes");
    }
    const retrieved = await fetchResponse(
      providerEndpoint(providerUrl, `/v0/events/${eventId}`),
      "event canary",
      {
        headers: { accept: "application/ion-event+cbor" },
        allowedStatuses: [200],
        maximumBytes: provider.body.quotas.max_event_bytes,
      },
    );
    if (mediaType(retrieved.response) !== "application/ion-event+cbor"
        || !retrieved.bytes.equals(expectedBytes)
        || !continuity.events.get(eventId)?.equals(expectedBytes)) {
      fail("event canary: direct read, supplied bytes, and signed exit bundle differ");
    }
    canary = { requested: true, verified: true, byte_length: expectedBytes.length };
  }

  const diagnostic = {
    schema: "ion.provider-doctor@0.1",
    verified: true,
    scope: "provider-local same-project presentation diagnostic",
    provider: {
      provider_id: provider.providerId,
      operator_label: provider.body.operator_label,
      endpoint: provider.body.endpoint,
      manifest_id: provider.manifestId,
      manifest_version: provider.body.manifest_version,
    },
    liveness: { endpoint_alive: true },
    readiness: {
      mode: status.mode,
      read_ready: status.ready,
      write_ready: status.accepting_writes,
      ready_endpoint_http_status: readinessStatus,
      status_observed_at_ms: status.observed_at_ms,
      status_expires_at_ms: status.expires_at_ms,
    },
    negotiation: {
      authenticated: true,
      request_bound: true,
      downgrade_relevant_binding_verified: true,
      selected_protocol_version: negotiation.selected_protocol_version,
      selected_profiles: negotiation.selected_profiles,
      accepted_properties: negotiation.accepted_properties,
    },
    exit: {
      advertised: true,
      credential_free_probe_verified: true,
      selector: identityWasSupplied ? "caller_supplied_public_identity" : "synthetic_unowned_probe",
      diagnostic_bundle_byte_limit: Math.min(
        MAX_DOCUMENT_BYTES,
        provider.body.quotas.max_continuity_bundle_bytes,
      ),
      event_count: continuity.events.size,
      observed_head_count: continuity.heads.length,
      exact_event_canary: canary,
    },
    claims_not_made: [
      "availability or honest-clock proof",
      "custody, durability, replication, or retention proof",
      "formal Gate passage or independent validation",
      "identity authority, admission portability, or provider independence",
      "TLS, disaster recovery, or catastrophic-exit proof",
    ],
  };
  return { diagnostic, provider, status };
}

async function doctor(argumentsList) {
  const { diagnostic } = await verifyDoctor(argumentsList);
  process.stdout.write(`${JSON.stringify(diagnostic, null, 2)}\n`);
}

async function readMonitorExpectation(path) {
  const bytes = await readBoundedRegularFile(
    path,
    MAX_MONITOR_EXPECTATION_BYTES,
    "monitor expectation",
  );
  const expectation = parseDeterministicJsonBytes(bytes, "monitor expectation");
  if (!exactKeys(expectation, [
    "schema",
    "provider_id",
    "manifest_id",
    "allowed_modes",
    "admission_required",
  ])
      || expectation.schema !== MONITOR_EXPECTATION_SCHEMA
      || expectation.admission_required !== true
      || !Array.isArray(expectation.allowed_modes)
      || expectation.allowed_modes.length < 1
      || expectation.allowed_modes.length > MODES.length
      || !expectation.allowed_modes.every((mode) => MODES.includes(mode))
      || !isDeepStrictEqual(
        expectation.allowed_modes,
        [...new Set(expectation.allowed_modes)].sort(),
      )) {
    fail("monitor expectation: closed schema, sorted unique modes, and admission_required true required");
  }
  lowerHex(expectation.provider_id, 32, "monitor expectation provider id");
  lowerHex(expectation.manifest_id, 32, "monitor expectation manifest id");
  return expectation;
}

function writeMonitorSample(result, failureReason = null, verified = undefined) {
  const sample = {
    schema: MONITOR_SAMPLE_SCHEMA,
    scope: "one_shot_provider_local",
    result,
    failure_reason: failureReason,
  };
  if (verified !== undefined) {
    sample.provider_binding_verified = true;
    sample.manifest_binding_verified = true;
    sample.signed_status_verified = true;
    sample.mode = verified.status.mode;
    sample.admission_required = true;
    sample.read_ready = verified.status.ready;
    sample.write_ready = verified.status.accepting_writes;
    sample.negotiation_verified = true;
    sample.exit_probe_verified = true;
  }
  process.stdout.write(`${JSON.stringify(sample)}\n`);
  if (result === "fail") process.exitCode = 1;
}

async function monitor(argumentsList) {
  let providerUrl;
  let expectationPath;
  try {
    const flags = parseFlags(argumentsList, ["--provider-url", "--expectation-file"]);
    providerUrl = requiredFlag(flags, "--provider-url");
    expectationPath = requiredFlag(flags, "--expectation-file");
  } catch {
    writeMonitorSample("fail", "invocation_invalid");
    return;
  }

  let expectation;
  try {
    expectation = await readMonitorExpectation(expectationPath);
  } catch {
    writeMonitorSample("fail", "expectation_invalid");
    return;
  }

  let verified;
  try {
    verified = await verifyDoctor(["--provider-url", providerUrl]);
  } catch {
    writeMonitorSample("fail", "provider_verification_failed");
    return;
  }

  if (verified.provider.providerId !== expectation.provider_id) {
    writeMonitorSample("fail", "provider_id_mismatch");
    return;
  }
  if (verified.provider.manifestId !== expectation.manifest_id) {
    writeMonitorSample("fail", "manifest_id_mismatch");
    return;
  }
  if (verified.status.admission_required !== true) {
    writeMonitorSample("fail", "admission_not_required");
    return;
  }
  if (!expectation.allowed_modes.includes(verified.status.mode)) {
    writeMonitorSample("fail", "mode_not_allowed");
    return;
  }
  writeMonitorSample("pass", null, verified);
}

function usage() {
  return `Ion provider operations (proposed v0)\n\n` +
    `Commands:\n` +
    `  issue --provider-secret-file FILE --identity-id HEX --output FILE --expires-at-ms N [quota options]\n` +
    `  namespace-policy --provider-secret-file FILE --allocation-file FILE --output FILE\n` +
    `  revoke --ops-directory DIR --admission-file FILE\n` +
    `  mode --ops-directory DIR --set normal|read_only|draining\n` +
    `  inspect --provider-url URL\n` +
    `  doctor --provider-url URL [--identity-id HEX [--event-id HEX --event-file FILE]]\n` +
    `  monitor --provider-url URL --expectation-file FILE\n\n` +
    `Quota options:\n` +
    `  --max-requests-per-window N  --window-seconds N  --max-events N\n` +
    `  --max-blobs N  --max-write-bytes N\n`;
}

async function main() {
  const [command, ...argumentsList] = process.argv.slice(2);
  if (command === undefined || command === "help" || command === "--help") {
    process.stdout.write(usage());
    return;
  }
  if (command === "issue") return issue(argumentsList);
  if (command === "namespace-policy") return issueNamespacePolicy(argumentsList);
  if (command === "revoke") return revoke(argumentsList);
  if (command === "mode") return setMode(argumentsList);
  if (command === "inspect") return inspect(argumentsList);
  if (command === "doctor") return doctor(argumentsList);
  if (command === "monitor") return monitor(argumentsList);
  fail(`unknown command: ${command}`);
}

main().catch((error) => {
  process.stderr.write(`ion-provider-ops: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
