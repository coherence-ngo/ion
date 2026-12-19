import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as ed25519Sign,
  verify as ed25519Verify,
} from "node:crypto";
import { isDeepStrictEqual } from "node:util";

export const DOMAINS = Object.freeze({
  providerManifest: "ion:provider-manifest:v0",
  negotiation: "ion:protocol-negotiation:v0",
  directorySnapshot: "ion:directory-snapshot:v0",
  directoryMirror: "ion:directory-mirror:v0",
  providerBundle: "ion:provider-bundle:v0",
  softwareRelease: "ion:software-release:v0",
  distributionAttestation: "ion:distribution-attestation:v0",
});

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SERVICE_ROLES = Object.freeze(["blob", "continuity", "indexing", "relay", "serving"]);
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function fail(message) {
  throw new Error(message);
}

function digest(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

function domainBytes(domain) {
  return Buffer.from(`${domain}\0`, "utf8");
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value, expected, label) {
  if (!isObject(value)) fail(`${label}: object required`);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (!isDeepStrictEqual(actual, wanted)) fail(`${label}: unexpected members`);
}

function boundedText(value, label, maximum = 512) {
  if (typeof value !== "string" || value.length === 0 || value.length > maximum
      || !/^[\x20-\x7e]+$/u.test(value)) fail(`${label}: bounded printable ASCII required`);
  return value;
}

function lowerHex(value, bytes, label) {
  if (typeof value !== "string" || !/^[0-9a-f]+$/u.test(value)
      || value.length !== bytes * 2) fail(`${label}: ${bytes}-byte lowercase hex required`);
  return value;
}

function stringSet(value, label, { minimum = 0, maximum = 32 } = {}) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    fail(`${label}: bounded array required`);
  }
  const result = value.map((entry, index) => boundedText(entry, `${label}/${index}`));
  if (new Set(result).size !== result.length) fail(`${label}: duplicate value`);
  if (!isDeepStrictEqual(result, [...result].sort())) fail(`${label}: sorted values required`);
  return result;
}

function intermediaryFees(value, label) {
  if (!Array.isArray(value) || value.length > 32) {
    fail(`${label}: bounded intermediary fee disclosures required`);
  }
  let previousIntermediary = null;
  for (const [index, entry] of value.entries()) {
    exactKeys(entry, ["intermediary_identity", "fee_basis_points"], `${label}/${index}`);
    const identity = boundedText(entry.intermediary_identity, `${label}/${index}/identity`);
    if (previousIntermediary !== null && previousIntermediary >= identity) {
      fail(`${label}: intermediary identities must be unique and sorted`);
    }
    previousIntermediary = identity;
    if (!Number.isSafeInteger(entry.fee_basis_points)
        || entry.fee_basis_points < 0 || entry.fee_basis_points > 10_000) {
      fail(`${label}/${index}: invalid basis points`);
    }
  }
  return value;
}

function assertJson(value, label = "JSON") {
  if (value === null || typeof value === "boolean" || typeof value === "string") return;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) fail(`${label}: safe integers only`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((entry, index) => assertJson(entry, `${label}/${index}`));
    return;
  }
  if (!isObject(value)) fail(`${label}: unsupported value`);
  for (const [key, entry] of Object.entries(value)) {
    boundedText(key, `${label}: member`, 128);
    assertJson(entry, `${label}/${key}`);
  }
}

export function deterministicJsonBytes(value) {
  assertJson(value);
  return Buffer.from(JSON.stringify(value), "utf8");
}

export function parseDeterministicJsonBytes(raw, label = "signed JSON") {
  const bytes = Buffer.from(raw);
  if (bytes.length === 0 || bytes.length > 1_048_576) fail(`${label}: byte bound violated`);
  let text;
  try {
    text = decoder.decode(bytes);
  } catch (error) {
    fail(`${label}: invalid UTF-8 (${error.message})`);
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch (error) {
    fail(`${label}: invalid JSON (${error.message})`);
  }
  assertJson(value, label);
  if (!deterministicJsonBytes(value).equals(bytes)) {
    fail(`${label}: duplicate members, whitespace, or non-deterministic encoding`);
  }
  return value;
}

function publicKeyFromHex(publicKeyHex) {
  lowerHex(publicKeyHex, 32, "public key");
  return createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
    format: "der",
    type: "spki",
  });
}

export function signingKeyFromSeed(seedHex) {
  lowerHex(seedHex, 32, "Ed25519 seed");
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const encoded = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  if (!Buffer.from(encoded).subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)) {
    fail("unexpected Ed25519 public-key encoding");
  }
  return Object.freeze({
    privateKey,
    publicKeyHex: Buffer.from(encoded).subarray(SPKI_PREFIX.length).toString("hex"),
  });
}

export function signDocument(domain, body, signingKey) {
  const payload = deterministicJsonBytes(body);
  return {
    body,
    signed_payload_hex: payload.toString("hex"),
    signature_hex: ed25519Sign(
      null,
      Buffer.concat([domainBytes(domain), payload]),
      signingKey.privateKey,
    ).toString("hex"),
  };
}

export function verifySignedDocument(domain, document, publicKeyHex, label = "signed document") {
  exactKeys(document, ["body", "signed_payload_hex", "signature_hex"], label);
  if (typeof document.signed_payload_hex !== "string"
      || document.signed_payload_hex.length === 0
      || document.signed_payload_hex.length % 2 !== 0) fail(`${label}: invalid payload encoding`);
  const payloadHex = lowerHex(document.signed_payload_hex, document.signed_payload_hex.length / 2,
    `${label} payload`);
  lowerHex(document.signature_hex, 64, `${label} signature`);
  const payload = Buffer.from(payloadHex, "hex");
  const body = parseDeterministicJsonBytes(payload, `${label} payload`);
  if (!isDeepStrictEqual(body, document.body)) fail(`${label}: body differs from signed payload`);
  if (!ed25519Verify(
    null,
    Buffer.concat([domainBytes(domain), payload]),
    publicKeyFromHex(publicKeyHex),
    Buffer.from(document.signature_hex, "hex"),
  )) fail(`${label}: invalid signature`);
  return { body, payload };
}

export function signedDocumentId(domain, document) {
  const identifierDomain = domain.endsWith(":v0")
    ? `${domain.slice(0, -3)}:id:v0`
    : `${domain}:id:v0`;
  return digest(
    domainBytes(identifierDomain),
    Buffer.from(document.signed_payload_hex, "hex"),
    Buffer.from(document.signature_hex, "hex"),
  );
}

export function verifyProviderManifest(document) {
  if (!isObject(document?.body)) fail("provider manifest: body required");
  const body = document.body;
  exactKeys(body, [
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
  ], "provider manifest body");
  const publicKeyHex = lowerHex(body.provider_public_key_hex, 32, "provider public key");
  const verified = verifySignedDocument(DOMAINS.providerManifest, document, publicKeyHex,
    "provider manifest");
  if (body.manifest_schema !== "ion.provider-manifest@0.2"
      || body.protocol !== "ion-reference-host-v0"
      || body.transport_status !== "provisional"
      || !Number.isSafeInteger(body.manifest_version)
      || body.manifest_version < 1 || body.manifest_version > 65_535) {
    fail("provider manifest: unsupported schema or version");
  }
  if (body.previous_manifest_id !== null) {
    lowerHex(body.previous_manifest_id, 32, "previous provider manifest identifier");
  }
  const derivedProviderId = digest(Buffer.from("ion:provider-id:v0\0", "utf8"),
    Buffer.from(publicKeyHex, "hex"));
  if (body.provider_id !== derivedProviderId) fail("provider manifest: provider identifier mismatch");
  for (const field of [
    "operator_label", "operator_identity", "endpoint", "storage_implementation", "retention",
    "retention_limits", "quota_or_pricing", "sponsorship_terms", "billing_principal",
    "exit_export_route", "exit_and_migration_process", "authored_event_boundary",
  ]) boundedText(body[field], `provider manifest/${field}`);
  intermediaryFees(body.intermediary_fees, "provider manifest/intermediary fees");
  const capabilities = stringSet(body.capabilities, "provider capabilities", { minimum: 1 });
  for (const role of SERVICE_ROLES) {
    if (!capabilities.includes(role)) fail(`provider manifest: missing ${role} disclosure`);
  }
  const protocols = stringSet(body.supported_protocol_versions, "provider protocol versions", { minimum: 1 });
  stringSet(body.supported_profiles, "provider profiles", { minimum: 1 });
  const endpoints = stringSet(body.endpoints, "provider endpoints", { minimum: 1 });
  if (!protocols.includes("ion.transport@0.1")
      || !endpoints.includes(`ion.transport@0.1=${body.endpoint}`)) {
    fail("provider manifest: primary endpoint is not bound to the supported transport");
  }
  stringSet(body.jurisdictions, "provider jurisdictions", { minimum: 1 });
  stringSet(body.content_policies, "provider content policies", { minimum: 1 });
  stringSet(body.moderation_policy_references, "provider moderation references");
  stringSet(body.classifier_references, "provider classifier references");
  stringSet(body.appeal_routes, "provider appeal routes");
  stringSet(body.custody_guarantees, "provider custody guarantees");
  stringSet(body.availability_audit_references, "provider availability audit references");
  stringSet(body.operator_disclosures, "provider operator disclosures", { minimum: 1 });
  stringSet(body.dependencies, "provider dependencies", { minimum: 1 });
  stringSet(body.upstream_dependencies, "provider upstream dependencies", { minimum: 1 });
  if (!isObject(body.quotas)) fail("provider manifest: quota disclosure required");
  exactKeys(body.quotas, [
    "max_events", "max_blobs", "max_event_bytes", "max_blob_bytes", "max_total_data_bytes",
    "max_continuity_bundle_bytes", "max_sse_replay_records", "max_connections",
  ], "provider manifest quotas");
  const quotaBounds = {
    max_events: 10_000,
    max_blobs: 10_000,
    max_event_bytes: 65_536,
    max_blob_bytes: 10 * 1024 * 1024,
    max_total_data_bytes: 1024 * 1024 * 1024,
    max_continuity_bundle_bytes: 64 * 1024 * 1024,
    max_sse_replay_records: 100,
    max_connections: 64,
  };
  for (const [field, maximum] of Object.entries(quotaBounds)) {
    if (!Number.isSafeInteger(body.quotas[field])
        || body.quotas[field] < 1 || body.quotas[field] > maximum) {
      fail(`provider manifest: quota ${field} is outside the closed bound`);
    }
  }
  if (body.quotas.max_total_data_bytes < body.quotas.max_event_bytes
      || body.quotas.max_total_data_bytes < body.quotas.max_blob_bytes) {
    fail("provider manifest: total data quota is smaller than an admitted object");
  }
  return {
    body: verified.body,
    manifestId: signedDocumentId(DOMAINS.providerManifest, document),
    payloadSha256: digest(verified.payload),
    providerId: derivedProviderId,
    publicKeyHex,
  };
}

export function verifyDirectoryView(snapshot, mirror) {
  const snapshotBody = snapshot?.body;
  if (!isObject(snapshotBody)) fail("directory snapshot: body required");
  exactKeys(snapshotBody, [
    "schema", "version", "previous_snapshot_id", "directory_public_key_hex",
    "selection_criteria", "appeal_route", "created_at_ms", "providers",
  ], "directory snapshot body");
  const directoryKey = lowerHex(snapshotBody.directory_public_key_hex, 32, "directory public key");
  verifySignedDocument(DOMAINS.directorySnapshot, snapshot, directoryKey, "directory snapshot");
  if (snapshotBody.schema !== "ion.directory-snapshot@0.1"
      || !Number.isSafeInteger(snapshotBody.version)
      || snapshotBody.version < 1 || snapshotBody.version > 65_535) {
    fail("directory snapshot: unsupported schema or version");
  }
  if (snapshotBody.previous_snapshot_id !== null) {
    lowerHex(snapshotBody.previous_snapshot_id, 32, "previous directory snapshot identifier");
  }
  if (!Number.isSafeInteger(snapshotBody.created_at_ms)
      || snapshotBody.created_at_ms < 0) fail("directory snapshot: invalid creation time");
  boundedText(snapshotBody.selection_criteria, "directory selection criteria", 2_048);
  boundedText(snapshotBody.appeal_route, "directory appeal route");
  if (!Array.isArray(snapshotBody.providers) || snapshotBody.providers.length === 0
      || snapshotBody.providers.length > 256) fail("directory snapshot: bounded providers required");
  const ids = [];
  for (const [index, entry] of snapshotBody.providers.entries()) {
    if (!isObject(entry)) fail(`directory provider ${index}: object required`);
    exactKeys(entry, [
      "provider_id", "manifest_id", "endpoint", "capabilities", "sponsorship_display",
    ], `directory provider ${index}`);
    lowerHex(entry.provider_id, 32, `directory provider ${index} id`);
    lowerHex(entry.manifest_id, 32, `directory provider ${index} manifest`);
    boundedText(entry.endpoint, `directory provider ${index} endpoint`);
    stringSet(entry.capabilities, `directory provider ${index} capabilities`, { minimum: 1 });
    boundedText(entry.sponsorship_display, `directory provider ${index} sponsorship display`);
    ids.push(entry.provider_id);
  }
  if (!isDeepStrictEqual(ids, [...ids].sort()) || new Set(ids).size !== ids.length) {
    fail("directory snapshot: providers must be unique and sorted");
  }
  const snapshotId = signedDocumentId(DOMAINS.directorySnapshot, snapshot);
  const mirrorBody = mirror?.body;
  if (!isObject(mirrorBody)) fail("directory mirror: body required");
  exactKeys(mirrorBody, [
    "schema", "mirror_public_key_hex", "snapshot_id", "snapshot_payload_sha256", "mirrored_at_ms",
  ], "directory mirror body");
  const mirrorKey = lowerHex(mirrorBody.mirror_public_key_hex, 32, "mirror public key");
  if (mirrorKey === directoryKey) fail("directory mirror: distinct mirror key required");
  verifySignedDocument(DOMAINS.directoryMirror, mirror, mirrorKey, "directory mirror");
  if (mirrorBody.schema !== "ion.directory-mirror@0.1"
      || mirrorBody.snapshot_id !== snapshotId
      || mirrorBody.snapshot_payload_sha256 !== digest(Buffer.from(snapshot.signed_payload_hex, "hex"))) {
    fail("directory mirror: snapshot binding mismatch");
  }
  if (!Number.isSafeInteger(mirrorBody.mirrored_at_ms)
      || mirrorBody.mirrored_at_ms < snapshotBody.created_at_ms) {
    fail("directory mirror: invalid observation time");
  }
  return { snapshotBody, snapshotId, mirrorPublicKeyHex: mirrorKey };
}

export function createProviderBundle({ identityId, source, providerManifests, assignments,
  sponsorshipDisplay, directoryView = null }) {
  lowerHex(identityId, 32, "bundle identity");
  exactKeys(source, ["kind", "id"], "provider bundle source");
  if (!["directory", "user-supplied-list"].includes(source.kind)) {
    fail("provider bundle: replaceable source required");
  }
  boundedText(source.id, "provider bundle source id");
  const verified = new Map(providerManifests.map((manifest) => {
    const result = verifyProviderManifest(manifest);
    return [result.providerId, result];
  }));
  let directoryProviders = null;
  if (source.kind === "directory") {
    if (!isObject(directoryView) || !directoryView.snapshot || !directoryView.mirror) {
      fail("provider bundle: signed snapshot and mirror required for directory selection");
    }
    const view = verifyDirectoryView(directoryView.snapshot, directoryView.mirror);
    if (source.id !== view.snapshotId) fail("provider bundle: directory source identifier mismatch");
    directoryProviders = new Map(view.snapshotBody.providers.map((entry) => [entry.provider_id, entry]));
  } else if (directoryView !== null) {
    fail("provider bundle: user-supplied selection must not imply a directory root");
  }
  exactKeys(assignments, SERVICE_ROLES, "provider assignments");
  const components = SERVICE_ROLES.map((role) => {
    const provider = verified.get(assignments[role]);
    if (!provider || !provider.body.capabilities.includes(role)) {
      fail(`provider bundle: ${role} provider is absent or incapable`);
    }
    if (directoryProviders !== null) {
      const listing = directoryProviders.get(provider.providerId);
      if (!listing || listing.manifest_id !== provider.manifestId
          || listing.endpoint !== provider.body.endpoint
          || !listing.capabilities.includes(role)) {
        fail(`provider bundle: ${role} assignment is not bound by the directory view`);
      }
    }
    return {
      role,
      provider_id: provider.providerId,
      manifest_id: provider.manifestId,
      operator_identity: provider.body.operator_identity,
      endpoint: provider.body.endpoint,
      billing_principal: provider.body.billing_principal,
      intermediary_fees: provider.body.intermediary_fees,
      sponsorship_terms: provider.body.sponsorship_terms,
      upstream_dependencies: provider.body.upstream_dependencies,
    };
  });
  return {
    schema: "ion.provider-bundle@0.2",
    identity_id: identityId,
    source,
    sponsorship_display: boundedText(sponsorshipDisplay, "bundle sponsorship display"),
    components,
  };
}

export function verifyProviderBundle(document, publicKeyHex) {
  const verified = verifySignedDocument(DOMAINS.providerBundle, document, publicKeyHex,
    "provider bundle");
  const body = verified.body;
  exactKeys(body, ["schema", "identity_id", "source", "sponsorship_display", "components"],
    "provider bundle body");
  if (body.schema !== "ion.provider-bundle@0.2") {
    fail("provider bundle: unsupported schema downgrade");
  }
  lowerHex(body.identity_id, 32, "provider bundle identity");
  exactKeys(body.source, ["kind", "id"], "provider bundle source");
  if (!["directory", "user-supplied-list"].includes(body.source.kind)) {
    fail("provider bundle: invalid source kind");
  }
  boundedText(body.source.id, "provider bundle source id");
  boundedText(body.sponsorship_display, "provider bundle sponsorship display");
  if (!Array.isArray(body.components) || body.components.length !== SERVICE_ROLES.length) {
    fail("provider bundle: exact service-role components required");
  }
  body.components.forEach((component, index) => {
    exactKeys(component, [
      "role", "provider_id", "manifest_id", "operator_identity", "endpoint",
      "billing_principal", "intermediary_fees", "sponsorship_terms", "upstream_dependencies",
    ], `provider bundle component ${index}`);
    if (component.role !== SERVICE_ROLES[index]) {
      fail("provider bundle: service roles must be complete, unique, and sorted");
    }
    lowerHex(component.provider_id, 32, `provider bundle component ${index} provider`);
    lowerHex(component.manifest_id, 32, `provider bundle component ${index} manifest`);
    for (const field of [
      "operator_identity", "endpoint", "billing_principal", "sponsorship_terms",
    ]) boundedText(component[field], `provider bundle component ${index}/${field}`);
    intermediaryFees(component.intermediary_fees,
      `provider bundle component ${index}/intermediary fees`);
    stringSet(component.upstream_dependencies,
      `provider bundle component ${index}/upstream dependencies`, { minimum: 1 });
  });
  return body;
}

export function verifyReleaseHistory(releases) {
  if (!Array.isArray(releases) || releases.length === 0 || releases.length > 64) {
    fail("release history: bounded non-empty history required");
  }
  let predecessor = null;
  let project = null;
  let releaseKey = null;
  for (const [index, release] of releases.entries()) {
    const body = release?.body;
    if (!isObject(body)) fail(`release ${index}: body required`);
    exactKeys(body, [
      "schema", "release_public_key_hex", "project", "version", "previous_release_id",
      "source_revision", "artifacts", "supported_profiles", "signed_at_ms", "update_notes",
    ], `release ${index} body`);
    const key = lowerHex(body.release_public_key_hex, 32, `release ${index} public key`);
    if (releaseKey !== null && key !== releaseKey) {
      fail(`release ${index}: release-key succession is not defined by this profile`);
    }
    releaseKey = key;
    verifySignedDocument(DOMAINS.softwareRelease, release, key, `release ${index}`);
    if (body.schema !== "ion.software-release@0.1" || body.previous_release_id !== predecessor) {
      fail(`release ${index}: schema or predecessor mismatch`);
    }
    boundedText(body.project, `release ${index} project`);
    boundedText(body.version, `release ${index} version`);
    lowerHex(body.source_revision, 32, `release ${index} source revision`);
    const artifacts = stringSet(body.artifacts, `release ${index} artifacts`, { minimum: 1 });
    if (!artifacts.every((entry) => /^sha256:[0-9a-f]{64}$/u.test(entry))) {
      fail(`release ${index}: artifact digests must be explicit SHA-256 values`);
    }
    stringSet(body.supported_profiles, `release ${index} profiles`, { minimum: 1 });
    if (!Number.isSafeInteger(body.signed_at_ms) || body.signed_at_ms < 0) {
      fail(`release ${index}: invalid signed time`);
    }
    boundedText(body.update_notes, `release ${index} update notes`, 2_048);
    if (project !== null && body.project !== project) fail(`release ${index}: project changed`);
    project = body.project;
    predecessor = signedDocumentId(DOMAINS.softwareRelease, release);
  }
  return { project, currentReleaseId: predecessor, current: releases.at(-1).body };
}

function reconstructExactCoreEvidence(coreEvidence, coreReconstruct, label) {
  if (!Array.isArray(coreEvidence) || coreEvidence.length === 0 || coreEvidence.length > 1_024) {
    fail(`${label}: bounded non-empty Core evidence required`);
  }
  if (typeof coreReconstruct !== "function") {
    fail(`${label}: exact Core reconstruction function required`);
  }
  let aggregateBytes = 0;
  const inputs = coreEvidence.map((entry, index) => {
    exactKeys(entry, ["label", "bytes"], `${label} Core evidence ${index}`);
    boundedText(entry.label, `${label} Core evidence ${index} label`, 128);
    if (!(entry.bytes instanceof Uint8Array) || entry.bytes.byteLength === 0
        || entry.bytes.byteLength > 65_536) {
      fail(`${label} Core evidence ${index}: bounded exact event bytes required`);
    }
    aggregateBytes += entry.bytes.byteLength;
    if (aggregateBytes > 16_777_216) {
      fail(`${label}: Core evidence aggregate byte bound exceeded`);
    }
    return { label: entry.label, bytes: new Uint8Array(entry.bytes) };
  });
  let reconstruction;
  try {
    reconstruction = coreReconstruct({ operation: "core01.reconstruct", inputs });
  } catch (error) {
    fail(`${label}: Core reconstruction failed (${error instanceof Error ? error.message : "unknown error"})`);
  }
  if (!isObject(reconstruction) || reconstruction.profile !== "ion.core@0.1"
      || !Array.isArray(reconstruction.event_results)
      || !Array.isArray(reconstruction.identities)) {
    fail(`${label}: invalid Core reconstruction result`);
  }
  return reconstruction;
}

function coreReleaseFromReconstruction(reconstruction, eventId, label) {
  const eventResults = reconstruction.event_results.filter((result) =>
    isObject(result) && result.event_id === eventId && result.kind === "software.release");
  if (eventResults.length !== 1
      || eventResults[0].authoritative !== true
      || eventResults[0].disposition !== "accept_authority_within_scope"
      || eventResults[0].status !== "settled") {
    fail(`${label}: bound Core release is not uniquely authoritative within scope`);
  }
  lowerHex(eventResults[0].identity_id, 32, `${label} Core release issuer identity`);
  const projected = [];
  for (const identity of reconstruction.identities) {
    if (!isObject(identity) || !Array.isArray(identity.release_projects)) continue;
    for (const project of identity.release_projects) {
      if (!isObject(project) || !Array.isArray(project.releases)) continue;
      for (const release of project.releases) {
        if (isObject(release) && release.event_id === eventId) projected.push(release);
      }
    }
  }
  if (projected.length !== 1) fail(`${label}: bound Core release projection is absent or ambiguous`);
  const release = projected[0];
  exactKeys(release, [
    "event_id", "project_id", "release_label", "source_tree_digest", "artifacts",
    "previous_release", "advisory_ids", "trusted_update",
  ], `${label} Core release projection`);
  lowerHex(release.event_id, 32, `${label} Core release EventId`);
  boundedText(release.project_id, `${label} Core project`, 64);
  boundedText(release.release_label, `${label} Core release label`, 64);
  lowerHex(release.source_tree_digest, 32, `${label} Core source tree digest`);
  if (!Array.isArray(release.artifacts) || release.artifacts.length === 0
      || release.artifacts.length > 32) fail(`${label}: invalid Core artifacts projection`);
  const artifacts = release.artifacts.map((artifact, index) => {
    exactKeys(artifact, ["artifact_name", "target_id", "byte_length", "sha256"],
      `${label} Core artifact ${index}`);
    boundedText(artifact.artifact_name, `${label} Core artifact ${index} name`, 128);
    boundedText(artifact.target_id, `${label} Core artifact ${index} target`, 96);
    if (!Number.isSafeInteger(artifact.byte_length) || artifact.byte_length < 1) {
      fail(`${label} Core artifact ${index}: invalid byte length`);
    }
    lowerHex(artifact.sha256, 32, `${label} Core artifact ${index} digest`);
    return {
      artifact_name: artifact.artifact_name,
      target_id: artifact.target_id,
      byte_length: artifact.byte_length,
      sha256: artifact.sha256,
    };
  });
  if (release.previous_release !== null) {
    lowerHex(release.previous_release, 32, `${label} Core previous release EventId`);
  }
  stringSet(release.advisory_ids, `${label} Core advisory identifiers`);
  if (typeof release.trusted_update !== "boolean") {
    fail(`${label}: invalid Core trusted-update projection`);
  }
  return {
    eventId: release.event_id,
    project: release.project_id,
    releaseLabel: release.release_label,
    sourceTreeSha256: release.source_tree_digest,
    artifacts,
    previousCoreReleaseEventId: release.previous_release,
    advisoryIds: release.advisory_ids,
    issuerIdentity: eventResults[0].identity_id,
    trustedUpdate: release.trusted_update,
  };
}

/**
 * Verifies a distribution-only predecessor chain against exact authoritative
 * Core `software.release` evidence. The supplied Core reducer must be the real
 * SDK/WASM or another direct Ion Core boundary; caller projections are never
 * accepted here.
 */
export function verifyDistributionAttestations({ attestations, coreEvidence, coreReconstruct }) {
  if (!Array.isArray(attestations) || attestations.length === 0 || attestations.length > 64) {
    fail("distribution history: bounded non-empty history required");
  }
  let predecessor = null;
  let distributorKey = null;
  const signed = [];
  for (const [index, attestation] of attestations.entries()) {
    const label = `distribution attestation ${index}`;
    const body = attestation?.body;
    if (!isObject(body)) fail(`${label}: body required`);
    if (body.schema === "ion.software-release@0.1") {
      fail(`${label}: legacy software-release JSON is a distribution downgrade`);
    }
    exactKeys(body, [
      "schema", "distributor_identity", "distributor_public_key_hex",
      "previous_attestation_id", "core_release_event_id", "project", "release_label",
      "source_tree_sha256", "artifacts", "previous_core_release_event_id", "advisory_ids",
      "supported_profiles", "update_notes",
    ], `${label} body`);
    if (body.schema !== "ion.distribution-attestation@0.2") {
      fail(`${label}: unsupported schema downgrade`);
    }
    const key = lowerHex(body.distributor_public_key_hex, 32, `${label} public key`);
    if (distributorKey !== null && key !== distributorKey) {
      fail(`${label}: distributor-key succession is not defined by this profile`);
    }
    distributorKey = key;
    verifySignedDocument(DOMAINS.distributionAttestation, attestation, key, label);
    boundedText(body.distributor_identity, `${label} distributor identity`, 128);
    if (body.previous_attestation_id !== predecessor) {
      fail(`${label}: distribution predecessor mismatch`);
    }
    predecessor = signedDocumentId(DOMAINS.distributionAttestation, attestation);
    signed.push({ body, attestationId: predecessor, label });
  }

  // Expensive Core work begins only after every distribution statement has a
  // valid closed shape, signature, key continuity, and predecessor chain.
  const reconstruction = reconstructExactCoreEvidence(
    coreEvidence,
    coreReconstruct,
    "distribution history",
  );
  let project = null;
  const verified = [];
  for (const { body, attestationId, label } of signed) {
    lowerHex(body.core_release_event_id, 32, `${label} Core release EventId`);
    boundedText(body.project, `${label} project`, 64);
    boundedText(body.release_label, `${label} release label`, 64);
    lowerHex(body.source_tree_sha256, 32, `${label} source tree digest`);
    if (!Array.isArray(body.artifacts) || body.artifacts.length === 0
        || body.artifacts.length > 32) fail(`${label}: bounded artifacts required`);
    body.artifacts.forEach((artifact, artifactIndex) => {
      exactKeys(artifact, ["artifact_name", "target_id", "byte_length", "sha256"],
        `${label} artifact ${artifactIndex}`);
      boundedText(artifact.artifact_name, `${label} artifact ${artifactIndex} name`, 128);
      boundedText(artifact.target_id, `${label} artifact ${artifactIndex} target`, 96);
      if (!Number.isSafeInteger(artifact.byte_length) || artifact.byte_length < 1) {
        fail(`${label} artifact ${artifactIndex}: invalid byte length`);
      }
      lowerHex(artifact.sha256, 32, `${label} artifact ${artifactIndex} digest`);
    });
    if (body.previous_core_release_event_id !== null) {
      lowerHex(body.previous_core_release_event_id, 32, `${label} previous Core release EventId`);
    }
    stringSet(body.advisory_ids, `${label} advisory identifiers`);
    stringSet(body.supported_profiles, `${label} supported profiles`, { minimum: 1 });
    boundedText(body.update_notes, `${label} update notes`, 2_048);

    const core = coreReleaseFromReconstruction(
      reconstruction,
      body.core_release_event_id,
      label,
    );
    if (body.project !== core.project
        || body.release_label !== core.releaseLabel
        || body.source_tree_sha256 !== core.sourceTreeSha256
        || body.previous_core_release_event_id !== core.previousCoreReleaseEventId
        || !isDeepStrictEqual(body.artifacts, core.artifacts)
        || !isDeepStrictEqual(body.advisory_ids, core.advisoryIds)) {
      fail(`${label}: fields do not exactly mirror the authoritative Core release`);
    }
    if (project !== null && body.project !== project) fail(`${label}: project changed`);
    project = body.project;
    verified.push({
      attestationId,
      coreReleaseEventId: core.eventId,
      coreIssuerIdentity: core.issuerIdentity,
      // This remains a separate caller policy. A distributor cannot create it.
      trustedUpdate: core.trustedUpdate,
      body,
    });
  }
  return {
    project,
    currentAttestationId: signed.at(-1).attestationId,
    current: verified.at(-1),
    attestations: verified,
  };
}

export function negotiationRequestBytes({ acceptableProtocolVersions, requiredProfiles,
  requiredProperties, nonceHex }) {
  lowerHex(nonceHex, 32, "negotiation nonce");
  for (const [label, values] of Object.entries({
    acceptableProtocolVersions,
    requiredProfiles,
    requiredProperties,
  })) {
    stringSet(values, label, { minimum: 1, maximum: 8 });
    if (!isDeepStrictEqual(values, [...values].sort())) fail(`${label}: sorted values required`);
  }
  return deterministicJsonBytes({
    schema: "ion.protocol-negotiation-request@0.1",
    acceptable_protocol_versions: acceptableProtocolVersions,
    required_profiles: requiredProfiles,
    required_properties: requiredProperties,
    nonce_hex: nonceHex,
  });
}

export function verifyNegotiation({ manifest, requestBytes, responseBytes, requiredProtocolVersion,
  requiredProfiles, requiredProperties }) {
  const provider = verifyProviderManifest(manifest);
  const request = parseDeterministicJsonBytes(requestBytes, "negotiation request");
  exactKeys(request, [
    "schema", "acceptable_protocol_versions", "required_profiles", "required_properties",
    "nonce_hex",
  ], "negotiation request body");
  const acceptable = stringSet(request.acceptable_protocol_versions,
    "negotiation acceptable protocol versions", { minimum: 1, maximum: 8 });
  stringSet(request.required_profiles, "negotiation required profiles", { minimum: 1, maximum: 8 });
  stringSet(request.required_properties, "negotiation required properties", { minimum: 1, maximum: 8 });
  lowerHex(request.nonce_hex, 32, "negotiation nonce");
  if (request.schema !== "ion.protocol-negotiation-request@0.1"
      || !acceptable.includes(requiredProtocolVersion)
      || !isDeepStrictEqual(request.required_profiles, requiredProfiles)
      || !isDeepStrictEqual(request.required_properties, requiredProperties)) {
    fail("negotiation: verifier requirements differ from the exact request");
  }
  const response = parseDeterministicJsonBytes(responseBytes, "negotiation response");
  const { body } = verifySignedDocument(DOMAINS.negotiation, response, provider.publicKeyHex,
    "negotiation response");
  exactKeys(body, [
    "schema", "provider_id", "provider_manifest_payload_sha256", "request_sha256",
    "selected_protocol_version", "selected_profiles", "accepted_properties", "status",
  ], "negotiation response body");
  lowerHex(body.provider_id, 32, "negotiation response provider");
  lowerHex(body.provider_manifest_payload_sha256, 32, "negotiation manifest digest");
  lowerHex(body.request_sha256, 32, "negotiation request digest");
  boundedText(body.selected_protocol_version, "negotiation selected protocol");
  stringSet(body.selected_profiles, "negotiation selected profiles", { minimum: 1, maximum: 8 });
  stringSet(body.accepted_properties, "negotiation accepted properties", { minimum: 1, maximum: 8 });
  if (body.schema !== "ion.protocol-negotiation-response@0.1"
      || body.provider_id !== provider.providerId
      || body.provider_manifest_payload_sha256 !== provider.payloadSha256
      || body.request_sha256 !== digest(Buffer.from(requestBytes))
      || body.status !== "accepted") fail("negotiation: attribution, request, or acceptance mismatch");
  if (body.selected_protocol_version !== requiredProtocolVersion) {
    fail(`negotiation: silent downgrade to ${String(body.selected_protocol_version)}`);
  }
  if (!isDeepStrictEqual(body.selected_profiles, requiredProfiles)) {
    const profile = requiredProfiles.find((entry) => !body.selected_profiles?.includes?.(entry));
    fail(`negotiation: missing required profile ${profile ?? "set equality"}`);
  }
  if (!isDeepStrictEqual(body.accepted_properties, requiredProperties)) {
    const property = requiredProperties.find((entry) => !body.accepted_properties?.includes?.(entry));
    fail(`negotiation: missing property ${property ?? "set equality"}`);
  }
  return body;
}
