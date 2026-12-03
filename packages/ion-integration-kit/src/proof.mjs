import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { loadIonSdk } from "@ion-protocol/sdk/node";
import {
  DEFAULT_PORT,
  FIXED_OBSERVED_AT_MS,
  MANIFEST_DOMAIN,
  RECEIPT_DOMAIN,
  deriveProviderId,
  startMockIonProvider,
  verifySignedProviderDocument,
} from "./provider.mjs";

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function requireCondition(condition, message) {
  if (!condition) throw new Error(message);
}

async function exactBytes(response, expectedStatus, label) {
  requireCondition(response.status === expectedStatus, `${label} returned HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

async function exactJson(response, expectedStatus, label) {
  const bytes = await exactBytes(response, expectedStatus, label);
  const parsed = JSON.parse(bytes.toString("utf8"));
  requireCondition(Buffer.from(JSON.stringify(parsed)).equals(bytes), `${label} JSON is not deterministic`);
  return parsed;
}

export async function runIntegrationProof({ port = DEFAULT_PORT } = {}) {
  const provider = await startMockIonProvider({ port });
  try {
    const manifest = await exactJson(
      await fetch(`${provider.endpoint}/v0/manifest`),
      200,
      "manifest",
    );
    const publicKeyHex = manifest.body.provider_public_key_hex;
    const manifestBody = verifySignedProviderDocument(MANIFEST_DOMAIN, manifest, publicKeyHex);
    requireCondition(
      manifestBody.provider_id === deriveProviderId(publicKeyHex)
        && manifestBody.provider_id === provider.providerId,
      "manifest provider identifier is not derived from its public key",
    );

    const catalog = await exactJson(
      await fetch(`${provider.endpoint}/v0/fixtures`),
      200,
      "fixture catalog",
    );
    const eventFixture = catalog.fixtures.find((fixture) => fixture.id === "public-genesis-001");
    const blobFixture = catalog.fixtures.find((fixture) => fixture.id === "public-blob-001");
    requireCondition(eventFixture !== undefined && blobFixture !== undefined, "required public fixtures are absent");

    const eventBytes = await exactBytes(
      await fetch(`${provider.endpoint}${eventFixture.route}`),
      200,
      "event fixture",
    );
    requireCondition(
      eventBytes.byteLength === eventFixture.byte_length && digest(eventBytes) === eventFixture.sha256,
      "event fixture bytes differ from the fixture catalog",
    );
    const sdkResult = loadIonSdk().event.verify({
      operation: "event.verify",
      requestLabel: "byo-client-integration-proof",
      input: { label: eventFixture.id, bytes: new Uint8Array(eventBytes) },
      evidenceViewId: { type: "evidence_view_id", hex: eventFixture.evidence_view_id },
    });
    requireCondition(
      sdkResult.computed_identifiers.event_id === eventFixture.event_id
        && sdkResult.disposition === "accept_without_authority",
      "BYO client SDK verification differs from the fixture contract",
    );

    const submission = await exactJson(await fetch(`${provider.endpoint}/v0/events`, {
      method: "POST",
      headers: { "content-type": "application/ion-event+cbor" },
      body: eventBytes,
    }), 201, "event submission");
    requireCondition(
      submission.event_id === eventFixture.event_id
        && submission.disposition === "accept_without_authority"
        && submission.authoritative === false,
      "provider collapsed a valid non-authoritative SDK result",
    );
    const retrievedEvent = await exactBytes(
      await fetch(`${provider.endpoint}/v0/events/${eventFixture.event_id}`),
      200,
      "event retrieval",
    );
    requireCondition(retrievedEvent.equals(eventBytes), "retrieved event bytes changed");

    const receipt = await exactJson(
      await fetch(`${provider.endpoint}/v0/events/${eventFixture.event_id}/receipt`),
      200,
      "relay receipt",
    );
    const receiptBody = verifySignedProviderDocument(RECEIPT_DOMAIN, receipt, publicKeyHex);
    requireCondition(
      receiptBody.provider_id === provider.providerId
        && receiptBody.event_id === eventFixture.event_id
        && receiptBody.byte_length === eventBytes.byteLength
        && receiptBody.observed_at_ms === FIXED_OBSERVED_AT_MS
        && receiptBody.statement === "non-authoritative provider observation; no durability or custody promise",
      "relay receipt does not bind the exact provider, event, length, and mock time",
    );

    const blobBytes = await exactBytes(
      await fetch(`${provider.endpoint}${blobFixture.route}`),
      200,
      "blob fixture",
    );
    requireCondition(
      blobBytes.byteLength === blobFixture.byte_length && digest(blobBytes) === blobFixture.sha256,
      "blob fixture bytes differ from the fixture catalog",
    );
    const blobPut = await exactJson(await fetch(
      `${provider.endpoint}/v0/blobs/${blobFixture.sha256}`,
      { method: "PUT", body: blobBytes },
    ), 201, "blob upload");
    requireCondition(
      blobPut.blob_digest === blobFixture.sha256 && blobPut.byte_length === blobBytes.byteLength,
      "blob upload response does not bind the exact bytes",
    );
    const blobHead = await fetch(`${provider.endpoint}/v0/blobs/${blobFixture.sha256}`, { method: "HEAD" });
    requireCondition(
      blobHead.status === 200 && Number(blobHead.headers.get("content-length")) === blobBytes.byteLength,
      "blob HEAD does not report exact local presence and length",
    );
    const retrievedBlob = await exactBytes(
      await fetch(`${provider.endpoint}/v0/blobs/${blobFixture.sha256}`),
      200,
      "blob retrieval",
    );
    requireCondition(retrievedBlob.equals(blobBytes), "retrieved blob bytes changed");

    const substitutedDigest = "00".repeat(32);
    requireCondition(substitutedDigest !== blobFixture.sha256, "security fixture digest unexpectedly matches");
    const rejected = await fetch(`${provider.endpoint}/v0/blobs/${substitutedDigest}`, {
      method: "PUT",
      body: blobBytes,
    });
    requireCondition(rejected.status === 422, "digest-substituted blob did not fail closed");
    const absent = await fetch(`${provider.endpoint}/v0/blobs/${substitutedDigest}`, { method: "HEAD" });
    requireCondition(absent.status === 404, "digest-substituted blob was written despite rejection");

    requireCondition(
      isDeepStrictEqual(provider.manifest(), manifest)
        && isDeepStrictEqual(provider.receipt(eventFixture.event_id, eventBytes.byteLength), receipt),
      "fixed mock configuration did not reproduce identical signed documents",
    );

    const stableEvidence = {
      provider_id: provider.providerId,
      manifest_payload_sha256: digest(Buffer.from(manifest.signed_payload_hex, "hex")),
      event_id: eventFixture.event_id,
      event_bytes_sha256: eventFixture.sha256,
      receipt_payload_sha256: digest(Buffer.from(receipt.signed_payload_hex, "hex")),
      receipt_signature_sha256: digest(Buffer.from(receipt.signature_hex, "hex")),
      blob_sha256: blobFixture.sha256,
    };
    return {
      schema: "ion.integration-kit-proof@0.1",
      result: "pass",
      endpoint: provider.endpoint,
      ...stableEvidence,
      proof_sha256: digest(Buffer.from(JSON.stringify(stableEvidence))),
      checks: [
        "signed manifest verified and ProviderId rederived",
        "fixture event independently verified through the public SDK",
        "event and blob retrieved byte-for-byte",
        "relay receipt signature and exact bindings verified",
        "digest-substituted blob rejected without storage",
        "fixed signed documents reproduced exactly",
      ],
      limitation: "same-project loopback mock evidence only; no durability, independence, production, or Gate claim",
    };
  } finally {
    await provider.close();
  }
}
