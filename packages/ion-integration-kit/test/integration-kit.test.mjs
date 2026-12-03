import assert from "node:assert/strict";
import test from "node:test";
import { startMockIonProvider } from "@ion-protocol/integration-kit";
import { runIntegrationProof } from "@ion-protocol/integration-kit/proof";
import {
  authorCoreIdentityGenesis,
  authorPublication,
  createByoAuthorCustody,
  resolvePinnedProvider,
  runByoAuthorCeremony,
} from "@ion-protocol/integration-kit/byo-author";

const FIXED_SEED = Uint8Array.from({ length: 32 }, (_, index) => (index * 7 + 3) & 0xff);
const FIXED_AUTHORED_AT_MS = 1_700_000_000_000;
const FIXED_TEXT = "Synthetic BYO author publication text for the replacement-ceremony rehearsal.";

test("one BYO-client path is deterministic and one digest substitution fails closed", async () => {
  const proof = await runIntegrationProof({ port: 0 });
  assert.equal(proof.result, "pass");
  assert.equal(proof.checks.length, 6);

  const first = await startMockIonProvider({ port: 0 });
  const port = first.port;
  const firstManifest = first.manifest();
  const firstReceipt = first.receipt(proof.event_id, 213);
  await first.close();

  const second = await startMockIonProvider({ port });
  try {
    assert.deepEqual(second.manifest(), firstManifest);
    assert.deepEqual(second.receipt(proof.event_id, 213), firstReceipt);
  } finally {
    await second.close();
  }
});

test("the byo-author custody, publication, and pinned submission round trip is deterministic", async () => {
  const first = await runByoAuthorCeremony({
    port: 0,
    seed: FIXED_SEED,
    text: FIXED_TEXT,
    authoredAtMs: FIXED_AUTHORED_AT_MS,
  });
  assert.equal(first.result, "pass");
  assert.equal(first.schema, "ion.byo-author-ceremony@0.1");
  assert.deepEqual(first.submitted.map((entry) => entry.disposition), [
    "accept_without_authority",
    "preserve_pending_evidence",
    "preserve_pending_evidence",
    "preserve_pending_evidence",
  ]);
  assert.deepEqual(Object.keys(first.submitted[0]), ["kind", "event_id", "disposition", "authoritative"]);
  assert.ok(first.submitted.every((entry) => entry.authoritative === false));
  assert.equal(first.checks.length, 5);

  const custody = createByoAuthorCustody({ seed: FIXED_SEED });
  const coreGenesis = authorCoreIdentityGenesis(custody, { authoredAtMs: FIXED_AUTHORED_AT_MS });
  const publication = authorPublication({
    custody,
    coreGenesis,
    text: FIXED_TEXT,
    authoredAtMs: FIXED_AUTHORED_AT_MS,
  });
  assert.equal(first.core_genesis_event_id, coreGenesis.event_id);
  assert.equal(first.namespace_genesis_event_id, publication.events[0].event_id);
  assert.equal(first.capability_grant_event_id, publication.events[1].event_id);
  assert.equal(first.capability_exercise_event_id, publication.events[2].event_id);
  assert.equal(first.text_sha256, publication.text_sha256);

  const second = await runByoAuthorCeremony({
    port: 0,
    seed: FIXED_SEED,
    text: FIXED_TEXT,
    authoredAtMs: FIXED_AUTHORED_AT_MS,
  });
  assert.equal(second.core_genesis_event_id, first.core_genesis_event_id);
  assert.equal(second.identity_id, first.identity_id);
  assert.equal(second.namespace_id, first.namespace_id);
  assert.equal(second.capability_exercise_event_id, first.capability_exercise_event_id);
  assert.equal(second.evidence_sha256, first.evidence_sha256);
});

test("a substituted, wrong-identity, or wrong-endpoint manifest rejects before any submission bytes", async () => {
  const providerA = await startMockIonProvider({ port: 0 });
  const providerB = await startMockIonProvider({ port: 0 });
  let submissionRequests = 0;
  const countingFetch = (url, init) => {
    if (init?.method !== undefined && init.method !== "GET") submissionRequests += 1;
    return fetch(url, init);
  };
  try {
    await assert.rejects(
      resolvePinnedProvider({
        endpoint: providerA.endpoint,
        expectedProviderId: "00".repeat(32),
        fetchImpl: countingFetch,
      }),
      /provider identity differs/,
    );

    const tamperingFetch = async (url, init) => {
      const response = await fetch(url, init);
      if (url !== `${providerA.endpoint}/v0/manifest`) return response;
      const bytes = Buffer.from(await response.arrayBuffer());
      const manifest = JSON.parse(bytes.toString("utf8"));
      manifest.body.operator_identity = "substituted operator identity";
      const substituted = Buffer.from(JSON.stringify(manifest));
      return new Response(substituted, {
        status: response.status,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "content-length": String(substituted.byteLength),
        },
      });
    };
    await assert.rejects(
      resolvePinnedProvider({
        endpoint: providerA.endpoint,
        expectedProviderId: providerA.providerId,
        fetchImpl: tamperingFetch,
      }),
      /signed payload is not the exact deterministic JSON body/,
    );

    const substitutingFetch = (url, init) =>
      fetch(new URL(new URL(url).pathname, providerB.endpoint), init);
    await assert.rejects(
      resolvePinnedProvider({
        endpoint: providerA.endpoint,
        expectedProviderId: providerB.providerId,
        fetchImpl: substitutingFetch,
      }),
      /different endpoint/,
    );

    assert.equal(submissionRequests, 0, "a rejected pin attempt must not send any submission bytes");
  } finally {
    await providerA.close();
    await providerB.close();
  }
});

