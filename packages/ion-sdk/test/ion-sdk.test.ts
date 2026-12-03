import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { isDeepStrictEqual } from "node:util";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import {
  ION_SDK_MAXIMUM_EVENT_INPUT_BYTES,
  IonSdkError,
  createIonSdk,
} from "../src/index.ts";
import type {
  EventVerifyRequest,
  IonSdk,
  IonWasmBinding,
  ProfileSignRequest,
} from "../src/index.ts";
import { buildNodeWasm, digestFile } from "../scripts/build-wasm.mjs";

const testDirectory = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(testDirectory, "../../..");
const require = createRequire(import.meta.url);
const PUBLIC_DRAFT_DISAGREEMENTS = [
  "ION-G1-FX-EXTENSIONS-CROSS-ARRAY-DUPLICATE-001",
  "ION-G1-FX-EXTENSIONS-DUPLICATE-CRITICAL-001",
  "ION-G1-FX-EXTENSIONS-DUPLICATE-OPTIONAL-001",
  "ION-G1-FX-EXTENSIONS-MISORDERED-001",
] as const;

let temporaryDirectory: string;
let wasm: IonWasmBinding;
let sdk: IonSdk;
let artifactBuild: ReturnType<typeof buildNodeWasm>;

function runCargoBindingParity(): void {
  const result = spawnSync(
    "cargo",
    [
      "test",
      "--locked",
      "-p",
      "ion-wasm",
      "--test",
      "binding",
      "all_54_base_single_input_cases_match_direct_ion_core_results",
      "--",
      "--exact",
    ],
    {
      cwd: repositoryRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  assert.equal(
    result.status,
    0,
    [result.error?.message, result.stdout, result.stderr].filter(Boolean).join("\n"),
  );
}

function evidenceViewIdFor(bytes: Uint8Array): string {
  const count = Buffer.alloc(4);
  count.writeUInt32BE(1);
  const length = Buffer.alloc(8);
  length.writeBigUInt64BE(BigInt(bytes.byteLength));
  const inputDigest = createHash("sha256").update(bytes).digest();
  return createHash("sha256")
    .update(Buffer.from("ion:conformance:evidence-view:v0\0", "utf8"))
    .update(count)
    .update(length)
    .update(inputDigest)
    .digest("hex");
}

function requestFor(
  bytes: Uint8Array,
  options: { requestLabel?: string; inputLabel?: string; evidenceViewHex?: string } = {},
): EventVerifyRequest {
  return {
    operation: "event.verify",
    requestLabel: options.requestLabel ?? "sdk-request",
    input: {
      label: options.inputLabel ?? "sdk-input",
      bytes,
    },
    evidenceViewId: {
      type: "evidence_view_id",
      hex: options.evidenceViewHex ?? evidenceViewIdFor(bytes),
    },
  };
}

function publicCorpus(): {
  entries: Array<{
    fixture_id: string;
    fixture_version: number;
    fixture_entry_path: string;
    input_files: Array<{ fixture_input_label: string; path: string }>;
  }>;
} {
  return JSON.parse(
    readFileSync(resolve(repositoryRoot, "tests/fixtures/gate-1/corpus-manifest.json"), "utf8"),
  );
}

type PublicFixture = {
  fixture_id: string;
  input_files: Array<{ fixture_input_label: string; path: string }>;
  verification_request: {
    claimed_subject: unknown;
    claimed_action_and_scope: unknown;
    evaluation_point_ms: unknown;
    evidence_view_id: { hex: string };
    observation_requirement: { required: boolean };
    supplied_reference_ids: unknown[];
    resource_limits: {
      maximum_reference_count: number;
      maximum_evidence_events: number;
    };
  };
  expected: {
    cryptography: { state: string; signature: { state: string } };
    [key: string]: unknown;
  };
};

function readPublicFixture(entryPath: string): PublicFixture {
  return JSON.parse(readFileSync(resolve(repositoryRoot, entryPath), "utf8"));
}

function isBaseSingleInputFixture(fixture: PublicFixture): boolean {
  const request = fixture.verification_request;
  return fixture.input_files.length === 1
    && request.claimed_subject === null
    && request.claimed_action_and_scope === null
    && request.evaluation_point_ms === null
    && request.observation_requirement.required === false
    && request.supplied_reference_ids.length === 0
    && request.resource_limits.maximum_reference_count === 0
    && request.resource_limits.maximum_evidence_events === 0;
}

function validFixtureBytes(): Uint8Array {
  const entry = publicCorpus().entries.find((candidate) => candidate.fixture_id.endsWith("VALID-GENESIS-001"));
  assert.ok(entry);
  return new Uint8Array(readFileSync(resolve(repositoryRoot, entry.input_files[0].path)));
}

function expectSdkError(code: string): (error: unknown) => boolean {
  return (error: unknown): boolean => error instanceof IonSdkError && error.code === code;
}

function keyIdForSeed(identityHex: string, seed: Uint8Array): string {
  const privateKey = createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      Buffer.from(seed),
    ]),
    format: "der",
    type: "pkcs8",
  });
  const publicDer = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const publicKey = publicDer.subarray(publicDer.byteLength - 32);
  const descriptor = Buffer.concat([
    Buffer.from("a4010103272006215820", "hex"),
    publicKey,
  ]);
  const fingerprint = createHash("sha256")
    .update(Buffer.from("ion:key:fingerprint:v0\0", "utf8"))
    .update(descriptor)
    .digest();
  return createHash("sha256")
    .update(Buffer.from("ion:key:id:v0\0", "utf8"))
    .update(Buffer.from(identityHex, "hex"))
    .update(fingerprint)
    .digest("hex");
}

before(() => {
  temporaryDirectory = mkdtempSync(join(tmpdir(), "ion-sdk-wasm-"));
  artifactBuild = buildNodeWasm({
    repositoryRoot,
    outputDirectory: temporaryDirectory,
  });
  wasm = require(artifactBuild.generatedJavaScript);
  sdk = createIonSdk(wasm);
});

after(() => {
  rmSync(temporaryDirectory, { recursive: true, force: true });
});

test("the native binding's 54-case base slice equals direct Ion Core", () => {
  runCargoBindingParity();
});

test("the generated WASM and public SDK compare all 54 base cases exactly", () => {
  const corpus = publicCorpus();
  const baseFixtures = corpus.entries
    .map((entry) => readPublicFixture(entry.fixture_entry_path))
    .filter(isBaseSingleInputFixture);
  assert.equal(baseFixtures.length, 54, "the active base single-input slice changed");
  let exact = 0;
  const disagreements: string[] = [];

  for (const [index, fixture] of baseFixtures.entries()) {
    const input = fixture.input_files[0];
    const bytes = new Uint8Array(readFileSync(resolve(repositoryRoot, input.path)));
    const request = requestFor(bytes, {
      requestLabel: `sdk-public-${index + 1}`,
      inputLabel: input.fixture_input_label,
      evidenceViewHex: fixture.verification_request.evidence_view_id.hex,
    });
    const directWasm = JSON.parse(
      wasm.verifyEventInViewJson(
        request.requestLabel,
        request.input.label,
        request.input.bytes,
        request.evidenceViewId.hex,
      ),
    );
    const publicSdk = sdk.event.verify(request);
    assert.deepEqual(publicSdk, directWasm, fixture.fixture_id);
    if (isDeepStrictEqual(directWasm, fixture.expected)) {
      exact += 1;
      continue;
    }
    assert.ok(
      PUBLIC_DRAFT_DISAGREEMENTS.includes(
        fixture.fixture_id as (typeof PUBLIC_DRAFT_DISAGREEMENTS)[number],
      ),
      `unexpected public-boundary mismatch for ${fixture.fixture_id}`,
    );
    assert.equal(directWasm.primary_verdict, "semantic_invalid", fixture.fixture_id);
    assert.equal(directWasm.cryptography.state, "valid", fixture.fixture_id);
    assert.equal(directWasm.cryptography.signature.state, "valid", fixture.fixture_id);
    assert.equal(directWasm.semantics.state, "invalid", fixture.fixture_id);
    assert.equal(fixture.expected.cryptography.state, "not_evaluated", fixture.fixture_id);
    assert.equal(
      fixture.expected.cryptography.signature.state,
      "not_evaluated",
      fixture.fixture_id,
    );
    disagreements.push(fixture.fixture_id);
  }

  assert.equal(exact, 50);
  assert.deepEqual(disagreements.sort(), [...PUBLIC_DRAFT_DISAGREEMENTS].sort());
});

test("valid-shape evidence-view mismatch remains a Core result", () => {
  const request = requestFor(validFixtureBytes(), {
    evidenceViewHex: "0".repeat(64),
  });
  const result = sdk.event.verify(request);
  assert.equal(result.primary_reason_code, "ION.VERIFY.SYNTAX.FIELD_TYPE_INVALID");
  assert.equal(result.reasons[0].path, "/request/evidence_view_id");
  assert.deepEqual(
    result,
    JSON.parse(
      wasm.verifyEventInViewJson(
        request.requestLabel,
        request.input.label,
        request.input.bytes,
        request.evidenceViewId.hex,
      ),
    ),
  );
});

test("hostile labels and malformed EvidenceViewIds fail before WASM", () => {
  let calls = 0;
  const countedSdk = createIonSdk({
    verifyEventInViewJson(...args: Parameters<typeof wasm.verifyEventInViewJson>): string {
      calls += 1;
      return wasm.verifyEventInViewJson(...args);
    },
  });
  const base = requestFor(validFixtureBytes());

  for (const requestLabel of ["", ".bad", "bad label", "é", `a${"b".repeat(128)}`]) {
    assert.throws(
      () => countedSdk.event.verify({ ...base, requestLabel }),
      expectSdkError("INVALID_REQUEST_LABEL"),
    );
  }
  for (const label of ["", "../bad label", "bad:label", "事件", `a${"b".repeat(128)}`]) {
    assert.throws(
      () => countedSdk.event.verify({ ...base, input: { ...base.input, label } }),
      expectSdkError("INVALID_INPUT_LABEL"),
    );
  }
  for (const evidenceViewId of [
    { type: "evidence_view_id", hex: "00" },
    { type: "evidence_view_id", hex: "A".repeat(64) },
    { type: "evidence_view_id", hex: "g".repeat(64) },
    { type: "other", hex: "0".repeat(64) },
  ]) {
    assert.throws(
      () => countedSdk.event.verify({ ...base, evidenceViewId } as EventVerifyRequest),
      expectSdkError("INVALID_EVIDENCE_VIEW_ID"),
    );
  }
  assert.equal(calls, 0);
});

test("one-byte-over reaches Core while larger hostile input stops at the host ceiling", () => {
  let calls = 0;
  const countedSdk = createIonSdk({
    verifyEventInViewJson(...args: Parameters<typeof wasm.verifyEventInViewJson>): string {
      calls += 1;
      return wasm.verifyEventInViewJson(...args);
    },
  });
  const admitted = new Uint8Array(ION_SDK_MAXIMUM_EVENT_INPUT_BYTES);
  const result = countedSdk.event.verify(requestFor(admitted));
  assert.equal(result.primary_reason_code, "ION.VERIFY.SYNTAX.BOUND_EXCEEDED");
  assert.equal(calls, 1);

  const rejected = new Uint8Array(ION_SDK_MAXIMUM_EVENT_INPUT_BYTES + 1);
  assert.throws(
    () => countedSdk.event.verify(requestFor(rejected)),
    expectSdkError("EVENT_BYTES_BOUND_EXCEEDED"),
  );
  assert.equal(calls, 1);
});

test("byte views are copied exactly and shared memory is rejected", () => {
  const fixture = validFixtureBytes();
  const backing = new Uint8Array(fixture.byteLength + 7);
  backing.fill(0xa5);
  backing.set(fixture, 3);
  const view = backing.subarray(3, 3 + fixture.byteLength);
  const beforeBytes = new Uint8Array(backing);
  let receivedLength = -1;
  const snapshotSdk = createIonSdk({
    verifyEventInViewJson(
      requestLabel: string,
      inputLabel: string,
      eventBytes: Uint8Array,
      evidenceViewIdHex: string,
    ): string {
      receivedLength = eventBytes.byteLength;
      const result = wasm.verifyEventInViewJson(
        requestLabel,
        inputLabel,
        eventBytes,
        evidenceViewIdHex,
      );
      eventBytes.fill(0);
      return result;
    },
  });
  snapshotSdk.event.verify(requestFor(view));
  assert.equal(receivedLength, fixture.byteLength);
  assert.deepEqual(backing, beforeBytes);

  if (typeof SharedArrayBuffer !== "undefined") {
    const shared = new Uint8Array(new SharedArrayBuffer(1));
    assert.throws(
      () => sdk.event.verify(requestFor(shared)),
      expectSdkError("INVALID_EVENT_BYTES"),
    );
  }
});

test("unrepresentable numeric tokens are rejected lexically before JSON.parse", () => {
  const request = requestFor(validFixtureBytes());
  const validJson = wasm.verifyEventInViewJson(
    request.requestLabel,
    request.input.label,
    request.input.bytes,
    request.evidenceViewId.hex,
  );
  assert.match(validJson, /"cose_algorithm":-8/u);

  for (const hostileJson of [
    validJson.replace('"cose_algorithm":-8', '"cose_algorithm":9007199254740993'),
    validJson.replace('"cose_algorithm":-8', '"cose_algorithm":-9007199254740992'),
    validJson.replace('"cose_algorithm":-8', '"cose_algorithm":-8.0'),
    validJson.replace('"cose_algorithm":-8', '"cose_algorithm":-8e0'),
  ]) {
    const hostileSdk = createIonSdk({
      verifyEventInViewJson(): string {
        return hostileJson;
      },
    });
    assert.throws(
      () => hostileSdk.event.verify(request),
      expectSdkError("INVALID_WASM_RESULT"),
    );
  }
});

test("malformed binding output and thrown values never become verification results", () => {
  const request = requestFor(validFixtureBytes());
  const malformedSdk = createIonSdk({
    verifyEventInViewJson(): string {
      return "{}";
    },
  });
  assert.throws(
    () => malformedSdk.event.verify(request),
    expectSdkError("INVALID_WASM_RESULT"),
  );

  const throwingSdk = createIonSdk({
    verifyEventInViewJson(): string {
      throw "private-event-material";
    },
  });
  assert.throws(
    () => throwingSdk.event.verify(request),
    (error: unknown) => {
      assert.ok(error instanceof IonSdkError);
      assert.equal(error.code, "WASM_EXECUTION_FAILED");
      assert.doesNotMatch(error.message, /private-event-material/u);
      return true;
    },
  );
});

test("the build emits digests for source and actual consumer artifacts", () => {
  assert.equal(artifactBuild.manifest.schema_version, "ion.sdk.wasm-artifact/2");
  assert.deepEqual(artifactBuild.manifest.export_names, [
    "verifyEventInViewJson",
    "reconstructCore01Json",
    "reconstructProfileJson",
    "signProfileJson",
  ]);
  assert.match(artifactBuild.manifest.source_wasm.sha256, /^[0-9a-f]{64}$/u);
  assert.deepEqual(
    artifactBuild.manifest.artifacts.map((artifact) => artifact.sha256),
    [
      digestFile(artifactBuild.generatedJavaScript).sha256,
      digestFile(artifactBuild.generatedWasm).sha256,
    ],
  );
});

test("production SDK source contains no fixture identities or corpus dependency", () => {
  const source = ["src/index.ts", "src/types.ts"]
    .map((path) => readFileSync(resolve(repositoryRoot, "packages/ion-sdk", path), "utf8"))
    .join("\n");
  assert.doesNotMatch(source, /ION-G1-FX-/u);
  assert.doesNotMatch(source, /tests\/fixtures/u);
});

test("Gate 2 reconstruction crosses the actual WASM reducer with bounded exact inputs", () => {
  const bytes = validFixtureBytes();
  const result = sdk.core01.reconstruct({
    operation: "core01.reconstruct",
    inputs: [{ label: "genesis", bytes }],
  });
  assert.equal(result.profile, "ion.core@0.1");
  assert.equal(result.status, "settled");
  assert.equal(result.identities.length, 1);
  assert.equal(result.event_results[0].authoritative, true);
  assert.equal(result.event_results[0].disposition, "accept_authority_within_scope");
  assert.equal(result.event_results[0].authored_at_ms, 0);
  assert.match(result.event_results[0].identity_id ?? "", /^[0-9a-f]{64}$/u);

  const withDuplicateAndMalformed = sdk.core01.reconstruct({
    operation: "core01.reconstruct",
    inputs: [
      { label: "genesis", bytes },
      { label: "genesis-copy", bytes },
      { label: "malformed", bytes: Uint8Array.of(0xff) },
    ],
  });
  const authoredTimes = Object.fromEntries(
    withDuplicateAndMalformed.event_results.map((eventResult) => [
      eventResult.input_label,
      eventResult.authored_at_ms,
    ]),
  );
  assert.deepEqual(authoredTimes, {
    genesis: 0,
    "genesis-copy": 0,
    malformed: null,
  });

  assert.throws(
    () => sdk.core01.reconstruct({
      operation: "core01.reconstruct",
      inputs: [
        { label: "same", bytes },
        { label: "same", bytes },
      ],
    }),
    expectSdkError("INVALID_INPUT_LABEL"),
  );

  const validJson = JSON.stringify(result);
  const hostile = JSON.parse(validJson) as Record<string, unknown>;
  const hostileResults = hostile.event_results as Array<Record<string, unknown>>;
  hostileResults[0].disposition = "accept_everything";
  const hostileSdk = createIonSdk({
    reconstructCore01Json(): string {
      return JSON.stringify(hostile);
    },
    verifyEventInViewJson: wasm.verifyEventInViewJson,
  });
  assert.throws(
    () => hostileSdk.core01.reconstruct({
      operation: "core01.reconstruct",
      inputs: [{ label: "genesis", bytes }],
    }),
    expectSdkError("INVALID_WASM_RESULT"),
  );

});

test("profile reference inspection types exact moderation and custody bytes and rejects hostile output", () => {
  const moderationSeed = Uint8Array.from({ length: 32 }, () => 41);
  const moderationIdentity = "10".repeat(32);
  const moderationKey = keyIdForSeed(moderationIdentity, moderationSeed);
  const moderationProof = "20".repeat(32);
  const targetEvent = "30".repeat(32);
  const firstEvidence = "40".repeat(32);
  const secondEvidence = "50".repeat(32);
  const inferenceSettings = "60".repeat(32);
  const moderationSigned = sdk.profile.sign({
    operation: "profile.sign",
    profile: "ion.moderation@0.2",
    signingSeed: moderationSeed,
    draft: {
      issuer_identity: moderationIdentity,
      signing_key_ref: moderationKey,
      signer_sequence: 0,
      signer_previous: null,
      authored_at_ms: 1,
      core_delegation_proof: moderationProof,
      body: {
        kind: "classification.attest",
        target_event: targetEvent,
        classifier_identifier: "reference-inspector",
        model_version: "model-1",
        scores: [{ category: "documentary_context", basis_points: 7_500 }],
        uncertainty_basis_points: 250,
        evidence_references: [firstEvidence, secondEvidence],
        inference_settings_digest: inferenceSettings,
        created_time: 1,
      },
    },
  });
  const moderationInspection = sdk.profile.inspectReferences({
    operation: "profile.inspect-references",
    input: { label: "moderation-exact", bytes: moderationSigned.bytes },
  });
  assert.equal(moderationInspection.event_id, moderationSigned.event_id);
  assert.equal(moderationInspection.profile, "ion.moderation@0.2");
  assert.equal(moderationInspection.kind, "classification.attest");
  assert.deepEqual(moderationInspection.capability_proof_event_ids, [moderationProof]);
  assert.deepEqual(moderationInspection.semantic_event_refs, [
    { relation: "classified_target", event_id: targetEvent },
  ]);
  assert.deepEqual(moderationInspection.opaque_digest_refs, [
    { relation: "classification_evidence", digest: firstEvidence },
    { relation: "classification_evidence", digest: secondEvidence },
    { relation: "inference_settings", digest: inferenceSettings },
  ]);
  assert.equal(moderationInspection.authority, "not_evaluated");

  const custodySeed = Uint8Array.from({ length: 32 }, () => 61);
  const custodyIdentity = "70".repeat(32);
  const custodyKey = keyIdForSeed(custodyIdentity, custodySeed);
  const custodyPredecessor = "80".repeat(32);
  const requestEvent = "90".repeat(32);
  const providerId = "a0".repeat(32);
  const manifestId = "b0".repeat(32);
  const objectId = "c0".repeat(32);
  const fundingReference = "d0".repeat(32);
  const custodySigned = sdk.profile.sign({
    operation: "profile.sign",
    profile: "ion.custody@0.2",
    signingSeed: custodySeed,
    draft: {
      issuer_identity: custodyIdentity,
      signing_key_ref: custodyKey,
      signer_sequence: 1,
      signer_previous: custodyPredecessor,
      authored_at_ms: 2,
      capability_proofs: [],
      body: {
        kind: "custody.receipt",
        request_event_id: requestEvent,
        provider_id: providerId,
        manifest_id: manifestId,
        object_kind: "blob",
        object_id: objectId,
        byte_length: 2_048,
        retention_start_ms: 2,
        retention_end_ms: 3,
        service_class: "archive",
        operator_disclosure: "Operator A",
        upstream_disclosures: [],
        funding_reference: fundingReference,
        limitation:
          "Distinct provider identities and disclosures do not cryptographically prove distinct organisations.",
      },
    },
  });
  const custodyInspection = sdk.profile.inspectReferences({
    operation: "profile.inspect-references",
    input: { label: "custody-exact", bytes: custodySigned.bytes },
  });
  assert.equal(custodyInspection.event_id, custodySigned.event_id);
  assert.equal(custodyInspection.profile, "ion.custody@0.2");
  assert.equal(custodyInspection.kind, "custody.receipt");
  assert.equal(custodyInspection.signer_predecessor_event_id, custodyPredecessor);
  assert.deepEqual(custodyInspection.semantic_event_refs, [
    { relation: "availability_request", event_id: requestEvent },
  ]);
  assert.deepEqual(custodyInspection.object_refs, [{
    relation: "custodied_object",
    object_kind: "blob",
    object_id: objectId,
    byte_length: 2_048,
  }]);
  assert.deepEqual(custodyInspection.provider_refs, [{
    relation: "receipt_provider",
    provider_id: providerId,
    manifest_id: manifestId,
  }]);
  assert.deepEqual(custodyInspection.opaque_digest_refs, [
    { relation: "funding_reference", digest: fundingReference },
  ]);

  assert.throws(
    () => sdk.profile.inspectReferences({
      operation: "profile.inspect-references",
      input: { label: "malformed", bytes: new Uint8Array([0xff]) },
    }),
    expectSdkError("WASM_EXECUTION_FAILED"),
  );

  const hostile = { ...moderationInspection, authority: "evaluated" };
  const hostileSdk = createIonSdk({
    verifyEventInViewJson: wasm.verifyEventInViewJson,
    inspectProfileReferencesJson(): string {
      return JSON.stringify(hostile);
    },
  });
  assert.throws(
    () => hostileSdk.profile.inspectReferences({
      operation: "profile.inspect-references",
      input: { label: "moderation-exact", bytes: moderationSigned.bytes },
    }),
    expectSdkError("INVALID_WASM_RESULT"),
  );
});

test("profile signing/review and reconstruction cross the closed actual WASM dispatcher", () => {
  const signingSeed = Uint8Array.from({ length: 32 }, () => 31);
  const seedBefore = new Uint8Array(signingSeed);
  const identity = "11".repeat(32);
  const signingKey = keyIdForSeed(identity, signingSeed);
  const signRequest = {
    operation: "profile.sign",
    profile: "ion.dev-namespace@0.2",
    signingSeed,
    draft: {
      issuer_identity: identity,
      signing_key_ref: signingKey,
      signer_sequence: 0,
      signer_previous: null,
      namespace_id: null,
      authored_at_ms: 1,
      capability_proofs: ["22".repeat(32)],
      body: {
        kind: "namespace.genesis",
        nonce: "33".repeat(32),
        constitution_digest: "44".repeat(32),
        controller_key_ref: signingKey,
        controller_attribution: "Founder controller",
        mandatory_label:
          "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.",
      },
    },
  } satisfies ProfileSignRequest;
  const signed = sdk.profile.sign(signRequest);
  assert.match(signed.event_id, /^[0-9a-f]{64}$/u);
  assert.ok(signed.bytes.byteLength > 0);
  assert.equal(signed.review.kind, "namespace.genesis");
  assert.equal(signed.review.impact, 1);
  assert.equal(signed.review.issuer_identity, identity);
  assert.deepEqual(signingSeed, seedBefore, "the caller retains its own seed bytes");

  const signBinding = wasm.signProfileJson;
  assert.ok(signBinding);
  const directSeed = new Uint8Array(signingSeed);
  const hostileSigned = JSON.parse(
    signBinding.call(wasm, signRequest.profile, JSON.stringify(signRequest.draft), directSeed),
  ) as Record<string, unknown>;
  assert.deepEqual(directSeed, new Uint8Array(32), "WASM clears its linear-memory seed input");
  const rejectedSeed = new Uint8Array(signingSeed);
  assert.throws(() => signBinding.call(wasm, signRequest.profile, "{", rejectedSeed));
  assert.deepEqual(
    rejectedSeed,
    new Uint8Array(32),
    "WASM clears its seed input before rejecting an invalid draft",
  );
  const hostileReview = hostileSigned.review as Record<string, unknown>;
  hostileReview.issuer_identity = "ff".repeat(32);
  const hostileSigningSdk = createIonSdk({
    verifyEventInViewJson: wasm.verifyEventInViewJson,
    signProfileJson(): string {
      return JSON.stringify(hostileSigned);
    },
  });
  assert.throws(
    () => hostileSigningSdk.profile.sign(signRequest),
    expectSdkError("INVALID_WASM_RESULT"),
  );

  const result = sdk.profile.reconstruct({
    operation: "profile.reconstruct",
    profile: "ion.dev-namespace@0.2",
    coreInputs: [],
    inputs: [{ label: "hostile-profile-input", bytes: new Uint8Array([0]) }],
  });
  assert.equal(result.profile, "ion.dev-namespace@0.2");
  assert.equal(result.event_results.length, 1);
  assert.equal(result.event_results[0].reason, "invalid_event");
  assert.equal(result.event_results[0].disposition, "reject");

  const hostile = JSON.parse(JSON.stringify(result)) as Record<string, unknown>;
  const hostileResults = hostile.event_results as Array<Record<string, unknown>>;
  hostileResults[0].reason = "accept_everything";
  const hostileSdk = createIonSdk({
    verifyEventInViewJson: wasm.verifyEventInViewJson,
    reconstructProfileJson(): string {
      return JSON.stringify(hostile);
    },
  });
  assert.throws(
    () => hostileSdk.profile.reconstruct({
      operation: "profile.reconstruct",
      profile: "ion.dev-namespace@0.2",
      coreInputs: [],
      inputs: [{ label: "hostile-profile-input", bytes: new Uint8Array([0]) }],
    }),
    expectSdkError("INVALID_WASM_RESULT"),
  );

  const namespace03Seed = Uint8Array.from({ length: 32 }, () => 51);
  const namespace03Identity = "35".repeat(32);
  const namespace03Key = keyIdForSeed(namespace03Identity, namespace03Seed);
  const namespace03Proof = "45".repeat(32);
  const namespace03Request = {
    operation: "profile.sign",
    profile: "ion.dev-namespace@0.3",
    signingSeed: namespace03Seed,
    draft: {
      issuer_identity: namespace03Identity,
      signing_key_ref: namespace03Key,
      signer_sequence: 0,
      signer_previous: null,
      namespace_id: null,
      authored_at_ms: 2,
      capability_proofs: [namespace03Proof],
      body: {
        kind: "namespace.genesis",
        nonce: "55".repeat(32),
        constitution_digest: "65".repeat(32),
        initial_controller_identity: namespace03Identity,
        initial_controller_key_ref: namespace03Key,
        controller_attribution: "Founder controller v0.3",
        mandatory_label:
          "Development or founder-controlled namespace. Not Ion Democratic Community Profile conformant.",
      },
    },
  } satisfies ProfileSignRequest;
  const namespace03Signed = sdk.profile.sign(namespace03Request);
  assert.equal(namespace03Signed.profile, "ion.dev-namespace@0.3");
  assert.equal(namespace03Signed.review.kind, "namespace.genesis");
  const namespace03Result = sdk.profile.reconstruct({
    operation: "profile.reconstruct",
    profile: "ion.dev-namespace@0.3",
    coreInputs: [],
    inputs: [{ label: "namespace-v03", bytes: namespace03Signed.bytes }],
  });
  assert.equal(namespace03Result.profile, "ion.dev-namespace@0.3");
  assert.equal(namespace03Result.namespace_id, null);
  assert.equal(namespace03Result.event_results[0].reason, "core_authority_missing");
  assert.equal(namespace03Result.event_results[0].authoritative, false);

  const forgedNamespace03 = JSON.parse(JSON.stringify(namespace03Result)) as Record<string, unknown>;
  const forgedNamespace03Results = forgedNamespace03.event_results as Array<Record<string, unknown>>;
  forgedNamespace03Results[0].status = "settled";
  forgedNamespace03Results[0].authoritative = true;
  forgedNamespace03Results[0].disposition = "accept_authority_within_scope";
  forgedNamespace03Results[0].reason = "applied";
  forgedNamespace03Results[0].missing_dependencies = [];
  const forgedNamespace03Sdk = createIonSdk({
    verifyEventInViewJson: wasm.verifyEventInViewJson,
    reconstructProfileJson(): string {
      return JSON.stringify(forgedNamespace03);
    },
  });
  assert.throws(
    () => forgedNamespace03Sdk.profile.reconstruct({
      operation: "profile.reconstruct",
      profile: "ion.dev-namespace@0.3",
      coreInputs: [],
      inputs: [{ label: "namespace-v03", bytes: namespace03Signed.bytes }],
    }),
    expectSdkError("INVALID_WASM_RESULT"),
  );

  const moderationSeed = Uint8Array.from({ length: 32 }, () => 71);
  const moderationIdentity = "55".repeat(32);
  const moderationProof = "66".repeat(32);
  const moderationRequest = {
    operation: "profile.sign",
    profile: "ion.moderation@0.2",
    signingSeed: moderationSeed,
    draft: {
      issuer_identity: moderationIdentity,
      signing_key_ref: keyIdForSeed(moderationIdentity, moderationSeed),
      signer_sequence: 0,
      signer_previous: null,
      authored_at_ms: 1,
      core_delegation_proof: moderationProof,
      body: {
        kind: "classification.attest",
        target_event: "77".repeat(32),
        classifier_identifier: "classifier.example",
        model_version: "model-1",
        scores: [{ category: "graphic_injury", basis_points: 8_000 }],
        uncertainty_basis_points: 500,
        evidence_references: [],
        inference_settings_digest: "88".repeat(32),
        created_time: 1,
      },
    },
  } satisfies ProfileSignRequest;
  const moderationSigned = sdk.profile.sign(moderationRequest);
  assert.equal(moderationSigned.profile, "ion.moderation@0.2");
  assert.equal(moderationSigned.review.kind, "classification.attest");
  assert.equal(moderationSigned.review.impact, 0);
  assert.equal(moderationSigned.review.core_delegation_proof, moderationProof);
  const moderationResult = sdk.profile.reconstruct({
    operation: "profile.reconstruct",
    profile: "ion.moderation@0.2",
    coreInputs: [],
    inputs: [{ label: "classification", bytes: moderationSigned.bytes }],
  });
  assert.equal(moderationResult.profile, "ion.moderation@0.2");
  assert.equal(moderationResult.event_results.length, 1);
  assert.equal(moderationResult.event_results[0].authorized_signer, false);
  assert.equal(moderationResult.event_results[0].reason, "core_authority_missing");
  assert.deepEqual(moderationResult.event_results[0].missing_dependencies, [moderationProof]);

  const custodySeed = Uint8Array.from({ length: 32 }, () => 91);
  const custodyIdentity = "99".repeat(32);
  const custodyProof = "aa".repeat(32);
  const custodyRequest = {
    operation: "profile.sign",
    profile: "ion.custody@0.2",
    signingSeed: custodySeed,
    draft: {
      issuer_identity: custodyIdentity,
      signing_key_ref: keyIdForSeed(custodyIdentity, custodySeed),
      signer_sequence: 0,
      signer_previous: null,
      authored_at_ms: 1,
      capability_proofs: [custodyProof],
      body: {
        kind: "availability.request",
        request_nonce: "ab".repeat(32),
        object_kind: "event",
        object_id: "bc".repeat(32),
        byte_length: 512,
        retention_duration_ms: 86_400_000,
        replica_target: 2,
        operator_diversity_target: 2,
        delivery_class: "preserve_only",
        maximum_resource_units: 25,
        funding_kind: "user",
        sponsor_or_contract: null,
      },
    },
  } satisfies ProfileSignRequest;
  const custodySigned = sdk.profile.sign(custodyRequest);
  assert.equal(custodySigned.profile, "ion.custody@0.2");
  assert.equal(custodySigned.review.kind, "availability.request");
  assert.equal(custodySigned.review.impact, 0);
  const custodyResult = sdk.profile.reconstruct({
    operation: "profile.reconstruct",
    profile: "ion.custody@0.2",
    coreInputs: [],
    inputs: [{ label: "availability-request", bytes: custodySigned.bytes }],
    providerBindings: [],
  });
  assert.equal(custodyResult.profile, "ion.custody@0.2");
  assert.equal(custodyResult.event_results.length, 1);
  assert.equal(custodyResult.event_results[0].reason, "core_authority_missing");
  assert.deepEqual(custodyResult.event_results[0].missing_dependencies, [custodyProof]);

  const hostileCustody = JSON.parse(JSON.stringify(custodyResult)) as Record<string, unknown>;
  const hostileCustodyResults = hostileCustody.event_results as Array<Record<string, unknown>>;
  hostileCustodyResults[0].authoritative = true;
  const hostileCustodySdk = createIonSdk({
    verifyEventInViewJson: wasm.verifyEventInViewJson,
    reconstructProfileJson(): string {
      return JSON.stringify(hostileCustody);
    },
  });
  assert.throws(
    () => hostileCustodySdk.profile.reconstruct({
      operation: "profile.reconstruct",
      profile: "ion.custody@0.2",
      coreInputs: [],
      inputs: [{ label: "availability-request", bytes: custodySigned.bytes }],
      providerBindings: [],
    }),
    expectSdkError("INVALID_WASM_RESULT"),
  );

  const digest = (byte: string): string => byte.repeat(32);
  const requestId = digest("01");
  const failedReceiptId = digest("02");
  const survivingReceiptId = digest("03");
  const replacementReceiptId = digest("04");
  const failedAuditId = digest("05");
  const releaseId = digest("06");
  const repairId = digest("07");
  const objectId = digest("10");
  const providerIds = [digest("21"), digest("22"), digest("23")];
  const serviceIds = [digest("31"), digest("32"), digest("33"), digest("34")];
  const eventIds = [
    requestId,
    failedReceiptId,
    survivingReceiptId,
    replacementReceiptId,
    failedAuditId,
    releaseId,
    repairId,
  ];
  const inputLabels = eventIds.map((_, index) => `custody-authority-${index}`);
  const authorityResult = (
    index: number,
    identityId: string,
    kind: string,
    sequence: number,
    predecessor: string | null,
  ): Record<string, unknown> => ({
    input_label: inputLabels[index],
    event_id: eventIds[index],
    identity_id: identityId,
    signing_key_ref: digest(`4${index}`),
    signer_sequence: sequence,
    signer_previous: predecessor,
    kind,
    status: "settled",
    authoritative: true,
    disposition: "accept_authority_within_scope",
    reason: "applied",
    missing_dependencies: [],
  });
  const exactLimitations = [
    "proposed_unratified_profile",
    "signed_claims_do_not_prove_elapsed_or_future_retention",
    "provider_identity_is_service_control_not_legal_organisation",
    "organisational_independence_not_cryptographically_proven",
    "provider_manifest_schema_requires_separate_gate9_verification",
    "complete_object_sha256_audit_only",
    "no_scheduled_audit_term_enforcement_funding_or_provider_root_rotation",
    "exact_events_manifests_and_blobs_required_for_exit",
  ];
  const receipt = (
    eventId: string,
    providerId: string,
    serviceIdentityId: string,
    releasedBy: string[] = [],
  ): Record<string, unknown> => ({
    event_id: eventId,
    request_event_id: requestId,
    provider_id: providerId,
    manifest_id: digest(providerId === providerIds[0] ? "51" : providerId === providerIds[1] ? "52" : "53"),
    service_identity_id: serviceIdentityId,
    object_id: objectId,
    byte_length: 512,
    retention_start_ms: 100,
    retention_end_ms: 1_100,
    operator_disclosure: "fixture operator",
    upstream_disclosures: ["local filesystem"],
    released_by: releasedBy,
  });
  const validCustodyBoundary: Record<string, unknown> = {
    profile: "ion.custody@0.2",
    status: "settled",
    requests: [{
      event_id: requestId,
      requester_identity: custodyIdentity,
      object_kind: "blob",
      object_id: objectId,
      byte_length: 512,
      retention_duration_ms: 1_000,
      replica_target: 3,
      operator_diversity_target: 3,
      delivery_class: "direct_reference",
      maximum_resource_units: 25,
      funding_kind: "user",
      sponsor_or_contract: null,
    }],
    receipts: [
      receipt(failedReceiptId, providerIds[0], serviceIds[0]),
      receipt(survivingReceiptId, providerIds[1], serviceIds[1]),
      receipt(replacementReceiptId, providerIds[2], serviceIds[2], [releaseId]),
    ],
    audits: [{
      event_id: failedAuditId,
      receipt_event_id: failedReceiptId,
      custodian_provider_id: providerIds[0],
      auditor_provider_id: digest("24"),
      auditor_manifest_id: digest("54"),
      outcome: "failed",
      auditor_distinct_from_custodian: true,
      observed_at_ms: 200,
    }],
    repairs: [{
      event_id: repairId,
      failed_audit_event_id: failedAuditId,
      surviving_receipt_event_id: survivingReceiptId,
      replacement_receipt_event_id: replacementReceiptId,
      object_id: objectId,
      byte_length: 512,
      provider_ids: providerIds,
      authority_lineage: [
        failedReceiptId,
        failedAuditId,
        survivingReceiptId,
        replacementReceiptId,
        repairId,
      ],
    }],
    event_results: [
      authorityResult(0, custodyIdentity, "availability.request", 0, null),
      authorityResult(1, serviceIds[0], "custody.receipt", 1, digest("61")),
      authorityResult(2, serviceIds[1], "custody.receipt", 1, digest("62")),
      authorityResult(3, serviceIds[2], "custody.receipt", 1, digest("63")),
      authorityResult(4, serviceIds[3], "custody.audit", 1, digest("64")),
      authorityResult(5, serviceIds[2], "custody.release", 2, replacementReceiptId),
      authorityResult(6, serviceIds[2], "custody.repair", 3, releaseId),
    ],
    operation_limitations: exactLimitations,
  };
  const reconstructCustodyBoundary = (resultValue: Record<string, unknown>): unknown => {
    const boundarySdk = createIonSdk({
      verifyEventInViewJson: wasm.verifyEventInViewJson,
      reconstructProfileJson(): string {
        return JSON.stringify(resultValue);
      },
    });
    return boundarySdk.profile.reconstruct({
      operation: "profile.reconstruct",
      profile: "ion.custody@0.2",
      coreInputs: [],
      inputs: inputLabels.map((label, index) => ({
        label,
        bytes: Uint8Array.of(index + 1),
      })),
      providerBindings: [],
    });
  };
  assert.doesNotThrow(() => reconstructCustodyBoundary(validCustodyBoundary));

  const hostileBoundaryCases: Array<[
    string,
    (value: Record<string, unknown>) => void,
  ]> = [
    ["object bound", (value) => {
      const requests = value.requests as Array<Record<string, unknown>>;
      requests[0].byte_length = 10_485_761;
    }],
    ["retention bound", (value) => {
      const requests = value.requests as Array<Record<string, unknown>>;
      requests[0].retention_duration_ms = 315_360_000_001;
    }],
    ["request bound", (value) => {
      const requests = value.requests as Array<Record<string, unknown>>;
      requests[0].replica_target = 9;
    }],
    ["resource-unit bound", (value) => {
      const requests = value.requests as Array<Record<string, unknown>>;
      requests[0].maximum_resource_units = 9_007_199_254_740_992;
    }],
    ["sponsor coupling", (value) => {
      const requests = value.requests as Array<Record<string, unknown>>;
      requests[0].funding_kind = "sponsor";
    }],
    ["authoritative identity", (value) => {
      const results = value.event_results as Array<Record<string, unknown>>;
      results[0].identity_id = null;
    }],
    ["authoritative dependencies", (value) => {
      const results = value.event_results as Array<Record<string, unknown>>;
      results[0].missing_dependencies = [digest("ff")];
    }],
    ["signer predecessor coupling", (value) => {
      const results = value.event_results as Array<Record<string, unknown>>;
      results[1].signer_previous = null;
    }],
    ["projection kind", (value) => {
      const results = value.event_results as Array<Record<string, unknown>>;
      results[4].kind = "custody.receipt";
    }],
    ["release authority", (value) => {
      const results = value.event_results as Array<Record<string, unknown>>;
      results[5].kind = "custody.repair";
    }],
    ["receipt request topology", (value) => {
      const receipts = value.receipts as Array<Record<string, unknown>>;
      receipts[0].request_event_id = digest("ee");
    }],
    ["audit receipt topology", (value) => {
      const audits = value.audits as Array<Record<string, unknown>>;
      audits[0].receipt_event_id = survivingReceiptId;
    }],
    ["repair provider topology", (value) => {
      const repairs = value.repairs as Array<Record<string, unknown>>;
      repairs[0].provider_ids = [providerIds[0], providerIds[1], digest("ff")];
    }],
  ];
  for (const [label, mutate] of hostileBoundaryCases) {
    const hostileResult = JSON.parse(JSON.stringify(validCustodyBoundary)) as Record<string, unknown>;
    mutate(hostileResult);
    assert.throws(
      () => reconstructCustodyBoundary(hostileResult),
      expectSdkError("INVALID_WASM_RESULT"),
      label,
    );
  }
});
