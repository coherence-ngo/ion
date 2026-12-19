import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, unlink, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { custodyObjectMatches } from "../src/custody-object.ts";

const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(testDirectory, "../../..");
const nodeUrl = "http://127.0.0.1:18482";
const rustUrl = "http://127.0.0.1:18483";
const nodeSeed = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
const rustSeed = "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f";
const require = createRequire(import.meta.url);

function eventIdFor(bytes) {
  return createHash("sha256")
    .update(Buffer.from("ion:event:id:v0\0", "utf8"))
    .update(bytes)
    .digest("hex");
}

function run(command, argumentsList, label) {
  const result = spawnSync(command, argumentsList, {
    cwd: repositoryRoot,
    encoding: "utf8",
    env: process.env,
    maxBuffer: 20 * 1024 * 1024,
  });
  assert.equal(
    result.status,
    0,
    `${label} failed\n${result.stdout ?? ""}${result.stderr ?? ""}`,
  );
  return result.stdout;
}

function startHost(command, argumentsList, environment) {
  const output = [];
  let startupError = null;
  const child = spawn(command, argumentsList, {
    cwd: repositoryRoot,
    env: { ...process.env, ...environment },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (chunk) => output.push(Buffer.from(chunk)));
  child.stderr.on("data", (chunk) => output.push(Buffer.from(chunk)));
  child.once("error", (error) => { startupError = error; });
  return {
    child,
    text: () => Buffer.concat(output).toString("utf8"),
    startupError: () => startupError,
  };
}

async function stopHost(host) {
  if (host === undefined || host.child.exitCode !== null || host.child.signalCode !== null) return;
  const exited = once(host.child, "exit");
  host.child.kill("SIGTERM");
  await Promise.race([exited, delay(2_000, undefined, { ref: false })]);
  if (host.child.exitCode === null && host.child.signalCode === null) {
    const killed = once(host.child, "exit");
    host.child.kill("SIGKILL");
    await killed;
  }
}

async function waitForHealth(host, baseUrl) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (host.startupError() !== null) throw host.startupError();
    if (host.child.exitCode !== null) {
      assert.fail(`provider exited during startup (${host.child.exitCode})\n${host.text()}`);
    }
    try {
      const response = await fetch(`${baseUrl}/healthz`, {
        redirect: "error",
        signal: AbortSignal.timeout(500),
      });
      if (response.status === 200) {
        await response.arrayBuffer();
        return;
      }
    } catch {
      // Listener may not be bound yet.
    }
    await delay(50);
  }
  assert.fail(`provider did not become healthy\n${host.text()}`);
}

async function request(baseUrl, route, options, expectedStatus) {
  const response = await fetch(`${baseUrl}${route}`, {
    ...options,
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  const bytes = Buffer.from(await response.arrayBuffer());
  assert.equal(
    response.status,
    expectedStatus,
    `${options?.method ?? "GET"} ${route}: ${bytes.toString("utf8").slice(0, 1_000)}`,
  );
  return { response, bytes };
}

async function jsonPost(baseUrl, route, body, expectedStatus = 201) {
  const result = await request(baseUrl, route, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }, expectedStatus);
  return expectedStatus === 201 ? JSON.parse(result.bytes.toString("utf8")) : result;
}

function assertAuthoritativeOperation(result, operation) {
  assert.equal(result.schema, "ion.custody-operation-result@0.2");
  assert.equal(result.operation, operation);
  const eventResult = result.reconstruction.event_results.find(
    (candidate) => candidate.event_id === result.custody_event_id,
  );
  assert.equal(eventResult?.disposition, "accept_authority_within_scope");
  assert.equal(eventResult?.authoritative, true);
}

test("EVENT custody receipt, complete cross-host audit, invalid-event refusal, release, and substitution refusal", {
  timeout: 120_000,
}, async () => {
  run(process.execPath, [
    path.join(repositoryRoot, "services/reference-host-node/scripts/build-wasm.mjs"),
  ], "Ion Core WASM build");
  run("cargo", [
    "build",
    "--quiet",
    "--locked",
    "--manifest-path",
    path.join(repositoryRoot, "services/reference-host/Cargo.toml"),
  ], "Rust reference host build");

  const eventFile = path.join(
    repositoryRoot,
    "tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor",
  );
  const missingEventFile = path.join(
    repositoryRoot,
    "tests/fixtures/gate-1/candidate-vectors/ION-G1-FX-VALID-DELEGATION-001.cbor",
  );
  const fixtureCommand = (file) => JSON.parse(run("cargo", [
    "run",
    "--quiet",
    "--locked",
    "--manifest-path",
    path.join(repositoryRoot, "services/reference-host/Cargo.toml"),
    "--example",
    "custody-event-request",
    "--",
    file,
  ], "EVENT custody fixture"));
  const fixture = fixtureCommand(eventFile);
  const missingFixture = fixtureCommand(missingEventFile);
  const eventBytes = await readFile(eventFile);
  assert.equal(fixture.schema, "ion.custody-event-preview-fixture@0.2");
  assert.equal(fixture.byte_length, eventBytes.length);
  assert.equal(fixture.event_hex, eventBytes.toString("hex"));

  const temporaryRoot = await mkdtemp(path.join(tmpdir(), "ion-custody-event-smoke-"));
  let nodeHost;
  let rustHost;
  try {
    const wasmBinding = path.join(
      repositoryRoot,
      "services/reference-host-node/runtime/ion-wasm/ion_wasm.js",
    );
    const { createIonSdk } = await import(pathToFileURL(path.join(
      repositoryRoot,
      "packages/ion-sdk/src/index.ts",
    )).href);
    const sdk = createIonSdk(require(wasmBinding));
    const rustBinary = path.join(
      repositoryRoot,
      "services/reference-host/target/debug/ion-reference-host",
    );
    nodeHost = startHost(process.execPath, [
      path.join(repositoryRoot, "services/reference-host-node/src/main.ts"),
    ], {
      ION_NODE_PROVIDER_SECRET_HEX: nodeSeed,
      ION_NODE_REFERENCE_DATA: path.join(temporaryRoot, "node"),
      ION_NODE_REFERENCE_LISTEN: "127.0.0.1:18482",
      ION_NODE_PUBLIC_ENDPOINT: nodeUrl,
      ION_NODE_WASM_BINDING: wasmBinding,
    });
    rustHost = startHost(rustBinary, [], {
      ION_REFERENCE_PROVIDER_SECRET_HEX: rustSeed,
      ION_REFERENCE_DATA: path.join(temporaryRoot, "rust"),
      ION_REFERENCE_LISTEN: "127.0.0.1:18483",
      ION_REFERENCE_PUBLIC_ENDPOINT: rustUrl,
    });
    await Promise.all([
      waitForHealth(nodeHost, nodeUrl),
      waitForHealth(rustHost, rustUrl),
    ]);

    const receiptRequest = {
      schema: "ion.custody-receipt-request@0.2",
      request_event_cbor_hex: fixture.request_event_cbor_hex,
      core_evidence_cbor_hex: fixture.core_evidence_cbor_hex,
    };
    const missingReceiptRequest = {
      schema: "ion.custody-receipt-request@0.2",
      request_event_cbor_hex: missingFixture.request_event_cbor_hex,
      core_evidence_cbor_hex: missingFixture.core_evidence_cbor_hex,
    };
    const missing = await jsonPost(nodeUrl, "/v0/custody/receipts", missingReceiptRequest, 422);
    assert.match(missing.bytes.toString("utf8"), /not locally retrievable/u);

    for (const baseUrl of [nodeUrl, rustUrl]) {
      const submitted = await request(baseUrl, "/v0/events", {
        method: "POST",
        headers: { "content-type": "application/ion-event+cbor" },
        body: eventBytes,
      }, 201);
      assert.equal(JSON.parse(submitted.bytes.toString("utf8")).event_id, fixture.event_id);
    }

    const [nodeReceipt, rustReceipt] = await Promise.all([
      jsonPost(nodeUrl, "/v0/custody/receipts", receiptRequest),
      jsonPost(rustUrl, "/v0/custody/receipts", receiptRequest),
    ]);
    for (const receipt of [nodeReceipt, rustReceipt]) {
      assertAuthoritativeOperation(receipt, "custody.receipt");
      const projection = receipt.reconstruction.receipts.find(
        (candidate) => candidate.event_id === receipt.custody_event_id,
      );
      assert.equal(projection?.object_id, fixture.event_id);
      assert.equal(projection?.byte_length, eventBytes.length);
      const requestProjection = receipt.reconstruction.requests.find(
        (candidate) => candidate.event_id === projection?.request_event_id,
      );
      assert.equal(requestProjection?.object_kind, "event");
    }
    assert.deepEqual(
      Object.keys(rustReceipt.provider_evidence.manifest).sort(),
      Object.keys(nodeReceipt.provider_evidence.manifest).sort(),
    );
    assert.deepEqual(
      Object.keys(rustReceipt.provider_evidence.manifest.body).sort(),
      Object.keys(nodeReceipt.provider_evidence.manifest.body).sort(),
    );

    const auditRequest = (receipt, nonce) => ({
      schema: "ion.custody-audit-request@0.2",
      request_event_cbor_hex: fixture.request_event_cbor_hex,
      receipt_event_cbor_hex: receipt.custody_event_cbor_hex,
      core_evidence_cbor_hex: fixture.core_evidence_cbor_hex,
      custodian_provider_evidence: receipt.provider_evidence,
      challenge_nonce_hex: nonce.repeat(32),
    });
    const [rustAuditsNode, nodeAuditsRust] = await Promise.all([
      jsonPost(rustUrl, "/v0/custody/audits", auditRequest(nodeReceipt, "51")),
      jsonPost(nodeUrl, "/v0/custody/audits", auditRequest(rustReceipt, "52")),
    ]);
    for (const audit of [rustAuditsNode, nodeAuditsRust]) {
      assertAuthoritativeOperation(audit, "custody.audit");
      assert.equal(audit.retrieval_status, "passed");
      const projection = audit.reconstruction.audits.find(
        (candidate) => candidate.event_id === audit.custody_event_id,
      );
      assert.equal(projection?.outcome, "passed");
      assert.equal(projection?.auditor_distinct_from_custodian, true);
      const receiptProjection = audit.reconstruction.receipts.find(
        (candidate) => candidate.event_id === projection?.receipt_event_id,
      );
      assert.equal(receiptProjection?.object_id, fixture.event_id);
      assert.equal(receiptProjection?.byte_length, eventBytes.length);
    }

    assert.equal(custodyObjectMatches(sdk, "event", fixture.event_id, eventBytes), true);
    const invalidEventBytes = Buffer.alloc(eventBytes.length, 0xff);
    const invalidEventId = eventIdFor(invalidEventBytes);
    const localInvalidPath = path.join(temporaryRoot, "local-invalid-event.cbor");
    await writeFile(localInvalidPath, invalidEventBytes);
    try {
      const localInvalidBytes = await readFile(localInvalidPath);
      assert.equal(eventIdFor(localInvalidBytes), invalidEventId);
      assert.equal(custodyObjectMatches(sdk, "event", invalidEventId, localInvalidBytes), false);
    } finally {
      await unlink(localInvalidPath);
    }

    const rustInvalidPath = path.join(
      temporaryRoot,
      "rust/events",
      `${invalidEventId}.cbor`,
    );
    await writeFile(rustInvalidPath, invalidEventBytes);
    try {
      const hostileSource = await request(rustUrl, `/v0/events/${invalidEventId}`, {}, 200);
      assert.deepEqual(hostileSource.bytes, invalidEventBytes);
      assert.equal(eventIdFor(hostileSource.bytes), invalidEventId);
      assert.equal(custodyObjectMatches(sdk, "event", invalidEventId, hostileSource.bytes), false);
    } finally {
      await unlink(rustInvalidPath);
    }

    const substituted = auditRequest(rustReceipt, "53");
    substituted.custodian_provider_evidence = nodeReceipt.provider_evidence;
    const refusal = await jsonPost(rustUrl, "/v0/custody/audits", substituted, 422);
    assert.match(refusal.bytes.toString("utf8"), /receipt\/provider\/request binding differs/u);

    const releaseRequest = (receipt) => ({
      schema: "ion.custody-release-request@0.2",
      request_event_cbor_hex: fixture.request_event_cbor_hex,
      receipt_event_cbor_hex: receipt.custody_event_cbor_hex,
      core_evidence_cbor_hex: fixture.core_evidence_cbor_hex,
      reason: "requested",
    });
    const [nodeRelease, rustRelease] = await Promise.all([
      jsonPost(nodeUrl, "/v0/custody/releases", releaseRequest(nodeReceipt)),
      jsonPost(rustUrl, "/v0/custody/releases", releaseRequest(rustReceipt)),
    ]);
    for (const release of [nodeRelease, rustRelease]) {
      assertAuthoritativeOperation(release, "custody.release");
      assert.equal(release.limitation.includes("shared object bytes"), true);
    }
  } finally {
    await Promise.all([stopHost(nodeHost), stopHost(rustHost)]);
    await rm(temporaryRoot, { recursive: true, force: true });
  }
});
