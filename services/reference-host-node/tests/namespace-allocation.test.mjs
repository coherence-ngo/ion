import assert from "node:assert/strict";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as ed25519Sign,
} from "node:crypto";
import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  NODE_NAMESPACE_POLICY_DOMAIN,
  NODE_NAMESPACE_POLICY_STATEMENT,
  NodeNamespaceAllocationError,
  auditNodeNamespaceUsage,
  loadNodeNamespacePolicy,
  nodeNamespacePartitionId,
  prepareNodeNamespaceUsage,
  reserveNodeNamespaceUsage,
  rollbackNodeNamespaceUsage,
  verifyNodeNamespacePolicy,
} from "../src/namespace-allocation.ts";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PROVIDER_ID_DOMAIN = Buffer.from("ion:provider-id:v0\0", "utf8");
const key = createPrivateKey({
  key: Buffer.concat([PKCS8_PREFIX, Buffer.from("11".repeat(32), "hex")]),
  format: "der",
  type: "pkcs8",
});
const publicDer = createPublicKey(key).export({ format: "der", type: "spki" });
assert.equal(Buffer.from(publicDer).subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX), true);
const publicKeyHex = Buffer.from(publicDer).subarray(SPKI_PREFIX.length).toString("hex");
const providerId = createHash("sha256")
  .update(PROVIDER_ID_DOMAIN)
  .update(Buffer.from(publicKeyHex, "hex"))
  .digest("hex");
const namespaceA = "aa".repeat(32);
const namespaceB = "bb".repeat(32);
const limits = { maxEvents: 10_000, maxTotalDataBytes: 1024 * 1024 };

function signPolicy(body) {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  return {
    body,
    signed_payload_hex: payload.toString("hex"),
    signature_hex: ed25519Sign(
      null,
      Buffer.concat([Buffer.from(`${NODE_NAMESPACE_POLICY_DOMAIN}\0`, "utf8"), payload]),
      key,
    ).toString("hex"),
  };
}

function allocation(profileId, namespaceId, maxEvents = 2, maxRetainedBytes = 4_096) {
  return {
    profile_id: profileId,
    namespace_id: namespaceId,
    max_events: maxEvents,
    max_retained_bytes: maxRetainedBytes,
    partition_id: nodeNamespacePartitionId(providerId, profileId, namespaceId),
  };
}

function policyDocument(overrides = {}) {
  return signPolicy({
    schema: "ion.provider-namespace-allocation@0.1",
    provider_id: providerId,
    policy_nonce_hex: "01".repeat(32),
    previous_policy_id: null,
    allocations: [
      allocation("ion.dev-namespace@0.2", namespaceA),
      allocation("ion.dev-namespace@0.3", namespaceB),
    ],
    statement: NODE_NAMESPACE_POLICY_STATEMENT,
    ...overrides,
  });
}

function failureCode(callback) {
  try {
    callback();
  } catch (error) {
    assert.equal(error instanceof NodeNamespaceAllocationError, true);
    return error.code;
  }
  assert.fail("expected namespace allocation refusal");
}

async function rejectionCode(operation) {
  try {
    await operation();
  } catch (error) {
    assert.equal(error instanceof NodeNamespaceAllocationError, true);
    return error.code;
  }
  assert.fail("expected namespace allocation rejection");
}

async function storeRoot(prefix) {
  const root = await fs.mkdtemp(join(tmpdir(), prefix));
  await fs.mkdir(join(root, "ops/namespace-usage"), { recursive: true, mode: 0o700 });
  return root;
}

test("signed policy verification binds provider, selectors, partition ids, and unsupported succession", () => {
  const policy = verifyNodeNamespacePolicy(policyDocument(), publicKeyHex, limits);
  assert.equal(policy.providerId, providerId);
  assert.equal(policy.allocations.length, 2);
  assert.equal(policy.bySelector.get(`ion.dev-namespace@0.2\0${namespaceA}`)?.partition_id,
    nodeNamespacePartitionId(providerId, "ion.dev-namespace@0.2", namespaceA));

  assert.equal(failureCode(() => verifyNodeNamespacePolicy(
    policyDocument({ previous_policy_id: "44".repeat(32) }),
    publicKeyHex,
    limits,
  )), "policy_unsupported");
  assert.equal(failureCode(() => verifyNodeNamespacePolicy(
    policyDocument({
      allocations: [{
        ...allocation("ion.dev-namespace@0.2", namespaceA),
        partition_id: "00".repeat(32),
      }],
    }),
    publicKeyHex,
    limits,
  )), "policy_invalid");
  const substituted = policyDocument();
  const replacement = substituted.signature_hex.endsWith("00") ? "01" : "00";
  substituted.signature_hex = `${substituted.signature_hex.slice(0, -2)}${replacement}`;
  assert.equal(failureCode(() => verifyNodeNamespacePolicy(substituted, publicKeyHex, limits)),
    "policy_invalid");
});

test("grouped preparation isolates namespace counters and refuses a cross-namespace overrun before writes", async () => {
  const root = await storeRoot("ion-node-namespace-group-");
  try {
    const policy = verifyNodeNamespacePolicy(policyDocument(), publicKeyHex, limits);
    const prepared = await prepareNodeNamespaceUsage(root, policy, [{
      profileId: "ion.dev-namespace@0.2",
      namespaceId: namespaceA,
      events: 1,
      retainedBytes: 100,
    }, {
      profileId: "ion.dev-namespace@0.2",
      namespaceId: namespaceA,
      events: 0,
      retainedBytes: 20,
    }, {
      profileId: "ion.dev-namespace@0.3",
      namespaceId: namespaceB,
      events: 1,
      retainedBytes: 90,
    }]);
    assert.equal(prepared.length, 2);
    const reservations = await reserveNodeNamespaceUsage(prepared);
    assert.deepEqual((await auditNodeNamespaceUsage(root, policy)).map((entry) => [
      entry.profile_id,
      entry.events,
      entry.retained_bytes,
    ]), [
      ["ion.dev-namespace@0.2", 1, 120],
      ["ion.dev-namespace@0.3", 1, 90],
    ]);

    assert.equal(await rejectionCode(() => prepareNodeNamespaceUsage(root, policy, [{
      profileId: "ion.dev-namespace@0.2",
      namespaceId: namespaceA,
      events: 2,
      retainedBytes: 1,
    }, {
      profileId: "ion.dev-namespace@0.3",
      namespaceId: namespaceB,
      events: 1,
      retainedBytes: 1,
    }])), "namespace_quota_exceeded");
    assert.deepEqual((await auditNodeNamespaceUsage(root, policy)).map((entry) => entry.events), [1, 1]);
    assert.equal(await rejectionCode(() => prepareNodeNamespaceUsage(root, policy, [{
      profileId: "ion.dev-namespace@0.2",
      namespaceId: "cc".repeat(32),
      events: 1,
      retainedBytes: 1,
    }])), "namespace_unallocated");
    assert.equal(await rollbackNodeNamespaceUsage(reservations), true);
    assert.deepEqual(await fs.readdir(join(root, "ops/namespace-usage")), []);
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("policy loading audits restart state and refuses missing-policy downgrade or mismatched usage", async () => {
  const root = await storeRoot("ion-node-namespace-load-");
  try {
    const document = policyDocument();
    await fs.writeFile(join(root, "ops/namespace-allocation.json"), JSON.stringify(document), {
      mode: 0o600,
    });
    const policy = await loadNodeNamespacePolicy(root, publicKeyHex, true, limits);
    assert.notEqual(policy, null);
    const prepared = await prepareNodeNamespaceUsage(root, policy, [{
      profileId: "ion.dev-namespace@0.2",
      namespaceId: namespaceA,
      events: 1,
      retainedBytes: 128,
    }]);
    await reserveNodeNamespaceUsage(prepared);
    assert.equal((await loadNodeNamespacePolicy(root, publicKeyHex, true, limits))?.policyId,
      policy.policyId);

    const usagePath = prepared[0].path;
    const usage = JSON.parse(await fs.readFile(usagePath, "utf8"));
    usage.policy_id = "55".repeat(32);
    await fs.writeFile(usagePath, JSON.stringify(usage), { mode: 0o600 });
    assert.equal(await rejectionCode(() => loadNodeNamespacePolicy(root, publicKeyHex, true, limits)),
      "usage_invalid");
    await fs.writeFile(usagePath, prepared[0].bytes, { mode: 0o600 });
    await fs.unlink(join(root, "ops/namespace-allocation.json"));
    assert.equal(await rejectionCode(() => loadNodeNamespacePolicy(root, publicKeyHex, false, limits)),
      "policy_invalid");
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("reservation detects stale preparation and rollback never overwrites an unexpected target", async () => {
  const root = await storeRoot("ion-node-namespace-reserve-");
  try {
    const policy = verifyNodeNamespacePolicy(policyDocument(), publicKeyHex, limits);
    const prepared = await prepareNodeNamespaceUsage(root, policy, [{
      profileId: "ion.dev-namespace@0.2",
      namespaceId: namespaceA,
      events: 1,
      retainedBytes: 64,
    }]);
    await fs.writeFile(prepared[0].path, "unexpected", { mode: 0o600 });
    assert.equal(await rejectionCode(() => reserveNodeNamespaceUsage(prepared)), "persistence_failed");
    assert.equal(await fs.readFile(prepared[0].path, "utf8"), "unexpected");

    await fs.unlink(prepared[0].path);
    const reservations = await reserveNodeNamespaceUsage(prepared);
    await fs.writeFile(prepared[0].path, "changed-after-reservation", { mode: 0o600 });
    assert.equal(await rollbackNodeNamespaceUsage(reservations), false);
    assert.equal(await fs.readFile(prepared[0].path, "utf8"), "changed-after-reservation");
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
