import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import {
  link,
  mkdtemp,
  readFile,
  rm,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";

const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(testDirectory, "../../..");
const nodeUrl = "http://127.0.0.1:18484";
const nodeSeed = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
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
}

function startHost(environment) {
  const output = [];
  let startupError = null;
  const child = spawn(process.execPath, [
    path.join(repositoryRoot, "services/reference-host-node/src/main.ts"),
  ], {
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

async function waitForHealth(host) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (host.startupError() !== null) throw host.startupError();
    if (host.child.exitCode !== null) {
      assert.fail(`provider exited during startup (${host.child.exitCode})\n${host.text()}`);
    }
    try {
      const response = await fetch(`${nodeUrl}/healthz`, {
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

async function putBlob(digest, bytes, expectedStatus) {
  const response = await fetch(`${nodeUrl}/v0/blobs/${digest}`, {
    method: "PUT",
    body: bytes,
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  const body = Buffer.from(await response.arrayBuffer());
  assert.equal(response.status, expectedStatus, body.toString("utf8"));
  return body;
}

async function readBlob(digest, method, expectedStatus) {
  const response = await fetch(`${nodeUrl}/v0/blobs/${digest}`, {
    method,
    redirect: "error",
    signal: AbortSignal.timeout(10_000),
  });
  const body = Buffer.from(await response.arrayBuffer());
  assert.equal(response.status, expectedStatus, body.toString("utf8"));
  return { body, headers: response.headers };
}

test("direct blob PUT commits exact bytes with closed provider-local attribution and fails closed", {
  timeout: 60_000,
}, async () => {
  run(process.execPath, [
    path.join(repositoryRoot, "services/reference-host-node/scripts/build-wasm.mjs"),
  ], "Ion Core WASM build");

  const temporaryRoot = await mkdtemp(path.join(tmpdir(), "ion-node-blob-storage-"));
  const dataRoot = path.join(temporaryRoot, "data");
  const wasmBinding = path.join(
    repositoryRoot,
    "services/reference-host-node/runtime/ion-wasm/ion_wasm.js",
  );
  let host;
  try {
    host = startHost({
      ION_NODE_PROVIDER_SECRET_HEX: nodeSeed,
      ION_NODE_REFERENCE_DATA: dataRoot,
      ION_NODE_REFERENCE_LISTEN: "127.0.0.1:18484",
      ION_NODE_PUBLIC_ENDPOINT: nodeUrl,
      ION_NODE_WASM_BINDING: wasmBinding,
    });
    await waitForHealth(host);

    const bytes = Buffer.from("exact public blob bytes", "utf8");
    const digest = sha256(bytes);
    const blobPath = path.join(dataRoot, "blobs", digest);
    const attributionPath = `${blobPath}.meta.json`;
    const attribution = Buffer.from(JSON.stringify({
      schema: "ion.provider-blob-attribution/0.1",
      blob_digest: digest,
      provider_admission_id: "open",
    }), "utf8");

    await putBlob(digest, bytes, 201);
    assert.deepEqual(await readFile(blobPath), bytes);
    assert.deepEqual(await readFile(attributionPath), attribution);
    assert.equal((await stat(blobPath)).mode & 0o777, 0o600);
    assert.equal((await stat(attributionPath)).mode & 0o777, 0o600);
    assert.deepEqual((await readBlob(digest, "GET", 200)).body, bytes);
    assert.equal(
      (await readBlob(digest, "HEAD", 200)).headers.get("x-ion-blob-length"),
      String(bytes.length),
    );

    const originalBlobInode = (await stat(blobPath)).ino;
    const originalAttributionInode = (await stat(attributionPath)).ino;
    await putBlob(digest, bytes, 201);
    assert.equal((await stat(blobPath)).ino, originalBlobInode);
    assert.equal((await stat(attributionPath)).ino, originalAttributionInode);

    const blobHardlink = path.join(temporaryRoot, "blob-hardlink");
    await link(blobPath, blobHardlink);
    assert.match((await putBlob(digest, bytes, 409)).toString("utf8"), /stored blob bytes/u);
    assert.match((await readBlob(digest, "GET", 503)).body.toString("utf8"), /blob bytes/u);
    await unlink(blobHardlink);

    const attributionHardlink = path.join(temporaryRoot, "attribution-hardlink");
    await link(attributionPath, attributionHardlink);
    assert.match((await putBlob(digest, bytes, 503)).toString("utf8"), /blob attribution/u);
    await unlink(attributionHardlink);

    const blobSymlinkTarget = path.join(temporaryRoot, "blob-symlink-target");
    await writeFile(blobSymlinkTarget, bytes);
    await unlink(blobPath);
    await symlink(blobSymlinkTarget, blobPath);
    assert.match((await putBlob(digest, bytes, 409)).toString("utf8"), /stored blob bytes/u);
    assert.match((await readBlob(digest, "GET", 503)).body.toString("utf8"), /blob bytes/u);
    await unlink(blobPath);
    await writeFile(blobPath, bytes, { mode: 0o600 });

    const attributionSymlinkTarget = path.join(temporaryRoot, "attribution-symlink-target");
    await writeFile(attributionSymlinkTarget, attribution);
    await unlink(attributionPath);
    await symlink(attributionSymlinkTarget, attributionPath);
    assert.match((await putBlob(digest, bytes, 503)).toString("utf8"), /blob attribution/u);
    await unlink(attributionPath);
    await writeFile(attributionPath, attribution, { mode: 0o600 });

    const corrupted = Buffer.from("corrupted stored bytes", "utf8");
    await writeFile(blobPath, corrupted);
    assert.match((await putBlob(digest, bytes, 409)).toString("utf8"), /stored blob bytes/u);
    await readBlob(digest, "HEAD", 503);
    assert.deepEqual(await readFile(blobPath), corrupted);
    assert.deepEqual(await readFile(attributionPath), attribution);

    await writeFile(blobPath, bytes);
    await unlink(attributionPath);
    assert.match((await putBlob(digest, bytes, 503)).toString("utf8"), /blob attribution/u);
    assert.deepEqual(await readFile(blobPath), bytes);
    await assert.rejects(readFile(attributionPath), { code: "ENOENT" });

    const invalidAttribution = Buffer.from(JSON.stringify({
      schema: "ion.provider-blob-attribution/0.1",
      blob_digest: digest,
      provider_admission_id: "open",
      authority: "invented",
    }), "utf8");
    await writeFile(attributionPath, invalidAttribution);
    assert.match((await putBlob(digest, bytes, 503)).toString("utf8"), /blob attribution/u);
    assert.deepEqual(await readFile(blobPath), bytes);
    assert.deepEqual(await readFile(attributionPath), invalidAttribution);

    const absentBytes = Buffer.from("different bytes", "utf8");
    const absentDigest = sha256(absentBytes);
    assert.match((await putBlob(absentDigest, bytes, 422)).toString("utf8"), /digest mismatch/u);
    await assert.rejects(readFile(path.join(dataRoot, "blobs", absentDigest)), { code: "ENOENT" });
    await assert.rejects(readFile(path.join(dataRoot, "blobs", `${absentDigest}.meta.json`)), {
      code: "ENOENT",
    });

    const orphanBytes = Buffer.from("orphan recovery bytes", "utf8");
    const orphanDigest = sha256(orphanBytes);
    const orphanBlobPath = path.join(dataRoot, "blobs", orphanDigest);
    const orphanAttributionPath = `${orphanBlobPath}.meta.json`;
    const orphanAttribution = Buffer.from("preserve this unexplained sidecar", "utf8");
    await writeFile(orphanAttributionPath, orphanAttribution, { mode: 0o600 });
    assert.match((await putBlob(orphanDigest, orphanBytes, 503)).toString("utf8"), /commit marker/u);
    assert.deepEqual(await readFile(orphanAttributionPath), orphanAttribution);
    await assert.rejects(readFile(orphanBlobPath), { code: "ENOENT" });

    const blobOnlyBytes = Buffer.from("blob without attribution", "utf8");
    const blobOnlyDigest = sha256(blobOnlyBytes);
    const blobOnlyPath = path.join(dataRoot, "blobs", blobOnlyDigest);
    const blobOnlyAttributionPath = `${blobOnlyPath}.meta.json`;
    await writeFile(blobOnlyPath, blobOnlyBytes, { mode: 0o600 });

    await stopHost(host);
    host = startHost({
      ION_NODE_PROVIDER_SECRET_HEX: nodeSeed,
      ION_NODE_REFERENCE_DATA: dataRoot,
      ION_NODE_REFERENCE_LISTEN: "127.0.0.1:18484",
      ION_NODE_PUBLIC_ENDPOINT: nodeUrl,
      ION_NODE_WASM_BINDING: wasmBinding,
    });
    await waitForHealth(host);

    await assert.rejects(readFile(orphanAttributionPath), { code: "ENOENT" });
    await assert.rejects(readFile(orphanBlobPath), { code: "ENOENT" });
    assert.match((await putBlob(blobOnlyDigest, blobOnlyBytes, 503)).toString("utf8"), /blob attribution/u);
    assert.deepEqual(await readFile(blobOnlyPath), blobOnlyBytes);
    await assert.rejects(readFile(blobOnlyAttributionPath), { code: "ENOENT" });
  } finally {
    await stopHost(host);
    await rm(temporaryRoot, { recursive: true, force: true });
  }
});
