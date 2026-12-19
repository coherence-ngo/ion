import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  NODE_NAMESPACE_TRANSACTION_SCHEMA,
  NODE_NAMESPACE_TRANSACTION_STATEMENT,
  NodeNamespaceTransactionManager,
} from "../src/namespace-transaction.ts";

const eventA = "aa".repeat(32);
const eventB = "bb".repeat(32);
const partition = "cc".repeat(32);

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function transactionFile(root, relativePath, previous, bytes, commitRank) {
  return {
    path: join(root, ...relativePath.split("/")),
    previous,
    bytes,
    commitRank,
  };
}

function journalFile(relativePath, previous, target, commitRank) {
  return {
    relative_path: relativePath,
    previous_bytes_hex: previous === null ? null : Buffer.from(previous).toString("hex"),
    target_length: target.byteLength,
    target_sha256: digest(target),
    commit_rank: commitRank,
  };
}

function journal(files, intent = "continuity.import", intentId = "dd".repeat(32)) {
  const ordered = [...files].sort((left, right) => left.commit_rank - right.commit_rank
    || left.relative_path.localeCompare(right.relative_path, "en"));
  return Buffer.from(JSON.stringify({
    schema: NODE_NAMESPACE_TRANSACTION_SCHEMA,
    intent,
    intent_id: intentId,
    files: ordered,
    statement: NODE_NAMESPACE_TRANSACTION_STATEMENT,
  }), "utf8");
}

async function root(label) {
  const value = await fs.mkdtemp(join(tmpdir(), `ion-node-namespace-transaction-${label}-`));
  await fs.mkdir(join(value, "events"), { recursive: true, mode: 0o700 });
  await fs.mkdir(join(value, "ops", "namespace-usage"), { recursive: true, mode: 0o700 });
  return value;
}

async function installJournal(rootPath, bytes) {
  const directory = join(rootPath, "ops", "namespace-transactions");
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  await fs.writeFile(join(directory, "current.json"), bytes, { mode: 0o600 });
}

test("a namespace event transaction commits counters before its hidden event marker and cleans its journal", async () => {
  const dataRoot = await root("commit");
  try {
    const usage = Buffer.from('{"events":1,"retained_bytes":12}', "utf8");
    const metadata = Buffer.from('{"event_id":"candidate"}', "utf8");
    const receipt = Buffer.from('{"receipt":"candidate"}', "utf8");
    const event = Buffer.from([0xa1, 0x01, 0x02]);
    const files = [
      transactionFile(dataRoot, `ops/namespace-usage/${partition}.json`, null, usage, 0),
      transactionFile(dataRoot, `events/${eventA}.meta.json`, null, metadata, 1),
      transactionFile(dataRoot, `events/${eventA}.receipt.json`, null, receipt, 1),
      transactionFile(dataRoot, `events/${eventA}.cbor`, null, event, 2),
    ];
    const manager = new NodeNamespaceTransactionManager(dataRoot);
    await manager.prepare();
    await manager.commit("event.submit", eventA, files);

    for (const file of files) {
      assert.deepEqual(await fs.readFile(file.path), Buffer.from(file.bytes));
    }
    assert.deepEqual(await fs.readdir(join(dataRoot, "ops", "namespace-transactions")), []);
    assert.equal(manager.recoveryRequired, false);
    assert.equal(manager.isPathHidden(files.at(-1).path), false);

    const restarted = new NodeNamespaceTransactionManager(dataRoot);
    await restarted.prepare();
    assert.deepEqual(await fs.readFile(files.at(-1).path), event);
  } finally {
    await fs.rm(dataRoot, { recursive: true, force: true });
  }
});

test("restart resolves the finite partial-or-complete transaction states without exposing a partial import", async () => {
  const phases = ["partial", "complete"];
  for (const phase of phases) {
    const dataRoot = await root(phase);
    try {
      const previousUsage = Buffer.from('{"events":2,"retained_bytes":20}', "utf8");
      const targetUsage = Buffer.from('{"events":4,"retained_bytes":44}', "utf8");
      const metadataA = Buffer.from('{"event":"a"}', "utf8");
      const metadataB = Buffer.from('{"event":"b"}', "utf8");
      const eventBytesA = Buffer.from([0xa1, 0x01, 0x01]);
      const eventBytesB = Buffer.from([0xa1, 0x01, 0x02]);
      const records = [
        journalFile(`events/${eventA}.meta.json`, null, metadataA, 1),
        journalFile(`events/${eventB}.meta.json`, null, metadataB, 1),
        journalFile(`ops/namespace-usage/${partition}.json`, previousUsage, targetUsage, 0),
        journalFile(`events/${eventA}.cbor`, null, eventBytesA, 2),
        journalFile(`events/${eventB}.cbor`, null, eventBytesB, 2),
      ];
      await fs.writeFile(join(dataRoot, "ops", "namespace-usage", `${partition}.json`), targetUsage);
      await fs.writeFile(join(dataRoot, "events", `${eventA}.meta.json`), metadataA);
      await fs.writeFile(join(dataRoot, "events", `${eventB}.meta.json`), metadataB);
      await fs.writeFile(join(dataRoot, "events", `${eventA}.cbor`), eventBytesA);
      if (phase === "complete") {
        await fs.writeFile(join(dataRoot, "events", `${eventB}.cbor`), eventBytesB);
      }
      await installJournal(dataRoot, journal(records));

      const manager = new NodeNamespaceTransactionManager(dataRoot);
      await manager.prepare();
      assert.deepEqual(await fs.readdir(join(dataRoot, "ops", "namespace-transactions")), []);
      if (phase === "complete") {
        assert.deepEqual(
          await fs.readFile(join(dataRoot, "ops", "namespace-usage", `${partition}.json`)),
          targetUsage,
        );
        assert.deepEqual(await fs.readFile(join(dataRoot, "events", `${eventA}.cbor`)), eventBytesA);
        assert.deepEqual(await fs.readFile(join(dataRoot, "events", `${eventB}.cbor`)), eventBytesB);
      } else {
        assert.deepEqual(
          await fs.readFile(join(dataRoot, "ops", "namespace-usage", `${partition}.json`)),
          previousUsage,
        );
        for (const path of [
          `${eventA}.meta.json`, `${eventB}.meta.json`, `${eventA}.cbor`, `${eventB}.cbor`,
        ]) {
          await assert.rejects(fs.readFile(join(dataRoot, "events", path)), { code: "ENOENT" });
        }
      }
    } finally {
      await fs.rm(dataRoot, { recursive: true, force: true });
    }
  }
});

test("a third target state or an out-of-root path freezes recovery without rewriting bytes", async () => {
  const divergentRoot = await root("divergent");
  const escapeRoot = await root("escape");
  try {
    const previous = Buffer.from('{"events":1}', "utf8");
    const target = Buffer.from('{"events":2}', "utf8");
    const third = Buffer.from('{"events":99}', "utf8");
    const usagePath = join(divergentRoot, "ops", "namespace-usage", `${partition}.json`);
    await fs.writeFile(usagePath, third);
    await installJournal(divergentRoot, journal([
      journalFile(`ops/namespace-usage/${partition}.json`, previous, target, 0),
    ]));
    const divergent = new NodeNamespaceTransactionManager(divergentRoot);
    await assert.rejects(divergent.prepare(), /diverged from both exact states/u);
    assert.equal(divergent.recoveryRequired, true);
    assert.deepEqual(await fs.readFile(usagePath), third);
    assert.equal((await fs.readdir(join(divergentRoot, "ops", "namespace-transactions"))).length, 1);

    const outside = join(escapeRoot, "outside.json");
    await fs.writeFile(outside, "unchanged");
    const unsafe = journalFile(`events/${eventA}.meta.json`, null, Buffer.from("safe"), 1);
    unsafe.relative_path = "../outside.json";
    await installJournal(escapeRoot, journal([
      journalFile(
        `ops/namespace-usage/${partition}.json`,
        null,
        Buffer.from('{"events":1}', "utf8"),
        0,
      ),
      unsafe,
    ]));
    const escape = new NodeNamespaceTransactionManager(escapeRoot);
    await assert.rejects(escape.prepare(), /invalid file entry|closed path set/u);
    assert.equal(await fs.readFile(outside, "utf8"), "unchanged");
  } finally {
    await fs.rm(divergentRoot, { recursive: true, force: true });
    await fs.rm(escapeRoot, { recursive: true, force: true });
  }
});

test("startup removes only bounded owned temporaries from every transaction target directory", async () => {
  const dataRoot = await root("temporary-cleanup");
  try {
    const transactionRoot = join(dataRoot, "ops", "namespace-transactions");
    await fs.mkdir(transactionRoot, { mode: 0o700 });
    const temporaryName = ".namespace-transaction.1234.0123456789abcdef.tmp";
    for (const directory of [
      join(dataRoot, "events"),
      join(dataRoot, "ops", "namespace-usage"),
      transactionRoot,
    ]) {
      await fs.writeFile(join(directory, temporaryName), "orphan", { mode: 0o600 });
    }
    await new NodeNamespaceTransactionManager(dataRoot).prepare();
    for (const directory of [
      join(dataRoot, "events"),
      join(dataRoot, "ops", "namespace-usage"),
      transactionRoot,
    ]) {
      await assert.rejects(fs.lstat(join(directory, temporaryName)), { code: "ENOENT" });
    }
  } finally {
    await fs.rm(dataRoot, { recursive: true, force: true });
  }
});

test("startup refuses symlinked store directories and unresolved foreign-host journals", async () => {
  const symlinkRoot = await root("symlink");
  const opsSymlinkRoot = await root("ops-symlink");
  const outside = await fs.mkdtemp(join(tmpdir(), "ion-node-namespace-transaction-outside-"));
  const outsideOps = await fs.mkdtemp(join(tmpdir(), "ion-node-namespace-transaction-ops-outside-"));
  const foreignRoot = await root("foreign");
  try {
    await fs.rm(join(symlinkRoot, "events"), { recursive: true });
    await fs.symlink(outside, join(symlinkRoot, "events"), "dir");
    await assert.rejects(
      new NodeNamespaceTransactionManager(symlinkRoot).prepare(),
      /events directory is not a real directory/u,
    );

    await fs.rm(join(opsSymlinkRoot, "ops"), { recursive: true });
    await fs.symlink(outsideOps, join(opsSymlinkRoot, "ops"), "dir");
    await assert.rejects(
      new NodeNamespaceTransactionManager(opsSymlinkRoot).prepare(),
      /operations directory is not a real directory/u,
    );
    await assert.rejects(fs.lstat(join(outsideOps, "namespace-transactions")), { code: "ENOENT" });

    const rustRoot = join(foreignRoot, "ops", "rust-namespace-transactions");
    await fs.mkdir(rustRoot, { mode: 0o700 });
    await fs.writeFile(join(rustRoot, "pending.json"), "unresolved", { mode: 0o600 });
    await assert.rejects(
      new NodeNamespaceTransactionManager(foreignRoot).prepare(),
      /requires the Rust reference host/u,
    );
  } finally {
    await fs.rm(symlinkRoot, { recursive: true, force: true });
    await fs.rm(opsSymlinkRoot, { recursive: true, force: true });
    await fs.rm(outside, { recursive: true, force: true });
    await fs.rm(outsideOps, { recursive: true, force: true });
    await fs.rm(foreignRoot, { recursive: true, force: true });
  }
});

test("a pre-publication third state latches runtime recovery and leaves no guessed journal", async () => {
  const dataRoot = await root("runtime-third-state");
  try {
    const previous = Buffer.from('{"events":1}', "utf8");
    const target = Buffer.from('{"events":2}', "utf8");
    const third = Buffer.from('{"events":3}', "utf8");
    const usagePath = join(dataRoot, "ops", "namespace-usage", `${partition}.json`);
    await fs.writeFile(usagePath, third);
    const manager = new NodeNamespaceTransactionManager(dataRoot);
    await manager.prepare();
    await assert.rejects(manager.commit("event.submit", eventA, [
      transactionFile(
        dataRoot,
        `ops/namespace-usage/${partition}.json`,
        previous,
        target,
        0,
      ),
    ]), /diverged from both exact states/u);
    assert.equal(manager.recoveryRequired, true);
    assert.deepEqual(await fs.readFile(usagePath), third);
    assert.deepEqual(await fs.readdir(join(dataRoot, "ops", "namespace-transactions")), []);
  } finally {
    await fs.rm(dataRoot, { recursive: true, force: true });
  }
});

test("startup rejects a compact journal whose aggregate target envelope exceeds 64 MiB", async () => {
  const dataRoot = await root("aggregate-target-bound");
  try {
    const records = [journalFile(
      `ops/namespace-usage/${partition}.json`,
      null,
      Buffer.from("usage", "utf8"),
      0,
    )];
    for (let index = 1; index <= 65; index += 1) {
      records.push({
        relative_path: `events/${index.toString(16).padStart(64, "0")}.meta.json`,
        previous_bytes_hex: null,
        target_length: 1024 * 1024,
        target_sha256: digest(Buffer.from(`target-${index}`, "utf8")),
        commit_rank: 1,
      });
    }
    await installJournal(dataRoot, journal(records));
    await assert.rejects(
      new NodeNamespaceTransactionManager(dataRoot).prepare(),
      /aggregate target bytes exceed their bound/u,
    );
  } finally {
    await fs.rm(dataRoot, { recursive: true, force: true });
  }
});
