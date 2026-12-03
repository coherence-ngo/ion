#!/usr/bin/env node

import { createHash } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { resolve } from "node:path";

import { ION_SDK_MAXIMUM_EVENT_INPUT_BYTES } from "@ion-protocol/sdk";
import { loadIonSdk } from "@ion-protocol/sdk/node";

function readBoundedRegularFile(path) {
  const descriptor = openSync(path, "r");
  try {
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile() || metadata.size > ION_SDK_MAXIMUM_EVENT_INPUT_BYTES) {
      throw new Error("input must be a regular file within the SDK event-input ceiling");
    }
    const captured = Buffer.alloc(metadata.size + 1);
    let offset = 0;
    while (offset < captured.byteLength) {
      const count = readSync(descriptor, captured, offset, captured.byteLength - offset, null);
      if (count === 0) break;
      offset += count;
    }
    if (offset !== metadata.size) {
      throw new Error("input changed while it was being captured");
    }
    return new Uint8Array(captured.buffer, captured.byteOffset, metadata.size);
  } finally {
    closeSync(descriptor);
  }
}

function evidenceViewId(bytes) {
  const count = Buffer.alloc(4);
  count.writeUInt32BE(1);
  const length = Buffer.alloc(8);
  length.writeBigUInt64BE(BigInt(bytes.byteLength));
  return createHash("sha256")
    .update(Buffer.from("ion:conformance:evidence-view:v0\0", "utf8"))
    .update(count)
    .update(length)
    .update(createHash("sha256").update(bytes).digest())
    .digest("hex");
}

const inputPath = process.argv[2];
if (inputPath === undefined || process.argv.length !== 3) {
  process.stderr.write("usage: node ion-verify.mjs <exact-event.cbor>\n");
  process.exitCode = 2;
} else {
  const bytes = readBoundedRegularFile(resolve(inputPath));
  const sdk = loadIonSdk();
  const result = sdk.event.verify({
    operation: "event.verify",
    requestLabel: "byo-cli-event-verification",
    input: { label: "event", bytes },
    evidenceViewId: {
      type: "evidence_view_id",
      hex: evidenceViewId(bytes),
    },
  });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}
