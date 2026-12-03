#!/usr/bin/env node

// Demo-only authenticated writes. Secret-bearing admission bytes are read from
// a private file and used only as an HTTP header; they never enter argv/output.

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { resolve } from "node:path";

const MAX_ADMISSION_BYTES = 65_536;
const MAX_BLOB_BYTES = 10 * 1024 * 1024;
const MAX_BUNDLE_BYTES = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;
const DIGEST = /^[0-9a-f]{64}$/u;

class SafeFailure extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

function fail(code) {
  throw new SafeFailure(code);
}

function record(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value, expected) {
  return record(value)
    && Object.keys(value).length === expected.length
    && expected.every((key) => Object.hasOwn(value, key));
}

async function boundedFile(path, maximum, code, privateMode = false) {
  let handle;
  try {
    handle = await open(
      resolve(path),
      constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0),
    );
    const before = await handle.stat();
    if (!before.isFile() || !Number.isSafeInteger(before.size)
        || before.size < 1 || before.size > maximum) fail(code);
    if (privateMode && process.platform !== "win32" && (before.mode & 0o077) !== 0) {
      fail("admission_file_permissions");
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(
        bytes,
        offset,
        Math.min(64 * 1024, bytes.byteLength - offset),
        offset,
      );
      if (bytesRead === 0) fail(`${code}_changed`);
      offset += bytesRead;
    }
    const after = await handle.stat();
    const trailing = Buffer.alloc(1);
    const { bytesRead: trailingBytes } = await handle.read(trailing, 0, 1, bytes.byteLength);
    if (trailingBytes !== 0
        || after.size !== before.size
        || after.dev !== before.dev
        || after.ino !== before.ino) fail(`${code}_changed`);
    return bytes;
  } catch (error) {
    if (error instanceof SafeFailure) throw error;
    fail(code);
  } finally {
    await handle?.close();
  }
}

async function authorization(path) {
  const bytes = await boundedFile(path, MAX_ADMISSION_BYTES, "admission_file_invalid", true);
  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail("admission_envelope_invalid");
  }
  if (!Buffer.from(JSON.stringify(value), "utf8").equals(bytes)
      || !exactKeys(value, ["admission", "bearer_secret_hex"])
      || !exactKeys(value.admission, ["body", "signed_payload_hex", "signature_hex"])
      || !record(value.admission.body)
      || typeof value.admission.signed_payload_hex !== "string"
      || value.admission.signed_payload_hex.length < 2
      || value.admission.signed_payload_hex.length > 32_768
      || value.admission.signed_payload_hex.length % 2 !== 0
      || !/^[0-9a-f]+$/u.test(value.admission.signed_payload_hex)
      || typeof value.admission.signature_hex !== "string"
      || !/^[0-9a-f]{128}$/u.test(value.admission.signature_hex)
      || typeof value.bearer_secret_hex !== "string"
      || !/^[0-9a-f]{64}$/u.test(value.bearer_secret_hex)) {
    fail("admission_envelope_invalid");
  }
  return `Ion-Admission ${bytes.toString("base64url")}`;
}

function providerOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    fail("provider_url_invalid");
  }
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1"
      || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    fail("provider_url_invalid");
  }
  return url.toString().replace(/\/$/u, "");
}

function parseFlags(argumentsList, expected) {
  if (argumentsList.length !== expected.length * 2) fail("arguments_invalid");
  const result = new Map();
  for (let index = 0; index < argumentsList.length; index += 2) {
    const key = argumentsList[index];
    const value = argumentsList[index + 1];
    if (!expected.includes(key) || result.has(key) || typeof value !== "string" || value.length < 1) {
      fail("arguments_invalid");
    }
    result.set(key, value);
  }
  if (expected.some((key) => !result.has(key))) fail("arguments_invalid");
  return result;
}

async function responseBytes(response) {
  const declared = response.headers.get("content-length");
  if (declared !== null && (!/^\d+$/u.test(declared) || Number(declared) > MAX_RESPONSE_BYTES)) {
    fail("provider_response_oversized");
  }
  const reader = response.body?.getReader();
  if (reader === undefined) fail("provider_response_invalid");
  const storage = Buffer.alloc(MAX_RESPONSE_BYTES);
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value.byteLength > MAX_RESPONSE_BYTES - length) {
      await reader.cancel().catch(() => {});
      fail("provider_response_oversized");
    }
    storage.set(value, length);
    length += value.byteLength;
  }
  const bytes = storage.subarray(0, length);
  if (bytes.byteLength < 1 || bytes.byteLength > MAX_RESPONSE_BYTES) fail("provider_response_oversized");
  if (response.status !== 201) fail("provider_rejected_request");
  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail("provider_response_invalid");
  }
  if (!Buffer.from(JSON.stringify(value), "utf8").equals(bytes)) fail("provider_response_invalid");
  return { bytes, value };
}

async function writeExclusive(path, bytes) {
  let handle;
  try {
    handle = await open(resolve(path), "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
  } catch (error) {
    if (error?.code === "EEXIST") fail("output_exists");
    if (error instanceof SafeFailure) throw error;
    fail("output_write_failed");
  } finally {
    await handle?.close();
  }
}

async function main() {
  const [operation, ...argumentsList] = process.argv.slice(2);
  const expected = operation === "continuity-import"
    ? ["--provider-url", "--admission-file", "--body-file", "--output"]
    : operation === "blob-put"
      ? ["--provider-url", "--admission-file", "--body-file", "--blob-digest", "--output"]
      : null;
  if (expected === null) fail("arguments_invalid");
  const flags = parseFlags(argumentsList, expected);
  const base = providerOrigin(flags.get("--provider-url"));
  const header = await authorization(flags.get("--admission-file"));
  const maximum = operation === "continuity-import" ? MAX_BUNDLE_BYTES : MAX_BLOB_BYTES;
  const body = await boundedFile(flags.get("--body-file"), maximum, "request_body_invalid");
  let route;
  let contentType;
  let expectedDigest = null;
  if (operation === "continuity-import") {
    route = "/v0/continuity/import";
    contentType = "application/vnd.ion.continuity-bundle+json";
  } else {
    expectedDigest = flags.get("--blob-digest");
    if (!DIGEST.test(expectedDigest)
        || createHash("sha256").update(body).digest("hex") !== expectedDigest) {
      fail("blob_digest_mismatch");
    }
    route = `/v0/blobs/${expectedDigest}`;
    contentType = "application/octet-stream";
  }
  let response;
  try {
    response = await fetch(`${base}${route}`, {
      method: operation === "continuity-import" ? "POST" : "PUT",
      headers: { authorization: header, "content-type": contentType },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch {
    fail("provider_request_failed");
  }
  const result = await responseBytes(response);
  if (operation === "continuity-import") {
    if (!exactKeys(result.value, ["imported_events", "verification", "transport_status"])
        || !Number.isSafeInteger(result.value.imported_events)
        || result.value.imported_events < 1 || result.value.imported_events > 1024
        || result.value.transport_status !== "provisional") {
      fail("provider_response_invalid");
    }
  } else if (!exactKeys(result.value, ["blob_digest", "byte_length", "transport_status"])
      || result.value.blob_digest !== expectedDigest
      || result.value.byte_length !== body.byteLength
      || result.value.transport_status !== "provisional") {
    fail("provider_response_invalid");
  }
  await writeExclusive(flags.get("--output"), result.bytes);
}

main().catch((error) => {
  const code = error instanceof SafeFailure ? error.code : "operation_failed";
  process.stderr.write(`ion-preview-demo-request: ${code}\n`);
  process.exitCode = 1;
});
