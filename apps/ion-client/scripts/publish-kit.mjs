#!/usr/bin/env node

// A deliberately small transport adapter: it publishes an already-reviewed
// client kit without interpreting or rewriting any signed event bytes.

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { resolve, sep } from "node:path";

const EVENT_ID_DOMAIN = Buffer.from("ion:event:id:v0\0", "utf8");
const DIGEST = /^[0-9a-f]{64}$/u;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_EVENT_BYTES = 65_536;
const MAX_BLOB_BYTES = 10 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_ADMISSION_BYTES = 65_536;
const REQUEST_TIMEOUT_MS = 10_000;

function fail(message) {
  throw new Error(message);
}

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value, expected) {
  return isObject(value)
    && Object.keys(value).length === expected.length
    && expected.every((key) => Object.hasOwn(value, key));
}

function digest(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

async function boundedRegularFile(path, maximum, root) {
  const metadata = await lstat(path);
  if (!metadata.isFile() || metadata.isSymbolicLink() || !Number.isSafeInteger(metadata.size)
      || metadata.size < 1 || metadata.size > maximum) {
    fail(`refusing non-regular, empty, or oversized file: ${path}`);
  }
  const canonical = await realpath(path);
  if (canonical !== root && !canonical.startsWith(`${root}${sep}`)) fail(`file escapes kit root: ${path}`);
  let handle;
  try {
    handle = await open(
      canonical,
      constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0),
    );
    const before = await handle.stat();
    if (!before.isFile() || !Number.isSafeInteger(before.size)
        || before.size < 1 || before.size > maximum) {
      fail(`refusing non-regular, empty, or oversized file: ${path}`);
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
      if (bytesRead === 0) fail(`file changed while it was read: ${path}`);
      offset += bytesRead;
    }
    const after = await handle.stat();
    const trailing = Buffer.alloc(1);
    const { bytesRead: trailingBytes } = await handle.read(trailing, 0, 1, bytes.byteLength);
    if (trailingBytes !== 0
        || after.size !== before.size
        || after.dev !== before.dev
        || after.ino !== before.ino) fail(`file changed while it was read: ${path}`);
    return bytes;
  } finally {
    await handle?.close();
  }
}

async function admissionHeader(pathArgument) {
  const path = resolve(pathArgument);
  let handle;
  try {
    handle = await open(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0),
    );
    const before = await handle.stat();
    if (!before.isFile() || !Number.isSafeInteger(before.size)
        || before.size < 1 || before.size > MAX_ADMISSION_BYTES) {
      fail("admission file must be a bounded regular file");
    }
    if (process.platform !== "win32" && (before.mode & 0o077) !== 0) {
      fail("admission file must not be readable or writable by group or other users");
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
      if (bytesRead === 0) fail("admission file changed while it was read");
      offset += bytesRead;
    }
    const after = await handle.stat();
    const trailing = Buffer.alloc(1);
    const { bytesRead: trailingBytes } = await handle.read(trailing, 0, 1, bytes.byteLength);
    if (trailingBytes !== 0
        || after.size !== before.size
        || after.dev !== before.dev
        || after.ino !== before.ino) fail("admission file changed while it was read");
    let token;
    try {
      token = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      fail("admission file is not deterministic UTF-8 JSON");
    }
    if (!Buffer.from(JSON.stringify(token), "utf8").equals(bytes)
        || !exactKeys(token, ["admission", "bearer_secret_hex"])
        || !exactKeys(token.admission, ["body", "signed_payload_hex", "signature_hex"])
        || !isObject(token.admission.body)
        || typeof token.admission.signed_payload_hex !== "string"
        || token.admission.signed_payload_hex.length < 2
        || token.admission.signed_payload_hex.length > 32_768
        || token.admission.signed_payload_hex.length % 2 !== 0
        || !/^[0-9a-f]+$/u.test(token.admission.signed_payload_hex)
        || typeof token.admission.signature_hex !== "string"
        || !/^[0-9a-f]{128}$/u.test(token.admission.signature_hex)
        || typeof token.bearer_secret_hex !== "string"
        || !/^[0-9a-f]{64}$/u.test(token.bearer_secret_hex)) {
      fail("admission file violates the closed provider token envelope");
    }
    return `Ion-Admission ${bytes.toString("base64url")}`;
  } finally {
    await handle?.close();
  }
}

async function responseJson(response) {
  const declared = response.headers.get("content-length");
  if (declared !== null && (!/^\d+$/u.test(declared) || Number(declared) > MAX_RESPONSE_BYTES)) {
    fail("provider response is oversized");
  }
  const reader = response.body?.getReader();
  if (reader === undefined) fail("provider response body is missing");
  const storage = Buffer.alloc(MAX_RESPONSE_BYTES);
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value.byteLength > MAX_RESPONSE_BYTES - length) {
      await reader.cancel().catch(() => {});
      fail("provider response is oversized");
    }
    storage.set(value, length);
    length += value.byteLength;
  }
  const bytes = storage.subarray(0, length);
  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail("provider returned malformed JSON");
  }
  if (!response.ok) {
    const detail = isObject(value) && typeof value.error === "string"
      && /^[\x20-\x7e]{1,256}$/u.test(value.error)
      ? `: ${value.error}`
      : "";
    fail(`provider rejected publication (${response.status})${detail}`);
  }
  return value;
}

async function main() {
  const [kitArgument, providerArgument, admissionFlag, admissionPath, ...rest] = process.argv.slice(2);
  if (kitArgument === undefined || providerArgument === undefined
      || !((admissionFlag === undefined && admissionPath === undefined)
        || (admissionFlag === "--admission-file" && admissionPath !== undefined))
      || rest.length !== 0) {
    fail("usage: publish-kit.mjs KIT_DIRECTORY PROVIDER_URL [--admission-file FILE]");
  }
  const kitRoot = await realpath(resolve(kitArgument));
  const provider = new URL(providerArgument);
  if (!(["http:", "https:"].includes(provider.protocol)) || provider.username || provider.password
    || provider.search || provider.hash || provider.pathname !== "/") {
    fail("provider URL must be an http(s) origin without credentials, query, or fragment");
  }
  const base = provider.toString().replace(/\/$/u, "");
  const authorization = admissionPath === undefined ? null : await admissionHeader(admissionPath);
  const manifestBytes = await boundedRegularFile(resolve(kitRoot, "manifest.json"), MAX_MANIFEST_BYTES, kitRoot);
  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes));
  } catch {
    fail("kit manifest is malformed JSON");
  }
  if (!isObject(manifest) || manifest.schema_version !== "ion-client-kit/1" || !DIGEST.test(manifest.identity_id)) {
    fail("kit manifest has an unsupported shape");
  }
  if (!Array.isArray(manifest.events) || manifest.events.length < 2 || manifest.events.length > 1024) {
    fail("kit event inventory is outside 2..1024");
  }
  if (!Array.isArray(manifest.blobs) || manifest.blobs.length > 256) fail("kit blob inventory is invalid");

  for (const event of manifest.events) {
    if (!isObject(event) || typeof event.kind !== "string" || !DIGEST.test(event.event_id)
      || event.path !== `events/${event.event_id}.cbor`
      || !(event.predecessor_event_id === null || DIGEST.test(event.predecessor_event_id))) {
      fail("kit contains an invalid event entry");
    }
    const bytes = await boundedRegularFile(resolve(kitRoot, event.path), MAX_EVENT_BYTES, kitRoot);
    if (digest(EVENT_ID_DOMAIN, bytes) !== event.event_id) fail(`event digest mismatch: ${event.event_id}`);
    const headers = { "content-type": "application/ion-event+cbor" };
    if (authorization !== null) headers.authorization = authorization;
    if (event.predecessor_event_id !== null) headers["ion-predecessor-event-id"] = event.predecessor_event_id;
    let result;
    try {
      result = await responseJson(await fetch(`${base}/v0/events`, {
        method: "POST",
        headers,
        body: bytes,
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }));
    } catch (error) {
      fail(`${event.kind} ${event.event_id}: ${error instanceof Error ? error.message : "publication failed"}`);
    }
    if (!isObject(result) || result.event_id !== event.event_id) fail(`provider EventId mismatch: ${event.event_id}`);
  }

  for (const blob of manifest.blobs) {
    if (!isObject(blob) || !DIGEST.test(blob.digest) || blob.path !== `blobs/${blob.digest}`
      || !Number.isSafeInteger(blob.byte_length) || blob.byte_length < 1 || blob.byte_length > MAX_BLOB_BYTES) {
      fail("kit contains an invalid blob entry");
    }
    const bytes = await boundedRegularFile(resolve(kitRoot, blob.path), MAX_BLOB_BYTES, kitRoot);
    if (bytes.byteLength !== blob.byte_length || digest(bytes) !== blob.digest) fail(`blob mismatch: ${blob.digest}`);
    const result = await responseJson(await fetch(`${base}/v0/blobs/${blob.digest}`, {
      method: "PUT",
      headers: {
        "content-type": "application/octet-stream",
        ...(authorization === null ? {} : { authorization }),
      },
      body: bytes,
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    }));
    if (!isObject(result) || result.blob_digest !== blob.digest) fail(`provider blob mismatch: ${blob.digest}`);
  }

  process.stdout.write(`published ${manifest.events.length} exact events and ${manifest.blobs.length} blobs for ${manifest.identity_id}\n`);
}

main().catch((error) => {
  process.stderr.write(`publish-kit: ${error instanceof Error ? error.message : "unknown failure"}\n`);
  process.exitCode = 1;
});
