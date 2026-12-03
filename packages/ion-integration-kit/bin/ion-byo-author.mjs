#!/usr/bin/env node

import { constants } from "node:fs";
import { open, stat } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { runByoAuthorCeremony } from "../src/byo-author.mjs";

const REQUIRED_KEYS = Object.freeze([
  "--endpoint",
  "--expected-provider-id",
  "--seed-file",
  "--text-file",
  "--authored-at-ms",
  "--output",
]);
const OPTIONAL_KEYS = Object.freeze(["--authorization-file"]);

function fail(message) {
  throw new Error(message);
}

function usage() {
  return [
    "usage: ion-byo-author --endpoint https://provider.example \\",
    "  --expected-provider-id <64-hex ProviderId> \\",
    "  --seed-file <32-byte 0600 custody seed file> \\",
    "  --text-file <UTF-8 publication text file> \\",
    "  --authored-at-ms <non-negative integer> \\",
    "  --output <new JSON result path> \\",
    "  [--authorization-file <bounded admission header value file>]",
    "",
    "The seed file is read once, never logged, and never appears in the result.",
  ].join("\n");
}

function parseArguments(argv) {
  const options = new Map();
  for (let index = 0; index < argv.length; index += 2) {
    const key = argv[index];
    if (!REQUIRED_KEYS.includes(key) && !OPTIONAL_KEYS.includes(key)) fail(usage());
    const value = argv[index + 1];
    if (value === undefined) fail(usage());
    if (options.has(key)) fail(`duplicate option ${key}`);
    options.set(key, value);
  }
  for (const key of REQUIRED_KEYS) {
    if (!options.has(key)) fail(usage());
  }
  if (argv.length !== options.size * 2) fail(usage());
  return options;
}

async function readSecretFile(path, expectedBytes) {
  const resolved = resolve(path);
  let handle;
  try {
    handle = await open(resolved, constants.O_RDONLY | constants.O_NOFOLLOW);
    const info = await handle.stat();
    if (!info.isFile()) fail(`${basename(resolved)} is not a regular file`);
    const mode = info.mode & 0o777;
    if (mode !== 0o600) fail(`${basename(resolved)} must have mode 0600`);
    if (expectedBytes !== undefined && info.size !== expectedBytes) {
      fail(`${basename(resolved)} must contain exactly ${expectedBytes} bytes`);
    }
    if (info.size < 1 || info.size > 4_096) fail(`${basename(resolved)} is outside the bounded size`);
    const bytes = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) fail(`${basename(resolved)} changed while it was read`);
      offset += bytesRead;
    }
    return bytes;
  } finally {
    await handle?.close();
  }
}

async function readNewOutputTarget(path) {
  const resolved = resolve(path);
  if (!isAbsolute(resolved)) fail("output path must be absolute");
  const parent = dirname(resolved);
  const parentInfo = await stat(parent);
  if (!parentInfo.isDirectory()) fail("output parent must be an existing directory");
  try {
    await open(resolved, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if (error?.code === "ENOENT") return resolved;
    throw error;
  }
  fail("output target already exists; refusing to overwrite it");
}

async function writeOutput(path, record) {
  const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    const bytes = Buffer.from(`${JSON.stringify(record, null, 2)}\n`, "utf8");
    const { bytesWritten } = await handle.write(bytes, 0, bytes.byteLength, 0);
    if (bytesWritten !== bytes.byteLength) fail("the result record was not written completely");
  } finally {
    await handle.close();
  }
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const endpoint = options.get("--endpoint");
  try {
    if (new URL(endpoint).protocol !== "https:") {
      fail("remote ceremonies require an https endpoint");
    }
  } catch {
    fail("endpoint must be an absolute https URL");
  }
  if (!/^[0-9a-f]{64}$/u.test(options.get("--expected-provider-id"))) {
    fail("expected provider id must be 64 lowercase hex characters");
  }
  const authoredAtMs = Number(options.get("--authored-at-ms"));
  if (!Number.isSafeInteger(authoredAtMs) || authoredAtMs < 0) {
    fail("authored-at-ms must be a non-negative safe integer");
  }
  const seed = await readSecretFile(options.get("--seed-file"), 32);
  const textBytes = await readSecretFile(options.get("--text-file"));
  const text = new TextDecoder("utf-8", { fatal: true }).decode(textBytes);
  const authorization = options.has("--authorization-file")
    ? (await readSecretFile(options.get("--authorization-file"))).toString("utf8").trim()
    : undefined;
  const output = await readNewOutputTarget(options.get("--output"));

  const record = await runByoAuthorCeremony({
    endpoint,
    expectedProviderId: options.get("--expected-provider-id"),
    seed,
    text,
    authoredAtMs,
    authorizationHeader: authorization,
  });
  await writeOutput(output, record);
  process.stdout.write(
    `BYO author ceremony record: ${join(dirname(output), basename(output))}\n` +
    "Same-project client evidence only; shared laptop/server ownership must be disclosed wherever this record is used.\n",
  );
  seed.fill(0);
}

main().catch((error) => {
  process.stderr.write(`ion-byo-author: ${error instanceof Error ? error.message : "unknown failure"}\n`);
  process.exitCode = 1;
});
