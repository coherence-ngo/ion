#!/usr/bin/env node

import { spawn, spawnSync } from "node:child_process";
import {
  constants,
  createReadStream,
  promises as fs,
} from "node:fs";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
} from "node:crypto";
import {
  checkServerIdentity,
  connect as connectTls,
  rootCertificates,
} from "node:tls";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import {
  auditUsage as auditNamespaceUsage,
  verifyPolicy as verifyNamespacePolicy,
} from "../../tools/ion-provider-namespace-boundary/index.mjs";

const RELEASE_VERSION = "0.1.0-alpha.1";
const CADDY_IMAGE = "caddy:2.10.2-alpine";
const LOCAL_STATE_SCHEMA = "ion.community-provider-local-state@0.2";
const TLS_CHECK_SCHEMA = "ion.community-provider-tls-check@0.1";
const TLS_TOPOLOGY_SCHEMA = "ion.community-provider-tls-runtime-topology@0.1";
const PROVIDER_BINDING_SCHEMA = "ion.provider-instance-binding@0.1";
const BACKUP_SCHEMA = "ion.community-provider-backup@0.1";
export const BACKUP_LIMITATIONS = Object.freeze([
  "not an Ion continuity export",
  "not new-provider reconstruction",
  "not a per-community archive or confidentiality boundary",
  "not proof of backup durability or deletion",
  "colocated checksums are unauthenticated; retain an external trusted digest or signature",
]);
const HANDOVER_PLAN_SCHEMA = "ion.community-provider-handover-plan@0.1";
const HANDOVER_CHECK_SCHEMA = "ion.community-provider-handover-check@0.1";
const HANDOVER_SYNTHETIC_CHECK_SCHEMA =
  "ion.community-provider-handover-synthetic-test-check@0.1";
const PROVIDER_ID_DOMAIN = Buffer.from("ion:provider-id:v0\0", "utf8");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const MAX_BACKUP_FILES = 50_000;
const MAX_BACKUP_BYTES = 2 * 1024 * 1024 * 1024;
const MAX_BACKUP_DEPTH = 32;
const MAX_BACKUP_DIRECTORIES = 10_000;
const MAX_BACKUP_DIRECTORY_ENTRIES = 50_000;
const MAX_PUBLIC_STATE_BYTES = 64 * 1024;
const MAX_PROVIDER_BINDING_BYTES = 4 * 1024;
const MAX_BACKUP_MANIFEST_BYTES = 64 * 1024;
const MAX_BACKUP_CHECKSUM_BYTES = 16 * 1024 * 1024;
const MAX_BUILD_INPUT_FILES = 2_000;
const MAX_BUILD_INPUT_BYTES = 128 * 1024 * 1024;
const MAX_MAINTENANCE_INPUT_BYTES = 64 * 1024;
const MAX_RUNTIME_OBSERVATION_BYTES = 8 * 1024;
const MAX_DEPLOYMENT_OBSERVATION_BYTES = 256 * 1024;
const MAX_TLS_STATE_FILE_BYTES = 64 * 1024;
const MAX_TLS_LEAF_DER_BYTES = 64 * 1024;
const MAX_HANDOVER_PLAN_BYTES = 16 * 1024;
const MAX_NAMESPACE_POLICY_BYTES = 64 * 1024;
const MAX_NAMESPACE_USAGE_BYTES = 16 * 1024;
const MAX_NAMESPACE_ALLOCATIONS = 256;
const MAINTENANCE_SUBPROCESS_TIMEOUT_MS = 20_000;
const MAX_BACKUP_AGE_MS = 7 * 24 * 60 * 60 * 1_000;
const MAX_LIFECYCLE_AGE_MS = 2 * 24 * 60 * 60 * 1_000;
const LOCAL_CERTIFICATE_RENEWAL_HORIZON_MS = 60 * 60 * 1_000;
const PUBLIC_CERTIFICATE_RENEWAL_HORIZON_MS = 7 * 24 * 60 * 60 * 1_000;
const MAX_TLS_OBSERVATION_SKEW_MS = 5 * 60 * 1_000;
const TLS_CONNECT_TIMEOUT_MS = 10_000;
const MAX_HANDOVER_OBSERVATION_SKEW_MS = 5 * 60 * 1_000;
const LOCK_READY = "ION_DATA_ROOT_LOCK_READY";
const scriptPath = fileURLToPath(import.meta.url);
const deploymentRoot = dirname(scriptPath);
const repositoryRoot = resolve(deploymentRoot, "../..");
const referenceHostRoot = join(repositoryRoot, "services/reference-host");
const ionCoreRoot = join(repositoryRoot, "crates/ion-core");
const composePath = join(deploymentRoot, "compose.yaml");

function fail(message) {
  throw new Error(message);
}

function exactKeys(value, keys, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail(`${label} must be an object`);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail(`${label} has an unsupported shape`);
  }
}

function parseOptions(arguments_) {
  const options = new Map();
  for (let index = 0; index < arguments_.length; index += 1) {
    const name = arguments_[index];
    if (!name.startsWith("--") || options.has(name)) fail(`invalid or duplicate option: ${name}`);
    if (["--confirm-empty-provider-data", "--confirm-stop"].includes(name)) {
      options.set(name, true);
      continue;
    }
    const value = arguments_[index + 1];
    if (value === undefined || value.startsWith("--")) fail(`missing value for ${name}`);
    options.set(name, value);
    index += 1;
  }
  return options;
}

function onlyOptions(options, permitted) {
  for (const name of options.keys()) if (!permitted.includes(name)) fail(`unsupported option: ${name}`);
}

function requiredOption(options, name) {
  const value = options.get(name);
  if (typeof value !== "string" || value.length === 0) fail(`${name} is required`);
  return value;
}

function safeIntegerOption(value, name) {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    fail(`${name} must be a canonical non-negative integer`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) fail(`${name} exceeds the safe integer bound`);
  return parsed;
}

function exactProviderId(value, label) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/u.test(value)) {
    fail(`${label} must be one exact lowercase-hex ProviderId`);
  }
  return value;
}

function requireProviderConfirmation(publicState, confirmation, operation) {
  const confirmed = exactProviderId(confirmation, `${operation} confirmation`);
  if (confirmed !== publicState.provider_id) {
    fail(`${operation} confirmation does not match the initialized ProviderId`);
  }
}

function safeStatePath(value) {
  const state = resolve(value);
  if (state === resolve(sep) || state === resolve(homedir()) || state.length < 8) {
    fail("refusing a broad state directory");
  }
  if (/[\0\r\n$]/u.test(state)) fail("state directory contains unsupported characters");
  return state;
}

function pathWithin(parent, child) {
  const path = relative(parent, child);
  return path === "" || (!path.startsWith(`..${sep}`) && path !== ".." && !isAbsolute(path));
}

async function realDirectory(path, label) {
  const stat = await fs.lstat(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) fail(`${label} must be a real directory`);
  return stat;
}

async function writeNew(path, bytes, mode = 0o600) {
  const handle = await fs.open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, mode);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeAtomic(path, bytes, mode = 0o600) {
  const temporary = `${path}.new`;
  const handle = await fs.open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, mode);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  await fs.rename(temporary, path);
}

async function readPrivateSeed(path) {
  if (constants.O_NOFOLLOW === undefined && (await fs.lstat(path)).isSymbolicLink()) {
    fail("provider seed must not be a symbolic link");
  }
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(path, flags);
  let bytes;
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size !== 32) fail("provider seed must be a 32-byte regular file");
    if (stat.nlink !== 1) fail("provider seed must not have multiple hard links");
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
      fail("provider seed must deny every group and other permission");
    }
    bytes = await handle.readFile();
    if (bytes.byteLength !== 32) fail("provider seed changed while being read");
    return bytes;
  } catch (error) {
    bytes?.fill(0);
    throw error;
  } finally {
    await handle.close();
  }
}

async function readBoundedRegularFile(path, maximum, label) {
  if (constants.O_NOFOLLOW === undefined && (await fs.lstat(path)).isSymbolicLink()) {
    fail(`${label} must not be a symbolic link`);
  }
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(path, flags);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maximum) fail(`${label} must be a bounded regular file`);
    const bytes = await handle.readFile();
    if (bytes.byteLength !== stat.size || bytes.byteLength > maximum) {
      fail(`${label} changed while being read`);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

function parseClosedJsonBytes(bytes, maximum, label) {
  if (!Buffer.isBuffer(bytes) || bytes.byteLength === 0 || bytes.byteLength > maximum) {
    fail(`${label} exceeds its byte bound`);
  }
  let value;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch {
    fail(`${label} is not JSON`);
  }
  const text = bytes.toString("utf8");
  const compact = JSON.stringify(value);
  const pretty = `${JSON.stringify(value, null, 2)}\n`;
  if (text !== compact && text !== `${compact}\n` && text !== pretty) {
    fail(`${label} is not deterministic JSON`);
  }
  return value;
}

async function readClosedJson(path, maximum, label) {
  return parseClosedJsonBytes(
    await readBoundedRegularFile(path, maximum, label),
    maximum,
    label,
  );
}

async function canonicalRealDirectory(value, label) {
  const absolute = safeStatePath(value);
  let direct;
  let canonical;
  try {
    direct = await fs.lstat(absolute);
    canonical = await fs.realpath(absolute);
  } catch {
    fail(`${label} must be an existing real directory`);
  }
  if (!direct.isDirectory() || direct.isSymbolicLink() || canonical !== absolute) {
    fail(`${label} must use its canonical path without a symlink alias`);
  }
  return canonical;
}

async function canonicalRestrictiveDirectory(value, label) {
  const canonical = await canonicalRealDirectory(value, label);
  const stat = await fs.lstat(canonical);
  if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
    fail(`${label} must deny every group and other permission`);
  }
  return canonical;
}

async function canonicalRestrictiveFile(value, label) {
  const absolute = resolve(value);
  let direct;
  let canonical;
  try {
    direct = await fs.lstat(absolute);
    canonical = await fs.realpath(absolute);
  } catch {
    fail(`${label} must be an existing regular file`);
  }
  if (!direct.isFile() || direct.isSymbolicLink() || direct.nlink !== 1 || canonical !== absolute) {
    fail(`${label} must be a single-link regular file at its canonical path`);
  }
  if (process.platform !== "win32" && (direct.mode & 0o077) !== 0) {
    fail(`${label} must deny every group and other permission`);
  }
  return canonical;
}

async function readRestrictiveFile(path, maximum, label) {
  const before = await fs.lstat(path);
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let handle;
  try {
    handle = await fs.open(path, flags);
    const opened = await handle.stat();
    if (!opened.isFile() || opened.nlink !== 1 || opened.size < 1 || opened.size > maximum
        || opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size
        || (process.platform !== "win32" && (opened.mode & 0o077) !== 0)) {
      fail(`${label} changed or violates its restrictive file boundary`);
    }
    const bytes = await handle.readFile();
    const after = await handle.stat();
    if (bytes.byteLength !== opened.size || after.dev !== opened.dev || after.ino !== opened.ino
        || after.size !== opened.size || after.nlink !== 1) {
      fail(`${label} changed while being read`);
    }
    return bytes;
  } finally {
    await handle?.close();
  }
}

function sameFileVersion(left, right) {
  return left.dev === right.dev
    && left.ino === right.ino
    && left.size === right.size
    && left.nlink === right.nlink
    && left.mode === right.mode
    && left.mtimeMs === right.mtimeMs
    && left.ctimeMs === right.ctimeMs;
}

async function readPositionedFileVersion(path, maximum, label) {
  const before = await fs.lstat(path);
  const canonical = await fs.realpath(path);
  if (canonical !== path || !before.isFile() || before.isSymbolicLink() || before.nlink !== 1
      || before.size < 1 || before.size > maximum
      || (process.platform !== "win32" && (before.mode & 0o077) !== 0)) {
    fail(`${label} must be a restrictive state-bound single-link regular file`);
  }
  const handle = await fs.open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const opened = await handle.stat();
    if (!sameFileVersion(before, opened) || !opened.isFile()) {
      fail(`${label} changed before it was opened`);
    }
    const bytes = Buffer.alloc(opened.size);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) fail(`${label} changed while it was read`);
      offset += bytesRead;
    }
    const after = await handle.stat();
    const pathAfter = await fs.lstat(path);
    if (!sameFileVersion(opened, after) || !sameFileVersion(after, pathAfter)) {
      fail(`${label} changed while it was read`);
    }
    return Object.freeze({ bytes, stat: after });
  } finally {
    await handle.close();
  }
}

export async function readStateBoundSingleLinkFile(state, relativePath, maximum, label) {
  const canonicalState = await canonicalRestrictiveDirectory(state, `${label} state`);
  const expected = join(canonicalState, relativePath);
  if (!pathWithin(canonicalState, expected)) fail(`${label} escaped its state root`);
  const first = await readPositionedFileVersion(expected, maximum, label);
  const second = await readPositionedFileVersion(expected, maximum, label);
  if (!sameFileVersion(first.stat, second.stat) || !first.bytes.equals(second.bytes)) {
    fail(`${label} changed across stable reads`);
  }
  return first.bytes;
}

export async function resolveMaintenancePaths(stateValue, backupValue, expectationValue) {
  const state = await canonicalRealDirectory(stateValue, "maintenance state");
  const backup = await canonicalRealDirectory(backupValue, "maintenance backup");
  const expectation = await canonicalRestrictiveFile(
    expectationValue,
    "monitor expectation",
  );
  if (pathWithin(state, backup) || pathWithin(backup, state)) {
    fail("maintenance backup and live state must be separate canonical trees");
  }
  if (pathWithin(state, expectation) || pathWithin(backup, expectation)) {
    fail("monitor expectation must be outside live state and backup trees");
  }
  return Object.freeze({ state, backup, expectation });
}

export async function resolveHandoverPaths(
  recipientStateValue,
  outgoingStateValue,
  backupValue,
  planValue,
) {
  const recipientState = await canonicalRestrictiveDirectory(
    recipientStateValue,
    "handover recipient state",
  );
  const outgoingState = await canonicalRestrictiveDirectory(
    outgoingStateValue,
    "handover outgoing state",
  );
  const backup = await canonicalRestrictiveDirectory(backupValue, "handover backup");
  const plan = await canonicalRestrictiveFile(planValue, "handover plan");
  const directories = [recipientState, outgoingState, backup];
  for (let left = 0; left < directories.length; left += 1) {
    for (let right = left + 1; right < directories.length; right += 1) {
      if (pathWithin(directories[left], directories[right])
          || pathWithin(directories[right], directories[left])) {
        fail("handover state and backup roots must be distinct non-nested canonical trees");
      }
    }
  }
  if (directories.some((directory) => pathWithin(directory, plan))) {
    fail("handover plan must be outside state and backup trees");
  }
  return Object.freeze({ recipientState, outgoingState, backup, plan });
}

export function deriveProviderIdentity(seed) {
  if (!Buffer.isBuffer(seed) || seed.byteLength !== 32) fail("provider seed must be 32 bytes");
  const privateKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const encoded = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  if (!Buffer.isBuffer(encoded)
      || encoded.byteLength !== ED25519_SPKI_PREFIX.byteLength + 32
      || !encoded.subarray(0, ED25519_SPKI_PREFIX.byteLength).equals(ED25519_SPKI_PREFIX)) {
    fail("runtime returned an unexpected Ed25519 public key");
  }
  const publicKey = encoded.subarray(ED25519_SPKI_PREFIX.byteLength);
  return {
    provider_id: providerIdFromPublicKey(publicKey),
    provider_public_key_hex: publicKey.toString("hex"),
  };
}

function providerIdFromPublicKey(publicKey) {
  if (!Buffer.isBuffer(publicKey) || publicKey.byteLength !== 32) {
    fail("provider public key must be exactly 32 bytes");
  }
  return createHash("sha256").update(PROVIDER_ID_DOMAIN).update(publicKey).digest("hex");
}

function sourceRevision() {
  const archiveCommit = "$Format:%H$";
  if (/^[0-9a-f]{40}$/u.test(archiveCommit)) return `${archiveCommit}-archive`;

  // An empty prefix identifies this directory as the Git root. An unpacked
  // source tree may live inside a different project's worktree.
  const revision = spawnSync("git", [
    "-C", repositoryRoot, "rev-parse", "--show-prefix", "HEAD", "HEAD:deploy/community-pilot/operator.mjs",
  ], { encoding: "utf8" });
  const head = revision.status === 0 && /^\n([0-9a-f]{40})\n[0-9a-f]{40}\n$/u.exec(revision.stdout);
  if (!head) return "unrecorded";
  const dirty = spawnSync("git", [
    "-C", repositoryRoot, "status", "--porcelain", "--untracked-files=all", "--",
    "services/reference-host", "crates/ion-core",
  ], { encoding: "utf8" });
  if (dirty.status !== 0) return `${head[1]}-worktree-status-unavailable`;
  return `${head[1]}${dirty.stdout.trim() !== "" ? "-worktree" : ""}`;
}

async function collectBuildTree(root, prefix, records) {
  await realDirectory(root, `${prefix} build-input directory`);
  async function visit(directory, relativeDirectory) {
    const entries = await fs.readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name, "en"));
    for (const entry of entries) {
      if (entry.name.includes("\0")) fail("build input contains an unsupported filename");
      const absolute = join(directory, entry.name);
      const relativePath = `${relativeDirectory}/${entry.name}`;
      const stat = await fs.lstat(absolute);
      if (stat.isSymbolicLink()) fail(`build input refuses symbolic link ${relativePath}`);
      if (stat.isDirectory()) {
        records.push({ kind: "directory", path: `${relativePath}/`, bytes: Buffer.alloc(0) });
        await visit(absolute, relativePath);
      } else if (stat.isFile()) {
        if (stat.nlink !== 1) fail(`build input refuses multiply linked file ${relativePath}`);
        const bytes = await readBoundedRegularFile(
          absolute,
          MAX_BUILD_INPUT_BYTES,
          `build input ${relativePath}`,
        );
        records.push({ kind: "file", path: relativePath, bytes });
      } else {
        fail(`build input refuses special entry ${relativePath}`);
      }
      if (records.length > MAX_BUILD_INPUT_FILES) fail("build input exceeds its file-count bound");
    }
  }
  records.push({ kind: "directory", path: `${prefix}/`, bytes: Buffer.alloc(0) });
  await visit(root, prefix);
}

export async function buildInputReceipt() {
  const records = [];
  for (const name of [
    ".dockerignore", "Cargo.lock", "Cargo.toml", "Dockerfile", "docker-workspace.Cargo.toml",
  ]) {
    const bytes = await readBoundedRegularFile(
      join(referenceHostRoot, name),
      MAX_BUILD_INPUT_BYTES,
      `reference-host build input ${name}`,
    );
    records.push({ kind: "file", path: `reference-host/${name}`, bytes });
  }
  await collectBuildTree(join(referenceHostRoot, "src"), "reference-host/src", records);
  await collectBuildTree(ionCoreRoot, "ion-core", records);
  records.sort((left, right) => left.path.localeCompare(right.path, "en"));
  let total = 0;
  const hash = createHash("sha256").update("ion:community-provider-build-inputs:v0\0");
  for (const record of records) {
    total += record.bytes.byteLength;
    if (total > MAX_BUILD_INPUT_BYTES) fail("build input exceeds its aggregate byte bound");
    const heading = Buffer.from(`${record.kind}\0${record.path}\0${record.bytes.byteLength}\0`, "utf8");
    hash.update(heading).update(record.bytes);
  }
  return {
    schema: "ion.community-provider-build-inputs@0.1",
    sha256: hash.digest("hex"),
    file_count: records.filter((record) => record.kind === "file").length,
    byte_length: total,
  };
}

function dotenv(value) {
  if (/\0|\r|\n|\$/u.test(value)) fail("configuration value contains unsupported characters");
  return JSON.stringify(value);
}

function validateOperationalLabel(value, label) {
  if (typeof value !== "string"
      || value.length < 1
      || value.length > 96
      || !/^[\x20-\x7e]+$/u.test(value)
      || /["\\$]/u.test(value)) {
    fail(`${label} must be 1-96 printable ASCII characters without quote, backslash, or dollar`);
  }
  return value;
}

function validateOperatorLabel(label) {
  return validateOperationalLabel(label, "operator label");
}

function validatePublicHostname(hostname) {
  if (hostname.length > 253
      || hostname !== hostname.toLowerCase()
      || !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/u.test(hostname)) {
    fail("public TLS requires a lowercase DNS hostname, not localhost or an IP address");
  }
}

function validateCanonicalPublicEndpoint(value, tlsMode) {
  if (typeof value !== "string") fail("provider public endpoint must be a canonical HTTPS origin");
  let endpoint;
  try {
    endpoint = new URL(value);
  } catch {
    fail("provider public endpoint must be a canonical HTTPS origin");
  }
  if (endpoint.protocol !== "https:"
      || endpoint.username !== ""
      || endpoint.password !== ""
      || endpoint.pathname !== "/"
      || endpoint.search !== ""
      || endpoint.hash !== "") {
    fail("provider public endpoint must be a canonical HTTPS origin");
  }
  if (tlsMode === "local") {
    if (value !== "https://localhost:8443"
        || endpoint.hostname !== "localhost"
        || endpoint.port !== "8443") {
      fail("local TLS endpoint must be exactly https://localhost:8443");
    }
  } else {
    validatePublicHostname(endpoint.hostname);
    if (endpoint.port !== "" || value !== `https://${endpoint.hostname}`) {
      fail("public TLS endpoint must be one canonical default-port HTTPS origin");
    }
  }
  return endpoint;
}

function certificateRenewalHorizonMs(tlsMode) {
  if (tlsMode === "local") return LOCAL_CERTIFICATE_RENEWAL_HORIZON_MS;
  if (tlsMode === "public") return PUBLIC_CERTIFICATE_RENEWAL_HORIZON_MS;
  fail("provider TLS mode has no supported certificate renewal horizon");
}

function caddyCommon() {
  return `\n\tencode zstd gzip\n\theader {\n\t\t-Server\n\t\tX-Content-Type-Options nosniff\n\t\tReferrer-Policy no-referrer\n\t}\n\treverse_proxy provider:8080\n`;
}

function caddyConfiguration(tlsMode, hostname, acmeEmail) {
  if (tlsMode === "local") {
    return `# Local construction mode: Caddy issues an internal certificate.\n# Trusting its local CA does not establish a public operator identity.\n{\n\tadmin 127.0.0.1:2019\n\thttp_port 8080\n\thttps_port 8443\n}\nhttps://localhost:8443 {\n\ttls internal${caddyCommon()}}\n`;
  }
  const email = acmeEmail === null ? "" : `\n\temail ${acmeEmail}`;
  return `# Public-certificate candidate. Successful ACME issuance and endpoint\n# operation must be verified externally before any public claim.\n{\n\tadmin 127.0.0.1:2019\n\thttp_port 8080\n\thttps_port 8443\n\tauto_https disable_redirects${email}\n}\nhttp://${hostname}:8080 {\n\tredir https://${hostname}{uri} permanent\n}\nhttps://${hostname}:8443 {\n\theader Strict-Transport-Security "max-age=31536000; includeSubDomains"${caddyCommon()}}\n`;
}

export async function initState(options) {
  const state = safeStatePath(options.state);
  const initialBuildInputs = await buildInputReceipt();
  const providerSecretSource = options.providerSecretSource ?? null;
  const confirmProviderId = options.confirmProviderId ?? null;
  if (providerSecretSource === null && confirmProviderId !== null) {
    fail("--confirm-provider-id is only valid when importing an existing provider seed");
  }
  if (providerSecretSource !== null && confirmProviderId === null) {
    fail("provider seed import requires --confirm-provider-id");
  }
  if (confirmProviderId !== null) {
    exactProviderId(confirmProviderId, "provider seed import confirmation");
  }
  let seed;
  if (providerSecretSource === null) {
    seed = randomBytes(32);
  } else {
    const source = resolve(providerSecretSource);
    if (pathWithin(state, source)) {
      fail("provider recovery seed source must be outside the new state directory");
    }
    seed = await readPrivateSeed(source);
  }
  try {
    const identity = deriveProviderIdentity(seed);
    if (confirmProviderId !== null && confirmProviderId !== identity.provider_id) {
      fail("provider seed import confirmation does not match the derived ProviderId");
    }
    const tlsMode = options.tlsMode;
    if (!["local", "public"].includes(tlsMode)) fail("TLS mode must be local or public");
    validateOperatorLabel(options.operatorLabel);
    validateOperationalLabel(options.certificateOwnerLabel, "certificate owner label");
    validateOperationalLabel(
      options.certificateExpiryResponsibilityLabel,
      "certificate expiry responsibility label",
    );
    let hostname;
    let publicEndpoint;
    let httpBind;
    let httpsBind;
    if (tlsMode === "local") {
      if (options.hostname !== null && options.hostname !== "localhost") {
        fail("local TLS hostname is localhost");
      }
      hostname = "localhost";
      publicEndpoint = "https://localhost:8443";
      httpBind = "127.0.0.1:8081";
      httpsBind = "127.0.0.1:8443";
    } else {
      hostname = options.hostname ?? fail("--hostname is required for public TLS");
      validatePublicHostname(hostname);
      if (options.acmeEmail !== null
          && (options.acmeEmail.length > 254
            || !/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$/u.test(options.acmeEmail))) {
        fail("ACME email is malformed");
      }
      publicEndpoint = `https://${hostname}`;
      httpBind = "0.0.0.0:80";
      httpsBind = "0.0.0.0:443";
    }

    await fs.mkdir(state, { mode: 0o700 });
    for (const directory of [
      "config", "locks", "provider", "public", "secrets", "tls", "tls/data", "tls/config",
    ]) {
      await fs.mkdir(join(state, directory), { mode: 0o700 });
    }
    await writeNew(join(state, "locks/provider.lock"), Buffer.alloc(0), 0o600);

    await writeNew(join(state, "secrets/provider.seed"), seed, 0o600);

    const revision = sourceRevision();
    const uid = typeof process.getuid === "function" ? String(process.getuid()) : "65532";
    const gid = typeof process.getgid === "function" ? String(process.getgid()) : "65532";
    const project = `ion-provider-${identity.provider_id.slice(0, 12)}`;
    const environment = [
      ["ION_RELEASE_VERSION", RELEASE_VERSION],
      ["ION_SOURCE_REVISION", revision],
      ["ION_BUILD_CONTEXT_SHA256", initialBuildInputs.sha256],
      ["ION_PROVIDER_IMAGE", `ion-community-provider:${RELEASE_VERSION}-${identity.provider_id}`],
      ["ION_CADDY_IMAGE", CADDY_IMAGE],
      ["ION_COMPOSE_PROJECT", project],
      ["ION_STATE_DIR", state],
      ["ION_PROVIDER_UID", uid],
      ["ION_PROVIDER_GID", gid],
      ["ION_OPERATOR_LABEL", options.operatorLabel],
      ["ION_PUBLIC_ENDPOINT", publicEndpoint],
      ["ION_TLS_HTTP_BIND", httpBind],
      ["ION_TLS_HTTPS_BIND", httpsBind],
    ].map(([key, value]) => `${key}=${dotenv(value)}`).join("\n") + "\n";
    await writeNew(join(state, ".env"), environment, 0o600);
    await writeNew(
      join(state, "config/Caddyfile"),
      caddyConfiguration(tlsMode, hostname, options.acmeEmail),
      0o600,
    );
    const publicState = {
      schema: LOCAL_STATE_SCHEMA,
      release_version: RELEASE_VERSION,
      source_revision: revision,
      provider_id: identity.provider_id,
      provider_public_key_hex: identity.provider_public_key_hex,
      operator_label: options.operatorLabel,
      tls_mode: tlsMode,
      public_endpoint: publicEndpoint,
      certificate_owner_label: options.certificateOwnerLabel,
      certificate_expiry_responsibility_label: options.certificateExpiryResponsibilityLabel,
      certificate_renewal_horizon_ms: certificateRenewalHorizonMs(tlsMode),
      provider_secret_recovery: "separate protected custody required; not included in data backups",
      tls_secret_recovery: "separate proxy state; not available to the provider container",
      evidence_state: "constructed_not_operated",
    };
    await writeNew(
      join(state, "public/provider.json"),
      `${JSON.stringify(publicState, null, 2)}\n`,
      0o600,
    );
    return publicState;
  } finally {
    seed.fill(0);
  }
}

async function readPublicStateRecord(state) {
  await realDirectory(state, "state directory");
  const path = join(state, "public/provider.json");
  const bytes = await readBoundedRegularFile(
    path,
    MAX_PUBLIC_STATE_BYTES,
    "provider state",
  );
  const value = parseClosedJsonBytes(bytes, MAX_PUBLIC_STATE_BYTES, "provider state");
  exactKeys(value, [
    "schema", "release_version", "source_revision", "provider_id",
    "provider_public_key_hex", "operator_label", "tls_mode", "public_endpoint",
    "certificate_owner_label", "certificate_expiry_responsibility_label",
    "certificate_renewal_horizon_ms",
    "provider_secret_recovery", "tls_secret_recovery", "evidence_state",
  ], "provider state");
  if (value.schema !== LOCAL_STATE_SCHEMA
      || value.release_version !== RELEASE_VERSION
      || !/^(?:[0-9a-f]{40}(?:-archive|-worktree|-worktree-status-unavailable)?|unrecorded)$/u
        .test(value.source_revision)
      || !/^[0-9a-f]{64}$/u.test(value.provider_id)
      || !/^[0-9a-f]{64}$/u.test(value.provider_public_key_hex)
      || typeof value.operator_label !== "string"
      || !["local", "public"].includes(value.tls_mode)) {
    fail("provider state is invalid or unsupported");
  }
  if (value.certificate_renewal_horizon_ms !== certificateRenewalHorizonMs(value.tls_mode)) {
    fail("provider state certificate renewal horizon differs from its TLS mode");
  }
  validateOperatorLabel(value.operator_label);
  validateOperationalLabel(value.certificate_owner_label, "certificate owner label");
  validateOperationalLabel(
    value.certificate_expiry_responsibility_label,
    "certificate expiry responsibility label",
  );
  validateCanonicalPublicEndpoint(value.public_endpoint, value.tls_mode);
  const seed = await readPrivateSeed(join(state, "secrets/provider.seed"));
  let derived;
  try {
    derived = deriveProviderIdentity(seed);
  } finally {
    seed.fill(0);
  }
  if (derived.provider_id !== value.provider_id
      || derived.provider_public_key_hex !== value.provider_public_key_hex) {
    fail("provider recovery seed does not match the initialized ProviderId");
  }
  return Object.freeze({
    publicState: value,
    bytes,
    sha256: sha256Bytes(bytes),
  });
}

async function readPublicState(state) {
  return (await readPublicStateRecord(state)).publicState;
}

function run(command, arguments_, options = {}) {
  const result = spawnSync(command, arguments_, {
    cwd: options.cwd ?? repositoryRoot,
    env: options.env ?? process.env,
    encoding: "utf8",
    stdio: options.capture ? ["ignore", "pipe", "pipe"] : "inherit",
  });
  if (result.error) fail(`${command} could not run: ${result.error.message}`);
  if (result.status !== 0) {
    const detail = options.capture ? (result.stderr || result.stdout).trim() : "";
    fail(`${options.label ?? command} failed${detail === "" ? "" : `: ${detail}`}`);
  }
  return options.capture ? result.stdout : "";
}

function composeArguments(state, tail) {
  return [
    "compose", "--env-file", join(state, ".env"), "--file", composePath, ...tail,
  ];
}

function composeEnvironment(overrides = {}) {
  const environment = { ...process.env };
  for (const name of Object.keys(environment)) {
    if (name.startsWith("ION_")) delete environment[name];
  }
  return { ...environment, ...overrides };
}

function runCompose(state, tail, options = {}) {
  return run("docker", composeArguments(state, tail), {
    ...options,
    env: options.env ?? composeEnvironment(),
    label: options.label ?? "Docker Compose",
  });
}

function runBoundedCapture(
  command,
  arguments_,
  label,
  environment = process.env,
  maximum = MAX_RUNTIME_OBSERVATION_BYTES,
) {
  const result = spawnSync(command, arguments_, {
    cwd: repositoryRoot,
    env: environment,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: MAINTENANCE_SUBPROCESS_TIMEOUT_MS,
    maxBuffer: maximum,
  });
  if (result.error !== undefined || result.status !== 0 || result.signal !== null) {
    fail(`${label} unavailable or failed`);
  }
  if (Buffer.byteLength(result.stdout, "utf8") > maximum) {
    fail(`${label} exceeded its output bound`);
  }
  return result.stdout;
}

async function readDeploymentIdentity(state, publicState) {
  const bytes = await readBoundedRegularFile(
    join(state, ".env"),
    MAX_MAINTENANCE_INPUT_BYTES,
    "deployment environment",
  );
  const values = new Map();
  for (const line of bytes.toString("utf8").split("\n")) {
    if (line === "") continue;
    const match = /^([A-Z][A-Z0-9_]*)=(.+)$/u.exec(line);
    if (match === null || values.has(match[1])) fail("deployment environment is malformed");
    let value;
    try {
      value = JSON.parse(match[2]);
    } catch {
      fail("deployment environment is malformed");
    }
    if (typeof value !== "string" || /[\0\r\n]/u.test(value)) {
      fail("deployment environment is malformed");
    }
    values.set(match[1], value);
  }
  const image = values.get("ION_PROVIDER_IMAGE");
  const project = values.get("ION_COMPOSE_PROJECT");
  const expectedNames = [
    "ION_RELEASE_VERSION", "ION_SOURCE_REVISION", "ION_BUILD_CONTEXT_SHA256",
    "ION_PROVIDER_IMAGE", "ION_CADDY_IMAGE", "ION_COMPOSE_PROJECT", "ION_STATE_DIR",
    "ION_PROVIDER_UID", "ION_PROVIDER_GID", "ION_OPERATOR_LABEL", "ION_PUBLIC_ENDPOINT",
    "ION_TLS_HTTP_BIND", "ION_TLS_HTTPS_BIND",
  ].sort();
  const actualNames = [...values.keys()].sort();
  const expectedHttpBind = publicState.tls_mode === "local" ? "127.0.0.1:8081" : "0.0.0.0:80";
  const expectedHttpsBind = publicState.tls_mode === "local" ? "127.0.0.1:8443" : "0.0.0.0:443";
  if (image !== `ion-community-provider:${RELEASE_VERSION}-${publicState.provider_id}`
      || project !== `ion-provider-${publicState.provider_id.slice(0, 12)}`
      || actualNames.length !== expectedNames.length
      || actualNames.some((name, index) => name !== expectedNames[index])
      || values.get("ION_STATE_DIR") !== state
      || values.get("ION_RELEASE_VERSION") !== RELEASE_VERSION
      || values.get("ION_SOURCE_REVISION") !== publicState.source_revision
      || !/^[0-9a-f]{64}$/u.test(values.get("ION_BUILD_CONTEXT_SHA256") ?? "")
      || values.get("ION_CADDY_IMAGE") !== CADDY_IMAGE
      || !/^(?:0|[1-9][0-9]*)$/u.test(values.get("ION_PROVIDER_UID") ?? "")
      || !/^(?:0|[1-9][0-9]*)$/u.test(values.get("ION_PROVIDER_GID") ?? "")
      || values.get("ION_OPERATOR_LABEL") !== publicState.operator_label
      || values.get("ION_PUBLIC_ENDPOINT") !== publicState.public_endpoint
      || values.get("ION_TLS_HTTP_BIND") !== expectedHttpBind
      || values.get("ION_TLS_HTTPS_BIND") !== expectedHttpsBind) {
    fail("deployment environment does not declare the initialized provider candidate");
  }
  return Object.freeze({
    image,
    project,
    caddyImage: CADDY_IMAGE,
    buildInputSha256: values.get("ION_BUILD_CONTEXT_SHA256"),
    uid: values.get("ION_PROVIDER_UID"),
    gid: values.get("ION_PROVIDER_GID"),
    httpBind: expectedHttpBind,
    httpsBind: expectedHttpsBind,
  });
}

export async function collectProviderRuntimeObservation({
  state,
  publicState,
  currentBuildInputs,
  currentSourceRevision,
}) {
  const declaration = await readDeploymentIdentity(state, publicState);
  const environment = composeEnvironment();
  const allOutput = runBoundedCapture(
    "docker",
    composeArguments(state, ["ps", "--all", "--quiet", "provider"]),
    "provider Compose container inspection",
    environment,
  );
  const runningOutput = runBoundedCapture(
    "docker",
    composeArguments(state, ["ps", "--status", "running", "--quiet", "provider"]),
    "running provider Compose inspection",
    environment,
  );
  const ids = allOutput.split("\n").map((value) => value.trim()).filter(Boolean);
  const runningIds = runningOutput.split("\n").map((value) => value.trim()).filter(Boolean);
  if (ids.length !== 1 || runningIds.length !== 1 || ids[0] !== runningIds[0]
      || !/^[0-9a-f]{12,64}$/u.test(ids[0])) {
    fail("exactly one declared provider container must be running");
  }
  const template = [
    "{{.Id}}",
    "{{.Image}}",
    "{{.State.Status}}",
    "{{.Config.Image}}",
    '{{index .Config.Labels "com.docker.compose.project"}}',
    '{{index .Config.Labels "com.docker.compose.service"}}',
    '{{index .Config.Labels "org.opencontainers.image.version"}}',
    '{{index .Config.Labels "org.opencontainers.image.revision"}}',
    '{{index .Config.Labels "org.ion.build-context.sha256"}}',
  ].join("\n");
  const output = runBoundedCapture(
    "docker",
    ["inspect", "--type", "container", "--format", template, ids[0]],
    "provider container evidence inspection",
    environment,
  );
  const lines = output.endsWith("\n") ? output.slice(0, -1).split("\n") : output.split("\n");
  if (lines.length !== 9
      || !/^[0-9a-f]{64}$/u.test(lines[0])
      || !/^sha256:[0-9a-f]{64}$/u.test(lines[1])
      || lines[2] !== "running"
      || lines[3] !== declaration.image
      || lines[4] !== declaration.project
      || lines[5] !== "provider"
      || lines[6] !== RELEASE_VERSION
      || lines[7] !== currentSourceRevision
      || lines[8] !== currentBuildInputs.sha256) {
    fail("running provider container differs from the declared current candidate");
  }
  return Object.freeze({
    schema: "ion.community-provider-runtime-observation@0.1",
    container_id: lines[0],
    image_id: lines[1],
    status: lines[2],
    image_reference: lines[3],
    compose_project: lines[4],
    compose_service: lines[5],
    release_version_label: lines[6],
    source_revision_label: lines[7],
    build_input_sha256_label: lines[8],
  });
}

function sha256DomainBytes(domain, bytes) {
  return createHash("sha256").update(`${domain}\0`, "utf8").update(bytes).digest("hex");
}

function deploymentByteRecord(domain, bytes) {
  return Object.freeze({
    byte_length: bytes.byteLength,
    sha256: sha256DomainBytes(domain, bytes),
  });
}

export function bindStableLocalTrustAnchor(before, after) {
  if (!Buffer.isBuffer(before)
      || !Buffer.isBuffer(after)
      || before.byteLength === 0
      || before.byteLength > MAX_TLS_STATE_FILE_BYTES
      || after.byteLength !== before.byteLength
      || !before.equals(after)) {
    fail("local TLS trust anchor changed during observation");
  }
  return Object.freeze({
    source: "state_bound_local_ca",
    byte_length: before.byteLength,
    sha256: sha256DomainBytes(
      "ion:community-provider-tls-check:local-ca:v0",
      before,
    ),
  });
}

function publicTlsTrustAnchor() {
  return Object.freeze({
    source: "node_explicit_public_roots",
    byte_length: null,
    sha256: null,
  });
}

function operationalLabelSha256(kind, value) {
  return sha256DomainBytes(
    `ion:community-provider-tls-check:${kind}:v0`,
    Buffer.from(value, "utf8"),
  );
}

function parseBoundedJsonOutput(output, label) {
  if (typeof output !== "string"
      || Buffer.byteLength(output, "utf8") < 2
      || Buffer.byteLength(output, "utf8") > MAX_DEPLOYMENT_OBSERVATION_BYTES) {
    fail(`${label} is outside its JSON byte bound`);
  }
  try {
    return JSON.parse(output);
  } catch {
    fail(`${label} is not JSON`);
  }
}

function exactArray(value, expected, label) {
  if (!Array.isArray(value) || JSON.stringify(value) !== JSON.stringify(expected)) {
    fail(`${label} differs from the fixed local TLS topology`);
  }
}

function requireNoNewPrivileges(value, label) {
  if (!Array.isArray(value)
      || value.length !== 1
      || !/^no-new-privileges(?::true)?$/u.test(value[0])) {
    fail(`${label} must enable only no-new-privileges`);
  }
}

function normalizedMounts(rawMounts, state, expected, label) {
  if (!Array.isArray(rawMounts) || rawMounts.length !== expected.length) {
    fail(`${label} has an unexpected mount inventory`);
  }
  const mounts = rawMounts.map((mount) => ({
    type: mount?.Type,
    source: mount?.Source,
    destination: mount?.Destination,
    read_only: mount?.RW === false,
  })).sort((left, right) => left.destination.localeCompare(right.destination, "en"));
  const wanted = expected.map((entry) => ({
    type: "bind",
    source: join(state, entry.relativeSource),
    destination: entry.destination,
    read_only: entry.readOnly,
  })).sort((left, right) => left.destination.localeCompare(right.destination, "en"));
  if (JSON.stringify(mounts) !== JSON.stringify(wanted)) {
    fail(`${label} mounts differ from the exact state-bound inventory`);
  }
  return mounts.map(({ destination, read_only: readOnly }) => ({
    destination,
    read_only: readOnly,
  }));
}

function normalizedPortBindings(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    fail(`${label} port bindings are malformed`);
  }
  const result = [];
  for (const containerPort of Object.keys(value).sort()) {
    const bindings = value[containerPort];
    if (!Array.isArray(bindings) || bindings.length !== 1) {
      fail(`${label} port bindings are ambiguous`);
    }
    const binding = bindings[0];
    exactKeys(binding, ["HostIp", "HostPort"], `${label} port binding`);
    if (typeof binding.HostIp !== "string" || typeof binding.HostPort !== "string") {
      fail(`${label} port binding is malformed`);
    }
    result.push(`${binding.HostIp}:${binding.HostPort}->${containerPort}`);
  }
  return result;
}

function containerRuntimeConfigSha256(raw, mounts, networks, portBindings) {
  const labels = raw.Config.Labels;
  const bound = {
    image_id: raw.Image,
    image_reference: raw.Config.Image,
    user: raw.Config.User,
    compose_project: labels["com.docker.compose.project"],
    compose_service: labels["com.docker.compose.service"],
    compose_config_sha256: labels["com.docker.compose.config-hash"],
    readonly_root: raw.HostConfig.ReadonlyRootfs,
    cap_add: raw.HostConfig.CapAdd ?? [],
    cap_drop: raw.HostConfig.CapDrop ?? [],
    security_opt: raw.HostConfig.SecurityOpt ?? [],
    port_bindings: portBindings,
    mounts,
    networks,
  };
  return sha256DomainBytes(
    "ion:community-provider-tls-check:container-runtime-config:v0",
    Buffer.from(JSON.stringify(bound), "utf8"),
  );
}

function collectExactRunningContainer(state, declaration, service) {
  const environment = composeEnvironment();
  const all = runBoundedCapture(
    "docker",
    composeArguments(state, ["ps", "--all", "--quiet", service]),
    `${service} Compose container inspection`,
    environment,
  ).split("\n").map((value) => value.trim()).filter(Boolean);
  const running = runBoundedCapture(
    "docker",
    composeArguments(state, ["ps", "--status", "running", "--quiet", service]),
    `running ${service} Compose container inspection`,
    environment,
  ).split("\n").map((value) => value.trim()).filter(Boolean);
  if (all.length !== 1 || running.length !== 1 || all[0] !== running[0]
      || !/^[0-9a-f]{12,64}$/u.test(all[0])) {
    fail(`exactly one healthy running ${service} container is required`);
  }
  const inspected = parseBoundedJsonOutput(runBoundedCapture(
    "docker",
    ["inspect", "--type", "container", all[0]],
    `${service} runtime inspection`,
    environment,
    MAX_DEPLOYMENT_OBSERVATION_BYTES,
  ), `${service} runtime inspection`);
  if (!Array.isArray(inspected) || inspected.length !== 1) {
    fail(`${service} runtime inspection is ambiguous`);
  }
  const raw = inspected[0];
  const labels = raw?.Config?.Labels;
  if (raw?.Id !== all[0]
      || !/^[0-9a-f]{64}$/u.test(raw.Id)
      || !/^sha256:[0-9a-f]{64}$/u.test(raw.Image)
      || raw?.State?.Status !== "running"
      || raw?.State?.Health?.Status !== "healthy"
      || labels === null
      || typeof labels !== "object"
      || labels["com.docker.compose.project"] !== declaration.project
      || labels["com.docker.compose.service"] !== service
      || !/^[0-9a-f]{64}$/u.test(labels["com.docker.compose.config-hash"] ?? "")
      || raw.Config.User !== `${declaration.uid}:${declaration.gid}`
      || raw.HostConfig.ReadonlyRootfs !== true) {
    fail(`${service} is not the exact healthy declared Compose service`);
  }
  requireNoNewPrivileges(raw.HostConfig.SecurityOpt, service);
  const networkNames = Object.keys(raw?.NetworkSettings?.Networks ?? {}).sort();
  const providerNetwork = `${declaration.project}_provider-private`;
  const edgeNetwork = `${declaration.project}_public-edge`;
  const expectedNetworks = service === "provider"
    ? [providerNetwork]
    : [providerNetwork, edgeNetwork].sort();
  exactArray(networkNames, expectedNetworks, `${service} networks`);

  let expectedImage;
  let expectedMounts;
  let expectedPorts;
  let normalizedCapAdd;
  if (service === "provider") {
    expectedImage = declaration.image;
    expectedMounts = [
      { relativeSource: "provider", destination: "/var/lib/ion-reference", readOnly: false },
      { relativeSource: "secrets/provider.seed", destination: "/run/secrets/ion-provider.seed", readOnly: true },
      { relativeSource: "locks", destination: "/run/ion-locks", readOnly: false },
    ];
    expectedPorts = [];
    exactArray(raw.HostConfig.CapDrop, ["ALL"], "provider capability drop");
    exactArray(raw.HostConfig.CapAdd ?? [], [], "provider capability add");
    normalizedCapAdd = [];
  } else {
    expectedImage = declaration.caddyImage;
    expectedMounts = [
      { relativeSource: "config/Caddyfile", destination: "/etc/caddy/Caddyfile", readOnly: true },
      { relativeSource: "tls/data", destination: "/data", readOnly: false },
      { relativeSource: "tls/config", destination: "/config", readOnly: false },
    ];
    expectedPorts = ["127.0.0.1:8081->8080/tcp", "127.0.0.1:8443->8443/tcp"];
    exactArray(raw.HostConfig.CapDrop, ["ALL"], "TLS proxy capability drop");
    exactArray(raw.HostConfig.CapAdd ?? [], ["CAP_NET_BIND_SERVICE"], "TLS proxy capability add");
    normalizedCapAdd = ["NET_BIND_SERVICE"];
  }
  if (raw.Config.Image !== expectedImage) fail(`${service} image reference differs from the declaration`);
  const mountsWithSources = normalizedMounts(raw.Mounts, state, expectedMounts, service);
  const ports = normalizedPortBindings(raw.HostConfig.PortBindings ?? {}, service);
  exactArray(ports, expectedPorts, `${service} host ports`);
  const runtimeConfigSha256 = containerRuntimeConfigSha256(
    raw,
    raw.Mounts.map((mount) => ({
      type: mount.Type,
      source: mount.Source,
      destination: mount.Destination,
      read_only: mount.RW === false,
    })).sort((left, right) => left.destination.localeCompare(right.destination, "en")),
    networkNames,
    ports,
  );
  return Object.freeze({
    containerId: raw.Id,
    topology: Object.freeze({
      image_id: raw.Image,
      image_reference: raw.Config.Image,
      compose_config_sha256: labels["com.docker.compose.config-hash"],
      runtime_config_sha256: runtimeConfigSha256,
      health: "healthy",
      readonly_root: true,
      cap_drop: ["ALL"],
      cap_add: normalizedCapAdd,
      no_new_privileges: true,
      host_port_bindings: ports,
      mounts: mountsWithSources,
      networks: service === "provider" ? ["provider-private"] : ["provider-private", "public-edge"],
      declared_mount_sources_currently_state_bound: true,
    }),
  });
}

export function validateTlsNetworkBoundary({
  inspected,
  project,
  providerContainerId,
  tlsProxyContainerId,
}) {
  if (!/^ion-provider-[0-9a-f]{12}$/u.test(project ?? "")
      || !/^[0-9a-f]{64}$/u.test(providerContainerId ?? "")
      || !/^[0-9a-f]{64}$/u.test(tlsProxyContainerId ?? "")
      || providerContainerId === tlsProxyContainerId
      || !Array.isArray(inspected)
      || inspected.length !== 2) {
    fail("provider network inspection is ambiguous");
  }
  const byName = new Map(inspected.map((network) => [network?.Name, network]));
  if (byName.size !== 2) fail("provider network inspection is ambiguous");
  for (const boundary of [
    {
      logicalName: "provider-private",
      internal: true,
      members: [providerContainerId, tlsProxyContainerId].sort(),
    },
    {
      logicalName: "public-edge",
      internal: false,
      members: [tlsProxyContainerId],
    },
  ]) {
    const network = byName.get(`${project}_${boundary.logicalName}`);
    const labels = network?.Labels;
    if (network?.Internal !== boundary.internal
        || network?.Driver !== "bridge"
        || network?.Scope !== "local"
        || labels === null
        || typeof labels !== "object"
        || Array.isArray(labels)
        || labels["com.docker.compose.project"] !== project
        || labels["com.docker.compose.network"] !== boundary.logicalName) {
      fail("provider network labels or topology differ from the fixed boundary");
    }
    const containers = network.Containers;
    if (containers === null || typeof containers !== "object" || Array.isArray(containers)) {
      fail("provider network membership is malformed");
    }
    const actualMembers = Object.keys(containers).sort();
    if (JSON.stringify(actualMembers) !== JSON.stringify(boundary.members)) {
      fail("provider network membership differs from the exact running services");
    }
  }
  return Object.freeze({ private_internal: true, edge_internal: false });
}

function collectExactNetworkBoundary(
  declaration,
  providerContainerId,
  tlsProxyContainerId,
) {
  const names = [
    `${declaration.project}_provider-private`,
    `${declaration.project}_public-edge`,
  ];
  const inspected = parseBoundedJsonOutput(runBoundedCapture(
    "docker",
    ["network", "inspect", ...names],
    "provider network inspection",
    composeEnvironment(),
    MAX_DEPLOYMENT_OBSERVATION_BYTES,
  ), "provider network inspection");
  return validateTlsNetworkBoundary({
    inspected,
    project: declaration.project,
    providerContainerId,
    tlsProxyContainerId,
  });
}

export function validateTlsRuntimeTopology(value) {
  exactKeys(value, [
    "schema", "provider", "tls_proxy", "networks", "caddy_configuration_validation",
  ], "TLS runtime topology");
  if (value.schema !== TLS_TOPOLOGY_SCHEMA
      || value.caddy_configuration_validation !== "caddy_validate_passed") {
    fail("TLS runtime topology is invalid or unsupported");
  }
  exactKeys(value.networks, ["private_internal", "edge_internal"], "TLS network topology");
  if (value.networks.private_internal !== true || value.networks.edge_internal !== false) {
    fail("TLS network topology is invalid or unsupported");
  }
  const serviceKeys = [
    "image_id", "image_reference", "compose_config_sha256", "runtime_config_sha256",
    "health", "readonly_root", "cap_drop", "cap_add", "no_new_privileges",
    "host_port_bindings", "mounts", "networks",
    "declared_mount_sources_currently_state_bound",
  ];
  exactKeys(value.provider, serviceKeys, "provider TLS topology");
  exactKeys(value.tls_proxy, serviceKeys, "TLS proxy topology");
  for (const [label, service] of [["provider", value.provider], ["TLS proxy", value.tls_proxy]]) {
    if (!/^sha256:[0-9a-f]{64}$/u.test(service.image_id)
        || typeof service.image_reference !== "string"
        || !/^[0-9a-f]{64}$/u.test(service.compose_config_sha256)
        || !/^[0-9a-f]{64}$/u.test(service.runtime_config_sha256)
        || service.health !== "healthy"
        || service.readonly_root !== true
        || service.no_new_privileges !== true
        || service.declared_mount_sources_currently_state_bound !== true) {
      fail(`${label} TLS topology is invalid or unsupported`);
    }
    exactArray(service.cap_drop, ["ALL"], `${label} capability drop`);
  }
  exactArray(value.provider.cap_add, [], "provider capability add");
  exactArray(value.provider.host_port_bindings, [], "provider host ports");
  exactArray(value.provider.networks, ["provider-private"], "provider networks");
  exactArray(value.provider.mounts, [
    { destination: "/run/ion-locks", read_only: false },
    { destination: "/run/secrets/ion-provider.seed", read_only: true },
    { destination: "/var/lib/ion-reference", read_only: false },
  ], "provider mounts");
  exactArray(value.tls_proxy.cap_add, ["NET_BIND_SERVICE"], "TLS proxy capability add");
  exactArray(value.tls_proxy.host_port_bindings, [
    "127.0.0.1:8081->8080/tcp",
    "127.0.0.1:8443->8443/tcp",
  ], "TLS proxy host ports");
  exactArray(value.tls_proxy.networks, ["provider-private", "public-edge"], "TLS proxy networks");
  exactArray(value.tls_proxy.mounts, [
    { destination: "/config", read_only: false },
    { destination: "/data", read_only: false },
    { destination: "/etc/caddy/Caddyfile", read_only: true },
  ], "TLS proxy mounts");
  if (value.provider.image_id === value.tls_proxy.image_id
      || value.provider.runtime_config_sha256 === value.tls_proxy.runtime_config_sha256) {
    fail("provider and TLS proxy runtime identities must remain distinct");
  }
  return value;
}

export async function validateTlsBindSources(stateValue) {
  const state = await canonicalRestrictiveDirectory(stateValue, "TLS bind-source state");
  for (const [relativePath, label] of [
    ["provider", "provider data bind source"],
    ["locks", "provider lock bind source"],
    ["tls/data", "TLS data bind source"],
    ["tls/config", "TLS configuration-data bind source"],
  ]) {
    const expected = join(state, relativePath);
    if (!pathWithin(state, expected)) fail(`${label} escaped its state root`);
    await canonicalRealDirectory(expected, label);
  }
  const seed = await readStateBoundSingleLinkFile(
    state,
    "secrets/provider.seed",
    32,
    "provider seed bind source",
  );
  try {
    if (seed.byteLength !== 32) fail("provider seed bind source must be exactly 32 bytes");
  } finally {
    seed.fill(0);
  }
  await readStateBoundSingleLinkFile(
    state,
    "config/Caddyfile",
    MAX_TLS_STATE_FILE_BYTES,
    "Caddyfile bind source",
  );
  return true;
}

export async function collectTlsRuntimeTopology(state, publicState) {
  if (publicState.tls_mode !== "local") fail("local TLS check refuses public TLS mode");
  await validateTlsBindSources(state);
  const declaration = await readDeploymentIdentity(state, publicState);
  const providerObservation = collectExactRunningContainer(state, declaration, "provider");
  const tlsProxyObservation = collectExactRunningContainer(state, declaration, "tls-proxy");
  const networks = collectExactNetworkBoundary(
    declaration,
    providerObservation.containerId,
    tlsProxyObservation.containerId,
  );
  runBoundedCapture(
    "docker",
    composeArguments(state, [
      "exec", "-T", "tls-proxy", "caddy", "validate",
      "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile",
    ]),
    "Caddy configuration validation",
    composeEnvironment(),
  );
  return validateTlsRuntimeTopology(Object.freeze({
    schema: TLS_TOPOLOGY_SCHEMA,
    provider: providerObservation.topology,
    tls_proxy: tlsProxyObservation.topology,
    networks,
    caddy_configuration_validation: "caddy_validate_passed",
  }));
}

async function collectDeploymentInputSnapshot(state) {
  const publicStateRecord = await readPublicStateRecord(state);
  const composeBytes = await readBoundedRegularFile(
    composePath,
    MAX_DEPLOYMENT_OBSERVATION_BYTES,
    "Compose source",
  );
  const operatorBytes = await readBoundedRegularFile(
    scriptPath,
    MAX_DEPLOYMENT_OBSERVATION_BYTES,
    "provider operator source",
  );
  const caddyfileBytes = await readStateBoundSingleLinkFile(
    state,
    "config/Caddyfile",
    MAX_TLS_STATE_FILE_BYTES,
    "Caddy configuration",
  );
  const resolvedComposeText = runBoundedCapture(
    "docker",
    composeArguments(state, ["config", "--format", "json"]),
    "resolved Compose configuration",
    composeEnvironment(),
    MAX_DEPLOYMENT_OBSERVATION_BYTES,
  );
  parseBoundedJsonOutput(resolvedComposeText, "resolved Compose configuration");
  return Object.freeze({
    compose_source: deploymentByteRecord(
      "ion:community-provider-tls-check:compose-source:v0",
      composeBytes,
    ),
    operator_source: deploymentByteRecord(
      "ion:community-provider-tls-check:operator-source:v0",
      operatorBytes,
    ),
    caddyfile: deploymentByteRecord(
      "ion:community-provider-tls-check:caddyfile:v0",
      caddyfileBytes,
    ),
    resolved_compose: deploymentByteRecord(
      "ion:community-provider-tls-check:resolved-compose:v0",
      Buffer.from(resolvedComposeText, "utf8"),
    ),
    public_state: Object.freeze({
      byte_length: publicStateRecord.bytes.byteLength,
      sha256: publicStateRecord.sha256,
    }),
  });
}

export function requireInactiveComposeStatuses(statuses) {
  if (!Array.isArray(statuses) || statuses.some((status) => typeof status !== "string")) {
    fail("provider Compose state inspection is malformed");
  }
  const unsafe = statuses.filter((status) => status !== "exited");
  if (unsafe.length !== 0) {
    fail(`provider must be fully stopped before backup or restore; observed ${unsafe.join(",")}`);
  }
}

async function assertComposeInactive(state) {
  const output = runCompose(state, ["ps", "--all", "--quiet", "provider"], { capture: true });
  const containerIds = output.split("\n").map((line) => line.trim()).filter(Boolean);
  if (containerIds.some((id) => !/^[0-9a-f]{12,64}$/u.test(id))) {
    fail("provider Compose container identity is malformed");
  }
  const statuses = containerIds.map((id) => run(
    "docker",
    ["inspect", "--type", "container", "--format", "{{.State.Status}}", id],
    { capture: true, label: "provider Compose state inspection" },
  ).trim());
  requireInactiveComposeStatuses(statuses);
}

export async function acquireDataRootLock(stateValue) {
  const state = safeStatePath(stateValue);
  const lockPath = join(state, "locks/provider.lock");
  const flags = constants.O_RDWR | (constants.O_NOFOLLOW ?? 0);
  const handle = await fs.open(lockPath, flags);
  let child;
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size !== 0 || stat.nlink !== 1) {
      fail("provider data-root lock must be an empty singly linked regular file");
    }
    if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
      fail("provider data-root lock must deny every group and other permission");
    }
    let command;
    let arguments_;
    if (process.platform === "linux") {
      const available = spawnSync("flock", ["--version"], { encoding: "utf8" });
      if (available.status !== 0) fail("util-linux flock is required for provider backup/restore");
      command = "/bin/sh";
      arguments_ = [
        "-c",
        `flock --exclusive --nonblock 3 || exit 73\nprintf '%s\\n' '${LOCK_READY}'\ncat >/dev/null`,
      ];
    } else if (process.platform === "darwin") {
      command = "/usr/bin/perl";
      arguments_ = [
        "-MFcntl=:flock", "-e",
        `$|=1; open(my $lock, "+<&=3") or die "lock fd unavailable\\n"; flock($lock, LOCK_EX|LOCK_NB) or exit 73; print "${LOCK_READY}\\n"; while (read(STDIN, my $buffer, 4096)) {}`,
      ];
    } else {
      fail("provider backup/restore advisory locking is supported only on Linux and macOS");
    }
    child = spawn(command, arguments_, {
      cwd: repositoryRoot,
      env: process.env,
      stdio: ["pipe", "pipe", "pipe", handle.fd],
    });
    await new Promise((accept, reject) => {
      let stdout = "";
      let stderr = "";
      let settled = false;
      const timeout = setTimeout(() => finish(new Error("provider data-root lock acquisition timed out")), 5_000);
      function finish(error) {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        if (error === null) accept(); else reject(error);
      }
      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf8");
        if (stdout === `${LOCK_READY}\n`) finish(null);
        else if (stdout.length > LOCK_READY.length + 1) finish(new Error("provider lock helper returned unexpected output"));
      });
      child.stderr.on("data", (chunk) => {
        stderr += chunk.toString("utf8").slice(0, 1_024);
      });
      child.on("error", (error) => finish(new Error(`provider lock helper unavailable: ${error.message}`)));
      child.on("exit", (code) => finish(new Error(
        code === 73 || code === 1
          ? "provider data root is already locked by another process"
          : `provider lock helper exited before custody${stderr.trim() === "" ? "" : `: ${stderr.trim()}`}`,
      )));
    });
  } catch (error) {
    child?.kill("SIGTERM");
    await handle.close().catch(() => undefined);
    throw error;
  }
  let released = false;
  return async () => {
    if (released) return;
    released = true;
    try {
      if (!child.stdin.destroyed) child.stdin.end();
      if (!(await waitForChildExit(child, 2_000))) {
        child.kill("SIGTERM");
        if (!(await waitForChildExit(child, 2_000))) {
          child.kill("SIGKILL");
          if (!(await waitForChildExit(child, 2_000))) {
            fail("provider data-root lock helper did not exit after forced termination");
          }
        }
      }
    } finally {
      await handle.close();
    }
  };
}

async function waitForChildExit(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return true;
  return new Promise((accept) => {
    let settled = false;
    const onExit = () => finish(true);
    const timeout = setTimeout(() => finish(false), timeoutMs);
    function finish(exited) {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      child.off("exit", onExit);
      accept(exited);
    }
    child.once("exit", onExit);
    if (child.exitCode !== null || child.signalCode !== null) finish(true);
  });
}

async function withDataRootLock(state, work) {
  const release = await acquireDataRootLock(state);
  try {
    return await work();
  } finally {
    await release();
  }
}

export async function withOrderedDataRootLocks(
  states,
  work,
  acquire = acquireDataRootLock,
) {
  const ordered = [...states].sort((left, right) => (
    left < right ? -1 : left > right ? 1 : 0
  ));
  const releases = [];
  let result;
  let primaryFailed = false;
  let primaryError;
  try {
    for (const state of ordered) releases.push(await acquire(state));
    result = await work();
  } catch (error) {
    primaryFailed = true;
    primaryError = error;
  }
  const releaseErrors = [];
  for (const release of releases.reverse()) {
    try {
      await release();
    } catch (error) {
      releaseErrors.push(error);
    }
  }
  if (primaryFailed && releaseErrors.length !== 0) {
    throw new AggregateError(
      [primaryError, ...releaseErrors],
      "provider operation failed and one or more data-root locks did not release cleanly",
    );
  }
  if (primaryFailed) throw primaryError;
  if (releaseErrors.length === 1) throw releaseErrors[0];
  if (releaseErrors.length > 1) {
    throw new AggregateError(releaseErrors, "provider data-root locks did not release cleanly");
  }
  return result;
}

async function sha256File(path) {
  const hash = createHash("sha256");
  await new Promise((accept, reject) => {
    const stream = createReadStream(path);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", accept);
  });
  return hash.digest("hex");
}

function backupTraversalLimits(value) {
  const defaults = Object.freeze({
    maxDepth: MAX_BACKUP_DEPTH,
    maxDirectories: MAX_BACKUP_DIRECTORIES,
    maxEntriesPerDirectory: MAX_BACKUP_DIRECTORY_ENTRIES,
  });
  if (value === undefined) return defaults;
  exactKeys(value, ["maxDepth", "maxDirectories", "maxEntriesPerDirectory"], "backup traversal limits");
  for (const [name, maximum] of [
    ["maxDepth", MAX_BACKUP_DEPTH],
    ["maxDirectories", MAX_BACKUP_DIRECTORIES],
    ["maxEntriesPerDirectory", MAX_BACKUP_DIRECTORY_ENTRIES],
  ]) {
    if (!Number.isSafeInteger(value[name]) || value[name] < 1 || value[name] > maximum) {
      fail(`backup traversal ${name} must be within 1..${maximum}`);
    }
  }
  return Object.freeze({ ...value });
}

async function boundedSortedDirectoryEntries(directory, maximumEntries, label) {
  const entries = [];
  const handle = await fs.opendir(directory);
  try {
    for await (const entry of handle) {
      if (entries.length >= maximumEntries) {
        fail(`${label} exceeds its per-directory entry bound`);
      }
      entries.push(entry);
    }
  } finally {
    await handle.close().catch(() => undefined);
  }
  entries.sort((left, right) => left.name.localeCompare(right.name, "en"));
  return entries;
}

async function inventory(root, prefix = "provider", requestedLimits = undefined) {
  const limits = backupTraversalLimits(requestedLimits);
  await realDirectory(root, "provider backup directory");
  const records = [];
  const directories = [`${prefix}/`];
  let total = 0;
  let directoryCount = 1;
  async function visit(directory, relativeDirectory, depth) {
    if (depth > limits.maxDepth) fail("provider backup exceeds its directory-depth bound");
    const entries = await boundedSortedDirectoryEntries(
      directory,
      limits.maxEntriesPerDirectory,
      "provider backup directory",
    );
    for (const entry of entries) {
      if (!/^[A-Za-z0-9._-]+$/u.test(entry.name)) fail("provider state contains an unsupported filename");
      const absolute = join(directory, entry.name);
      const relativePath = `${relativeDirectory}/${entry.name}`;
      const stat = await fs.lstat(absolute);
      if (stat.isSymbolicLink()) fail("provider backup refuses symbolic links");
      if (stat.isDirectory()) {
        directoryCount += 1;
        if (directoryCount > limits.maxDirectories) {
          fail("provider backup exceeds its directory-count bound");
        }
        directories.push(`${relativePath}/`);
        await visit(absolute, relativePath, depth + 1);
      } else if (stat.isFile()) {
        if (stat.nlink !== 1) fail("provider backup refuses multiply linked files");
        if (records.length >= MAX_BACKUP_FILES) fail("provider backup exceeds its file-count bound");
        total += stat.size;
        if (total > MAX_BACKUP_BYTES) fail("provider backup exceeds its byte bound");
        records.push({ path: relativePath, byte_length: stat.size, sha256: await sha256File(absolute) });
      } else {
        fail("provider backup refuses special filesystem entries");
      }
    }
  }
  await visit(root, prefix, 0);
  records.sort((left, right) => left.path.localeCompare(right.path, "en"));
  directories.sort((left, right) => left.localeCompare(right, "en"));
  return { records, total, directories };
}

function backupTreeInventorySha256(provider) {
  const hash = createHash("sha256").update("ion:community-provider-backup-tree-inventory:v0\0");
  for (const path of provider.directories) {
    hash.update(Buffer.from(JSON.stringify({ kind: "directory", path }), "utf8")).update("\n");
  }
  for (const record of provider.records) {
    hash.update(Buffer.from(JSON.stringify({ kind: "file", ...record }), "utf8")).update("\n");
  }
  return hash.digest("hex");
}

function sha256Bytes(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function handoverFieldSha256(field, value) {
  if (typeof value !== "string") fail(`handover ${field} must be text`);
  return createHash("sha256")
    .update(`ion:community-provider-handover:${field}:v0\0`)
    .update(Buffer.from(value, "utf8"))
    .digest("hex");
}

function validateHandoverPlan(value) {
  exactKeys(value, [
    "schema", "transition_kind", "provider_id", "outgoing_operator_label_sha256",
    "recipient_operator_label_sha256", "outgoing_endpoint_sha256",
    "recipient_endpoint_sha256", "backup_manifest_sha256", "backup_checksum_ledger_sha256",
    "backup_tree_inventory_sha256", "backup_verification_receipt_sha256",
    "provider_key_disposition", "tls_credential_disposition", "host_access_disposition",
    "outgoing_access_disposition", "outgoing_secret_disposition", "independence_status",
    "community_authority_claim",
  ], "provider handover plan");
  const digests = [
    "outgoing_operator_label_sha256", "recipient_operator_label_sha256",
    "outgoing_endpoint_sha256", "recipient_endpoint_sha256", "backup_manifest_sha256",
    "backup_checksum_ledger_sha256", "backup_tree_inventory_sha256",
    "backup_verification_receipt_sha256",
  ];
  if (value.schema !== HANDOVER_PLAN_SCHEMA
      || value.transition_kind !== "same_provider_custody_handover_readiness_check"
      || !/^[0-9a-f]{64}$/u.test(value.provider_id)
      || digests.some((name) => !/^[0-9a-f]{64}$/u.test(value[name]))
      || value.provider_key_disposition !== "same_key_present_in_checked_states_no_succession"
      || value.tls_credential_disposition !== "recipient_control_declared_not_verified"
      || value.host_access_disposition !== "recipient_control_declared_not_verified"
      || value.outgoing_access_disposition !== "removal_declared_not_verified"
      || value.outgoing_secret_disposition !== "destruction_declared_unprovable"
      || value.independence_status !== "unverified"
      || value.community_authority_claim !== "none") {
    fail("provider handover plan is invalid, unsupported, or overclaims succession");
  }
  return value;
}

function sameInventory(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

async function readProviderBinding(providerRoot) {
  const path = join(providerRoot, "ops/provider-instance.json");
  const text = (await readBoundedRegularFile(
    path,
    MAX_PROVIDER_BINDING_BYTES,
    "provider binding",
  )).toString("utf8");
  const value = JSON.parse(text);
  exactKeys(value, ["schema", "provider_id", "provider_public_key_hex"], "provider binding");
  if (value.schema !== PROVIDER_BINDING_SCHEMA
      || !/^[0-9a-f]{64}$/u.test(value.provider_id)
      || !/^[0-9a-f]{64}$/u.test(value.provider_public_key_hex)
      || JSON.stringify(value) !== text) {
    fail("provider binding is invalid or noncanonical");
  }
  const derivedProviderId = providerIdFromPublicKey(Buffer.from(value.provider_public_key_hex, "hex"));
  if (derivedProviderId !== value.provider_id) {
    fail("provider binding public key does not derive its ProviderId");
  }
  return value;
}

async function namespaceBoundaryState(providerRoot, binding) {
  const policyPath = join(providerRoot, "ops/namespace-allocation.json");
  let policyBytes;
  try {
    policyBytes = await readBoundedRegularFile(
      policyPath,
      MAX_NAMESPACE_POLICY_BYTES,
      "provider namespace allocation policy",
    );
  } catch (error) {
    if (error?.code === "ENOENT") {
      const usageDirectory = join(providerRoot, "ops/namespace-usage");
      try {
        const orphaned = await boundedSortedDirectoryEntries(
          usageDirectory,
          MAX_NAMESPACE_ALLOCATIONS,
          "provider namespace usage directory",
        );
        if (orphaned.length !== 0) {
          fail("provider namespace usage exists without its signed allocation policy");
        }
      } catch (usageError) {
        if (usageError?.code !== "ENOENT") throw usageError;
      }
      return { configured: false, policy_id: null, usage_records: 0 };
    }
    throw error;
  }
  const policyDocument = parseClosedJsonBytes(
    policyBytes,
    MAX_NAMESPACE_POLICY_BYTES,
    "provider namespace allocation policy",
  );
  if (policyBytes.toString("utf8") !== JSON.stringify(policyDocument)) {
    fail("provider namespace allocation policy is not host-canonical JSON");
  }
  const policy = verifyNamespacePolicy(
    policyDocument,
    binding.provider_public_key_hex,
    { max_events: 10_000, max_total_data_bytes: 1024 * 1024 * 1024 },
  );
  const usageDirectory = join(providerRoot, "ops/namespace-usage");
  let entries;
  try {
    entries = await boundedSortedDirectoryEntries(
      usageDirectory,
      MAX_NAMESPACE_ALLOCATIONS,
      "provider namespace usage directory",
    );
  } catch (error) {
    if (error?.code === "ENOENT") entries = [];
    else throw error;
  }
  const records = [];
  for (const entry of entries) {
    if (!entry.isFile() || !/^[0-9a-f]{64}\.json$/u.test(entry.name)) {
      fail("provider namespace usage directory contains an unsupported entry");
    }
    const bytes = await readBoundedRegularFile(
      join(usageDirectory, entry.name),
      MAX_NAMESPACE_USAGE_BYTES,
      "provider namespace usage record",
    );
    const value = parseClosedJsonBytes(
      bytes,
      MAX_NAMESPACE_USAGE_BYTES,
      "provider namespace usage record",
    );
    if (bytes.toString("utf8") !== JSON.stringify(value)) {
      fail("provider namespace usage record is not host-canonical JSON");
    }
    if (entry.name !== `${value.partition_id}.json`) {
      fail("provider namespace usage filename does not bind its partition id");
    }
    records.push(value);
  }
  const usage = auditNamespaceUsage(policy, records);
  return {
    configured: true,
    policy_id: policy.policyId,
    usage_records: usage.length,
  };
}

export async function createBackup(stateValue, outputValue, options = {}) {
  const state = safeStatePath(stateValue);
  return withDataRootLock(state, async () => {
    if (typeof options.assertInactive === "function") await options.assertInactive();
    const output = resolve(outputValue);
    if (pathWithin(state, output) || pathWithin(output, state)) fail("backup output and live state must be separate trees");
    const publicState = await readPublicState(state);
    const providerRoot = join(state, "provider");
    await realDirectory(providerRoot, "provider data directory");
    const binding = await readProviderBinding(providerRoot);
    if (binding.provider_id !== publicState.provider_id
        || binding.provider_public_key_hex !== publicState.provider_public_key_hex) {
      fail("provider binding does not match initialized public state");
    }
    const namespaceBoundary = await namespaceBoundaryState(providerRoot, binding);
    const source = await inventory(providerRoot);
    await fs.mkdir(output, { mode: 0o700 });
    await fs.cp(providerRoot, join(output, "provider"), {
      recursive: true,
      errorOnExist: true,
      force: false,
      preserveTimestamps: true,
      verbatimSymlinks: true,
    });
    const copied = await inventory(join(output, "provider"));
    if (JSON.stringify(copied) !== JSON.stringify(source)) fail("backup copy differs from locked provider state");
    const copiedBinding = await readProviderBinding(join(output, "provider"));
    const copiedNamespaceBoundary = await namespaceBoundaryState(
      join(output, "provider"),
      copiedBinding,
    );
    if (JSON.stringify(copiedNamespaceBoundary) !== JSON.stringify(namespaceBoundary)) {
      fail("backup namespace allocation boundary differs from locked provider state");
    }
    const manifest = {
      schema: BACKUP_SCHEMA,
      release_version: RELEASE_VERSION,
      state_initialization_source_revision: publicState.source_revision,
      provider_id: publicState.provider_id,
      created_at: new Date().toISOString(),
      provider_file_count: source.records.length,
      provider_byte_length: source.total,
      configured_provider_secret_path_included: false,
      configured_tls_state_path_included: false,
      scope: "locked same-provider filesystem recovery only",
      limitations: [...BACKUP_LIMITATIONS],
    };
    await writeNew(join(output, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, 0o600);
    const checksumEntries = [
      ...source.records,
      {
        path: "manifest.json",
        byte_length: (await fs.stat(join(output, "manifest.json"))).size,
        sha256: await sha256File(join(output, "manifest.json")),
      },
    ].sort((left, right) => left.path.localeCompare(right.path, "en"));
    const checksums = checksumEntries.map((entry) => `${entry.sha256}  ${entry.path}`).join("\n") + "\n";
    await writeNew(join(output, "SHA256SUMS"), checksums, 0o600);
    return manifest;
  });
}

export async function verifyBackup(backupValue, options = {}) {
  const backup = resolve(backupValue);
  await realDirectory(backup, "backup directory");
  const top = (await boundedSortedDirectoryEntries(backup, 3, "backup directory"))
    .map((entry) => entry.name)
    .sort();
  if (JSON.stringify(top) !== JSON.stringify(["SHA256SUMS", "manifest.json", "provider"])) {
    fail("backup has unexpected top-level entries");
  }
  const manifestBytes = await readBoundedRegularFile(
    join(backup, "manifest.json"),
    MAX_BACKUP_MANIFEST_BYTES,
    "backup manifest",
  );
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  exactKeys(manifest, [
    "schema", "release_version", "state_initialization_source_revision", "provider_id", "created_at",
    "provider_file_count", "provider_byte_length", "configured_provider_secret_path_included",
    "configured_tls_state_path_included", "scope", "limitations",
  ], "backup manifest");
  if (manifest.schema !== BACKUP_SCHEMA
      || manifest.release_version !== RELEASE_VERSION
      || !/^[0-9a-f]{64}$/u.test(manifest.provider_id)
      || manifest.configured_provider_secret_path_included !== false
      || manifest.configured_tls_state_path_included !== false
      || manifest.scope !== "locked same-provider filesystem recovery only"
      || JSON.stringify(manifest.limitations) !== JSON.stringify(BACKUP_LIMITATIONS)) {
    fail("backup manifest is invalid or unsupported");
  }
  const provider = await inventory(
    join(backup, "provider"),
    "provider",
    options.traversalLimits,
  );
  if (provider.records.length !== manifest.provider_file_count
      || provider.total !== manifest.provider_byte_length) fail("backup manifest counts differ from provider data");
  const binding = await readProviderBinding(join(backup, "provider"));
  if (binding.provider_id !== manifest.provider_id) fail("backup ProviderId differs from its binding");
  const namespaceBoundary = await namespaceBoundaryState(join(backup, "provider"), binding);

  const expected = new Map();
  const checksumLedgerBytes = await readBoundedRegularFile(
    join(backup, "SHA256SUMS"),
    MAX_BACKUP_CHECKSUM_BYTES,
    "backup checksum ledger",
  );
  const lines = checksumLedgerBytes.toString("utf8").split("\n");
  for (const line of lines) {
    if (line === "") continue;
    const match = /^([0-9a-f]{64})  ([A-Za-z0-9._/-]+)$/u.exec(line);
    if (match === null || expected.has(match[2])) fail("backup checksum ledger is malformed");
    expected.set(match[2], match[1]);
  }
  const actualPaths = ["manifest.json", ...provider.records.map((entry) => entry.path)].sort();
  if (expected.size !== actualPaths.length || actualPaths.some((path) => !expected.has(path))) {
    fail("backup checksum ledger does not cover the exact artifact tree");
  }
  for (const path of actualPaths) {
    if (await sha256File(join(backup, path)) !== expected.get(path)) fail("backup checksum mismatch");
  }
  const receipt = {
    schema: "ion.community-provider-backup-verification@0.1",
    provider_id: manifest.provider_id,
    backup_format_manifest_id: null,
    manifest_sha256: sha256Bytes(manifestBytes),
    checksum_ledger_sha256: sha256Bytes(checksumLedgerBytes),
    provider_tree_inventory_sha256: backupTreeInventorySha256(provider),
    provider_file_count: provider.records.length,
    provider_byte_length: provider.total,
    provider_directory_count: provider.directories.length,
    namespace_allocation_policy_id: namespaceBoundary.policy_id,
    namespace_usage_records: namespaceBoundary.usage_records,
  };
  const verification = {
    ...receipt,
    receipt_sha256: sha256Bytes(Buffer.from(JSON.stringify(receipt), "utf8")),
  };
  return { backup, manifest, provider, binding, verification };
}

function requireFreshHandoverObservation(observedAtMs, nowMs) {
  if (!Number.isSafeInteger(observedAtMs) || observedAtMs < 0
      || !Number.isSafeInteger(nowMs) || nowMs < 0
      || Math.abs(nowMs - observedAtMs) > MAX_HANDOVER_OBSERVATION_SKEW_MS) {
    fail("handover observed time must be within five minutes of the operator clock");
  }
}

async function handoverCheckWithRuntime(options, runtime) {
  const observedAtMs = options.observedAtMs;
  requireFreshHandoverObservation(observedAtMs, runtime.now());
  const paths = await resolveHandoverPaths(
    options.recipientState,
    options.outgoingState,
    options.backup,
    options.plan,
  );
  const planBytes = await readRestrictiveFile(
    paths.plan,
    MAX_HANDOVER_PLAN_BYTES,
    "handover plan",
  );
  const plan = validateHandoverPlan(parseClosedJsonBytes(
    planBytes,
    MAX_HANDOVER_PLAN_BYTES,
    "handover plan",
  ));
  const confirmedProviderId = exactProviderId(
    options.confirmProviderId,
    "handover confirmation",
  );

  return withOrderedDataRootLocks(
    [paths.outgoingState, paths.recipientState],
    async () => {
      const outgoingRecord = await readPublicStateRecord(paths.outgoingState);
      const recipientRecord = await readPublicStateRecord(paths.recipientState);
      const outgoing = outgoingRecord.publicState;
      const recipient = recipientRecord.publicState;
      if (outgoing.provider_id !== recipient.provider_id
          || outgoing.provider_public_key_hex !== recipient.provider_public_key_hex) {
        fail("a changed provider key creates a new ProviderId and cannot use same-provider handover");
      }
      requireProviderConfirmation(outgoing, confirmedProviderId, "handover outgoing provider");
      requireProviderConfirmation(recipient, confirmedProviderId, "handover recipient provider");
      if (plan.provider_id !== confirmedProviderId) {
        fail("handover plan ProviderId does not match the explicit confirmation");
      }
      if (outgoing.operator_label === recipient.operator_label) {
        fail("handover requires distinct outgoing and recipient operator labels");
      }
      if (outgoing.release_version !== recipient.release_version
          || outgoing.source_revision !== recipient.source_revision) {
        fail("handover refuses an implicit release or source transition");
      }
      await readDeploymentIdentity(paths.outgoingState, outgoing);
      await readDeploymentIdentity(paths.recipientState, recipient);
      await runtime.assertInactive(paths.outgoingState);
      await runtime.assertInactive(paths.recipientState);

      for (const [state, label] of [
        [paths.outgoingState, "outgoing"],
        [paths.recipientState, "recipient"],
      ]) {
        await realDirectory(join(state, "provider"), `${label} provider directory`);
        await realDirectory(join(state, "secrets"), `${label} secret directory`);
        await realDirectory(join(state, "tls"), `${label} TLS directory`);
      }

      const outgoingBinding = await readProviderBinding(join(paths.outgoingState, "provider"));
      const recipientBinding = await readProviderBinding(join(paths.recipientState, "provider"));
      for (const [binding, state, label] of [
        [outgoingBinding, outgoing, "outgoing"],
        [recipientBinding, recipient, "recipient"],
      ]) {
        if (binding.provider_id !== state.provider_id
            || binding.provider_public_key_hex !== state.provider_public_key_hex) {
          fail(`${label} provider binding does not match initialized public state`);
        }
      }

      const verifiedBackup = await verifyBackup(paths.backup);
      if (verifiedBackup.manifest.provider_id !== confirmedProviderId
          || verifiedBackup.binding.provider_id !== confirmedProviderId
          || verifiedBackup.binding.provider_public_key_hex !== outgoing.provider_public_key_hex
          || verifiedBackup.manifest.state_initialization_source_revision !== outgoing.source_revision) {
        fail("handover backup crosses a provider, key, or source boundary");
      }
      const outgoingInventory = await inventory(join(paths.outgoingState, "provider"));
      const recipientInventory = await inventory(join(paths.recipientState, "provider"));
      if (!sameInventory(outgoingInventory, verifiedBackup.provider)
          || !sameInventory(recipientInventory, verifiedBackup.provider)) {
        fail("handover provider trees do not both match the exact verified backup");
      }

      const expectedPlan = {
        outgoing_operator_label_sha256: handoverFieldSha256(
          "outgoing-operator-label",
          outgoing.operator_label,
        ),
        recipient_operator_label_sha256: handoverFieldSha256(
          "recipient-operator-label",
          recipient.operator_label,
        ),
        outgoing_endpoint_sha256: handoverFieldSha256(
          "outgoing-endpoint",
          outgoing.public_endpoint,
        ),
        recipient_endpoint_sha256: handoverFieldSha256(
          "recipient-endpoint",
          recipient.public_endpoint,
        ),
        backup_manifest_sha256: verifiedBackup.verification.manifest_sha256,
        backup_checksum_ledger_sha256: verifiedBackup.verification.checksum_ledger_sha256,
        backup_tree_inventory_sha256:
          verifiedBackup.verification.provider_tree_inventory_sha256,
        backup_verification_receipt_sha256: verifiedBackup.verification.receipt_sha256,
      };
      if (Object.entries(expectedPlan).some(([name, value]) => plan[name] !== value)) {
        fail("handover plan does not bind the exact operators, endpoints, or backup");
      }

      requireFreshHandoverObservation(observedAtMs, runtime.now());
      const synthetic = runtime.synthetic === true;
      return {
        schema: synthetic ? HANDOVER_SYNTHETIC_CHECK_SCHEMA : HANDOVER_CHECK_SCHEMA,
        scope: synthetic
          ? "synthetic_test_only_same_provider_custody_readiness_check"
          : "same_project_local_same_provider_custody_readiness_check",
        result: synthetic ? "synthetic_validation_only_not_operational_evidence" : "pass",
        transition_kind: plan.transition_kind,
        provider_id: confirmedProviderId,
        release_version: RELEASE_VERSION,
        source_revision: outgoing.source_revision,
        observed_at_ms: observedAtMs,
        plan_sha256: handoverFieldSha256("plan", planBytes.toString("utf8")),
        evidence: {
          outgoing_public_state_sha256: outgoingRecord.sha256,
          recipient_public_state_sha256: recipientRecord.sha256,
          backup_manifest_sha256: verifiedBackup.verification.manifest_sha256,
          backup_checksum_ledger_sha256: verifiedBackup.verification.checksum_ledger_sha256,
          backup_tree_inventory_sha256:
            verifiedBackup.verification.provider_tree_inventory_sha256,
          backup_verification_receipt_sha256: verifiedBackup.verification.receipt_sha256,
        },
        checks: {
          exact_provider_id_confirmed: true,
          outgoing_binding_and_key_verified: true,
          recipient_binding_and_key_verified: true,
          same_provider_key_verified: true,
          distinct_canonical_state_roots: true,
          deployment_identity_bound_to_each_state: true,
          both_provider_trees_match_verified_backup: true,
          provider_and_tls_paths_separate: true,
          both_provider_processes_reported_stopped: !synthetic,
          synthetic_inactivity_callbacks_completed: synthetic,
          no_key_succession_claim: true,
          no_community_authority_claim: true,
        },
        declarations: {
          custody_transfer_completion: "not_verified",
          recipient_operator_control: "declared_not_verified",
          tls_credential_control: "declared_not_verified",
          outgoing_access_removal: "declared_not_verified",
          outgoing_secret_disposition: "declared_unprovable",
          organisational_independence: "unverified",
        },
        limitations: [
          ...(synthetic ? ["synthetic_test_receipt_not_operational_evidence"] : []),
          "same_project_local_check_not_operation_or_independent_review",
          "simultaneous_provider_seed_copies_may_exist",
          "hidden_access_and_secret_deletion_unproved",
          "signed_manifest_endpoint_and_live_tls_require_post_handover_check",
          "complete_new_provider_reconstruction_not_implemented",
        ],
      };
    },
  );
}

export async function handoverCheck(options) {
  for (const name of [
    "nowMs", "now", "assertInactive", "assertOutgoingInactive",
    "assertRecipientInactive", "synthetic",
  ]) {
    if (Object.hasOwn(options, name)) {
      fail("production handover check does not accept injected runtime controls");
    }
  }
  return handoverCheckWithRuntime(options, Object.freeze({
    synthetic: false,
    now: () => Date.now(),
    assertInactive: (state) => assertComposeInactive(state),
  }));
}

export async function handoverCheckSyntheticForTest(options, runtime) {
  exactKeys(runtime, ["now", "assertInactive"], "synthetic handover test runtime");
  if (typeof runtime.now !== "function" || typeof runtime.assertInactive !== "function") {
    fail("synthetic handover test runtime requires injected functions");
  }
  return handoverCheckWithRuntime(options, Object.freeze({
    synthetic: true,
    now: runtime.now,
    assertInactive: runtime.assertInactive,
  }));
}

function validateMonitorExpectation(value) {
  exactKeys(value, [
    "schema", "provider_id", "manifest_id", "allowed_modes", "admission_required",
  ], "monitor expectation");
  if (value.schema !== "ion.provider-monitor-expectation@0.1"
      || !/^[0-9a-f]{64}$/u.test(value.provider_id)
      || !/^[0-9a-f]{64}$/u.test(value.manifest_id)
      || value.admission_required !== true
      || !Array.isArray(value.allowed_modes)
      || value.allowed_modes.length === 0
      || value.allowed_modes.length > 3
      || value.allowed_modes.some((mode) => !["normal", "read_only", "draining"].includes(mode))
      || JSON.stringify(value.allowed_modes) !== JSON.stringify([...new Set(value.allowed_modes)].sort())) {
    fail("monitor expectation is invalid or unsupported");
  }
  return value;
}

function validateMonitorSample(value, expectation) {
  exactKeys(value, [
    "schema", "scope", "result", "failure_reason", "provider_binding_verified",
    "manifest_binding_verified", "signed_status_verified", "mode", "admission_required",
    "read_ready", "write_ready", "negotiation_verified", "exit_probe_verified",
  ], "monitor sample");
  if (value.schema !== "ion.provider-monitor-sample@0.1"
      || value.scope !== "one_shot_provider_local"
      || value.result !== "pass"
      || value.failure_reason !== null
      || value.provider_binding_verified !== true
      || value.manifest_binding_verified !== true
      || value.signed_status_verified !== true
      || !expectation.allowed_modes.includes(value.mode)
      || value.admission_required !== true
      || value.read_ready !== true
      || typeof value.write_ready !== "boolean"
      || value.negotiation_verified !== true
      || value.exit_probe_verified !== true) {
    fail("provider monitor did not pass the closed maintenance policy");
  }
  return value;
}

function validateLifecycleReport(value) {
  exactKeys(value, [
    "schema", "provider_id", "manifest_id", "mode", "observed_at_ms", "managed",
    "checked", "integrity_failed", "purge_eligible", "purged", "control_status",
    "recovery_status", "limitations",
  ], "lifecycle report");
  const counters = ["observed_at_ms", "managed", "checked", "integrity_failed", "purge_eligible", "purged"];
  const limitations = [
    "local_primary_copy_only",
    "provider_clock_not_core_time",
    "self_check_not_custody_audit",
    "no_backup_or_universal_deletion_proof",
  ];
  if (value.schema !== "ion.provider-lifecycle-report@0.1"
      || !/^[0-9a-f]{64}$/u.test(value.provider_id)
      || !/^[0-9a-f]{64}$/u.test(value.manifest_id)
      || !["dry_run", "enforced"].includes(value.mode)
      || counters.some((name) => !Number.isSafeInteger(value[name]) || value[name] < 0)
      || value.integrity_failed !== 0
      || value.control_status !== "valid"
      || !["none", "completed_commit", "restored_preimage"].includes(value.recovery_status)
      || JSON.stringify(value.limitations) !== JSON.stringify(limitations)) {
    fail("lifecycle report is invalid, disabled, unresolved, or reports an integrity failure");
  }
  return value;
}

function validateImageReceipt(value) {
  exactKeys(value, [
    "schema", "release_version", "source_revision", "build_input_sha256",
    "build_input_file_count", "build_input_byte_length", "local_image_id",
    "registry_digest", "evidence_state",
  ], "provider image receipt");
  if (value.schema !== "ion.community-provider-image-receipt@0.1"
      || value.release_version !== RELEASE_VERSION
      || typeof value.source_revision !== "string"
      || !/^[0-9a-f]{64}$/u.test(value.build_input_sha256)
      || !Number.isSafeInteger(value.build_input_file_count)
      || value.build_input_file_count < 1
      || !Number.isSafeInteger(value.build_input_byte_length)
      || value.build_input_byte_length < 1
      || !/^sha256:[0-9a-f]{64}$/u.test(value.local_image_id)
      || value.registry_digest !== null
      || value.evidence_state
        !== "locally_observed_inputs_and_running_image_labels_match_not_reproducible_or_signed") {
    fail("provider image receipt is invalid or belongs to another candidate version");
  }
  return value;
}

function validateRuntimeObservation(value) {
  exactKeys(value, [
    "schema", "container_id", "image_id", "status", "image_reference",
    "compose_project", "compose_service", "release_version_label",
    "source_revision_label", "build_input_sha256_label",
  ], "provider runtime observation");
  if (value.schema !== "ion.community-provider-runtime-observation@0.1"
      || !/^[0-9a-f]{64}$/u.test(value.container_id)
      || !/^sha256:[0-9a-f]{64}$/u.test(value.image_id)
      || value.status !== "running"
      || typeof value.image_reference !== "string"
      || typeof value.compose_project !== "string"
      || value.compose_service !== "provider"
      || value.release_version_label !== RELEASE_VERSION
      || typeof value.source_revision_label !== "string"
      || !/^[0-9a-f]{64}$/u.test(value.build_input_sha256_label)) {
    fail("provider runtime observation is invalid or unsupported");
  }
  return value;
}

function validateTlsObservation(value) {
  exactKeys(value, [
    "schema", "provider_id", "public_endpoint", "observed_at_ms",
    "certificate_not_after_ms", "certificate_sha256_der", "trust_anchor", "verification",
  ], "TLS observation");
  if (value.schema !== "ion.community-provider-tls-observation@0.1"
      || !/^[0-9a-f]{64}$/u.test(value.provider_id)
      || typeof value.public_endpoint !== "string"
      || !Number.isSafeInteger(value.observed_at_ms)
      || value.observed_at_ms < 0
      || !Number.isSafeInteger(value.certificate_not_after_ms)
      || value.certificate_not_after_ms < 0
      || !/^[0-9a-f]{64}$/u.test(value.certificate_sha256_der)
      || value.verification !== "node_tls_chain_and_hostname_verified") {
    fail("TLS observation is invalid or unsupported");
  }
  exactKeys(value.trust_anchor, ["source", "byte_length", "sha256"], "TLS trust anchor");
  if (value.trust_anchor.source === "state_bound_local_ca") {
    if (!Number.isSafeInteger(value.trust_anchor.byte_length)
        || value.trust_anchor.byte_length < 1
        || value.trust_anchor.byte_length > MAX_TLS_STATE_FILE_BYTES
        || !/^[0-9a-f]{64}$/u.test(value.trust_anchor.sha256 ?? "")) {
      fail("local TLS trust anchor receipt is invalid or unsupported");
    }
  } else if (value.trust_anchor.source === "node_explicit_public_roots") {
    if (value.trust_anchor.byte_length !== null || value.trust_anchor.sha256 !== null) {
      fail("public TLS trust anchor receipt is invalid or unsupported");
    }
  } else {
    fail("TLS trust anchor source is invalid or unsupported");
  }
  return value;
}

function requireTlsTrustAnchorMode(value, tlsMode) {
  const expected = tlsMode === "local"
    ? "state_bound_local_ca"
    : "node_explicit_public_roots";
  if (value.trust_anchor.source !== expected) {
    fail("TLS trust anchor differs from the provider TLS mode");
  }
}

function validateDeploymentInputSnapshot(value) {
  exactKeys(value, [
    "compose_source", "operator_source", "caddyfile", "resolved_compose", "public_state",
  ], "TLS deployment input snapshot");
  for (const [label, record] of Object.entries(value)) {
    exactKeys(record, ["byte_length", "sha256"], `${label} byte receipt`);
    if (!Number.isSafeInteger(record.byte_length)
        || record.byte_length < 1
        || record.byte_length > MAX_DEPLOYMENT_OBSERVATION_BYTES
        || !/^[0-9a-f]{64}$/u.test(record.sha256)) {
      fail(`${label} byte receipt is invalid or unsupported`);
    }
  }
  return value;
}

export function evaluateTlsEvidence({
  publicState,
  imageReceipt,
  runtimeObservation,
  topology,
  deploymentInputs,
  currentBuildInputs,
  currentSourceRevision,
  tlsObservation,
  completedAtMs,
}) {
  if (!Number.isSafeInteger(completedAtMs) || completedAtMs < 0) {
    fail("TLS check completion time is invalid");
  }
  if (publicState?.schema !== LOCAL_STATE_SCHEMA
      || publicState.tls_mode !== "local"
      || !/^[0-9a-f]{64}$/u.test(publicState.provider_id ?? "")
      || !/^[0-9a-f]{64}$/u.test(publicState.provider_public_key_hex ?? "")
      || typeof publicState.source_revision !== "string"
      || publicState.certificate_renewal_horizon_ms
        !== LOCAL_CERTIFICATE_RENEWAL_HORIZON_MS) {
    fail("TLS check requires the current local provider state");
  }
  validateOperatorLabel(publicState.operator_label);
  validateOperationalLabel(publicState.certificate_owner_label, "certificate owner label");
  validateOperationalLabel(
    publicState.certificate_expiry_responsibility_label,
    "certificate expiry responsibility label",
  );
  validateCanonicalPublicEndpoint(publicState.public_endpoint, publicState.tls_mode);
  validateImageReceipt(imageReceipt);
  validateRuntimeObservation(runtimeObservation);
  validateTlsRuntimeTopology(topology);
  validateDeploymentInputSnapshot(deploymentInputs);
  validateTlsObservation(tlsObservation);
  requireTlsTrustAnchorMode(tlsObservation, publicState.tls_mode);

  const tlsAgeMs = completedAtMs - tlsObservation.observed_at_ms;
  const certificateRemainingMs = tlsObservation.certificate_not_after_ms - completedAtMs;
  if (tlsAgeMs < 0 || tlsAgeMs > MAX_TLS_OBSERVATION_SKEW_MS) {
    fail("TLS observation is stale or from the future");
  }
  const renewalHorizonMs = publicState.certificate_renewal_horizon_ms;
  if (certificateRemainingMs < renewalHorizonMs) {
    fail("TLS certificate is inside the fixed renewal horizon");
  }
  const providerId = publicState.provider_id;
  const expectedImage = `ion-community-provider:${RELEASE_VERSION}-${providerId}`;
  const expectedProject = `ion-provider-${providerId.slice(0, 12)}`;
  if (tlsObservation.provider_id !== providerId
      || tlsObservation.public_endpoint !== publicState.public_endpoint
      || publicState.source_revision !== currentSourceRevision
      || runtimeObservation.image_id !== imageReceipt.local_image_id
      || runtimeObservation.image_reference !== expectedImage
      || runtimeObservation.compose_project !== expectedProject
      || runtimeObservation.source_revision_label !== currentSourceRevision
      || runtimeObservation.build_input_sha256_label !== currentBuildInputs.sha256
      || imageReceipt.source_revision !== currentSourceRevision
      || imageReceipt.build_input_sha256 !== currentBuildInputs.sha256
      || imageReceipt.build_input_file_count !== currentBuildInputs.file_count
      || imageReceipt.build_input_byte_length !== currentBuildInputs.byte_length
      || topology.provider.image_id !== imageReceipt.local_image_id
      || topology.provider.image_reference !== expectedImage
      || topology.tls_proxy.image_reference !== CADDY_IMAGE) {
    fail("TLS evidence crosses a provider, endpoint, image, or source boundary");
  }

  return Object.freeze({
    schema: TLS_CHECK_SCHEMA,
    scope: "same_project_local_internal_caddy",
    result: "pass",
    provider_id: providerId,
    release_version: RELEASE_VERSION,
    source_revision: currentSourceRevision,
    tls_mode: "local",
    public_endpoint: publicState.public_endpoint,
    observed_at_ms: tlsObservation.observed_at_ms,
    completed_at_ms: completedAtMs,
    certificate: Object.freeze({
      leaf_der_sha256: tlsObservation.certificate_sha256_der,
      not_after_ms: tlsObservation.certificate_not_after_ms,
      remaining_ms: certificateRemainingMs,
      verification: "node_tls_chain_and_exact_hostname_verified",
      trust_anchor: Object.freeze({ ...tlsObservation.trust_anchor }),
    }),
    responsibility: Object.freeze({
      certificate_owner_label_sha256: operationalLabelSha256(
        "certificate-owner-label",
        publicState.certificate_owner_label,
      ),
      certificate_expiry_responsibility_label_sha256: operationalLabelSha256(
        "certificate-expiry-responsibility-label",
        publicState.certificate_expiry_responsibility_label,
      ),
      declaration_status: "caller_declared_not_verified",
      renewal_horizon_ms: renewalHorizonMs,
    }),
    deployment_inputs: deploymentInputs,
    containers: Object.freeze({
      provider_image_id: topology.provider.image_id,
      provider_compose_config_sha256: topology.provider.compose_config_sha256,
      provider_runtime_config_sha256: topology.provider.runtime_config_sha256,
      tls_proxy_image_id: topology.tls_proxy.image_id,
      tls_proxy_compose_config_sha256: topology.tls_proxy.compose_config_sha256,
      tls_proxy_runtime_config_sha256: topology.tls_proxy.runtime_config_sha256,
    }),
    checks: Object.freeze({
      one_healthy_provider_and_tls_proxy: true,
      current_provider_image_receipt_bound: true,
      declared_mount_sources_currently_state_bound: true,
      provider_private_without_host_ports_or_tls_mounts: true,
      tls_proxy_loopback_high_ports_only: true,
      private_and_edge_network_roles_verified: true,
      readonly_roots_and_capability_boundary_verified: true,
      caddy_configuration_validated: true,
      tls_chain_and_exact_hostname_verified: true,
      no_redirect_or_http_downgrade_followed: true,
      certificate_outside_renewal_horizon: true,
    }),
    limitations: Object.freeze([
      "same_project_local_check_not_operation_or_independent_review",
      "responsibility_labels_caller_declared_not_verified",
      "internal_certificate_not_public_tls_or_operator_identity",
      "no_acme_dns_firewall_public_reachability_or_renewal_alert_evidence",
      "mutable_image_tags_and_same_host_docker_daemon",
      "multi_surface_snapshot_not_atomic",
    ]),
  });
}

function isoMilliseconds(value, label) {
  if (typeof value !== "string"
      || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value)) {
    fail(`${label} is not a canonical UTC instant`);
  }
  const milliseconds = Date.parse(value);
  if (!Number.isSafeInteger(milliseconds) || new Date(milliseconds).toISOString() !== value) {
    fail(`${label} is outside the supported time range`);
  }
  return milliseconds;
}

export function evaluateMaintenanceEvidence({
  publicState,
  backup,
  imageReceipt,
  runtimeObservation,
  currentBuildInputs,
  currentSourceRevision,
  expectation,
  monitorSample,
  lifecycleReport,
  tlsObservation,
  observedAtMs,
}) {
  if (!Number.isSafeInteger(observedAtMs) || observedAtMs < 0) {
    fail("maintenance observed time is invalid");
  }
  const renewalHorizonMs = certificateRenewalHorizonMs(publicState?.tls_mode);
  if (publicState.certificate_renewal_horizon_ms !== renewalHorizonMs) {
    fail("provider state certificate renewal horizon differs from its TLS mode");
  }
  validateCanonicalPublicEndpoint(publicState.public_endpoint, publicState.tls_mode);
  validateMonitorExpectation(expectation);
  validateMonitorSample(monitorSample, expectation);
  validateLifecycleReport(lifecycleReport);
  validateImageReceipt(imageReceipt);
  validateRuntimeObservation(runtimeObservation);
  validateTlsObservation(tlsObservation);
  requireTlsTrustAnchorMode(tlsObservation, publicState.tls_mode);

  const backupCreatedAtMs = isoMilliseconds(backup.manifest.created_at, "backup creation time");
  const backupAgeMs = observedAtMs - backupCreatedAtMs;
  const lifecycleAgeMs = observedAtMs - lifecycleReport.observed_at_ms;
  const tlsObservationAgeMs = observedAtMs - tlsObservation.observed_at_ms;
  const certificateRemainingMs = tlsObservation.certificate_not_after_ms - observedAtMs;
  if (backupAgeMs < 0 || backupAgeMs > MAX_BACKUP_AGE_MS) fail("verified backup is stale or from the future");
  if (lifecycleAgeMs < 0 || lifecycleAgeMs > MAX_LIFECYCLE_AGE_MS) fail("lifecycle report is stale or from the future");
  if (tlsObservationAgeMs < 0 || tlsObservationAgeMs > MAX_TLS_OBSERVATION_SKEW_MS) {
    fail("TLS observation is stale or from the future");
  }
  if (certificateRemainingMs < renewalHorizonMs) {
    fail("TLS certificate is inside the renewal horizon");
  }

  const providerId = publicState.provider_id;
  const manifestId = expectation.manifest_id;
  if (backup.manifest.provider_id !== providerId
      || backup.binding.provider_id !== providerId
      || backup.binding.provider_public_key_hex !== publicState.provider_public_key_hex
      || expectation.provider_id !== providerId
      || lifecycleReport.provider_id !== providerId
      || lifecycleReport.manifest_id !== manifestId
      || tlsObservation.provider_id !== providerId
      || tlsObservation.public_endpoint !== publicState.public_endpoint) {
    fail("maintenance evidence crosses a provider, manifest, key, or endpoint boundary");
  }
  if (imageReceipt.source_revision !== currentSourceRevision
      || imageReceipt.build_input_sha256 !== currentBuildInputs.sha256
      || imageReceipt.build_input_file_count !== currentBuildInputs.file_count
      || imageReceipt.build_input_byte_length !== currentBuildInputs.byte_length) {
    fail("running image receipt differs from the current candidate inputs");
  }
  const expectedImageReference = `ion-community-provider:${RELEASE_VERSION}-${providerId}`;
  const expectedComposeProject = `ion-provider-${providerId.slice(0, 12)}`;
  if (runtimeObservation.image_id !== imageReceipt.local_image_id
      || runtimeObservation.image_reference !== expectedImageReference
      || runtimeObservation.compose_project !== expectedComposeProject
      || runtimeObservation.release_version_label !== RELEASE_VERSION
      || runtimeObservation.source_revision_label !== currentSourceRevision
      || runtimeObservation.build_input_sha256_label !== currentBuildInputs.sha256) {
    fail("runtime container differs from its receipt or current candidate labels");
  }

  return {
    schema: "ion.community-provider-maintenance-check@0.1",
    scope: "one_shot_same_project_local",
    result: "pass",
    provider_id: providerId,
    manifest_id: manifestId,
    release_version: RELEASE_VERSION,
    source_revision: currentSourceRevision,
    observed_at_ms: observedAtMs,
    tls_trust_anchor: Object.freeze({ ...tlsObservation.trust_anchor }),
    checks: {
      current_candidate_image_bound: true,
      running_declared_provider_container_bound: true,
      same_provider_backup_verified: true,
      backup_age_ms: backupAgeMs,
      signed_monitor_policy_passed: true,
      exact_exit_probe_passed: true,
      lifecycle_report_current: true,
      lifecycle_age_ms: lifecycleAgeMs,
      lifecycle_integrity_failures: 0,
      tls_chain_and_hostname_verified: true,
      certificate_remaining_ms: certificateRemainingMs,
      upgrade_preflight_inputs_bound: true,
    },
    thresholds: {
      maximum_backup_age_ms: MAX_BACKUP_AGE_MS,
      maximum_lifecycle_age_ms: MAX_LIFECYCLE_AGE_MS,
      minimum_certificate_remaining_ms: renewalHorizonMs,
    },
    limitations: [
      "same_project_local_check_not_operation_or_independent_review",
      "multi_surface_snapshot_not_atomic",
      "backup_checksums_colocated_and_unauthenticated",
      "monitor_sample_not_alert_delivery_history",
      "lifecycle_report_not_elapsed_retention_or_universal_deletion",
      "upgrade_compatibility_requires_version_specific_migration",
    ],
  };
}

async function collectMonitorSample(state, publicState, expectationBytes) {
  const environment = { ...process.env };
  if (publicState.tls_mode === "local") {
    environment.NODE_EXTRA_CA_CERTS = join(
      state,
      "tls/data/caddy/pki/authorities/local/root.crt",
    );
  }
  const snapshotRoot = await fs.mkdtemp(join(tmpdir(), "ion-provider-monitor-policy-"));
  const snapshotPath = join(snapshotRoot, "expectation.json");
  try {
    await writeNew(snapshotPath, expectationBytes, 0o600);
    const result = spawnSync(process.execPath, [
      join(repositoryRoot, "tools/ion-provider-ops/index.mjs"),
      "monitor", "--provider-url", publicState.public_endpoint,
      "--expectation-file", snapshotPath,
    ], {
      encoding: null,
      env: environment,
      timeout: MAINTENANCE_SUBPROCESS_TIMEOUT_MS,
      killSignal: "SIGKILL",
      maxBuffer: MAX_MAINTENANCE_INPUT_BYTES,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (result.error !== undefined || result.status !== 0 || result.signal !== null) {
      fail("provider monitor failed");
    }
    return parseClosedJsonBytes(
      Buffer.isBuffer(result.stdout) ? result.stdout : Buffer.alloc(0),
      MAX_MAINTENANCE_INPUT_BYTES,
      "provider monitor sample",
    );
  } finally {
    await fs.rm(snapshotRoot, { recursive: true, force: true });
  }
}

export async function collectTlsObservation(stateValue) {
  const observedAtMs = Date.now();
  const state = await canonicalRestrictiveDirectory(stateValue, "TLS observation state");
  const publicState = await readPublicState(state);
  const endpoint = validateCanonicalPublicEndpoint(publicState.public_endpoint, publicState.tls_mode);
  const connection = {
    host: endpoint.hostname,
    port: endpoint.port === "" ? 443 : Number(endpoint.port),
    servername: endpoint.hostname,
    rejectUnauthorized: true,
    checkServerIdentity,
  };
  let localCaBefore = null;
  if (publicState.tls_mode === "local") {
    localCaBefore = await readStateBoundSingleLinkFile(
      state,
      "tls/data/caddy/pki/authorities/local/root.crt",
      MAX_TLS_STATE_FILE_BYTES,
      "local TLS root certificate",
    );
    connection.ca = localCaBefore;
  } else {
    connection.ca = rootCertificates;
  }
  return new Promise((accept, reject) => {
    let settled = false;
    let socket;
    let totalTimeout;
    function finish(error, value = undefined) {
      if (settled) return;
      settled = true;
      if (totalTimeout !== undefined) clearTimeout(totalTimeout);
      socket?.destroy();
      if (error === null) accept(value); else reject(error);
    }
    try {
      socket = connectTls(connection, async () => {
        try {
          if (!socket.authorized) fail("TLS peer was not chain and hostname verified");
          const certificate = socket.getPeerCertificate();
          if (!Buffer.isBuffer(certificate.raw)
              || certificate.raw.byteLength === 0
              || certificate.raw.byteLength > MAX_TLS_LEAF_DER_BYTES) {
            fail("TLS peer leaf certificate is outside its byte bound");
          }
          const notAfterMs = Date.parse(certificate.valid_to);
          if (!Number.isSafeInteger(notAfterMs)) fail("TLS certificate expiry is invalid");
          let trustAnchor = publicTlsTrustAnchor();
          if (publicState.tls_mode === "local") {
            const localCaAfter = await readStateBoundSingleLinkFile(
              state,
              "tls/data/caddy/pki/authorities/local/root.crt",
              MAX_TLS_STATE_FILE_BYTES,
              "local TLS root certificate",
            );
            trustAnchor = bindStableLocalTrustAnchor(localCaBefore, localCaAfter);
          }
          finish(null, {
            schema: "ion.community-provider-tls-observation@0.1",
            provider_id: publicState.provider_id,
            public_endpoint: publicState.public_endpoint,
            observed_at_ms: observedAtMs,
            certificate_not_after_ms: notAfterMs,
            certificate_sha256_der: createHash("sha256").update(certificate.raw).digest("hex"),
            trust_anchor: trustAnchor,
            verification: "node_tls_chain_and_hostname_verified",
          });
        } catch {
          finish(new Error("TLS observation failed"));
        }
      });
      totalTimeout = setTimeout(
        () => finish(new Error("TLS observation timed out")),
        TLS_CONNECT_TIMEOUT_MS,
      );
      socket.setTimeout(
        TLS_CONNECT_TIMEOUT_MS,
        () => finish(new Error("TLS observation timed out")),
      );
      socket.once("error", () => finish(new Error("TLS observation failed")));
    } catch {
      finish(new Error("TLS observation failed"));
    }
  });
}

async function unlinkReceiptIfPresent(path, label) {
  try {
    const stat = await fs.lstat(path);
    if (stat.isDirectory()) fail(`${label} path must not be a directory`);
    await fs.unlink(path);
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
  }
}

async function writeTlsReceipt(state, report) {
  const receiptPath = join(state, "public/tls-check-receipt.json");
  const stagingPath = `${receiptPath}.new`;
  await unlinkReceiptIfPresent(stagingPath, "TLS receipt staging");
  try {
    await writeAtomic(receiptPath, `${JSON.stringify(report, null, 2)}\n`, 0o600);
  } catch (error) {
    await unlinkReceiptIfPresent(stagingPath, "TLS receipt staging").catch(() => undefined);
    throw error;
  }
}

export async function tlsCheck(stateValue) {
  const state = await canonicalRestrictiveDirectory(stateValue, "TLS check state");
  const receiptPath = join(state, "public/tls-check-receipt.json");
  await unlinkReceiptIfPresent(receiptPath, "previous TLS receipt");
  await unlinkReceiptIfPresent(`${receiptPath}.new`, "previous TLS receipt staging");

  const publicState = await readPublicState(state);
  if (publicState.tls_mode !== "local") fail("local TLS check refuses public TLS mode");
  const currentBuildInputs = await buildInputReceipt();
  const currentSourceRevision = sourceRevision();
  const imageReceipt = await readClosedJson(
    join(state, "public/image-receipt.json"),
    MAX_MAINTENANCE_INPUT_BYTES,
    "provider image receipt",
  );
  const inputsBefore = await collectDeploymentInputSnapshot(state);
  const runtimeObservation = await collectProviderRuntimeObservation({
    state,
    publicState,
    currentBuildInputs,
    currentSourceRevision,
  });
  const topologyBefore = await collectTlsRuntimeTopology(state, publicState);
  const tlsObservation = await collectTlsObservation(state);
  const topologyAfter = await collectTlsRuntimeTopology(state, publicState);
  const inputsAfter = await collectDeploymentInputSnapshot(state);
  const imageReceiptAfter = await readClosedJson(
    join(state, "public/image-receipt.json"),
    MAX_MAINTENANCE_INPUT_BYTES,
    "provider image receipt",
  );
  if (JSON.stringify(topologyBefore) !== JSON.stringify(topologyAfter)
      || JSON.stringify(inputsBefore) !== JSON.stringify(inputsAfter)
      || JSON.stringify(imageReceipt) !== JSON.stringify(imageReceiptAfter)) {
    fail("TLS deployment evidence changed during observation");
  }
  const completedAtMs = Date.now();
  const report = evaluateTlsEvidence({
    publicState,
    imageReceipt,
    runtimeObservation,
    topology: topologyAfter,
    deploymentInputs: inputsAfter,
    currentBuildInputs,
    currentSourceRevision,
    tlsObservation,
    completedAtMs,
  });
  const immediatelyBeforeWriteMs = Date.now();
  if (immediatelyBeforeWriteMs < tlsObservation.observed_at_ms
      || immediatelyBeforeWriteMs - tlsObservation.observed_at_ms > MAX_TLS_OBSERVATION_SKEW_MS
      || tlsObservation.certificate_not_after_ms - immediatelyBeforeWriteMs
        < publicState.certificate_renewal_horizon_ms) {
    fail("TLS evidence lost freshness before receipt write");
  }
  await writeTlsReceipt(state, report);
  return report;
}

export async function maintenanceCheck(stateValue, backupValue, expectationValue, observedAtMs) {
  if (!Number.isSafeInteger(observedAtMs)
      || observedAtMs < 0
      || Math.abs(Date.now() - observedAtMs) > MAX_TLS_OBSERVATION_SKEW_MS) {
    fail("maintenance observed time must be within five minutes of the operator clock");
  }
  const paths = await resolveMaintenancePaths(stateValue, backupValue, expectationValue);
  const state = paths.state;
  const backupPath = paths.backup;
  const expectationPath = paths.expectation;
  const publicState = await readPublicState(state);
  const backup = await verifyBackup(backupPath);
  const expectationBytes = await readRestrictiveFile(
    expectationPath,
    MAX_MAINTENANCE_INPUT_BYTES,
    "monitor expectation",
  );
  const expectation = validateMonitorExpectation(parseClosedJsonBytes(
    expectationBytes,
    MAX_MAINTENANCE_INPUT_BYTES,
    "monitor expectation",
  ));
  const imageReceipt = await readClosedJson(
    join(state, "public/image-receipt.json"),
    MAX_MAINTENANCE_INPUT_BYTES,
    "provider image receipt",
  );
  const lifecycleReport = await readClosedJson(
    join(state, "provider/ops/lifecycle-report.json"),
    MAX_MAINTENANCE_INPUT_BYTES,
    "lifecycle report",
  );
  const currentBuildInputs = await buildInputReceipt();
  const currentSourceRevision = sourceRevision();
  const runtimeObservation = await collectProviderRuntimeObservation({
    state,
    publicState,
    currentBuildInputs,
    currentSourceRevision,
  });
  const monitorSample = await collectMonitorSample(state, publicState, expectationBytes);
  const tlsObservation = await collectTlsObservation(state);
  return evaluateMaintenanceEvidence({
    publicState,
    backup,
    imageReceipt,
    runtimeObservation,
    currentBuildInputs,
    currentSourceRevision,
    expectation,
    monitorSample,
    lifecycleReport,
    tlsObservation,
    observedAtMs,
  });
}

export async function restoreBackup(stateValue, backupValue, options = {}) {
  const state = safeStatePath(stateValue);
  return withDataRootLock(state, async () => {
    const publicState = await readPublicState(state);
    requireProviderConfirmation(publicState, options.confirmProviderId, "restore target");
    await readDeploymentIdentity(state, publicState);
    if (typeof options.assertInactive === "function") await options.assertInactive();
    const verified = await verifyBackup(backupValue);
    if (verified.manifest.provider_id !== publicState.provider_id
        || verified.binding.provider_id !== publicState.provider_id
        || verified.binding.provider_public_key_hex !== publicState.provider_public_key_hex) {
      fail("backup provider binding does not match the separately recovered provider seed");
    }
    const destination = join(state, "provider");
    await realDirectory(destination, "provider restore destination");
    if ((await fs.readdir(destination)).length !== 0) fail("provider restore destination is not empty");
    const staging = join(state, `.provider-restore-${randomBytes(8).toString("hex")}`);
    await fs.cp(join(verified.backup, "provider"), staging, {
      recursive: true,
      errorOnExist: true,
      force: false,
      preserveTimestamps: true,
      verbatimSymlinks: true,
    });
    const staged = await inventory(staging);
    if (JSON.stringify(staged) !== JSON.stringify(verified.provider)) fail("staged restore differs from verified backup");
    await fs.rmdir(destination);
    try {
      await fs.rename(staging, destination);
    } catch (error) {
      await fs.mkdir(destination, { mode: 0o700 }).catch(() => undefined);
      throw error;
    }
    return verified.manifest;
  });
}

async function up(state) {
  await readPublicState(state);
  const before = await buildInputReceipt();
  const revision = sourceRevision();
  const buildEnvironment = composeEnvironment({
    ION_SOURCE_REVISION: revision,
    ION_BUILD_CONTEXT_SHA256: before.sha256,
  });
  await validateTlsBindSources(state);
  runCompose(state, ["config", "--quiet"], { env: buildEnvironment });
  try {
    runCompose(
      state,
      [
        "up", "--detach", "--build", "--force-recreate", "--wait", "--wait-timeout", "180",
      ],
      { env: buildEnvironment },
    );
    const after = await buildInputReceipt();
    if (JSON.stringify(after) !== JSON.stringify(before)) {
      fail("provider build inputs changed during the build");
    }
    const containerIds = runCompose(state, ["ps", "--quiet", "provider"], {
      capture: true,
      env: buildEnvironment,
    }).split("\n").map((line) => line.trim()).filter(Boolean);
    if (containerIds.length !== 1 || !/^[0-9a-f]{12,64}$/u.test(containerIds[0])) {
      fail("provider Compose project did not expose exactly one running provider container");
    }
    const imageId = run("docker", [
      "inspect", "--type", "container", "--format", "{{.Image}}", containerIds[0],
    ], { capture: true, label: "running provider container inspection" }).trim();
    if (!/^sha256:[0-9a-f]{64}$/u.test(imageId)) {
      fail("running provider did not expose a content-addressed image ID");
    }
    const labels = JSON.parse(run("docker", [
      "image", "inspect", imageId, "--format", "{{json .Config.Labels}}",
    ], { capture: true, label: "running provider image-label inspection" }));
    if (labels === null
        || typeof labels !== "object"
        || labels["org.opencontainers.image.version"] !== RELEASE_VERSION
        || labels["org.opencontainers.image.revision"] !== revision
        || labels["org.ion.build-context.sha256"] !== before.sha256) {
      fail("running provider image labels do not match the locally observed build inputs");
    }
    const receipt = {
      schema: "ion.community-provider-image-receipt@0.1",
      release_version: RELEASE_VERSION,
      source_revision: revision,
      build_input_sha256: before.sha256,
      build_input_file_count: before.file_count,
      build_input_byte_length: before.byte_length,
      local_image_id: imageId,
      registry_digest: null,
      evidence_state: "locally_observed_inputs_and_running_image_labels_match_not_reproducible_or_signed",
    };
    await writeAtomic(join(state, "public/image-receipt.json"), `${JSON.stringify(receipt, null, 2)}\n`);
  } catch (error) {
    try {
      runCompose(state, ["stop", "--timeout", "30"], { env: buildEnvironment });
    } catch (stopError) {
      throw new Error(
        `${error instanceof Error ? error.message : "provider build verification failed"}; unverified stack stop also failed: ${stopError instanceof Error ? stopError.message : "unknown stop failure"}`,
      );
    }
    throw error;
  }
}

async function doctor(state) {
  const publicState = await readPublicState(state);
  const environment = { ...process.env };
  if (publicState.tls_mode === "local") {
    const localRoot = join(state, "tls/data/caddy/pki/authorities/local/root.crt");
    await fs.access(localRoot);
    environment.NODE_EXTRA_CA_CERTS = localRoot;
  }
  run(process.execPath, [
    join(repositoryRoot, "tools/ion-provider-ops/index.mjs"),
    "doctor", "--provider-url", publicState.public_endpoint,
  ], { env: environment, label: "provider doctor" });
}

async function status(state) {
  await readPublicState(state);
  runCompose(state, ["ps"]);
  const running = runCompose(state, ["ps", "--status", "running", "--quiet", "provider"], { capture: true });
  if (running.trim() === "") {
    process.stdout.write("Provider is not running; signed doctor check skipped.\n");
    return;
  }
  await doctor(state);
}

function usage() {
  return `Ion Community Pilot provider operator ${RELEASE_VERSION}\n\nCommands:\n  init --state DIR --tls local|public --operator-label LABEL --certificate-owner-label LABEL --certificate-expiry-responsibility-label LABEL [--hostname NAME] [--acme-email EMAIL] [--provider-secret-source FILE --confirm-provider-id ID]\n  config-check --state DIR\n  up --state DIR\n  doctor --state DIR\n  tls-check --state DIR\n  status --state DIR\n  stop --state DIR --confirm-stop --confirm-provider-id ID\n  backup --state DIR --output DIR\n  restore --state DIR --backup DIR --confirm-empty-provider-data --confirm-provider-id ID\n  handover-check --state RECIPIENT_DIR --outgoing-state OUTGOING_DIR --backup DIR --handover-plan FILE --confirm-provider-id ID --observed-at-ms MS\n  maintenance-check --state DIR --backup DIR --monitor-expectation FILE --observed-at-ms MS\n`;
}

export async function main(arguments_ = process.argv.slice(2)) {
  const [command, ...tail] = arguments_;
  if (command === undefined || command === "help" || command === "--help") {
    process.stdout.write(usage());
    return;
  }
  if (command === "tls-check") {
    try {
      const tlsOptions = parseOptions(tail);
      onlyOptions(tlsOptions, ["--state"]);
      const tlsState = safeStatePath(requiredOption(tlsOptions, "--state"));
      const report = await tlsCheck(tlsState);
      process.stdout.write(`${JSON.stringify(report)}\n`);
    } catch {
      process.stdout.write(`${JSON.stringify({
        schema: TLS_CHECK_SCHEMA,
        scope: "same_project_local_internal_caddy",
        result: "fail",
        failure_reason: "local_tls_verification_failed",
      })}\n`);
      process.stderr.write("ion provider local TLS check refused; local detail suppressed\n");
      process.exitCode = 1;
    }
    return;
  }
  const options = parseOptions(tail);
  if (command === "init") {
    onlyOptions(options, [
      "--state", "--tls", "--operator-label", "--hostname", "--acme-email",
      "--certificate-owner-label", "--certificate-expiry-responsibility-label",
      "--provider-secret-source", "--confirm-provider-id",
    ]);
    const publicState = await initState({
      state: requiredOption(options, "--state"),
      tlsMode: requiredOption(options, "--tls"),
      operatorLabel: requiredOption(options, "--operator-label"),
      certificateOwnerLabel: requiredOption(options, "--certificate-owner-label"),
      certificateExpiryResponsibilityLabel: requiredOption(
        options,
        "--certificate-expiry-responsibility-label",
      ),
      hostname: options.get("--hostname") ?? null,
      acmeEmail: options.get("--acme-email") ?? null,
      providerSecretSource: options.get("--provider-secret-source") ?? null,
      confirmProviderId: options.get("--confirm-provider-id") ?? null,
    });
    process.stdout.write(`Initialized ${publicState.provider_id} in ${resolve(requiredOption(options, "--state"))}. No secret was printed.\n`);
    return;
  }
  const state = safeStatePath(requiredOption(options, "--state"));
  if (command === "config-check") {
    onlyOptions(options, ["--state"]);
    await readPublicState(state);
    runCompose(state, ["config", "--quiet"]);
  } else if (command === "up") {
    onlyOptions(options, ["--state"]);
    await up(state);
  } else if (command === "doctor") {
    onlyOptions(options, ["--state"]);
    await doctor(state);
  } else if (command === "status") {
    onlyOptions(options, ["--state"]);
    await status(state);
  } else if (command === "stop") {
    onlyOptions(options, ["--state", "--confirm-stop", "--confirm-provider-id"]);
    if (options.get("--confirm-stop") !== true) fail("stop requires --confirm-stop");
    const publicState = await readPublicState(state);
    requireProviderConfirmation(
      publicState,
      requiredOption(options, "--confirm-provider-id"),
      "stop target",
    );
    await readDeploymentIdentity(state, publicState);
    runCompose(state, ["stop", "--timeout", "30"]);
  } else if (command === "backup") {
    onlyOptions(options, ["--state", "--output"]);
    const manifest = await createBackup(state, requiredOption(options, "--output"), {
      assertInactive: () => assertComposeInactive(state),
    });
    process.stdout.write(`Created an internally consistent data-only backup for ${manifest.provider_id}; configured provider/TLS secret paths were not included. Preserve an external trusted digest or signature.\n`);
  } else if (command === "restore") {
    onlyOptions(options, [
      "--state", "--backup", "--confirm-empty-provider-data", "--confirm-provider-id",
    ]);
    if (options.get("--confirm-empty-provider-data") !== true) {
      fail("restore requires --confirm-empty-provider-data");
    }
    const manifest = await restoreBackup(state, requiredOption(options, "--backup"), {
      assertInactive: () => assertComposeInactive(state),
      confirmProviderId: requiredOption(options, "--confirm-provider-id"),
    });
    process.stdout.write(`Restored stopped same-provider data for ${manifest.provider_id}; run up, then doctor.\n`);
  } else if (command === "handover-check") {
    onlyOptions(options, [
      "--state", "--outgoing-state", "--backup", "--handover-plan",
      "--confirm-provider-id", "--observed-at-ms",
    ]);
    try {
      const report = await handoverCheck({
        recipientState: state,
        outgoingState: requiredOption(options, "--outgoing-state"),
        backup: requiredOption(options, "--backup"),
        plan: requiredOption(options, "--handover-plan"),
        confirmProviderId: requiredOption(options, "--confirm-provider-id"),
        observedAtMs: safeIntegerOption(
          requiredOption(options, "--observed-at-ms"),
          "--observed-at-ms",
        ),
      });
      process.stdout.write(`${JSON.stringify(report)}\n`);
    } catch {
      process.stdout.write(`${JSON.stringify({
        schema: HANDOVER_CHECK_SCHEMA,
        scope: "same_project_local_same_provider_custody_readiness_check",
        result: "fail",
        failure_reason: "handover_verification_failed",
      })}\n`);
      process.stderr.write("ion provider handover check refused; local detail suppressed\n");
      process.exitCode = 1;
    }
  } else if (command === "maintenance-check") {
    onlyOptions(options, ["--state", "--backup", "--monitor-expectation", "--observed-at-ms"]);
    try {
      const report = await maintenanceCheck(
        state,
        requiredOption(options, "--backup"),
        requiredOption(options, "--monitor-expectation"),
        safeIntegerOption(requiredOption(options, "--observed-at-ms"), "--observed-at-ms"),
      );
      process.stdout.write(`${JSON.stringify(report)}\n`);
    } catch (error) {
      process.stdout.write(`${JSON.stringify({
        schema: "ion.community-provider-maintenance-check@0.1",
        scope: "one_shot_same_project_local",
        result: "fail",
        failure_reason: "maintenance_verification_failed",
      })}\n`);
      process.stderr.write(`maintenance detail: ${error instanceof Error ? error.message : "verification failed"}\n`);
      process.exitCode = 1;
    }
  } else {
    fail(`unknown command: ${command}`);
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(scriptPath)) {
  main().catch((error) => {
    process.stderr.write(`ion provider operator failed: ${error instanceof Error ? error.message : "operation failed"}\n`);
    process.exitCode = 1;
  });
}
