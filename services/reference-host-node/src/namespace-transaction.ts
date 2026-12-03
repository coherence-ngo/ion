// Implementation-local crash recovery for provider namespace counters and event files.
// This journal is not an Ion event, provider attestation, archive, or authority source.

import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  unlink,
} from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";

const linkPath = (createRequire(import.meta.url)("node:fs/promises") as {
  link(existingPath: string, newPath: string): Promise<void>;
}).link;

export const NODE_NAMESPACE_TRANSACTION_SCHEMA =
  "ion.reference-host.node-namespace-transaction@0.1";
export const NODE_NAMESPACE_TRANSACTION_STATEMENT =
  "implementation-local crash recovery only; no authored semantics authority archive custody or deletion claim";

const MAX_JOURNAL_BYTES = 16 * 1024 * 1024;
const MAX_JOURNAL_FILES = 4_096;
const MAX_TARGET_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_EVENT_BYTES = 65_536;
const MAX_SIDECAR_BYTES = 1024 * 1024;
const MAX_USAGE_BYTES = 16 * 1024;
const MAX_PREIMAGE_BYTES = 8 * 1024 * 1024;
const JOURNAL_NAME = "current.json";
const TEMPORARY_PATTERN = /^\.namespace-transaction\.[0-9]+\.[0-9a-f]{16}\.tmp$/u;

export type NodeNamespaceTransactionIntent = "event.submit" | "continuity.import";

export interface NodeNamespaceTransactionFile {
  readonly path: string;
  readonly previous: Uint8Array | null;
  readonly bytes: Uint8Array;
  readonly commitRank: 0 | 1 | 2;
}

interface JournalFile {
  relative_path: string;
  previous_bytes_hex: string | null;
  target_length: number;
  target_sha256: string;
  commit_rank: 0 | 1 | 2;
}

interface Journal {
  schema: typeof NODE_NAMESPACE_TRANSACTION_SCHEMA;
  intent: NodeNamespaceTransactionIntent;
  intent_id: string;
  files: JournalFile[];
  statement: typeof NODE_NAMESPACE_TRANSACTION_STATEMENT;
}

interface PreparedFile extends NodeNamespaceTransactionFile {
  readonly relativePath: string;
  readonly targetLength: number;
  readonly targetSha256: string;
}

interface RecoveryFile {
  readonly path: string;
  readonly relativePath: string;
  readonly previous: Uint8Array | null;
  readonly targetLength: number;
  readonly targetSha256: string;
  readonly commitRank: 0 | 1 | 2;
}

export class NodeNamespaceTransactionError extends Error {
  readonly recoveryRequired: boolean;

  constructor(message: string, recoveryRequired = false) {
    super(message);
    this.name = "NodeNamespaceTransactionError";
    this.recoveryRequired = recoveryRequired;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactOrderedKeys(value: unknown, expected: readonly string[]): value is Record<string, unknown> {
  return isRecord(value)
    && Object.keys(value).length === expected.length
    && Object.keys(value).every((key, index) => key === expected[index]);
}

function isDigest(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
}

function isLowerHex(value: unknown): value is string {
  return typeof value === "string" && /^(?:[0-9a-f]{2})*$/u.test(value);
}

function comparePrepared(left: PreparedFile, right: PreparedFile): number {
  return left.commitRank - right.commitRank
    || (left.relativePath < right.relativePath ? -1 : left.relativePath > right.relativePath ? 1 : 0);
}

function sameBytes(left: Uint8Array | null, right: Uint8Array | null): boolean {
  return (left === null && right === null)
    || (left !== null && right !== null && Buffer.from(left).equals(Buffer.from(right)));
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function matchesTarget(bytes: Uint8Array | null, file: RecoveryFile): boolean {
  return bytes !== null
    && bytes.byteLength === file.targetLength
    && sha256(bytes) === file.targetSha256;
}

function allowedRelativePath(value: string): boolean {
  return /^(?:events\/[0-9a-f]{64}\.(?:cbor|meta\.json|receipt\.json)|events\/[0-9a-f]{64}\.source-receipt\.[0-9a-f]{64}\.json|ops\/namespace-usage\/[0-9a-f]{64}\.json)$/u
    .test(value);
}

function byteLimit(relativePath: string): number {
  if (relativePath.endsWith(".cbor")) return MAX_EVENT_BYTES;
  if (relativePath.startsWith("ops/namespace-usage/")) return MAX_USAGE_BYTES;
  return MAX_SIDECAR_BYTES;
}

function validateFileShape(file: JournalFile): void {
  if (!allowedRelativePath(file.relative_path)
    || !(file.previous_bytes_hex === null || isLowerHex(file.previous_bytes_hex))
    || !Number.isSafeInteger(file.target_length)
    || file.target_length < 1
    || !isDigest(file.target_sha256)
    || ![0, 1, 2].includes(file.commit_rank)) {
    throw new NodeNamespaceTransactionError("namespace transaction contains an invalid file entry");
  }
  const limit = byteLimit(file.relative_path);
  const previous = file.previous_bytes_hex === null
    ? null
    : new Uint8Array(Buffer.from(file.previous_bytes_hex, "hex"));
  const replacementAllowed = file.relative_path.endsWith(".meta.json")
    || file.relative_path.startsWith("ops/namespace-usage/");
  if (file.target_length > limit
    || (previous !== null && previous.byteLength > limit)
    || (previous !== null && !replacementAllowed)
    || (previous !== null
      && previous.byteLength === file.target_length
      && sha256(previous) === file.target_sha256)
    || (file.relative_path.endsWith(".cbor")
      ? file.commit_rank !== 2
      : file.relative_path.startsWith("ops/namespace-usage/")
        ? file.commit_rank !== 0
        : file.commit_rank !== 1)) {
    throw new NodeNamespaceTransactionError("namespace transaction file violates its role bound");
  }
}

function parseJournal(raw: Uint8Array): Journal {
  if (raw.byteLength === 0 || raw.byteLength > MAX_JOURNAL_BYTES) {
    throw new NodeNamespaceTransactionError("namespace transaction journal violates its byte bound");
  }
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(raw).toString("utf8"));
  } catch {
    throw new NodeNamespaceTransactionError("namespace transaction journal is malformed");
  }
  if (!exactOrderedKeys(value, ["schema", "intent", "intent_id", "files", "statement"])
    || value.schema !== NODE_NAMESPACE_TRANSACTION_SCHEMA
    || (value.intent !== "event.submit" && value.intent !== "continuity.import")
    || !isDigest(value.intent_id)
    || !Array.isArray(value.files)
    || value.files.length < 1
    || value.files.length > MAX_JOURNAL_FILES
    || !value.files.some((file) => isRecord(file)
      && typeof file.relative_path === "string"
      && file.relative_path.startsWith("ops/namespace-usage/"))
    || value.statement !== NODE_NAMESPACE_TRANSACTION_STATEMENT
    || !Buffer.from(JSON.stringify(value), "utf8").equals(Buffer.from(raw))) {
    throw new NodeNamespaceTransactionError("namespace transaction journal violates its closed envelope");
  }
  let previousRank = -1;
  let previousPath = "";
  let decodedBytes = 0;
  let targetBytes = 0;
  for (const candidate of value.files) {
    if (!exactOrderedKeys(candidate, [
      "relative_path",
      "previous_bytes_hex",
      "target_length",
      "target_sha256",
      "commit_rank",
    ])
      || typeof candidate.relative_path !== "string"
      || !Number.isSafeInteger(candidate.target_length)
      || !isDigest(candidate.target_sha256)
      || ![0, 1, 2].includes(Number(candidate.commit_rank))) {
      throw new NodeNamespaceTransactionError("namespace transaction contains an invalid file entry");
    }
    const file = candidate as unknown as JournalFile;
    validateFileShape(file);
    if (file.commit_rank < previousRank
      || (file.commit_rank === previousRank && file.relative_path <= previousPath)) {
      throw new NodeNamespaceTransactionError("namespace transaction files are not unique and sorted");
    }
    decodedBytes += (file.previous_bytes_hex?.length ?? 0) / 2;
    targetBytes += file.target_length;
    if (!Number.isSafeInteger(decodedBytes) || decodedBytes > MAX_PREIMAGE_BYTES) {
      throw new NodeNamespaceTransactionError("namespace transaction preimages exceed their bound");
    }
    if (!Number.isSafeInteger(targetBytes) || targetBytes > MAX_TARGET_TOTAL_BYTES) {
      throw new NodeNamespaceTransactionError(
        "namespace transaction aggregate target bytes exceed their bound",
      );
    }
    previousRank = file.commit_rank;
    previousPath = file.relative_path;
  }
  return value as unknown as Journal;
}

async function syncDirectory(path: string): Promise<void> {
  const handle = await open(path, "r");
  try { await handle.sync(); }
  finally { await handle.close(); }
}

function isErrno(error: unknown, code: string): boolean {
  return isRecord(error) && error.code === code;
}

async function requireRealDirectory(path: string, label: string): Promise<void> {
  let metadata: Awaited<ReturnType<typeof lstat>>;
  try {
    metadata = await lstat(path);
  } catch {
    throw new NodeNamespaceTransactionError(`namespace transaction ${label} is unavailable`, true);
  }
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new NodeNamespaceTransactionError(
      `namespace transaction ${label} is not a real directory`,
      true,
    );
  }
}

async function boundedCurrentBytes(path: string, limit: number): Promise<Uint8Array | null> {
  try {
    const metadata = await lstat(path);
    if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size < 1 || metadata.size > limit) {
      throw new NodeNamespaceTransactionError("namespace transaction target is not a bounded regular file");
    }
    const bytes = new Uint8Array(await readFile(path));
    if (bytes.byteLength !== metadata.size) {
      throw new NodeNamespaceTransactionError("namespace transaction target changed during inspection");
    }
    return bytes;
  } catch (error) {
    if (isRecord(error) && error.code === "ENOENT") return null;
    throw error;
  }
}

async function atomicPrivateWrite(path: string, bytes: Uint8Array): Promise<void> {
  const directory = dirname(path);
  const temporary = join(
    directory,
    `.namespace-transaction.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(temporary, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporary, path);
    await chmod(path, 0o600);
  } finally {
    await handle?.close().catch(() => undefined);
    await unlink(temporary).catch(() => undefined);
  }
}

async function publishPrivateJournal(path: string, bytes: Uint8Array): Promise<void> {
  const directory = dirname(path);
  const temporary = join(
    directory,
    `.namespace-transaction.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(temporary, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handle = undefined;
    // A hard-link publish is atomic and refuses to replace another process's
    // active journal. The temporary and journal names share the same directory.
    await linkPath(temporary, path);
    await unlink(temporary);
    await syncDirectory(directory);
  } finally {
    await handle?.close().catch(() => undefined);
    await unlink(temporary).catch(() => undefined);
  }
}

function absoluteTarget(dataRoot: string, relativePath: string): string {
  if (!allowedRelativePath(relativePath)) {
    throw new NodeNamespaceTransactionError("namespace transaction target is outside the closed path set");
  }
  const root = resolve(dataRoot);
  const target = resolve(root, relativePath);
  const separator = join(root, "x").slice(root.length, -1);
  if (!target.startsWith(`${root}${separator}`)) {
    throw new NodeNamespaceTransactionError("namespace transaction target escapes the provider root");
  }
  return target;
}

function relativeTarget(dataRoot: string, path: string): string {
  const root = resolve(dataRoot);
  const target = resolve(path);
  const separator = join(root, "x").slice(root.length, -1);
  const prefix = `${root}${separator}`;
  const value = target.startsWith(prefix)
    ? target.slice(prefix.length).split(separator).join("/")
    : "";
  if (!allowedRelativePath(value)) {
    throw new NodeNamespaceTransactionError("namespace transaction target is outside the closed path set");
  }
  return value;
}

function preparedFromJournal(dataRoot: string, journal: Journal): RecoveryFile[] {
  return journal.files.map((file) => ({
    path: absoluteTarget(dataRoot, file.relative_path),
    relativePath: file.relative_path,
    previous: file.previous_bytes_hex === null
      ? null
      : new Uint8Array(Buffer.from(file.previous_bytes_hex, "hex")),
    targetLength: file.target_length,
    targetSha256: file.target_sha256,
    commitRank: file.commit_rank,
  }));
}

function journalFromPrepared(
  dataRoot: string,
  intent: NodeNamespaceTransactionIntent,
  intentId: string,
  inputFiles: readonly NodeNamespaceTransactionFile[],
): { journal: Journal; files: PreparedFile[]; bytes: Uint8Array } {
  if (!isDigest(intentId) || inputFiles.length < 1 || inputFiles.length > MAX_JOURNAL_FILES) {
    throw new NodeNamespaceTransactionError("namespace transaction intent or file count is invalid");
  }
  const files = inputFiles.map((file): PreparedFile => ({
    ...file,
    relativePath: relativeTarget(dataRoot, file.path),
    targetLength: file.bytes.byteLength,
    targetSha256: sha256(file.bytes),
  })).sort(comparePrepared);
  const journal: Journal = {
    schema: NODE_NAMESPACE_TRANSACTION_SCHEMA,
    intent,
    intent_id: intentId,
    files: files.map((file) => ({
      relative_path: file.relativePath,
      previous_bytes_hex: file.previous === null ? null : Buffer.from(file.previous).toString("hex"),
      target_length: file.targetLength,
      target_sha256: file.targetSha256,
      commit_rank: file.commitRank,
    })),
    statement: NODE_NAMESPACE_TRANSACTION_STATEMENT,
  };
  const bytes = new Uint8Array(Buffer.from(JSON.stringify(journal), "utf8"));
  parseJournal(bytes);
  return { journal, files, bytes };
}

export class NodeNamespaceTransactionManager {
  private readonly dataRoot: string;
  private readonly hiddenPaths = new Set<string>();
  private recoveryPending = false;

  constructor(dataRoot: string) {
    this.dataRoot = resolve(dataRoot);
  }

  private transactionRoot(): string {
    return join(this.dataRoot, "ops", "namespace-transactions");
  }

  private journalPath(): string {
    return join(this.transactionRoot(), JOURNAL_NAME);
  }

  private async validateDirectories(createTransactionRoot: boolean): Promise<void> {
    await requireRealDirectory(this.dataRoot, "data root");
    await requireRealDirectory(join(this.dataRoot, "events"), "events directory");
    await requireRealDirectory(join(this.dataRoot, "ops"), "operations directory");
    await requireRealDirectory(
      join(this.dataRoot, "ops", "namespace-usage"),
      "namespace usage directory",
    );
    if (createTransactionRoot) {
      try {
        await mkdir(this.transactionRoot(), { mode: 0o700 });
      } catch (error) {
        if (!isErrno(error, "EEXIST")) {
          throw new NodeNamespaceTransactionError(
            "namespace transaction directory is unavailable",
            true,
          );
        }
      }
    }
    await requireRealDirectory(this.transactionRoot(), "journal directory");
  }

  private async refuseForeignUnresolvedJournal(): Promise<void> {
    const foreignRoot = join(this.dataRoot, "ops", "rust-namespace-transactions");
    let metadata: Awaited<ReturnType<typeof lstat>>;
    try {
      metadata = await lstat(foreignRoot);
    } catch (error) {
      if (isErrno(error, "ENOENT")) return;
      throw new NodeNamespaceTransactionError(
        "foreign namespace transaction directory is unavailable",
        true,
      );
    }
    if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
      throw new NodeNamespaceTransactionError(
        "foreign namespace transaction directory is not a real directory",
        true,
      );
    }
    if ((await readdir(foreignRoot)).length !== 0) {
      throw new NodeNamespaceTransactionError(
        "unresolved Rust namespace transaction requires the Rust reference host",
        true,
      );
    }
  }

  private async removeOwnedTemporaries(): Promise<void> {
    const directories = [
      { path: join(this.dataRoot, "events"), maximum: MAX_SIDECAR_BYTES },
      { path: join(this.dataRoot, "ops", "namespace-usage"), maximum: MAX_USAGE_BYTES },
      { path: this.transactionRoot(), maximum: MAX_JOURNAL_BYTES },
    ];
    for (const directory of directories) {
      let removed = false;
      for (const entry of await readdir(directory.path, { withFileTypes: true })) {
        if (!TEMPORARY_PATTERN.test(entry.name)) continue;
        const path = join(directory.path, entry.name);
        const metadata = await lstat(path);
        if (!entry.isFile()
          || metadata.isSymbolicLink()
          || !metadata.isFile()
          || metadata.size > directory.maximum) {
          throw new NodeNamespaceTransactionError(
            "namespace transaction temporary is unsafe",
            true,
          );
        }
        await unlink(path);
        removed = true;
      }
      if (removed) await syncDirectory(directory.path);
    }
  }

  private async journalIsExactlyAbsent(): Promise<boolean> {
    try {
      await lstat(this.journalPath());
      return false;
    } catch (error) {
      if (isErrno(error, "ENOENT")) return true;
      throw error;
    }
  }

  get recoveryRequired(): boolean {
    return this.recoveryPending;
  }

  isPathHidden(path: string): boolean {
    return this.hiddenPaths.has(resolve(path));
  }

  private hideNewCommitMarkers(files: readonly RecoveryFile[]): void {
    for (const file of files) {
      if (file.commitRank === 2 && file.previous === null) this.hiddenPaths.add(resolve(file.path));
    }
  }

  private async preflight(files: readonly RecoveryFile[]): Promise<"complete" | "partial"> {
    let complete = true;
    for (const file of files) {
      const current = await boundedCurrentBytes(file.path, byteLimit(file.relativePath));
      if (matchesTarget(current, file)) continue;
      complete = false;
      if (!sameBytes(current, file.previous)) {
        throw new NodeNamespaceTransactionError(
          "namespace transaction target diverged from both exact states",
          true,
        );
      }
    }
    return complete ? "complete" : "partial";
  }

  private async finishRecovery(
    files: readonly RecoveryFile[],
  ): Promise<"committed" | "rolled_back"> {
    const state = await this.preflight(files);
    if (state === "partial") {
      for (const file of [...files].reverse()) {
        const current = await boundedCurrentBytes(file.path, byteLimit(file.relativePath));
        if (sameBytes(current, file.previous)) continue;
        if (!matchesTarget(current, file)) {
          throw new NodeNamespaceTransactionError(
            "namespace transaction changed during rollback preflight",
            true,
          );
        }
        if (file.previous === null) await unlink(file.path);
        else await atomicPrivateWrite(file.path, file.previous);
      }
    }
    const directories = [...new Set(files.map((file) => dirname(file.path)))].sort();
    for (const directory of directories) await syncDirectory(directory);
    try {
      await unlink(this.journalPath());
    } catch (error) {
      // The ordinary commit path may have removed the journal before its
      // directory sync reported failure. Exact intended targets still make
      // that a completed commit; a rollback never accepts an absent journal.
      if (state !== "complete" || !isErrno(error, "ENOENT")) throw error;
    }
    await syncDirectory(this.transactionRoot());
    this.recoveryPending = false;
    this.hiddenPaths.clear();
    return state === "complete" ? "committed" : "rolled_back";
  }

  async prepare(): Promise<void> {
    await this.validateDirectories(true);
    await this.refuseForeignUnresolvedJournal();
    await this.removeOwnedTemporaries();
    const entries = await readdir(this.transactionRoot(), { withFileTypes: true });
    if (entries.length === 0) return;
    if (entries.length !== 1 || entries[0]?.name !== JOURNAL_NAME || !entries[0].isFile()) {
      throw new NodeNamespaceTransactionError("namespace transaction directory is ambiguous", true);
    }
    const path = this.journalPath();
    const metadata = await lstat(path);
    if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size < 1
      || metadata.size > MAX_JOURNAL_BYTES) {
      throw new NodeNamespaceTransactionError("namespace transaction journal is not a bounded regular file", true);
    }
    const raw = new Uint8Array(await readFile(path));
    if (raw.byteLength !== metadata.size) {
      throw new NodeNamespaceTransactionError("namespace transaction journal changed during inspection", true);
    }
    const journal = parseJournal(raw);
    const files = preparedFromJournal(this.dataRoot, journal);
    this.recoveryPending = true;
    this.hideNewCommitMarkers(files);
    await this.finishRecovery(files);
  }

  async commit(
    intent: NodeNamespaceTransactionIntent,
    intentId: string,
    inputFiles: readonly NodeNamespaceTransactionFile[],
  ): Promise<void> {
    try {
      await this.commitPrepared(intent, intentId, inputFiles);
    } catch (error) {
      if (error instanceof NodeNamespaceTransactionError && error.recoveryRequired) {
        // Every fail-closed result latches the global route gate, including a
        // foreign/existing journal or a pre-publication third target state.
        this.recoveryPending = true;
      }
      throw error;
    }
  }

  private async commitPrepared(
    intent: NodeNamespaceTransactionIntent,
    intentId: string,
    inputFiles: readonly NodeNamespaceTransactionFile[],
  ): Promise<void> {
    if (this.recoveryPending) {
      throw new NodeNamespaceTransactionError("namespace transaction recovery is required", true);
    }
    await this.validateDirectories(false);
    await this.refuseForeignUnresolvedJournal();
    const { files, bytes } = journalFromPrepared(this.dataRoot, intent, intentId, inputFiles);
    if ((await readdir(this.transactionRoot())).length !== 0 || existsSync(this.journalPath())) {
      throw new NodeNamespaceTransactionError("namespace transaction recovery is required", true);
    }
    if (await this.preflight(files) !== "partial") {
      throw new NodeNamespaceTransactionError("namespace transaction targets already equal their intended state");
    }
    this.recoveryPending = true;
    this.hideNewCommitMarkers(files);
    try {
      await publishPrivateJournal(this.journalPath(), bytes);
    } catch (error) {
      let journalAbsent = false;
      try { journalAbsent = await this.journalIsExactlyAbsent(); }
      catch { journalAbsent = false; }
      if (journalAbsent) {
        this.recoveryPending = false;
        this.hiddenPaths.clear();
      }
      throw new NodeNamespaceTransactionError(
        error instanceof Error ? error.message : "namespace transaction journal persistence failed",
        this.recoveryPending,
      );
    }
    try {
      for (const file of files) {
        const current = await boundedCurrentBytes(file.path, byteLimit(file.relativePath));
        if (!sameBytes(current, file.previous)) {
          throw new NodeNamespaceTransactionError(
            "namespace transaction target changed after journal preparation",
            true,
          );
        }
        await atomicPrivateWrite(file.path, file.bytes);
      }
      const directories = [...new Set(files.map((file) => dirname(file.path)))].sort();
      for (const directory of directories) await syncDirectory(directory);
      await unlink(this.journalPath());
      await syncDirectory(this.transactionRoot());
      this.recoveryPending = false;
      this.hiddenPaths.clear();
    } catch (error) {
      let resolution: "committed" | "rolled_back";
      try {
        resolution = await this.finishRecovery(files);
      } catch {
        this.recoveryPending = true;
        throw new NodeNamespaceTransactionError(
          error instanceof Error ? error.message : "namespace transaction commit failed",
          true,
        );
      }
      if (resolution === "committed") return;
      throw new NodeNamespaceTransactionError(
        error instanceof Error ? error.message : "namespace transaction commit failed",
      );
    }
  }
}
