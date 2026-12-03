#!/usr/bin/env node

import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { constants } from "node:fs";
import { chmod, lstat, mkdtemp, open, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  MAX_EVIDENCE_BYTES,
  MAX_REPORT_BYTES,
  finalizeReport,
  validateEvidence,
  writeExclusiveJson,
} from "./report.mjs";

const toolDirectory = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(toolDirectory, "../..");
const smokePath = resolve(repositoryRoot, "apps/ion-client/tests/fresh-exit-smoke.sh");
const DEMO_PORTS = Object.freeze([18_482, 18_483, 18_484]);
const DEMO_TIMEOUT_MS = 10 * 60 * 1_000;

function fail(message) {
  throw new Error(message);
}

function usage() {
  return "usage: node tools/ion-preview-demo/index.mjs run --report FILE\n";
}

async function absent(path, label) {
  try {
    await lstat(path);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  fail(`${label} already exists; refusing to overwrite it`);
}

function runVersion(command, argumentsList, label) {
  const result = spawnSync(command, argumentsList, {
    cwd: repositoryRoot,
    encoding: "utf8",
    timeout: 10_000,
    maxBuffer: 64 * 1024,
  });
  if (result.error !== undefined || result.status !== 0) fail(`${label} is unavailable`);
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`.trim().split(/\r?\n/u, 1)[0];
  if (output.length < 1 || output.length > 128 || !/^[\x20-\x7e]+$/u.test(output)) {
    fail(`${label} returned an invalid version`);
  }
  return output;
}

function requireCommand(name) {
  const result = spawnSync("sh", ["-c", `command -v ${name}`], {
    cwd: repositoryRoot,
    encoding: "utf8",
    timeout: 5_000,
    maxBuffer: 8 * 1024,
  });
  if (result.error !== undefined || result.status !== 0) fail(`required command is unavailable: ${name}`);
}

async function requireAvailablePort(port) {
  await new Promise((accept, reject) => {
    const server = createServer();
    server.unref();
    server.once("error", () => reject(new Error(`required loopback port is unavailable: ${port}`)));
    server.listen({ host: "127.0.0.1", port, exclusive: true }, () => {
      server.close((error) => error === undefined ? accept() : reject(error));
    });
  });
}

async function readEvidence(path) {
  let handle;
  try {
    handle = await open(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0),
    );
    const before = await handle.stat();
    if (!before.isFile() || !Number.isSafeInteger(before.size)
        || before.size < 1 || before.size > MAX_EVIDENCE_BYTES) {
      fail("demo evidence is not a bounded regular file");
    }
    const bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.byteLength) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.byteLength - offset, offset);
      if (bytesRead === 0) fail("demo evidence changed while it was read");
      offset += bytesRead;
    }
    const after = await handle.stat();
    const trailing = Buffer.alloc(1);
    const { bytesRead: trailingBytes } = await handle.read(trailing, 0, 1, bytes.byteLength);
    if (trailingBytes !== 0
        || after.size !== before.size
        || after.dev !== before.dev
        || after.ino !== before.ino) {
      fail("demo evidence changed while it was read");
    }
    let parsed;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
      fail("demo evidence is malformed");
    }
    return validateEvidence(parsed);
  } finally {
    await handle?.close();
  }
}

async function main() {
  const [command, reportFlag, reportArgument, ...rest] = process.argv.slice(2);
  if (command === "help" || command === "--help") {
    process.stdout.write(usage());
    return;
  }
  if (command !== "run" || reportFlag !== "--report" || reportArgument === undefined || rest.length !== 0) {
    fail(usage().trim());
  }

  const requested = resolve(reportArgument);
  const reportParent = await realpath(dirname(requested));
  const reportPath = join(reportParent, basename(requested));
  await absent(reportPath, "report target");

  const nodeParts = process.versions.node.split(".").map(Number);
  if (nodeParts[0] < 22 || (nodeParts[0] === 22 && nodeParts[1] < 18)) {
    fail("Node.js 22.18.0 or newer is required");
  }
  for (const name of ["sh", "cargo", "rustc", "wasm-bindgen", "openssl", "curl", "cmp", "mktemp"]) {
    requireCommand(name);
  }
  const rustc = runVersion("rustc", ["--version"], "rustc");
  const wasmBindgen = runVersion("wasm-bindgen", ["--version"], "wasm-bindgen");
  if (!rustc.startsWith("rustc 1.85.0 ")) {
    fail(`expected pinned rustc 1.85.0; found ${rustc}`);
  }
  if (wasmBindgen !== "wasm-bindgen 0.2.126") {
    fail(`expected pinned wasm-bindgen 0.2.126; found ${wasmBindgen}`);
  }
  for (const port of DEMO_PORTS) await requireAvailablePort(port);

  const orchestrationRoot = await mkdtemp(join(tmpdir(), "ion-preview-demo-"));
  await chmod(orchestrationRoot, 0o700);
  const privateState = join(orchestrationRoot, "private-state");
  const evidencePath = join(orchestrationRoot, "public-evidence.json");
  let child;
  let interruptedSignal = null;
  const forwardSignal = (signal) => {
    interruptedSignal ??= signal;
    child?.kill("SIGTERM");
  };
  const signalHandlers = new Map([
    ["SIGINT", () => forwardSignal("SIGINT")],
    ["SIGTERM", () => forwardSignal("SIGTERM")],
  ]);
  for (const [signal, handler] of signalHandlers) process.once(signal, handler);

  try {
    process.stdout.write(
      "Ion local catastrophic-exit demo\n" +
      "Claim boundary: same-project, same-machine, loopback development evidence only.\n" +
      "All three providers require distinct bounded provider-local write credentials.\n" +
      "This command passes no Gate and does not establish Preview, independence, security, or production readiness.\n",
    );
    child = spawn("sh", [smokePath], {
      cwd: repositoryRoot,
      env: {
        ...process.env,
        ION_EXIT_DEMO_NARRATE: "1",
        ION_EXIT_DEMO_EVIDENCE: evidencePath,
        ION_EXIT_DEMO_WORK_ROOT: privateState,
        ION_EXIT_DEMO_REQUIRED_ADMISSION: "1",
      },
      stdio: "inherit",
    });
    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
      const force = setTimeout(() => child.kill("SIGKILL"), 5_000);
      force.unref();
    }, DEMO_TIMEOUT_MS);
    timeout.unref();
    const [code, signal] = await once(child, "exit");
    clearTimeout(timeout);
    if (timedOut) fail("demo exceeded its ten-minute aggregate deadline");
    if (interruptedSignal !== null) fail(`demo interrupted by ${interruptedSignal}`);
    if (code !== 0) fail(`demo flow failed${signal === null ? "" : ` after ${signal}`}`);

    await absent(privateState, "private demo state after cleanup");
    for (const port of DEMO_PORTS) await requireAvailablePort(port);
    const evidence = await readEvidence(evidencePath);
    const report = finalizeReport(evidence, {
      platform: process.platform,
      architecture: process.arch,
      node: `node ${process.versions.node}`,
      rustc,
      wasm_bindgen: wasmBindgen,
    }, new Date().toISOString());
    await writeExclusiveJson(reportPath, report, MAX_REPORT_BYTES);
    process.stdout.write(
      `\nSecret-bearing recovery/provider state was removed.\n` +
      `Bounded public demo report: ${reportPath}\n`,
    );
  } finally {
    child?.kill("SIGTERM");
    await rm(orchestrationRoot, { recursive: true, force: true });
    for (const [signal, handler] of signalHandlers) process.removeListener(signal, handler);
  }
}

main().catch((error) => {
  process.stderr.write(`ion-preview-demo: ${error instanceof Error ? error.message : "unknown failure"}\n`);
  process.exitCode = 1;
});
