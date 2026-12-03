import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const scriptPath = fileURLToPath(import.meta.url);
const packageRoot = resolve(dirname(scriptPath), "..");
const repositoryRoot = resolve(packageRoot, "../..");

function run(command, args, cwd) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error || result.status !== 0) {
    const detail = [result.stdout, result.stderr]
      .filter((part) => typeof part === "string" && part.trim().length > 0)
      .join("\n")
      .trim();
    throw new Error(
      `${command} ${args.join(" ")} failed${detail.length > 0 ? `\n${detail}` : ""}`,
      result.error === undefined ? undefined : { cause: result.error },
    );
  }
  return result.stdout.trim();
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function packRecord(output) {
  const parsed = JSON.parse(output);
  if (Array.isArray(parsed)) {
    assert(parsed.length === 1, "npm pack returned an unexpected result count");
    return parsed[0];
  }
  const records = Object.values(parsed);
  assert(records.length === 1, "npm pack returned an unexpected package map");
  return records[0];
}

const packageJson = JSON.parse(readFileSync(resolve(packageRoot, "package.json"), "utf8"));
assert(packageJson.private === true, "alpha candidate must remain private");
assert(packageJson.version === "0.1.0-alpha.1", "unexpected alpha candidate version");

const dryRun = packRecord(
  run("npm", ["pack", "--dry-run", "--ignore-scripts", "--json"], packageRoot),
);
const packedPaths = dryRun.files.map((file) => file.path).sort();
for (const path of packedPaths) {
  assert(
    path === "package.json" || path === "README.md" || path === "CHANGELOG.md" || path.startsWith("dist/"),
    `unexpected packed path: ${path}`,
  );
}
for (const required of [
  "dist/index.js",
  "dist/index.d.ts",
  "dist/node.js",
  "dist/browser.js",
  "dist/worker.js",
  "dist/wasm/node/ion_wasm_bg.wasm",
  "dist/wasm/web/ion_wasm_bg.wasm",
  "dist/artifact-manifest.json",
]) {
  assert(packedPaths.includes(required), `packed artifact is missing ${required}`);
}
assert(!packedPaths.some((path) => path.startsWith("src/")), "TypeScript source escaped the closed package");
assert(!packedPaths.some((path) => path.startsWith("test/")), "SDK tests escaped the closed package");

const temporaryDirectory = mkdtempSync(resolve(tmpdir(), "ion-sdk-package-"));
try {
  const tarDirectory = resolve(temporaryDirectory, "tar");
  const consumerDirectory = resolve(temporaryDirectory, "consumer");
  mkdirSync(tarDirectory);
  mkdirSync(consumerDirectory);
  const packed = packRecord(
    run(
      "npm",
      ["pack", "--ignore-scripts", "--json", "--pack-destination", tarDirectory],
      packageRoot,
    ),
  );
  const tarball = resolve(tarDirectory, packed.filename);
  assert(existsSync(tarball), "npm did not create the package tarball");
  writeFileSync(
    resolve(consumerDirectory, "package.json"),
    '{"name":"ion-sdk-clean-consumer","private":true,"type":"module"}\n',
  );
  run(
    "npm",
    ["install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", tarball],
    consumerDirectory,
  );

  const fixturePath = resolve(
    repositoryRoot,
    "tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor",
  );
  copyFileSync(fixturePath, resolve(consumerDirectory, "event.cbor"));
  copyFileSync(
    resolve(repositoryRoot, "examples/ion-cli/ion-verify.mjs"),
    resolve(consumerDirectory, "ion-verify.mjs"),
  );
  writeFileSync(
    resolve(consumerDirectory, "verify.mjs"),
    `import { createHash } from "node:crypto";\n` +
      `import { readFileSync } from "node:fs";\n` +
      `import { loadIonSdk as loadNodeIonSdk } from "@ion-protocol/sdk/node";\n` +
      `import { loadIonSdk as loadBrowserIonSdk } from "@ion-protocol/sdk/browser";\n` +
      `import { loadIonSdk as loadWorkerIonSdk } from "@ion-protocol/sdk/worker";\n\n` +
      `const bytes = new Uint8Array(readFileSync(new URL("./event.cbor", import.meta.url)));\n` +
      `const count = Buffer.alloc(4); count.writeUInt32BE(1);\n` +
      `const length = Buffer.alloc(8); length.writeBigUInt64BE(BigInt(bytes.byteLength));\n` +
      `const evidenceView = createHash("sha256")\n` +
      `  .update(Buffer.from("ion:conformance:evidence-view:v0\\0", "utf8"))\n` +
      `  .update(count).update(length).update(createHash("sha256").update(bytes).digest()).digest("hex");\n` +
      `const request = {\n` +
      `  operation: "event.verify", requestLabel: "clean-package-proof",\n` +
      `  input: { label: "event", bytes },\n` +
      `  evidenceViewId: { type: "evidence_view_id", hex: evidenceView },\n` +
      `};\n` +
      `const nodeResult = loadNodeIonSdk().event.verify(request);\n` +
      `const webWasm = readFileSync(new URL("./node_modules/@ion-protocol/sdk/dist/wasm/web/ion_wasm_bg.wasm", import.meta.url));\n` +
      `const browserResult = (await loadBrowserIonSdk(webWasm)).event.verify(request);\n` +
      `if (loadBrowserIonSdk !== loadWorkerIonSdk) throw new Error("worker entry does not preserve the web loader");\n` +
      `if (JSON.stringify(nodeResult) !== JSON.stringify(browserResult)) throw new Error("packaged Node/web disagreement");\n` +
      `try { await import("@ion-protocol/sdk/dist/index.js"); throw new Error("internal subpath escaped exports"); }\n` +
      `catch (error) { if (error?.code !== "ERR_PACKAGE_PATH_NOT_EXPORTED") throw error; }\n` +
      `process.stdout.write(JSON.stringify({ verdict: nodeResult.primary_verdict, reason: nodeResult.primary_reason_code, packaged_targets: ["node", "browser", "worker"] }));\n`,
  );
  writeFileSync(
    resolve(consumerDirectory, "typecheck.ts"),
    `import { loadIonSdk } from "@ion-protocol/sdk/node";\n` +
      `import type { EventVerifyRequest, IonSdk } from "@ion-protocol/sdk";\n` +
      `const sdk: IonSdk = loadIonSdk();\n` +
      `declare const request: EventVerifyRequest;\n` +
      `const verdict: string = sdk.event.verify(request).primary_verdict;\n` +
      `void verdict;\n`,
  );
  writeFileSync(
    resolve(consumerDirectory, "tsconfig.json"),
    `${JSON.stringify({
      compilerOptions: {
        exactOptionalPropertyTypes: true,
        lib: ["ES2022"],
        module: "NodeNext",
        moduleResolution: "NodeNext",
        noEmit: true,
        strict: true,
        target: "ES2022",
      },
      include: ["typecheck.ts"],
    }, null, 2)}\n`,
  );
  run(resolve(packageRoot, "node_modules/.bin/tsc"), ["-p", "tsconfig.json"], consumerDirectory);
  const proof = JSON.parse(run("node", ["verify.mjs"], consumerDirectory));
  assert(proof.verdict === "valid_non_authoritative", "clean consumer returned an unexpected verdict");
  assert(proof.reason === "ION.VERIFY.AUTHORITY.NOT_REQUESTED", "clean consumer returned an unexpected reason");
  const cliProof = JSON.parse(run("node", ["ion-verify.mjs", "event.cbor"], consumerDirectory));
  assert(cliProof.primary_verdict === proof.verdict, "BYO CLI returned an unexpected verdict");
  assert(cliProof.primary_reason_code === proof.reason, "BYO CLI returned an unexpected reason");

  const installedManifest = readFileSync(
    resolve(consumerDirectory, "node_modules/@ion-protocol/sdk/dist/artifact-manifest.json"),
  );
  const manifestDigest = createHash("sha256").update(installedManifest).digest("hex");
  process.stdout.write(
    `${JSON.stringify({
      package: `${packageJson.name}@${packageJson.version}`,
      dry_run_files: packedPaths.length,
      clean_external_install: "pass",
      clean_external_typecheck: "pass",
      byo_cli_example: "pass",
      exact_event_verification: proof,
      installed_artifact_manifest_sha256: manifestDigest,
      limitations: [
        "same-project synthetic fixture",
        "local package install",
        "not registry publication or independent conformance",
      ],
    }, null, 2)}\n`,
  );
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
