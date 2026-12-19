import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const scriptPath = fileURLToPath(import.meta.url);
const packageRoot = resolve(dirname(scriptPath), "..");
const defaultRepositoryRoot = resolve(packageRoot, "../..");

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

export function digestFile(path) {
  const bytes = readFileSync(path);
  return Object.freeze({
    byte_length: bytes.byteLength,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  });
}

/**
 * Builds the pinned Rust adapter and post-processes it into the actual Node
 * consumer artifacts. The returned manifest binds both sides of that step.
 */
export function buildNodeWasm(options = {}) {
  const repositoryRoot = resolve(options.repositoryRoot ?? defaultRepositoryRoot);
  const outputDirectory = resolve(options.outputDirectory ?? resolve(packageRoot, "dist/ion-wasm"));
  mkdirSync(outputDirectory, { recursive: true });

  run(
    "cargo",
    ["build", "--release", "--locked", "-p", "ion-wasm", "--target", "wasm32-unknown-unknown"],
    repositoryRoot,
  );
  const sourceWasm = resolve(
    repositoryRoot,
    "target/wasm32-unknown-unknown/release/ion_wasm.wasm",
  );
  run(
    "wasm-bindgen",
    [sourceWasm, "--target", "nodejs", "--out-dir", outputDirectory, "--out-name", "ion_wasm"],
    repositoryRoot,
  );

  const generatedJavaScript = resolve(outputDirectory, "ion_wasm.js");
  const generatedWasm = resolve(outputDirectory, "ion_wasm_bg.wasm");
  const lockPath = resolve(repositoryRoot, "Cargo.lock");
  const manifest = {
    schema_version: "ion.sdk.wasm-artifact/2",
    adapter_crate: "ion-wasm",
    export_names: [
      "verifyEventInViewJson",
      "reconstructCore01Json",
      "reconstructProfileJson",
      "signProfileJson",
    ],
    target: "nodejs",
    wasm_bindgen_version: run("wasm-bindgen", ["--version"], repositoryRoot),
    dependency_lock: {
      path: relative(repositoryRoot, lockPath),
      ...digestFile(lockPath),
    },
    source_wasm: {
      path: relative(repositoryRoot, sourceWasm),
      ...digestFile(sourceWasm),
    },
    artifacts: [generatedJavaScript, generatedWasm].map((path) => ({
      path: basename(path),
      ...digestFile(path),
    })),
  };
  writeFileSync(
    resolve(outputDirectory, "artifact-manifest.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
    { encoding: "utf8" },
  );
  return Object.freeze({
    outputDirectory,
    generatedJavaScript,
    generatedWasm,
    manifest,
  });
}

if (resolve(process.argv[1] ?? "") === scriptPath) {
  const outputDirectory = process.argv[2] === undefined
    ? undefined
    : resolve(process.cwd(), process.argv[2]);
  const built = buildNodeWasm({ outputDirectory });
  process.stdout.write(`${JSON.stringify(built.manifest, null, 2)}\n`);
}
