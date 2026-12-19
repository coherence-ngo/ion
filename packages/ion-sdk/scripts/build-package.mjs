import { createHash } from "node:crypto";
import {
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { buildNodeWasm, digestFile } from "./build-wasm.mjs";

const scriptPath = fileURLToPath(import.meta.url);
const packageRoot = resolve(dirname(scriptPath), "..");
const repositoryRoot = resolve(packageRoot, "../..");
const outputDirectory = resolve(packageRoot, "dist");
const sourceWasm = resolve(
  repositoryRoot,
  "target/wasm32-unknown-unknown/release/ion_wasm.wasm",
);
const packageJson = JSON.parse(readFileSync(resolve(packageRoot, "package.json"), "utf8"));

const closedWasmExports = Object.freeze([
  "verifyEventInViewJson",
  "inspectProfileReferencesJson",
  "reconstructCore01Json",
  "reconstructProfileJson",
  "signProfileJson",
]);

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

function write(path, contents) {
  writeFileSync(path, contents, { encoding: "utf8" });
}

function portablePath(path) {
  return path.split(sep).join("/");
}

function listFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...listFiles(path));
    } else if (entry.isFile()) {
      files.push(path);
    } else {
      throw new Error(`unexpected non-regular build artifact: ${path}`);
    }
  }
  return files;
}

rmSync(outputDirectory, { recursive: true, force: true });
mkdirSync(outputDirectory, { recursive: true });

run("pnpm", ["exec", "tsc", "-p", "./tsconfig.build.json"], packageRoot);
for (const declarationPath of listFiles(outputDirectory).filter((path) => path.endsWith(".d.ts"))) {
  const declaration = readFileSync(declarationPath, "utf8");
  write(
    declarationPath,
    declaration.replace(/(from\s+["'][^"']+)\.ts(["'])/gu, "$1.js$2"),
  );
}

const nodeOutput = resolve(outputDirectory, "wasm/node");
const nodeBuild = buildNodeWasm({
  repositoryRoot,
  outputDirectory: nodeOutput,
});
unlinkSync(resolve(nodeOutput, "artifact-manifest.json"));
write(resolve(nodeOutput, "package.json"), '{"type":"commonjs"}\n');

const webOutput = resolve(outputDirectory, "wasm/web");
mkdirSync(webOutput, { recursive: true });
run(
  "wasm-bindgen",
  [sourceWasm, "--target", "web", "--out-dir", webOutput, "--out-name", "ion_wasm"],
  repositoryRoot,
);

write(
  resolve(outputDirectory, "node.js"),
  `import { createRequire } from "node:module";\n` +
    `import { createIonSdk } from "./index.js";\n\n` +
    `const require = createRequire(import.meta.url);\n` +
    `let cachedSdk;\n\n` +
    `/** Loads the bundled Node WASM adapter. No network or provider is contacted. */\n` +
    `export function loadIonSdk() {\n` +
    `  cachedSdk ??= createIonSdk(require("./wasm/node/ion_wasm.js"));\n` +
    `  return cachedSdk;\n` +
    `}\n`,
);
write(
  resolve(outputDirectory, "node.d.ts"),
  `import type { IonSdk } from "./index.js";\n` +
    `/** Loads the bundled Node WASM adapter. No network or provider is contacted. */\n` +
    `export declare function loadIonSdk(): IonSdk;\n`,
);
write(
  resolve(outputDirectory, "browser.js"),
  `import init, * as wasm from "./wasm/web/ion_wasm.js";\n` +
    `import { createIonSdk } from "./index.js";\n\n` +
    `let sdkPromise;\n\n` +
    `/** Loads the bundled web WASM adapter. The optional input is passed to wasm-bindgen. */\n` +
    `export function loadIonSdk(moduleOrPath) {\n` +
    `  if (sdkPromise === undefined) {\n` +
    `    const pending = init(moduleOrPath).then(() => createIonSdk(wasm));\n` +
    `    sdkPromise = pending.catch((error) => { sdkPromise = undefined; throw error; });\n` +
    `  }\n` +
    `  return sdkPromise;\n` +
    `}\n`,
);
write(
  resolve(outputDirectory, "browser.d.ts"),
  `import type { IonSdk } from "./index.js";\n` +
    `/** Loads the bundled web WASM adapter without contacting an Ion service. */\n` +
    `export declare function loadIonSdk(moduleOrPath?: unknown): Promise<IonSdk>;\n`,
);
write(
  resolve(outputDirectory, "worker.js"),
  `export { loadIonSdk } from "./browser.js";\n`,
);
write(
  resolve(outputDirectory, "worker.d.ts"),
  `export { loadIonSdk } from "./browser.js";\n`,
);

const artifactFiles = listFiles(outputDirectory)
  .filter((path) => path !== resolve(outputDirectory, "artifact-manifest.json"))
  .sort((left, right) => portablePath(left).localeCompare(portablePath(right)));
const manifest = {
  schema_version: "ion.sdk.package-artifact/1",
  package: {
    name: packageJson.name,
    version: packageJson.version,
    private: packageJson.private,
    license: packageJson.license,
  },
  status: "unpublished_unratified_candidate",
  protocol_semantics: "unchanged",
  targets: ["node", "browser", "worker"],
  public_interfaces: [
    {
      name: "sdk.event.verify",
      status: "development_stable_shape",
      profiles: ["ion.core@0.0"],
    },
    {
      name: "sdk.core01.reconstruct",
      status: "provisional",
      profiles: ["ion.core@0.1"],
    },
    {
      name: "sdk.profile.inspectReferences",
      status: "provisional",
      profiles: ["ion.core@0.0", "ion.core@0.1", "ion.moderation@0.2", "ion.custody@0.2"],
    },
    {
      name: "sdk.profile.sign",
      status: "provisional",
      profiles: [
        "ion.dev-namespace@0.2",
        "ion.dev-namespace@0.3",
        "ion.moderation@0.2",
        "ion.custody@0.2",
      ],
    },
    {
      name: "sdk.profile.reconstruct",
      status: "provisional",
      profiles: [
        "ion.dev-namespace@0.2",
        "ion.dev-namespace@0.3",
        "ion.moderation@0.2",
        "ion.custody@0.2",
      ],
    },
  ],
  closed_wasm_exports: closedWasmExports,
  toolchain: {
    wasm_bindgen: run("wasm-bindgen", ["--version"], repositoryRoot),
    typescript: run("pnpm", ["exec", "tsc", "--version"], packageRoot),
  },
  dependency_lock: {
    path: "Cargo.lock",
    ...digestFile(resolve(repositoryRoot, "Cargo.lock")),
  },
  source_wasm: digestFile(sourceWasm),
  node_consumer_wasm: digestFile(nodeBuild.generatedWasm),
  artifacts: artifactFiles.map((path) => ({
    path: portablePath(relative(outputDirectory, path)),
    ...digestFile(path),
  })),
  limitations: [
    "package_is_private_and_not_published",
    "trademark_policy_unresolved",
    "protocol_and_profile_contracts_unratified",
    "independent_review_and_cross_implementation_conformance_missing",
  ],
};
write(
  resolve(outputDirectory, "artifact-manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
);

process.stdout.write(
  `${JSON.stringify({ package: `${packageJson.name}@${packageJson.version}`, artifacts: artifactFiles.length + 1 })}\n`,
);
