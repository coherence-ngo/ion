import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { writeFileSync } from "node:fs";

import { buildNodeWasm } from "../../../packages/ion-sdk/scripts/build-wasm.mjs";

const serviceRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repositoryRoot = resolve(serviceRoot, "../..");
const built = buildNodeWasm({
  repositoryRoot,
  outputDirectory: resolve(serviceRoot, "runtime/ion-wasm"),
});
// wasm-bindgen's Node target is CommonJS. The service itself is ESM, so make
// the generated boundary's module format explicit at its own package edge.
writeFileSync(
  resolve(built.outputDirectory, "package.json"),
  `${JSON.stringify({ private: true, type: "commonjs" }, null, 2)}\n`,
  "utf8",
);

process.stdout.write(`${JSON.stringify(built.manifest, null, 2)}\n`);
