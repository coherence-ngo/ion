#!/usr/bin/env node
import { readFile } from "node:fs/promises";

import {
  parseDeterministicJsonBytes,
  verifyNegotiation,
  verifyProviderManifest,
} from "../tools/ion-transparency/index.mjs";

if (process.argv.length !== 7) {
  throw new Error("usage: verify-gate9-live.mjs REQUEST NODE_MANIFEST NODE_RESPONSE RUST_MANIFEST RUST_RESPONSE");
}

const [requestBytes, nodeManifestBytes, nodeResponseBytes, rustManifestBytes, rustResponseBytes]
  = await Promise.all(process.argv.slice(2).map((path) => readFile(path)));
const request = parseDeterministicJsonBytes(requestBytes, "live negotiation request");
const requirements = {
  requestBytes,
  requiredProtocolVersion: "ion.transport@0.1",
  requiredProfiles: request.required_profiles,
  requiredProperties: request.required_properties,
};
for (const [label, manifestBytes, responseBytes] of [
  ["Node", nodeManifestBytes, nodeResponseBytes],
  ["Rust", rustManifestBytes, rustResponseBytes],
]) {
  const manifest = parseDeterministicJsonBytes(manifestBytes, `${label} provider manifest`);
  const verified = verifyProviderManifest(manifest);
  verifyNegotiation({ manifest, responseBytes, ...requirements });
  process.stdout.write(`${label} manifest + authenticated negotiation verified for ${verified.providerId}\n`);
}
