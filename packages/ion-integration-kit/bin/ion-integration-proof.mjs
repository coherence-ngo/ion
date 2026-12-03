#!/usr/bin/env node

import { DEFAULT_PORT } from "../src/provider.mjs";
import { runIntegrationProof } from "../src/proof.mjs";

const args = process.argv.slice(2);
let port = DEFAULT_PORT;
if (args.length > 0) {
  if (args.length !== 2 || args[0] !== "--port" || !/^\d{1,5}$/u.test(args[1])) {
    throw new Error("usage: ion-integration-proof [--port 0..65535]");
  }
  port = Number(args[1]);
}

const result = await runIntegrationProof({ port });
process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
