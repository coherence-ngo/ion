#!/usr/bin/env node

import { DEFAULT_PORT, startMockIonProvider } from "../src/provider.mjs";

const args = process.argv.slice(2);
let port = DEFAULT_PORT;
if (args.length > 0) {
  if (args.length !== 2 || args[0] !== "--port" || !/^\d{1,5}$/u.test(args[1])) {
    throw new Error("usage: ion-mock-provider [--port 0..65535]");
  }
  port = Number(args[1]);
}

const provider = await startMockIonProvider({ port });
process.stderr.write(
  `Ion deterministic mock provider (local-only, volatile, provisional) listening on ${provider.endpoint}\n`,
);

async function stop() {
  await provider.close();
  process.exitCode = 0;
}

process.once("SIGINT", stop);
process.once("SIGTERM", stop);
