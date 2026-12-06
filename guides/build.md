# Build with Ion

Start with a read-only client. Let the user select a provider, fetch an event as bytes and verify it locally. Display authorship, service receipts and application-specific assessments separately. A single “verified” badge would hide which of those checks succeeded.

### Build the SDK

Use Node.js 22.18 or later, pnpm 11.17.0, Rust via rustup and a native build toolchain. Run these in the repository root. The newer Rust toolchain builds the pinned binding generator. The workspace builds with Rust 1.85.0.

```sh
rustup toolchain install 1.85.0 --profile minimal
rustup target add wasm32-unknown-unknown --toolchain 1.85.0
rustup toolchain install 1.97.1 --profile minimal
cargo +1.97.1 install wasm-bindgen-cli --version 0.2.126 --locked
pnpm install --frozen-lockfile
pnpm build:sdk
```

### Verify one event offline

```sh
node examples/ion-cli/ion-verify.mjs \
  tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor
```

The example passes the exact event bytes to the local Node SDK. Read the verdict and reason together. A valid genesis event identifies a signer. It gives an application no evidence of residence, membership or entitlement to a benefit.

### Exercise the provider boundary

```sh
pnpm --filter @ion-protocol/integration-kit proof
```

The kit starts a loopback fixture provider, verifies its signed manifest, sends and retrieves exact event and blob bytes, checks the relay receipt and rejects an incorrect blob digest. Its fixed test key is public. For a provider with its own secret and storage, follow the [operator guide](provider.md).

### Connect a real product

1. Take the provider endpoint and expected identity from the user’s configuration. Let users choose a different provider. Confirm the provider identity before sending data.
2. Keep signing and recovery on the client. Show the proposed action before asking the user to sign. Treat queued, delivered, refused and conflicting records as distinct states.
3. Preserve exact signed event bytes, receipts and original blobs for export. A receipt says which service observed which bytes. State what additional evidence your application checks.
4. Make the external claim explicit. For a Receipt-style gift, link the amount and any correction to the evidence the reader can verify. For a Fact-style assertion, show who made the claim, what supports it and what remains disputed.

[Wire contract](../spec/events.md) · [Verification results](../spec/conformance/verification-results.md) · [TypeScript interfaces](../packages/ion-sdk/src/types.ts)

### Receive a bank transfer

Use the [Receipt guide](https://ion.coherence.ngo/receipt/guide.html) to create a transfer link, sign what arrived and check a correction in the browser. The guide includes a downloadable copy you can run on your own machine.
