# Build Ion with Receipt

On macOS install Xcode Command Line Tools, Node 22.18 or newer, pnpm 11.17.0 and Rust using rustup. From this checkout run:

```sh
pnpm install --frozen-lockfile
cd apps/ion-community-client
pnpm tauri build --bundles app
```

The app is in `src-tauri/target/release/bundle/macos/`. Open Identity to create or recover your vault. In the Receipt marketplace, choose Post a request and then Review in Ion. The installed Mac app opens the draft for signing. For a private transfer, open Communities → Receipt → Private transfers. Create a request for one donor and share its link. From that link, choose Receiver actions → Open transfer in Ion to review what arrived, sign a receipt or correct its amount. Use the [Receipt user guide](https://ion.coherence.ngo/receipt/guide.html) for requests, acknowledgments, corrections and proof export. The receiver signs locally. The donor can use a browser.

For a downloadable Mac package with the independent-directory reviewer, also run `cargo build --release --locked --manifest-path apps/ion-client/Cargo.toml --bin ion-receipt-reviewer` from the repository root. Use `RECEIPT_REVIEWER_BIN` to identify the built helper when using a shared Cargo target directory. Build the web assets and run `node apps/receipt/package-mac.mjs` to package the app, reviewer and matching source.
