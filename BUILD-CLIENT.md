# Build Ion with Receipt

On macOS install Xcode Command Line Tools, Node 22.18 or newer, pnpm 11.17.0 and Rust using rustup. From this checkout run:

```sh
pnpm install --frozen-lockfile
cd apps/ion-community-client
pnpm tauri build --bundles app
```

The app is in `src-tauri/target/release/bundle/macos/`. Open Identity to create or recover your vault, then Write a post → Receipt. Use the [Receipt user guide](https://ion.coherence.ngo/receipt/guide.html) for requests, acknowledgments, corrections and proof export. The receiver signs locally. The donor can use a browser.
