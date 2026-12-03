# Your first record

Try writing one public note for a fictional neighbourhood garden. You will create it on your own machine, then recover it into a fresh folder. This exercise contacts no Ion provider. Use an invented name and a sentence you would be comfortable making public.

### Using the Community Client

If you already have the companion desktop app, open **Identity** and create a disposable identity. Review the name and device authority before signing. In **Publish**, write a short note and inspect the signing summary. A queued note is still on your device. After a provider accepts it, look for the receipt from that particular provider. Open **Recovery** to inspect the records available to carry elsewhere. The source archive includes a command-line client for the same identity and recovery concepts.

### Using the source preview

On macOS or Linux, start at the repository root with a C build toolchain, Rust 1.85.0 and OpenSSL installed. The first build may take a few minutes. Keep this terminal open.

```sh
cargo build --locked --manifest-path apps/ion-client/Cargo.toml
client="$PWD/apps/ion-client/target/debug/ion-client"
umask 077
trial=$(mktemp -d)
openssl rand 32 > "$trial/credential"
"$client" create --output "$trial/garden" --credential-file "$trial/credential" \
  --display-name "Garden demo" --text "The first seedlings are in." \
  --confirm-high-impact delegate-device
```

The confirmation authorises the new device to sign for this test identity. The client creates an encrypted vault, signed events and a manifest. Keep the vault and credential private. This exercise puts both under a temporary directory for convenience. Keep them separately for any recovery rehearsal you want to retain.

```sh
"$client" recover --vault "$trial/garden/identity.ionvault" \
  --credential-file "$trial/credential" --event-directory "$trial/garden/events" \
  --output "$trial/recovered"
cmp "$trial/garden/state.json" "$trial/recovered/state.json"
```

A silent `cmp` means the two reconstructed public states are byte-for-byte identical. Your note was signed and recovered entirely on this machine. If the client reports that an output directory already exists, use a fresh output name. Preserve both copies when investigating a conflict.

For a rehearsal that also takes a provider offline, see [Run a local provider](provider.md). To understand what a community can ask of you, see [A community on Ion](community.md).
