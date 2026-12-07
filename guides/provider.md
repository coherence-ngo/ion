# Run a local provider

A provider holds other people’s signed records. Its own secret signs the service’s statements and receipts. Authors keep their identity keys. This rehearsal binds the Rust provider to your own machine and uses a new provider identity.

If you downloaded the source archive, run `shasum -a 256 ion-protocol-source-preview-2.tar.gz` and compare the result with a checksum from a source you trust. Extract it with `tar -xzf ion-protocol-source-preview-2.tar.gz`, then run `cd ion-protocol-source-preview-2`. The operator works directly from that directory.

### First run

On macOS or Linux, start in the extracted source directory with Rust 1.85.0, a C build toolchain, OpenSSL and curl. Build the provider once.

```sh
cargo build --locked --manifest-path services/reference-host/Cargo.toml --target-dir services/reference-host/target
```

Create a private folder outside the source checkout. It will hold this provider’s records and signing key across restarts. This step stops if the folder already exists, preserving the original key.

```sh
provider_state="${XDG_STATE_HOME:-$HOME/.local/state}/ion-provider"
(
  umask 077
  mkdir -p "$(dirname "$provider_state")" &&
    mkdir "$provider_state" &&
    openssl rand -out "$provider_state/provider.seed" 32 &&
    touch "$provider_state/data.lock"
)
```

### Start or resume

From the source directory, run this block each time you want the provider online. Leave that terminal open. Only this computer can connect. If port 8080 is busy, choose a free port and use it in both checks below.

```sh
provider_state="${XDG_STATE_HOME:-$HOME/.local/state}/ion-provider"
ION_REFERENCE_DATA="$provider_state/data" \
ION_REFERENCE_PROVIDER_SECRET_FILE="$provider_state/provider.seed" \
ION_REFERENCE_DATA_LOCK_FILE="$provider_state/data.lock" \
ION_REFERENCE_LISTEN=127.0.0.1:8080 \
services/reference-host/target/debug/ion-reference-host
```

In a second terminal, check the running service.

```sh
curl --fail --silent --show-error http://127.0.0.1:8080/healthz
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

Look for `alive` in the first reply and `ready` with mode `normal` in the second. A `read_only` mode means the provider can answer reads while writes are restricted.

To stop, press **Ctrl-C** in the provider terminal and wait for the prompt. To resume after closing the terminal or restarting the computer, repeat **Start or resume** with the same state folder. Keep the key and the data together through restarts. When making backups, keep a separately secured copy of the key. A different key cannot reopen that data as the same provider.

### Rehearse losing a provider

Install the [JavaScript and WASM prerequisites](build.md) first. From the repository root, choose an unused report filename and run:

```sh
report_dir=$(mktemp -d)
node tools/ion-preview-demo/index.mjs run --report "$report_dir/exit.json"
```

The rehearsal creates a disposable identity, publishes text and an image, takes the original installation and provider out of reach, recovers the identity, exposes a signing conflict, replaces the lost device and continues through a third provider. It uses three local instances of the Node reference provider. The final image comes from a retained copy. Keep the source media in an exit plan. The JSON report records exactly what survived.

### Before operating for anyone else

Identify who pays for storage, who can admit writers, how a member retrieves their data and who can handle an incident if you are away. Test a separate backup and the successor’s ability to restore it. The preview has no participant authorisation or independently operated pilot. The loopback example is for rehearsing those responsibilities.

On a dedicated Linux host with Docker Engine and Compose, the included operator tool can prepare a local TLS stack, check its configuration, and rehearse a stopped backup and restore. Keep state outside the checkout. Start with local TLS and disposable records. The [operator manual](../deploy/community-pilot/README.md) gives the exact commands, the provider ID to verify before a stop or restore, and the handover procedure for a second operator.

Local TLS mode exposes two loopback ports on the proxy, HTTP at `127.0.0.1:8081` and HTTPS at `127.0.0.1:8443`. The provider container has no published host port.

[HTTP API](../spec/providers/http-v0.md) · [Admission and operation](../spec/providers/preview-ops-v0.md) · [Provider lifecycle](../spec/providers/provider-lifecycle-v0.md)
