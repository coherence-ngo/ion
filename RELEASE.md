# Source preview 2

This is a standalone AGPL-3.0-only source distribution derived from Ion revision `7e56d613c5f51e0ee7cde26726d690564c5be597`. The public repository starts its own history. The SDK package remains an unpublished workspace dependency. The archive is unsigned. A SHA-256 checksum can detect a changed download when compared with a value you already trust.

**Available today.** Local identity creation and recovery, signed public records, exact-byte verification, portable vaults, reference providers, provider receipts and synthetic interoperability exercises. The family integration contract is called `family-surface@0`. Its original upstream pin is `1ee266e`. This source preview has its own version and includes subsequent implementation work.

**Evidence.** All ten formal Core gates remain open. The ten-gate AI review was same-project work. Independent security review, unrelated provider operation, stable Core conformance and participant-pilot authorisation remain outstanding. Use synthetic data. Production identity custody, real payments, verified personhood and binding civic decisions require additional work.

**Source boundary.** The public tree contains protocol specifications, schema and conformance inputs, reference implementations and the tests and tools they use. Community Client and Infer are separate consumers. Receipt, Fact and any NGO or community network select their own operators and policies. This distribution includes no enrolled network or default public endpoint.

**Foundation text.** [The public reading edition](spec/FOUNDATION.md) substitutes fictional names and an example address in §23.1. The archived canonical v0.3 source has SHA-256 `6dc6bed471c9bfa05f0652b3f024c91451b4c3fb04d86e2877a74fc36097efb3`. Specification front matter and fixture digests refer to those original bytes. The licence recommendation in the historical text predates adoption of [AGPL-3.0-only](LICENSE).

**Local checks.** From the source root, run `cargo test --workspace --locked` for the Rust workspace. [Build with Ion](guides/build.md) verifies the SDK and fixture provider. [Run a local provider](guides/provider.md) explains the three-provider recovery exercise and its limits.

**Provider source revision.** When you initialise a provider from this archive, its state records the packaging commit with an `-archive` suffix. This identifies the archive's origin. The build receipt separately hashes the provider inputs actually used, including any local edits.

**Reproduce the archive.** In a clone of the public repository at the release commit, run the following commands. They package committed files and omit local state, build outputs and Git history.

```sh
git archive --format=tar --prefix=ion-protocol-source-preview-2/ HEAD | gzip -n > ion-protocol-source-preview-2.tar.gz
shasum -a 256 ion-protocol-source-preview-2.tar.gz
```

To rehearse provider setup before distribution, run `sh scripts/check-provider-archive.sh` with Node.js and Docker Compose installed. It unpacks the release inside another Git repository, checks the recorded revision and validates the local Compose configuration without starting containers.
