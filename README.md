# Ion Protocol

Ion lets people carry signed records between services. The author signs a record on their device. A provider stores a copy and can issue a receipt for the bytes it received. Another client can check those bytes and signatures without an account at the first provider.

**Source preview 2 · AGPL-3.0-only · synthetic identities and public test data.** The software has been exercised within the project. All ten formal Core gates remain open. [Release notes](RELEASE.md) · [Licence](LICENSE)

| I want to… | Start here |
| --- | --- |
| Browse the source | [Coherence](https://git.coherence.ngo/coherence/ion) · [GitHub mirror](https://github.com/coherence-ngo/ion) |
| Find the client and Receipt work | [Release branch](https://git.coherence.ngo/coherence/ion/src/branch/release/receipt-transfers/apps) |
| Suggest a change | [Contribute to Ion](CONTRIBUTING.md) |
| Try a throwaway identity and recover my first record | [Your first record](guides/first-record.md) |
| Understand what joining a community would mean | [A community on Ion](guides/community.md) |
| Run a provider under my community’s control | [Run a local provider](guides/provider.md) |
| Build an app that works with multiple providers | [Build with Ion](guides/build.md) |

A neighbourhood could run a provider with its own rules. An NGO could run a network of its own. Either could use a third party for storage. Each decides whom to serve, which claims to recognise and how to handle an appeal. None of those choices gives the operator ownership of someone’s identity. Using the protocol requires no central registration.

The source includes the Rust core, wire schemas, optional profile specifications, vault and client engine, command-line client, two reference providers, TypeScript/WASM SDK and synthetic test vectors. The graphical Community Client, Infer and the Receipt and Fact projects have separate product boundaries.

[Wire format](spec/events.md) · [Identity](spec/profiles/ion-core-0.1.md) · [Provider API](spec/providers/http-v0.md) · [Foundation](spec/FOUNDATION.md) · [Security](SECURITY.md)
