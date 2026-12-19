# Contribute to Ion

[Browse the code](https://git.coherence.ngo/coherence/ion) · [Report an issue](https://git.coherence.ngo/coherence/ion/issues) · [Propose a change](https://git.coherence.ngo/coherence/ion/pulls)

Anyone can read the code and its history. To report a problem, open an issue and describe what you tried, what happened and what you expected. Use synthetic examples. For a security concern, [contact the maintainer privately](SECURITY.md).

## Get the code

```sh
git clone https://git.coherence.ngo/coherence/ion.git
cd ion
git switch --detach source-preview-2
```

The tag identifies the published snapshot. Switch back to `main` to work on a change. The [release notes](RELEASE.md) explain what works today. Start with [your first record](guides/first-record.md) to try the protocol.

## Propose a change

1. Register on the Git site. A maintainer activates new accounts. For help with activation or password recovery, email hi@zauh.net with your username. Keep your password private.
2. Choose **Fork** on the Ion repository. This gives you a copy under your account. Clone your fork, create a branch, make one change and push the branch. For HTTPS authentication use your account credentials or a personal access token.
3. Open a pull request from your branch to `coherence/ion` on `main`. Explain what changes for a user and how you checked it. For wire-format changes include a test vector. Link any related issue.
4. An AI reviewer reads the proposed changes and posts a comment. It labels the revision it read and discloses any size limit. Its comments can be wrong. The maintainer checks the change, resolves questions and decides whether to merge. New commits receive a fresh review. If the review is missing, a maintainer checks the service before merging.

## Using GitHub

You can also clone the [GitHub mirror](https://github.com/coherence-ngo/ion). To fetch changes directly from Coherence later, add the source as a second remote.

```sh
git clone https://github.com/coherence-ngo/ion.git
cd ion
git remote add coherence https://git.coherence.ngo/coherence/ion.git
git fetch coherence
```

Coherence hosts [issues](https://git.coherence.ngo/coherence/ion/issues) and [pull requests](https://git.coherence.ngo/coherence/ion/pulls). If a discussion starts on GitHub, link it when you propose the change on Coherence. Keep the original commit authors. Maintainers merge on Coherence first.
