# Security policy

Ion is pre-alpha research software. No code in this repository is currently
approved for protecting high-value identity, private communication, civic
eligibility, ballots, material treasuries, or irreversible authority.

## Reporting

No public vulnerability intake address has been configured. Until one exists,
do not publish sensitive exploit details into a public issue tracker. Record the
need for private coordination in the current task and notify the named project
steward through an explicitly agreed channel.

## Security claims

Only claim what a named, reproducible check proves. In particular:

- checksums are not signatures;
- two deployments sharing one semantic core are not independent implementations;
- encryption does not remove metadata or endpoint risk;
- a valid signature does not establish personhood, standing, truth, or wisdom;
- a passing local test is not a production or public-pilot result;
- organisational independence cannot be proven only through cryptography.

The living threat register and review gates are under [`docs/security/`](./docs/security/).
Security-critical ambiguity is a specification defect and blocks gate promotion.
