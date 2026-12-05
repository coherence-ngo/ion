# Security policy

Ion is pre-alpha research software. No code in this repository is currently
approved for protecting high-value identity, private communication, civic
eligibility, ballots, material treasuries, or irreversible authority.

## Reporting

Email [hi@zauh.net](mailto:hi@zauh.net) with the affected version and a short description. Keep sensitive findings private. Share synthetic examples and omit passwords, signing keys and personal records.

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
