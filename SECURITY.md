# Security Policy

## No Bug Bounty Program

Nighthawk Apps does **not** operate a bug bounty program and does not offer monetary rewards or payouts for vulnerability reports.

## Reporting a Vulnerability

Please report suspected security vulnerabilities in `darkfi-lightwalletd` **privately to Nighthawk Apps only**. Do **not** open a public GitHub issue, pull request, or discussion for an undisclosed security issue.

Use one of the following private disclosure channels:

1. **Encrypted email to Nighthawk Apps (active primary channel):**
   - Address: `nighthawkwallet@protonmail.com`
   - PGP fingerprint: `8c07e1261c5d9330287f4ec35aff0fd018b01972`
2. **GitHub Private Vulnerability Reporting (once enabled on this repository):**
   <https://github.com/nighthawk-apps/darkfi-lightwalletd/security/advisories/new>

### What to Include

- Affected commit SHA, release tag, and build flags (default vs. `--features unifomr`).
- Clear description of the vulnerability and security impact.
- Minimal reproduction steps or proof of concept.
- Any suggested mitigation or patch (optional).

## Supported Versions

Security fixes are applied to `main` and cut as the latest `0.3.x` release. Earlier releases are not backported.

## Related Documentation

- [Security Threat Model](docs/security-threat-model.md)
- [Deploy Hardening](docs/deploy-hardening.md)
- [TLS Certificate Pinning](docs/TLS_PINNING.md)
- [UnifOMR: parameters, limits and guarantees](docs/unifomr_mvp_limits.md)
