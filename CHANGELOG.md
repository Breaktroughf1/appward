# Changelog

## v0.2.0 — 2026-12-15

### Added
- AWS access key pairs are verified with a SigV4-signed STS `GetCallerIdentity` probe (only under `--probe --i-own-this`); the report records only the account ID and ARN type, never the key.

### Changed
- The npm package is published as `@breaktroughf1/appward` under the Breaktroughf1 npm organization (`npx @breaktroughf1/appward`). The command it installs is still `appward`; the PyPI, Homebrew, Go and container names are unchanged.

### Security
- Built with Go 1.27.5, which fixes standard-library vulnerabilities in net/http and encoding/json (including GO-2026-7038 and GO-2026-7049) that govulncheck reports as reachable from Go 1.27.4.

## v0.1.1 — 2026-12-04

### Changed
- The GitHub Action is now named "Appward Scan" so it can be listed on GitHub Marketplace, where the name "Appward" belongs to an existing account. Workflows that use `Breaktroughf1/appward@…` are unaffected, and the CLI and its npm and PyPI packages are unchanged.

## v0.1.0 — 2026-11-28

First release.

### Added
- `appward scan` for directories, web bundles, live URLs, APK/AAB/XAPK and IPA files, with ASCII and UTF-16LE string extraction from binaries.
- 16 credential rules separating must-never-ship secrets from public-by-design identifiers, with Indian payment and SMS providers (Razorpay, Cashfree, PhonePe, Paytm, MSG91).
- Static Supabase RLS analysis of migrations: 7 rules, replayed in migration order.
- Owner-attested, read-only probes for Supabase tables, Firebase RTDB and Storage, Google API keys (Gemini) and LLM/GitHub token liveness.
- Blast-radius report in text, JSON, SARIF 2.1.0 and Markdown with Mermaid graphs, plus a GitHub Action with code scanning and job-summary output.

### Distribution
- Distribution: Homebrew (`breaktroughf1/tap/appward`), npm (`appward`), PyPI (`appward`) and a signed container image (`ghcr.io/breaktroughf1/appward`). The npm and PyPI packages download the release archive and check it against SHA-256 values pinned from the Sigstore-verified `checksums.txt`.

### Security
- Built with Go 1.27.4; Go 1.24 has standard-library vulnerabilities. CI runs govulncheck, CodeQL and OpenSSF Scorecard.
- Every GitHub Action is pinned to a commit SHA.
- Releases are signed as a Sigstore bundle (`checksums.txt.sigstore.json`) and carry SLSA provenance and SBOMs.
