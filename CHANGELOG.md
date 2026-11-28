# Changelog

## [Unreleased]

### Added
- `appward scan` for directories, web bundles, live URLs, APK/AAB/XAPK and IPA files, with ASCII and UTF-16LE string extraction from binaries.
- 16 credential rules separating must-never-ship secrets from public-by-design identifiers, with Indian payment and SMS providers (Razorpay, Cashfree, PhonePe, Paytm, MSG91).
- Static Supabase RLS analysis of migrations: 7 rules, replayed in migration order.
- Owner-attested, read-only probes for Supabase tables, Firebase RTDB and Storage, Google API keys (Gemini) and LLM/GitHub token liveness.
- Blast-radius report in text, JSON, SARIF 2.1.0 and Markdown with Mermaid graphs, plus a GitHub Action with code scanning and job-summary output.
