# Appward

[![ci](https://github.com/Breaktroughf1/appward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Breaktroughf1/appward/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Breaktroughf1/appward/badge)](https://scorecard.dev/viewer/?uri=github.com/Breaktroughf1/appward)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Your app's blast radius, before your users find it.**

Appward reads what you actually ship: web bundles, Android APK/AAB/XAPK and iOS IPA files. It finds every key and backend identifier inside them and tells you what each one can reach.

Most scanners stop at "secret found" and leave you to triage hundreds of strings. Appward separates the cases that matter:

- **Secrets that must never ship.** A Supabase `service_role` key, a Stripe `sk_live_` key, a Razorpay key secret, OpenAI keys, cloud credentials. These are critical.
- **Identifiers that are designed to ship.** The Supabase anon key, the Firebase web API key, a Razorpay `key_id`, a Stripe `pk_live_` key. These are not leaks. Your safety depends on what sits behind them, so Appward checks that next.
- **What sits behind them.**
  - Row Level Security in your Supabase migrations, analysed statically.
  - Optionally, a live read-only, count-only probe of tables, Firebase databases, storage buckets and API key restrictions, run only on infrastructure you own.

```text
$ appward scan web/ app-release.apk --probe --i-own-this
Supabase project demoappxyzabcdefghij
  Exposed: verified reachable data without authentication.
  CRITICAL AW001 Supabase service_role key  [eyJhbG…c4OQ]
           at app-release.apk!classes.dex@0x43
  INFO     AW050 Supabase anon key  [eyJhbG…c4OQ]
           at web/dist/assets/index-4f2a.js:1
  CRITICAL AW201 RLS off: public.profiles
           Row Level Security is never enabled; the table name suggests personal or financial data
           at web/supabase/migrations/001.sql:1
  CRITICAL AW301 Anon can read table: profiles
           1,204 rows readable by anyone holding the app's anon key; the table name suggests personal or financial data

Firebase / Google Cloud
  Exposed: verified reachable data without authentication.
  LOW      AW051 Google API key  [AIzaSy…bCdE]
           at app-release.apk!resources.arsc@0x26
  CRITICAL AW302 Realtime Database readable: demo-app-default-rtdb.firebaseio.com
           3 top-level nodes readable without authentication
  HIGH     AW303 Storage bucket listable: demo-app.appspot.com
           objects can be listed without authentication
  HIGH     AW304 API key can call Gemini: AIzaSy…bCdE
           the Generative Language API accepts this key
…
```

`--format markdown` turns the same scan into a report with one Mermaid **blast-radius graph per backend** (shipped app → credential → backend → exposed data). The GitHub Action writes this report straight into your job summary.

## Install

| Channel | Command |
|---|---|
| Homebrew | `brew install breaktroughf1/tap/appward` |
| npm | `npx @breaktroughf1/appward scan dist/` |
| PyPI | `uvx appward scan dist/` or `pipx install appward` |
| Go | `go install github.com/Breaktroughf1/appward/cmd/appward@latest` |
| Container | `docker run --rm -v "$PWD:/src:ro" ghcr.io/breaktroughf1/appward version` |
| Binaries | [GitHub releases](https://github.com/Breaktroughf1/appward/releases) |

The npm and PyPI packages contain no binary: on first run they download the release archive for your platform and refuse it unless its SHA-256 matches the value pinned from the release's Sigstore-verified `checksums.txt`.

Appward is a single static binary with no third-party dependencies (Go standard library only). Releases are signed with cosign and come with SLSA provenance and an SBOM.

## Usage

```bash
appward scan dist/                                      # web build output
appward scan app-release.apk                            # Android (APK, AAB, XAPK)
appward scan MyApp.ipa                                  # iOS
appward scan https://myapp.example.com                  # live site: page plus same-origin scripts
appward scan . --migrations supabase/migrations         # add static RLS analysis
appward scan . --probe --i-own-this                     # verify what is actually reachable
appward scan dist/ --format markdown > appward-report.md
```

When you scan a folder, `supabase/migrations` inside it is found and analysed automatically.

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `text` | `text`, `json`, `sarif` or `markdown` |
| `--fail-on` | `high` | exit 1 when any finding is at or above this level (`none` disables the gate) |
| `--migrations` | auto | Supabase migrations directory (repeatable) |
| `--probe --i-own-this` | off | live read-only checks; refused without the attestation |
| `--probe-budget` | `400` | maximum number of probe requests |
| `--ignore-file` | `.appwardignore` | fingerprints or rule IDs to suppress, one per line, `#` comments allowed |
| `--hide-info` | off | leave public identifiers out of the report |

Exit codes: `0` ok · `1` findings at or above `--fail-on` · `2` usage error · `3` runtime error.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  appward:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: npm ci && npm run build
      - uses: Breaktroughf1/appward@v0.1.1   # pin to the release commit SHA in production
        with:
          targets: dist
          args: --migrations supabase/migrations
```

## What it finds

Run `appward rules` to print the full catalogue.

| Range | Kind | Examples |
|---|---|---|
| AW001–AW012 | Secrets that must never ship | Supabase service_role or `sb_secret_`, Stripe, Razorpay, Cashfree, PhonePe and Paytm secrets, AWS and GCP credentials, OpenAI, Anthropic, Groq, OpenRouter and Hugging Face keys, GitHub, Slack, SendGrid and MSG91 tokens, FCM server keys, PEM private keys |
| AW050–AW053 | Public identifiers (informational) | Supabase anon or publishable keys, Google/Firebase API keys, `rzp_live_` key IDs, `pk_live_` keys, Mapbox public tokens |
| AW201–AW207 | Supabase RLS (static) | RLS off or disabled, `using (true)` for anon, writable-by-anyone policies, policies that only check "signed in", `SECURITY DEFINER` views and functions |
| AW301–AW305 | Verified exposures (probe) | anon-readable tables with row counts, open Realtime Database, listable Storage, API keys that can call Gemini, schema listing |

Severity depends on context. A readable table whose name suggests personal or financial data (`profiles`, `orders`, `kyc_docs`…) is raised to critical. A leaked LLM key that its provider rejects is lowered to low.

How Appward reads the inputs:

- **Binaries:** it extracts both ASCII and UTF-16LE strings, so values inside Android `resources.arsc`, dex files, Flutter `libapp.so`, Hermes bundles and Mach-O binaries are all found.
- **Archives:** they are read in memory with size and entry limits; nothing is extracted to disk.

## Live probes and responsible use

Probes run only with `--probe --i-own-this`. By adding that flag you confirm that you own every backend the app talks to, or are authorised to test it. Every probe is read-only and minimal:

| Backend | Request | What is recorded |
|---|---|---|
| Supabase tables | `HEAD` with `Prefer: count=exact`, `Range: 0-0` | row count only; no rows are transferred |
| Supabase schema | `GET /rest/v1/` | number of exposed tables |
| Firebase Realtime Database | `GET /.json?shallow=true` | number of top-level keys |
| Firebase Storage | list with `maxResults=1` | whether objects exist |
| Google API key | list Gemini models | whether the key is accepted |
| LLM and GitHub tokens | free metadata endpoints | whether the key is live |
| AWS key pair | SigV4-signed `GET sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15` | whether the pair is live, plus the account ID and ARN type only (never the key or the full ARN) |

Appward never writes, never downloads records, and only contacts hosts that match strict provider patterns. See [docs/responsible-use.md](docs/responsible-use.md).

## What it doesn't do (yet)

- **Firestore rules are not probed.** Appward needs collection names to do that safely; this is planned.
- **AWS key IDs without their secret key are not verified.** The STS `GetCallerIdentity` probe needs both halves of the pair, so a lone access key ID (or a lone secret) stays unverified even with `--probe`.
- **Some web chunks are missed.** Lazily loaded chunks are found by following bundler paths, but chunks that are never referenced from fetched code won't be scanned. Scan your build folder for full coverage.
- **The RLS analysis is a static SQL reading.** Anything changed later in the dashboard is invisible to it; use `--probe` for the truth.

## Development

```bash
make test race lint cover
```

```bash
make demo    # writes a deliberately vulnerable demo app to ./demo
```

All test credentials are fake and assembled at runtime, so no secret-shaped strings are committed.

## Verifying a release

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/Breaktroughf1/appward/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
```

```bash
sha256sum --ignore-missing -c checksums.txt
```

```bash
gh attestation verify appward_X.Y.Z_linux_amd64.tar.gz --repo Breaktroughf1/appward
```

## License

Apache-2.0
