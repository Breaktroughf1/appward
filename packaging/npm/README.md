# appward (npm)

Runs [appward](https://github.com/Breaktroughf1/appward), which finds every key and backend identifier inside web bundles, APK/AAB and IPA files and tells you what each one can reach.

```sh
npx @breaktroughf1/appward scan dist/
npx @breaktroughf1/appward scan app-release.apk
npx @breaktroughf1/appward scan https://app.example.com
```

This package contains no binary and no install scripts. On first run it downloads the appward release archive for your platform from GitHub, checks it against the SHA-256 baked into this package (copied from the release's Sigstore-verified `checksums.txt` when the package was built in CI, and published with npm provenance), extracts only the `appward` binary into your user cache, and re-checks the binary's hash on every run. A mismatch stops it before anything runs.

The package version matches the appward version it installs. Exit codes are appward's: 0 ok, 1 findings at or above --fail-on, 2 usage error, 3 runtime error (including a failed download or checksum mismatch). Other ways to install: Homebrew (`brew install breaktroughf1/tap/appward`), `go install`, the container image and signed release downloads; see the [README](https://github.com/Breaktroughf1/appward#install).
