# Contributing

- Run `make test race lint` before opening a PR.
- No third-party Go dependencies without maintainer agreement.
- New credential rules need a prefilter hint, a positive test and a false-positive test. Build fake values at runtime from fragments; never commit secret-shaped literals.
- New probes must be read-only (`GET`/`HEAD`), minimal and restricted to provider host patterns, and must be documented in docs/responsible-use.md.
