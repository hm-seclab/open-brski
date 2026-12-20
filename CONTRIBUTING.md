# Contributing to open-brski

Thanks for helping. In short: **every change starts with an issue and arrives as a pull request**
that the maintainer reviews (see [GOVERNANCE.md](GOVERNANCE.md)). Security issues are reported
privately, see [SECURITY.md](SECURITY.md).

## Build and test

Requirements: a stable Rust toolchain and a C compiler (OpenSSL is built from source).

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-features
cargo deny check            # vulnerabilities, licenses, crate sources (deny.toml)
scripts/smoke-test.sh       # full bootstrap of a pledge with all four components
```

CI runs all of these on every pull request, plus CodeQL and zizmor (workflow analysis).

## Changes to verification code

open-brski exists to show how the trust decisions of BRSKI are made. A change that touches
verification must say which key or trust anchor it uses and why that one is trusted, and it needs
a test with an artifact that must be rejected. Keys from the artifact itself (for example an
`x5c` header) are never trusted without a chain to a configured anchor.

## Dependencies

Prefer no new dependency. A new one must pass `cargo deny check`. Dependabot opens weekly update
pull requests; they go through CI like any other change.
