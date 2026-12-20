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

## Fuzzing

`fuzz/` holds libFuzzer targets for every parser that sees bytes from the network: COSE and JWS
verification, JSON and CBOR vouchers, the pledge's voucher check and both certificate chain
checks. They need nightly and cargo-fuzz:

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
cargo +nightly fuzz list
mkdir -p fuzz/corpus/transform_svr   # new inputs land here, fuzz/seeds/ stays as committed
cargo +nightly fuzz run transform_svr fuzz/corpus/transform_svr fuzz/seeds/transform_svr -- -max_total_time=60
```

`fuzz/seeds/` holds valid inputs signed with the fixed certificates in `fuzz/fixtures/`; both
are written by `cargo run --example gen_fixtures` in `fuzz/`. A crash is saved under
`fuzz/artifacts/<target>/` and replays with `cargo +nightly fuzz run <target> <file>`. The
`Fuzz` workflow runs each target for five minutes every night.

## Changes to verification code

open-brski exists to show how the trust decisions of BRSKI are made. A change that touches
verification must say which key or trust anchor it uses and why that one is trusted, and it needs
a test with an artifact that must be rejected. Keys from the artifact itself (for example an
`x5c` header) are never trusted without a chain to a configured anchor.

## Dependencies

Prefer no new dependency. A new one must pass `cargo deny check`. Dependabot opens weekly update
pull requests; they go through CI like any other change.
