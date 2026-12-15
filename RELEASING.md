# Releasing SymVeil 0.1.0

Nothing in this repository publishes a release. Do not push a tag, do not open a GitHub Release, and do not run `cargo publish` until that is a separate decision. The four crates are version `0.1.0` from `[workspace.package]` and stay `publish = false`.

## What a tag does

Pushing a tag that matches `v*` starts `.github/workflows/release.yml`. The workflow builds a release binary and uploads it as a workflow artifact. It does not create a GitHub Release, does not push a Homebrew formula, and does not publish a crate.

Archives, one per target:

- `symveil-x86_64-unknown-linux-gnu.tar.gz`
- `symveil-aarch64-unknown-linux-gnu.tar.gz`
- `symveil-x86_64-apple-darwin.tar.gz`
- `symveil-aarch64-apple-darwin.tar.gz`

Each archive contains `symveil`, `LICENSE`, and `README.md`. Each archive has a `.sha256` file, and the workflow also uploads `sha256.sum`.

The tag is not created by this pull request.

## crates.io

The crates are not published. `publish = false` is set on the workspace, so `cargo publish` refuses them. The publish order, when that flag is removed later, is `symveil-detect`, then `symveil-learn`, then `symveil-core`, then `symveil`. The binary depends on the library crates by path today.

Do not run `cargo publish` from this tree.

## Homebrew

`packaging/homebrew/symveil.rb` is a formula template. The checksum lines are placeholders. The release workflow does not fill them in and does not push the formula to a tap. To install from a tap later, replace each placeholder with the digest from the matching `.sha256` artifact, then commit the formula in the tap by hand.

## Before a future tag

On the commit that would be tagged:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Then set the changelog date, commit that, and only then tag. This document does not tag.
