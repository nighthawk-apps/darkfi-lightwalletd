# Contributing & Releasing (`darkfi-lightwalletd`)

## Development Checks

Run formatting, lints, unit tests (default + `unifomr`), and advisory checks before
opening a PR:

```bash
cargo fmt --check
cargo clippy --all-targets --no-deps -- -D warnings
cargo clippy --all-targets --no-deps --features unifomr -- -D warnings
cargo test --locked --all-targets
cargo test --locked --release --features unifomr
cargo deny --locked --all-features check advisories sources
python3 scripts/check-changelog.py
python3 scripts/check-docs.py
```

When editing TOML, shell scripts, YAML, or Python tools, also run `taplo check`,
`shellcheck`, `yq`, and `ruff check`.

## Changelog Fragments (`changelog.d/`)

Do not edit `CHANGELOG.md` directly on feature or fix branches. Add a fragment file
in [`changelog.d/`](changelog.d/README.md) named `<slug>.<category>.md`.

## Release Checklist

1. Ensure CI checks, `cargo deny`, and full test suites pass on default and `unifomr` features.
2. Combine changelog fragments:
   ```bash
   python3 scripts/combine-changelog.py <X.Y.Z>
   ```
3. Bump `<X.Y.Z>` in `Cargo.toml`, `Cargo.lock` (`cargo check`), `README.md`, and `docs/unifomr_mvp_limits.md`.
4. Commit, tag `v<X.Y.Z>`, push branch and tag, and publish the GitHub release using the new `CHANGELOG.md` section.
