## Summary

<!-- Describe what changed and why. -->

## Checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --locked --all-targets --no-deps -- -D warnings` passes
- [ ] `cargo clippy --locked --all-targets --no-deps --features unifomr -- -D warnings` passes
- [ ] `cargo test --locked --all-targets` and `cargo test --locked --release --features unifomr` pass (including regression tests for bug fixes)
- [ ] `cargo deny --locked --all-features check advisories sources` passes (if dependencies changed)
- [ ] `proto/lightwallet.proto` matches the pinned `blackhawk` copy (or N/A if proto was not modified)
- [ ] Changelog fragment added under `changelog.d/` (or `skip-changelog` / `release` label applied)
- [ ] No secrets, tokens, private keys, or credentials committed or logged
