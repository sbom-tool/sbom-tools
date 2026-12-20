## Summary

- What changed and why?

## Verification

- [ ] `cargo fmt --all -- --check` (plus `fuzz/` and `dagger/rust-sdk/` if touched)
- [ ] `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo test --locked --all-features`
- [ ] Updated docs / snapshots / binding constants (`./scripts/check-binding-constants.sh`) if applicable
- [ ] Compliance tests pin their evaluation clock (`tests/common/clock.rs` or `.with_as_of(...)`)
