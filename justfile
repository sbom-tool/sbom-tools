# Developer task runner for sbom-tools
# Install just: https://just.systems/man/en/packages.html

set shell := ["bash", "-euo", "pipefail", "-c"]

# List available recipes
default:
    @just --list

# Format Rust code across the workspace, fuzz crate, and Dagger SDK
fmt:
    cargo fmt --all
    cargo fmt --manifest-path fuzz/Cargo.toml
    cargo fmt --manifest-path dagger/rust-sdk/Cargo.toml

# Check formatting across all Rust manifests (mirrors CI)
fmt-check:
    cargo fmt --all -- --check
    cargo fmt --manifest-path fuzz/Cargo.toml -- --check
    cargo fmt --manifest-path dagger/rust-sdk/Cargo.toml -- --check

# Run Clippy across the entire workspace, all targets, and all features (mirrors CI)
clippy:
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

# Verify all feature combinations compile with zero warnings (mirrors CI MSRV/feature job)
check-features:
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features --features schema
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features --features tui
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features --features cli
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features --features cli-headless
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features --features enrichment
    RUSTFLAGS="-D warnings" cargo check --locked --no-default-features --features ffi
    RUSTFLAGS="-D warnings" cargo check --locked --workspace --all-features

# Run all unit and integration tests with all features
test:
    cargo test --locked --all-features

# Run library unit tests without default features
test-lib:
    cargo test --locked --no-default-features --lib

# Run the five Rust FFI ABI & CLI-parity test targets
test-ffi:
    cargo test --locked --features ffi \
        --test ffi_bindings \
        --test ffi_schema_snapshots \
        --test conformance_ffi \
        --test ffi_regression \
        --test ffi_compliance

# Check wrapper constants against sbom_tools.h
check-bindings:
    ./scripts/check-binding-constants.sh

# Build the native FFI library (fast CI profile: LTO off, parallel codegen)
build-ffi:
    CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
        cargo build --locked -p sbom-tools-ffi --release

# Lint shell scripts with ShellCheck (warning severity, mirrors CI)
check-scripts:
    shellcheck --severity=warning scripts/*.sh

# Check that the crates.io package builds cleanly and list its file count
check-package:
    cargo package --locked --allow-dirty
    @rm -rf target/package

# Run the full local CI mirror
ci: fmt-check clippy check-features check-bindings test-lib test

# Pre-release verification before invoking scripts/release.sh <version>
release-preflight version: fmt-check clippy check-bindings
    @grep -qE "^## \[?v?{{version}}\]?" CHANGELOG.md || { echo "Missing CHANGELOG.md entry for {{version}}" >&2; exit 1; }
    @test -s "RELEASE_NOTES_v{{version}}.md" || { echo "Missing or empty RELEASE_NOTES_v{{version}}.md" >&2; exit 1; }
    cargo publish --dry-run --locked
