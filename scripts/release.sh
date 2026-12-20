#!/usr/bin/env bash
# Release script for sbom-tools
# Usage: scripts/release.sh [--allow-generated-notes] <version>
# Example: scripts/release.sh 0.1.11
#          scripts/release.sh 0.4.0-rc.1   (a pre-release)
#
# Supports repos with branch protection: creates a PR for the version bump,
# waits for CI, then merges (with --admin if needed), tags, and releases.
set -euo pipefail

ALLOW_GENERATED_NOTES=false
VERSION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --allow-generated-notes)
            ALLOW_GENERATED_NOTES=true
            shift
            ;;
        -h|--help)
            echo "Usage: scripts/release.sh [--allow-generated-notes] <version>"
            exit 0
            ;;
        -*)
            echo "Error: Unknown option '$1'" >&2
            exit 1
            ;;
        *)
            if [[ -n "$VERSION" ]]; then
                echo "Error: Unexpected extra argument '$1'" >&2
                exit 1
            fi
            VERSION="$1"
            shift
            ;;
    esac
done

# ── Validate arguments ───────────────────────────────────────────
if [[ -z "$VERSION" ]]; then
    echo "Usage: scripts/release.sh [--allow-generated-notes] <version>"
    echo "Example: scripts/release.sh 0.1.11"
    echo "         scripts/release.sh 0.4.0-rc.1   (a pre-release)"
    exit 1
fi

# X.Y.Z, or a SemVer pre-release X.Y.Z-PRE such as 0.4.0-rc.1. Every version
# accepted here also passes the tag check in .github/workflows/publish-crates.yml.
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
    echo "Error: Version '$VERSION' is not valid semver (expected X.Y.Z or X.Y.Z-rc.N)"
    exit 1
fi

# Classified as publish-crates.yml classifies it (#433): a pre-release becomes
# a GitHub pre-release, never "Latest", and the workflow skips the Homebrew tap.
# This script has no stable-only step of its own.
PRERELEASE=false
if [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+- ]]; then
    PRERELEASE=true
fi

# ── Verify signing key ─────────────────────────────────────────
if ! git config user.signingkey &>/dev/null; then
    echo "Error: No signing key configured. Set up GPG or SSH signing:"
    echo "  GPG: git config --global user.signingkey <KEY_ID>"
    echo "  SSH: git config --global gpg.format ssh"
    echo "       git config --global user.signingkey ~/.ssh/id_ed25519.pub"
    exit 1
fi

# ── Verify clean state ──────────────────────────────────────────
if [[ -n "$(git status --porcelain)" ]]; then
    echo "Error: Working tree is not clean. Commit or stash changes first."
    git status --short
    exit 1
fi

BRANCH="$(git branch --show-current)"
if [[ "$BRANCH" != "main" ]]; then
    echo "Error: Must be on 'main' branch (currently on '$BRANCH')"
    exit 1
fi

# Ensure we're up to date
git fetch origin main --quiet
LOCAL_SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git rev-parse origin/main)"
if [[ "$LOCAL_SHA" != "$REMOTE_SHA" ]]; then
    echo "Error: Local main ($LOCAL_SHA) differs from origin/main ($REMOTE_SHA)"
    echo "Run 'git pull origin main' first."
    exit 1
fi

if [[ "$PRERELEASE" == "true" ]]; then
    echo "==> Releasing sbom-tools v$VERSION (pre-release)"
else
    echo "==> Releasing sbom-tools v$VERSION"
fi

# ── Check current version ────────────────────────────────────────
CURRENT="$(sed -nE 's/^version = "([^"]+)"/\1/p' Cargo.toml | head -n1)"
echo "    Current version: $CURRENT"
echo "    New version:     $VERSION"

if [[ "$CURRENT" == "$VERSION" ]]; then
    echo "Error: Cargo.toml already at version $VERSION"
    exit 1
fi

VERSION_ESCAPED="$(printf '%s' "$VERSION" | sed 's/\./\\./g')"

if git tag -l "v$VERSION" | grep -q "^v${VERSION_ESCAPED}$"; then
    echo "Error: Tag v$VERSION already exists"
    exit 1
fi

# ── Check release documentation ─────────────────────────────────
if [[ "$PRERELEASE" == "false" ]]; then
    if ! grep -qE "^## \[?v?${VERSION_ESCAPED}\]?([[:space:]]|$)" CHANGELOG.md; then
        echo "Error: CHANGELOG.md has no section for v$VERSION" >&2
        echo "Add a '## v$VERSION — YYYY-MM-DD' section to CHANGELOG.md before releasing." >&2
        exit 1
    fi
    NOTES_FILE="RELEASE_NOTES_v$VERSION.md"
    if [[ ! -s "$NOTES_FILE" ]]; then
        if [[ "$ALLOW_GENERATED_NOTES" == "true" ]]; then
            echo "    Warning: $NOTES_FILE missing or empty; GitHub will generate release notes."
        else
            echo "Error: $NOTES_FILE is missing or empty." >&2
            echo "Create $NOTES_FILE or pass --allow-generated-notes to fall back to GitHub generated notes." >&2
            exit 1
        fi
    fi
fi

# ── Run local checks ────────────────────────────────────────────
echo "==> Checking formatting..."
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo fmt --manifest-path dagger/rust-sdk/Cargo.toml -- --check

echo "==> Checking binding constant parity..."
./scripts/check-binding-constants.sh

echo "==> Running cargo deny check..."
if command -v cargo-deny &>/dev/null; then
    cargo deny check advisories bans licenses sources
else
    echo "    Warning: cargo-deny not installed, skipping (install: cargo install cargo-deny)"
fi

echo "==> Running tests..."
cargo test --locked --all-features --quiet

echo "==> Running clippy..."
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings 2>&1 | tail -1

echo "==> Dry-run publish..."
cargo publish --dry-run --locked 2>&1 | tail -3

# ── Bump version on a release branch ────────────────────────────
RELEASE_BRANCH="release/v$VERSION"
echo "==> Creating release branch '$RELEASE_BRANCH'..."
git checkout -b "$RELEASE_BRANCH"

CURRENT_ESCAPED="$(printf '%s' "$CURRENT" | sed 's/\./\\./g')"

echo "==> Bumping Cargo.toml to $VERSION"
sed -i.bak "s/^version = \"$CURRENT_ESCAPED\"/version = \"$VERSION\"/" Cargo.toml
rm -f Cargo.toml.bak

# The FFI crate version and its `=$CURRENT` path-dep pin on the root crate must
# move in lockstep, or `cargo publish` fails on a version mismatch.
FFI_MANIFEST="crates/sbom-tools-ffi/Cargo.toml"
echo "==> Bumping $FFI_MANIFEST to $VERSION"
sed -i.bak \
    -e "s/^version = \"$CURRENT_ESCAPED\"/version = \"$VERSION\"/" \
    -e "s/version = \"=$CURRENT_ESCAPED\"/version = \"=$VERSION\"/" \
    "$FFI_MANIFEST"
rm -f "$FFI_MANIFEST.bak"

# Update Cargo.lock
cargo check --quiet 2>/dev/null

git add Cargo.toml "$FFI_MANIFEST" Cargo.lock
git commit -m "Bump version to $VERSION"
git push -u origin "$RELEASE_BRANCH"

# ── Create PR and wait for CI ────────────────────────────────────
echo "==> Creating pull request..."
PR_URL="$(gh pr create \
    --title "Release v$VERSION" \
    --body "Bump version to $VERSION for release." \
    --base main \
    --head "$RELEASE_BRANCH")"
PR_NUMBER="$(echo "$PR_URL" | grep -oE '[0-9]+$')"
echo "    PR #$PR_NUMBER: $PR_URL"

echo "==> Waiting for CI checks to start..."
for _ in $(seq 1 30); do
    if gh pr checks "$PR_NUMBER" --json name --jq '.[0].name' &>/dev/null; then
        break
    fi
    sleep 2
done

echo "==> Waiting for CI checks to complete..."
if ! gh pr checks "$PR_NUMBER" --watch; then
    echo "Error: CI checks failed on PR #$PR_NUMBER"
    echo "Fix the issues, then re-run this script or merge manually."
    git checkout main
    exit 1
fi

# ── Merge PR ─────────────────────────────────────────────────────
echo "==> Merging PR #$PR_NUMBER..."
if ! gh pr merge "$PR_NUMBER" --squash --delete-branch; then
    echo "    Standard merge failed, trying with --admin..."
    gh pr merge "$PR_NUMBER" --squash --delete-branch --admin
fi

# ── Update local main ───────────────────────────────────────────
git checkout main
git pull origin main

# ── Tag and push ─────────────────────────────────────────────────
echo "==> Creating signed tag v$VERSION..."
git tag -s "v$VERSION" -m "Release v$VERSION"
git push origin "v$VERSION"

# ── Cleanup ──────────────────────────────────────────────────────
git branch -d "$RELEASE_BRANCH" 2>/dev/null || true

echo ""
echo "Done! Tag v$VERSION pushed."
if [[ "$PRERELEASE" == "true" ]]; then
    echo "  - CI will: publish to crates.io, create a GitHub pre-release (never \"Latest\"), attach SLSA provenance."
    echo "  - It skips the Homebrew tap, which carries stable releases only."
else
    echo "  - CI will: publish to crates.io, create GitHub Release, attach SLSA provenance."
fi
echo "  - Monitor: gh run watch \$(gh run list --limit 1 --workflow publish-crates.yml --json databaseId -q '.[0].databaseId')"
