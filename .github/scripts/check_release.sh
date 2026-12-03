#!/usr/bin/env bash
# Validate a release tag against Cargo.toml and extract its CHANGELOG.md section as release notes.
# Usage: .github/scripts/check_release.sh <tag> <notes-output-file>   (run from the repository root)
set -euo pipefail

tag="${1:?usage: check_release.sh <tag> <notes-output-file>}"
out="${2:?usage: check_release.sh <tag> <notes-output-file>}"

fail() {
  echo "::error::$*" >&2
  exit 1
}

[[ "${tag}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Tag '${tag}' is not X.Y.Z"

version=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
[ "${version}" = "${tag}" ] || fail "Tag '${tag}' does not match Cargo.toml version '${version}'"

# Body of the '## [X.Y.Z]...' section, up to the next '## [' heading.
awk -v h="## [${tag}]" 'index($0, h) == 1 { f = 1; next } f && /^## \[/ { exit } f' CHANGELOG.md >"${out}"
grep -q '[^[:space:]]' "${out}" || fail "CHANGELOG.md has no non-empty '## [${tag}]' section"
