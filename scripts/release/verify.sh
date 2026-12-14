#!/usr/bin/env bash
# Cryptographic verification of a downloaded G4 bundle. The structural checker
# (serverfw release-check) is not enough: this script asks cosign and
# slsa-verifier to validate the signatures/provenance themselves.
set -euo pipefail

: "${EVIDENCE:?EVIDENCE is required}"
: "${VERSION:?VERSION is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"

command -v cosign >/dev/null 2>&1 || { echo "cosign is required" >&2; exit 1; }
command -v slsa-verifier >/dev/null 2>&1 || { echo "slsa-verifier is required" >&2; exit 1; }

DIST="${DIST:-$EVIDENCE/dist}"
IDENTITY="https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/tags/$VERSION"
ISSUER="https://token.actions.githubusercontent.com"

verify_one() {
  local f="$1"
  local provenance="$2"
  local base
  base="$(basename "$f")"
  cosign verify-blob \
    --bundle "$EVIDENCE/sig/$base.sigstore.json" \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    "$f"
  cosign verify-blob-attestation \
    --bundle "$EVIDENCE/sig/attest/$base.sigstore.json" \
    --type spdx \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    "$f"
  slsa-verifier verify-artifact "$f" \
    --provenance "$provenance" \
    --source-uri "github.com/$GITHUB_REPOSITORY" \
    --source-tag "$VERSION"
}

(cd "$EVIDENCE" && sha256sum -c dist/SHA256SUMS)

# Runtime binaries and MSI/driver chain are built by different trusted builders,
# so each half is bound by its own SLSA statement.
for f in "$DIST"/*; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  [ "$base" = "SHA256SUMS" ] && continue
  case "$base" in
    *.msi|*.sys|*.cat|*.inf) continue ;;
  esac
  verify_one "$f" "$EVIDENCE/provenance.intoto.jsonl"
done
for f in "$DIST"/*; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  case "$base" in
    *.msi|*.sys|*.cat|*.inf) verify_one "$f" "$EVIDENCE/provenance-windows.intoto.jsonl" ;;
  esac
done

go run ./cmd/serverfw release-check -dir "$EVIDENCE"
echo "all cryptographic and structural checks passed"
