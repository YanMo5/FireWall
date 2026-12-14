#!/usr/bin/env bash
# Keyless Sigstore signing for the G4 release. This script only runs in GitHub
# Actions with an OIDC identity: a local self-signed key is not the identity the
# RG-04 verifier accepts, so pretending otherwise would be worse than failing.
set -euo pipefail

: "${EVIDENCE:?EVIDENCE is required}"
: "${VERSION:?VERSION is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"

if [ "${GITHUB_ACTIONS:-}" != "true" ]; then
  echo "refusing to sign outside GitHub Actions: keyless OIDC identity is unavailable" >&2
  exit 1
fi
command -v cosign >/dev/null 2>&1 || { echo "cosign is required for RG-04" >&2; exit 1; }

DIST="${DIST:-$EVIDENCE/dist}"
IDENTITY="https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/tags/$VERSION"
ISSUER="https://token.actions.githubusercontent.com"
mkdir -p "$EVIDENCE/sig/attest"

for f in "$DIST"/*; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  [ "$base" = "SHA256SUMS" ] && continue

  cosign sign-blob --yes --bundle "$EVIDENCE/sig/$base.sigstore.json" "$f"
  cosign verify-blob \
    --bundle "$EVIDENCE/sig/$base.sigstore.json" \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    "$f"

  predicate="$EVIDENCE/sbom/$base.spdx.json"
  [ -f "$predicate" ] || { echo "missing SBOM for $base; run sbom.sh first" >&2; exit 1; }
  cosign attest-blob --yes \
    --predicate "$predicate" --type spdx \
    --bundle "$EVIDENCE/sig/attest/$base.sigstore.json" "$f"
  cosign verify-blob-attestation \
    --bundle "$EVIDENCE/sig/attest/$base.sigstore.json" \
    --type spdx \
    --certificate-identity "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    "$f"
done

echo "signed artifacts under $EVIDENCE/sig"
