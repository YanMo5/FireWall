#!/usr/bin/env bash
# Build the previous-version rollback package required by RG-13. The package is
# itself signed, so a user can verify the rollback artefact before installing it.
set -euo pipefail

: "${PREV_EVIDENCE:?PREV_EVIDENCE is required (previous release evidence directory)}"
: "${OUT:?OUT is required (for example serverfw-rollback-v1.0.0.tar.gz)}"
: "${PREV_VERSION:?PREV_VERSION is required}"

command -v cosign >/dev/null 2>&1 || { echo "cosign is required to sign the rollback package" >&2; exit 1; }
[ -f "$PREV_EVIDENCE/meta.json" ] || { echo "previous meta.json is missing" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/dist" "$work/sig" "$work/sbom"

cp -a "$PREV_EVIDENCE/dist/." "$work/dist/"
cp -a "$PREV_EVIDENCE/sig/." "$work/sig/"
cp -a "$PREV_EVIDENCE/sbom/." "$work/sbom/"
cp "$PREV_EVIDENCE/provenance.intoto.jsonl" "$work/provenance.intoto.jsonl"
cp "$PREV_EVIDENCE/meta.json" "$work/MANIFEST.json"

cat > "$work/ROLLBACK.md" <<'EOF'
# CrossGuard rollback package

This package restores the previous released software version. It is not the same
as the product's policy rollback (rollback.nft): restore the management channel
first, then decide whether to change the software version.

Validate before installing:

    sha256sum -c dist/SHA256SUMS
    cosign verify-blob --bundle <package>.sigstore.json \
      --certificate-identity-regexp '^https://github\.com/.*/\.github/workflows/release\.yml@refs/tags/v.*$' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      <package>
EOF

cat > "$work/verify.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c dist/SHA256SUMS
for f in dist/*; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  [ "$base" = "SHA256SUMS" ] && continue
  cosign verify-blob --bundle "sig/$base.sigstore.json" \
    --certificate-identity-regexp '^https://github\.com/.*/\.github/workflows/release\.yml@refs/tags/v.*$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$f"
done
echo "rollback package verified"
EOF
chmod +x "$work/verify.sh"

tar -czf "$OUT" -C "$work" .
sha256sum "$OUT" > "$OUT.sha256"
cosign sign-blob --yes --bundle "$OUT.sigstore.json" "$OUT"
echo "rollback package: $OUT"
