#!/usr/bin/env bash
# Generate the source SBOM and one SBOM per artifact. syft is intentionally a
# hard requirement: an empty SBOM is not "no dependencies", it is "no proof".
set -euo pipefail

: "${VERSION:?VERSION is required}"
: "${EVIDENCE:?EVIDENCE is required}"
DIST="${DIST:-$EVIDENCE/dist}"

command -v syft >/dev/null 2>&1 || { echo "syft is required for RG-02/RG-03" >&2; exit 1; }
mkdir -p "$EVIDENCE/sbom"

syft dir:. \
  -o "spdx-json=$EVIDENCE/sbom/source.spdx.json" \
  -o "cyclonedx-json=$EVIDENCE/sbom/source.cdx.json" \
  --source-name serverfw --source-version "$VERSION"

for f in "$DIST"/*; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  [ "$base" = "SHA256SUMS" ] && continue
  syft "file:$f" -o "spdx-json=$EVIDENCE/sbom/$base.spdx.json"
done

echo "SBOMs written under $EVIDENCE/sbom"
