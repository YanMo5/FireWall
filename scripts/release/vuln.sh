#!/usr/bin/env bash
# Vulnerability and secret scans. The commands are fail-closed: a finding makes
# the script exit non-zero, and the release gate treats a missing report as a
# failed G4 item.
set -euo pipefail

: "${EVIDENCE:?EVIDENCE is required}"
mkdir -p "$EVIDENCE/vuln"

for tool in govulncheck grype gitleaks; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required for RG-07/RG-08" >&2; exit 1; }
done

govulncheck ./... > "$EVIDENCE/vuln/govulncheck.txt"
grype "sbom:$EVIDENCE/sbom/source.cdx.json" --fail-on high -o json > "$EVIDENCE/vuln/grype.json"
gitleaks detect --source . --redact --no-banner \
  --report-format json --report-path "$EVIDENCE/vuln/gitleaks.json"

echo "vulnerability reports written under $EVIDENCE/vuln"
