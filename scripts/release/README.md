# G4 release pipeline

This directory turns the supply-chain section of docs/release-gates.md into
executable steps. It does not claim that G4 is closed: G4 is a property of a
specific signed release, and the evidence directory must be produced by a real
tag build with GitHub OIDC and a Windows signing run.

## What G4 means here

| Sub-item | Evidence produced by |
| --- | --- |
| SBOM | scripts/release/sbom.sh / anchore/sbom-action |
| cosign | scripts/release/sign.sh (keyless OIDC only) |
| provenance | SLSA generic generator in .github/workflows/release.yml |
| installer/driver signature | Windows signing run -> windows-evidence artifact |
| dependency lock | scripts/release/build.sh -> deps/ |
| vulnerability scan | scripts/release/vuln.sh / CI supply-chain job |

## Evidence layout

    evidence/release/v<ver>/<ts>/
      meta.json                 # tag, commit, GitHub Actions run URL, builtAt
      build/version.txt         # serverfw <tag>+<commit>
      build/build-env.txt
      dist/                     # artifacts + SHA256SUMS
      sbom/source.spdx.json
      sbom/source.cdx.json
      sbom/<artifact>.spdx.json
      sig/<artifact>.sigstore.json
      sig/attest/<artifact>.sigstore.json
      provenance.intoto.jsonl
      provenance-windows.intoto.jsonl   # MSI/driver chain, signed by its own builder
      deps/{go.mod,go-list.txt,go-mod-verify.txt,go-mod-tidy-diff.txt}
      vuln/{govulncheck.txt,grype.json,gitleaks.json}
      driver/{build.log,infverif.txt,sign/signtool.txt}
      msi/signtool.txt
      changelog/CHANGELOG.md
      rollback/MANIFEST.json

serverfw release-check -dir <evidence> validates the structure and binds
provenance subjects to artifact hashes. It is deliberately not a replacement for
cosign verify-blob / slsa-verifier; scripts/release/verify.sh performs the
cryptographic half.

## Local / CI sequence

Before building, the tree must be clean and HEAD must be exactly the tag:

    export VERSION=v1.0.0
    export COMMIT="$(git rev-parse HEAD)"
    export EVIDENCE="evidence/release/$VERSION/$(date -u +%Y%m%dT%H%M%SZ)"
    export WORKFLOW_RUN_URL="https://github.com/crossguard/crossguard/actions/runs/<id>"

    scripts/release/build.sh
    scripts/release/sbom.sh
    scripts/release/vuln.sh
    scripts/release/sign.sh          # only inside GitHub Actions
    serverfw release-check -dir "$EVIDENCE"

release-check exits non-zero until all six items have evidence. In particular,
a Linux-only build is not G4: the MSI and kernel driver signature chain are a
required part of the baseline.

## GitHub Actions

.github/workflows/release.yml runs on v* tags and on manual dispatch. It builds
artifacts, produces source/per-artifact SBOMs, signs with keyless cosign,
generates SLSA provenance, runs vulnerability checks, and then calls
release-check.

The Windows installer/driver evidence is intentionally supplied by a separate
signing run (windows_run_id), because it needs a WDK machine and a Microsoft
WHCP / EV signing identity. A tag push without that input fails at the gate with
an explicit error rather than publishing an unsigned Windows artifact.

On that Windows machine, after signing the MSI/driver and generating their SBOMs
and Sigstore bundles, run:

    pwsh scripts/release/windows-evidence.ps1       -BaseEvidence <release-build evidence>       -Msi CrossGuard-<ver>.msi       -DriverDirectory <signed cgcallout directory>       -WindowsProvenance provenance-windows.intoto.jsonl       -SbomDirectory <per-artifact SBOM directory>       -SignatureDirectory <per-artifact .sigstore.json directory>

The script verifies signtool/InfVerif, copies the Windows chain into the base
evidence, and fails on any missing or unsigned artifact. It never signs.

Required external inputs:

- GitHub OIDC (id-token: write) for cosign and SLSA;
- a Windows runner with WDK, InfVerif, Inf2Cat and signtool;
- Microsoft Partner Center attestation for cgcallout.cat;
- an EV/HSM code-signing identity for the MSI.

None of these can be replaced by a local self-signed key. If they are absent, the
honest state is G4 engineering-ready, evidence blocked - never "G4 passed".
