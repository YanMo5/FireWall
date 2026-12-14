#!/usr/bin/env bash
# Build the G4 release artifacts with reproducible flags and a version coordinate
# that can be checked independently (RG-01). This script refuses to build from a
# dirty tree or a commit that is not the tag it claims to be.
set -euo pipefail

: "${VERSION:?VERSION is required (for example v1.0.0)}"
: "${COMMIT:?COMMIT is required (40-hex git commit)}"
: "${EVIDENCE:?EVIDENCE is required (evidence/release/v<ver>/<ts>)}"
: "${WORKFLOW_RUN_URL:?WORKFLOW_RUN_URL is required (GitHub Actions run URL)}"

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
DIST="$EVIDENCE/dist"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [ -n "$(git status --porcelain)" ]; then
  echo "release build refuses a dirty working tree; commit or clean it first" >&2
  exit 1
fi
head="$(git rev-parse HEAD)"
if [ "$head" != "$COMMIT" ]; then
  echo "COMMIT=$COMMIT does not match HEAD=$head" >&2
  exit 1
fi
if ! tag="$(git describe --tags --exact-match HEAD 2>/dev/null)"; then
  tag=""
fi
if [ "$tag" != "$VERSION" ]; then
  echo "HEAD is not tagged $VERSION (got '$tag'); a G4 build must come from an immutable tag" >&2
  exit 1
fi

mkdir -p "$EVIDENCE/build" "$EVIDENCE/deps" "$EVIDENCE/changelog" "$DIST"
cp CHANGELOG.md "$EVIDENCE/changelog/CHANGELOG.md"

build() {
  local goos="$1" goarch="$2" name="$3"
  echo "building $name ($goos/$goarch)"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -buildvcs=true \
      -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT -X main.buildDate=$BUILD_DATE" \
      -o "$DIST/$name" ./cmd/serverfw
}

build linux amd64 serverfw_linux_amd64
build linux arm64 serverfw_linux_arm64
build windows amd64 serverfw_windows_amd64.exe

# RG-06: dependency lock evidence. go mod tidy -diff must be empty; go verify
# must not report a mismatch. The zero-dependency state is recorded explicitly.
go mod tidy -diff > "$EVIDENCE/deps/go-mod-tidy-diff.txt"
go mod verify > "$EVIDENCE/deps/go-mod-verify.txt"
go list -m all > "$EVIDENCE/deps/go-list.txt"
cp go.mod "$EVIDENCE/deps/go.mod"
if [ -f go.sum ]; then cp go.sum "$EVIDENCE/deps/go.sum"; fi

{
  echo "tag=$VERSION"
  echo "commit=$COMMIT"
  echo "builtAt=$BUILD_DATE"
  echo "goVersion=$(go version)"
  echo "goEnv=$(go env GOOS GOARCH GOVERSION)"
  echo "gitDescribe=$(git describe --tags --always)"
} > "$EVIDENCE/build/build-env.txt"

# RG-01: the artifact must prove its own coordinates, and go version -m must
# carry vcs.revision and vcs.modified=false.
"$DIST/serverfw_linux_amd64" --version > "$EVIDENCE/build/version.txt"
go version -m "$DIST/serverfw_linux_amd64" > "$EVIDENCE/build/go-version-m.txt"

(
  cd "$DIST"
  rm -f SHA256SUMS
  sha256sum ./* > SHA256SUMS
  sed -i 's#  \./#  dist/#' SHA256SUMS
)

cat > "$EVIDENCE/meta.json" <<JSON
{
  "tag": "$VERSION",
  "commit": "$COMMIT",
  "workflowRunUrl": "$WORKFLOW_RUN_URL",
  "builtAt": "$BUILD_DATE"
}
JSON

echo "built artifacts in $DIST"
echo "evidence in $EVIDENCE"
