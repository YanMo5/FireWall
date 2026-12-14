package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func sha256Hex(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// g4Fixture builds a structurally complete evidence directory. The bytes are
// not real signatures (that is cosign's job); the point is to prove the checker
// rejects missing/shape-invalid items and accepts a complete inventory.
func g4Fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	const tag = "v1.2.3"
	const commit = "0123456789abcdef0123456789abcdef01234567"
	writeFixture(t, filepath.Join(root, "meta.json"), fmt.Sprintf(
		`{"tag":%q,"commit":%q,"workflowRunUrl":"https://github.com/crossguard/crossguard/actions/runs/1","builtAt":"2026-12-09T00:00:00Z"}`,
		tag, commit))
	writeFixture(t, filepath.Join(root, "build", "version.txt"), "serverfw "+tag+"+"+commit+" (built 2026-12-09T00:00:00Z)\n")

	artifacts := map[string]string{
		"serverfw_linux_amd64":       "linux-binary",
		"serverfw_windows_amd64.exe": "windows-binary",
		"CrossGuard-1.2.3.msi":       "msi",
		"cgcallout.sys":              "driver-sys",
		"cgcallout.cat":              "driver-cat",
		"cgcallout.inf":              "driver-inf",
	}
	var sums []string
	var subjects []map[string]any
	for name, body := range artifacts {
		writeFixture(t, filepath.Join(root, "dist", name), body)
		sum := sha256Hex(body)
		sums = append(sums, sum+"  dist/"+name)
		subjects = append(subjects, map[string]any{
			"name": "dist/" + name, "digest": map[string]string{"sha256": sum},
		})
		writeFixture(t, filepath.Join(root, "sbom", name+".spdx.json"), `{"packages":[{"name":"fixture"}]}`)
		writeFixture(t, filepath.Join(root, "sig", name+".sigstore.json"), `{"mediaType":"application/vnd.dev.sigstore.bundle+json","verificationMaterial":{}}`)
		writeFixture(t, filepath.Join(root, "sig", "attest", name+".sigstore.json"), `{"mediaType":"application/vnd.dev.sigstore.bundle+json","verificationMaterial":{}}`)
	}
	writeFixture(t, filepath.Join(root, "dist", "SHA256SUMS"), strings.Join(sums, "\n")+"\n")
	writeFixture(t, filepath.Join(root, "sbom", "source.spdx.json"), `{"packages":[{"name":"github.com/crossguard/crossguard"}]}`)
	writeFixture(t, filepath.Join(root, "sbom", "source.cdx.json"), `{"components":[{"name":"github.com/crossguard/crossguard"}]}`)
	prov, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": "https://slsa.dev/provenance/v1",
		"subject":       subjects,
	})
	writeFixture(t, filepath.Join(root, "provenance.intoto.jsonl"), string(prov)+"\n")
	writeFixture(t, filepath.Join(root, "provenance-windows.intoto.jsonl"), string(prov)+"\n")
	writeFixture(t, filepath.Join(root, "deps", "go.mod"), "module github.com/crossguard/crossguard\n\ngo 1.23\n")
	writeFixture(t, filepath.Join(root, "deps", "go-list.txt"), "github.com/crossguard/crossguard\n")
	writeFixture(t, filepath.Join(root, "deps", "go-mod-verify.txt"), "all modules verified\n")
	writeFixture(t, filepath.Join(root, "deps", "go-mod-tidy-diff.txt"), "")
	writeFixture(t, filepath.Join(root, "vuln", "govulncheck.txt"), "No vulnerabilities found.\n")
	writeFixture(t, filepath.Join(root, "vuln", "grype.json"), `{"matches":[]}`)
	writeFixture(t, filepath.Join(root, "vuln", "gitleaks.json"), `[]`)
	for _, p := range []string{"driver/build.log", "driver/infverif.txt", "driver/sign/signtool.txt", "msi/signtool.txt", "changelog/CHANGELOG.md", "rollback/MANIFEST.json"} {
		body := "fixture evidence\n"
		if p == "changelog/CHANGELOG.md" {
			body = "# Changelog\n\n## [" + tag + "]\n"
		}
		writeFixture(t, filepath.Join(root, p), body)
	}
	return root
}

func TestReleaseCheckAcceptsCompleteEvidence(t *testing.T) {
	root := g4Fixture(t)
	rep, err := checkG4Evidence(root)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !rep.OK {
		t.Fatalf("complete evidence was rejected: %+v", rep.Checks)
	}
	if len(rep.Checks) != len(g4Items) {
		t.Fatalf("checks=%d, want %d", len(rep.Checks), len(g4Items))
	}
	for i, item := range g4Items {
		if rep.Checks[i].Item != item {
			t.Fatalf("check[%d]=%q, want %q", i, rep.Checks[i].Item, item)
		}
	}
}

func TestReleaseCheckRejectsTamperedArtifact(t *testing.T) {
	root := g4Fixture(t)
	if err := os.WriteFile(filepath.Join(root, "dist", "serverfw_linux_amd64"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	rep, err := checkG4Evidence(root)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if rep.OK {
		t.Fatal("a tampered artifact must block G4")
	}
}

func TestReleaseCheckRejectsEmptyDirectory(t *testing.T) {
	rep, err := checkG4Evidence(t.TempDir())
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if rep.OK {
		t.Fatal("an empty evidence directory must not pass G4")
	}
}

func TestReleaseCheckRequiresDir(t *testing.T) {
	code, _, stderr := invoke(t, "release-check")
	if code != exitUsage || !strings.Contains(stderr, "-dir") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
}

func TestVersionCommandAndFlag(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, buildDate
	t.Cleanup(func() { version, commit, buildDate = oldVersion, oldCommit, oldDate })
	version, commit, buildDate = "v9.9.9", "abcdef0123456789", "2026-12-09T00:00:00Z"

	for _, args := range [][]string{{"version"}, {"--version"}} {
		code, stdout, stderr := invoke(t, args...)
		if code != exitOK {
			t.Fatalf("%v exit=%d stderr=%q", args, code, stderr)
		}
		if !strings.Contains(stdout, "v9.9.9+abcdef0123456789") {
			t.Fatalf("%v stdout=%q", args, stdout)
		}
	}
}
