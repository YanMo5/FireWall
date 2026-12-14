package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// G4 evidence items, spelled exactly like docs/test-plan.md §7. The checker is
// deliberately stricter than "the file exists": it parses the SBOM, matches the
// provenance subjects to the artifact hashes, and refuses a bundle whose
// signature files are not even shaped like Sigstore bundles. It cannot replace
// cosign/slsa-verifier cryptographically, but it prevents a release from calling
// an empty directory "G4 evidence".
var g4Items = []string{"SBOM", "cosign", "provenance", "安装包/驱动签名", "依赖锁定", "漏洞扫描"}

type g4Check struct {
	Item   string `json:"item"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type g4Report struct {
	Dir         string    `json:"dir"`
	Tag         string    `json:"tag,omitempty"`
	Commit      string    `json:"commit,omitempty"`
	OK          bool      `json:"ok"`
	GeneratedAt string    `json:"generatedAt"`
	Checks      []g4Check `json:"checks"`
}

type releaseMeta struct {
	Tag            string `json:"tag"`
	Commit         string `json:"commit"`
	WorkflowRunURL string `json:"workflowRunUrl"`
	BuiltAt        string `json:"builtAt"`
}

type provenanceStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
}

// runReleaseCheck implements `serverfw release-check`. Exit 0 means every G4
// item has structurally valid evidence; it does not mean the signatures were
// cryptographically verified (run scripts/release/verify.sh for that).
func runReleaseCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("release-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "release evidence directory (evidence/release/v<ver>/<ts>)")
	asJSON := fs.Bool("json", false, "emit the report as JSON")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if strings.TrimSpace(*dir) == "" {
		fmt.Fprint(stderr, "serverfw release-check: -dir is required\n")
		return exitUsage
	}

	rep, err := checkG4Evidence(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw release-check: %v\n", err)
		return exitFailure
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "serverfw release-check: write report: %v\n", err)
			return exitFailure
		}
	} else {
		fmt.Fprintf(stdout, "G4 evidence: %s\n", rep.Dir)
		fmt.Fprintf(stdout, "tag=%s commit=%s\n", orDash(rep.Tag), orDash(rep.Commit))
		for _, c := range rep.Checks {
			status := "BLOCKED"
			if c.OK {
				status = "PASS"
			}
			fmt.Fprintf(stdout, "[%s] %-14s %s\n", status, c.Item, c.Detail)
		}
		if rep.OK {
			fmt.Fprintln(stdout, "result: G4 evidence complete (run scripts/release/verify.sh for cryptographic verification)")
		} else {
			fmt.Fprintln(stdout, "result: G4 BLOCKED - at least one item has no verifiable evidence")
		}
	}
	if !rep.OK {
		return exitRejected
	}
	return exitOK
}

// checkG4Evidence evaluates the six G4 items. Missing files are report findings,
// not a crash: an operator needs the whole list, not the first missing file.
func checkG4Evidence(root string) (g4Report, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return g4Report{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return g4Report{}, err
	}
	if !info.IsDir() {
		return g4Report{}, fmt.Errorf("%s is not a directory", root)
	}

	rep := g4Report{
		Dir:         abs,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	meta, metaErr := readReleaseMeta(abs)
	if metaErr == nil {
		rep.Tag, rep.Commit = meta.Tag, meta.Commit
	}

	artifacts, artifactErr := listArtifacts(filepath.Join(abs, "dist"))
	sums, sumErr := readChecksums(filepath.Join(abs, "dist", "SHA256SUMS"))
	hashErr := verifyArtifactHashes(filepath.Join(abs, "dist"), artifacts, sums)

	rep.Checks = []g4Check{
		checkSBOM(abs, artifacts),
		checkCosign(abs, artifacts),
		checkProvenance(abs, meta, artifacts, sums, metaErr),
		checkInstaller(abs, meta, artifacts),
		checkDependencies(abs),
		checkVulnerabilities(abs),
	}
	// Artifact inventory/hash failures are prerequisites for SBOM/cosign/provenance;
	// surface them in every item that depends on a stable artifact set.
	if artifactErr != nil || sumErr != nil || hashErr != nil {
		detail := "artifact inventory or SHA256SUMS is invalid"
		for i := range rep.Checks {
			switch rep.Checks[i].Item {
			case "SBOM", "cosign", "provenance":
				if rep.Checks[i].OK {
					rep.Checks[i].OK = false
					rep.Checks[i].Detail = detail
				}
			}
		}
	}
	if metaErr != nil {
		for i := range rep.Checks {
			rep.Checks[i].OK = false
			if rep.Checks[i].Detail == "" {
				rep.Checks[i].Detail = metaErr.Error()
			}
		}
	}
	rep.OK = true
	for _, c := range rep.Checks {
		if !c.OK {
			rep.OK = false
			break
		}
	}
	return rep, nil
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func readReleaseMeta(root string) (releaseMeta, error) {
	var m releaseMeta
	raw, err := os.ReadFile(filepath.Join(root, "meta.json"))
	if err != nil {
		return m, fmt.Errorf("meta.json is required: %w", err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("meta.json is not valid JSON: %w", err)
	}
	if strings.TrimSpace(m.Tag) == "" || strings.TrimSpace(m.Commit) == "" {
		return m, errors.New("meta.json must name tag and commit")
	}
	if !strings.HasPrefix(m.WorkflowRunURL, "https://github.com/") {
		return m, errors.New("meta.json workflowRunUrl must be a GitHub Actions run URL, not a local build")
	}
	if _, err := time.Parse(time.RFC3339, m.BuiltAt); err != nil {
		return m, fmt.Errorf("meta.json builtAt must be RFC3339: %w", err)
	}
	versionRaw, err := os.ReadFile(filepath.Join(root, "build", "version.txt"))
	if err != nil {
		return m, fmt.Errorf("build/version.txt is required: %w", err)
	}
	versionText := string(versionRaw)
	if !strings.Contains(versionText, m.Tag) || !strings.Contains(versionText, m.Commit) {
		return m, errors.New("build/version.txt does not contain the tag and commit from meta.json")
	}
	return m, nil
}

func listArtifacts(dist string) ([]string, error) {
	entries, err := os.ReadDir(dist)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || e.Name() == "SHA256SUMS" {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, errors.New("dist/ contains no artifacts")
	}
	return out, nil
}

func readChecksums(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields[0]) != 64 {
			return nil, fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		name := strings.TrimPrefix(fields[1], "*")
		out[filepath.Base(name)] = strings.ToLower(fields[0])
	}
	if len(out) == 0 {
		return nil, errors.New("SHA256SUMS is empty")
	}
	return out, nil
}

func verifyArtifactHashes(dist string, artifacts []string, sums map[string]string) error {
	if len(artifacts) == 0 {
		return errors.New("no artifacts to hash")
	}
	for _, name := range artifacts {
		want, ok := sums[name]
		if !ok {
			return fmt.Errorf("%s has no SHA256SUMS entry", name)
		}
		raw, err := os.ReadFile(filepath.Join(dist, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			return fmt.Errorf("%s hash mismatch: got %s want %s", name, got, want)
		}
	}
	return nil
}

func checkSBOM(root string, artifacts []string) g4Check {
	c := g4Check{Item: "SBOM"}
	if err := requireJSONArray(filepath.Join(root, "sbom", "source.spdx.json"), "packages"); err != nil {
		c.Detail = "source SPDX SBOM: " + err.Error()
		return c
	}
	if err := requireJSONArray(filepath.Join(root, "sbom", "source.cdx.json"), "components"); err != nil {
		c.Detail = "source CycloneDX SBOM: " + err.Error()
		return c
	}
	if len(artifacts) == 0 {
		c.Detail = "no artifacts to bind per-artifact SBOMs to"
		return c
	}
	for _, name := range artifacts {
		if err := requireJSONArray(filepath.Join(root, "sbom", name+".spdx.json"), "packages"); err != nil {
			c.Detail = fmt.Sprintf("%s: %v", name, err)
			return c
		}
	}
	c.OK = true
	c.Detail = fmt.Sprintf("source SPDX/CDX + %d per-artifact SBOMs", len(artifacts))
	return c
}

func requireJSONArray(path, key string) error {
	var obj map[string]json.RawMessage
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	arr, ok := obj[key]
	if !ok {
		return fmt.Errorf("missing %q", key)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(arr, &items); err != nil || len(items) == 0 {
		return fmt.Errorf("%q must be a non-empty array", key)
	}
	return nil
}

func checkCosign(root string, artifacts []string) g4Check {
	c := g4Check{Item: "cosign"}
	if len(artifacts) == 0 {
		c.Detail = "no artifacts to sign"
		return c
	}
	for _, name := range artifacts {
		bundle := filepath.Join(root, "sig", name+".sigstore.json")
		if err := requireSigstoreBundle(bundle); err != nil {
			c.Detail = fmt.Sprintf("%s signature bundle: %v", name, err)
			return c
		}
		attest := filepath.Join(root, "sig", "attest", name+".sigstore.json")
		if err := requireSigstoreBundle(attest); err != nil {
			c.Detail = fmt.Sprintf("%s SBOM attestation: %v", name, err)
			return c
		}
	}
	c.OK = true
	c.Detail = fmt.Sprintf("%d signature bundles + %d SBOM attestations", len(artifacts), len(artifacts))
	return c
}

func requireSigstoreBundle(path string) error {
	var obj map[string]json.RawMessage
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("not valid JSON: %w", err)
	}
	for _, key := range []string{"mediaType", "verificationMaterial", "messageSignature", "base64Signature"} {
		if _, ok := obj[key]; ok {
			return nil
		}
	}
	return errors.New("not shaped like a Sigstore bundle (mediaType/verificationMaterial/messageSignature missing)")
}

func isWindowsChain(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".msi") || strings.HasSuffix(lower, ".sys") ||
		strings.HasSuffix(lower, ".cat") || strings.HasSuffix(lower, ".inf")
}

func checkProvenance(root string, meta releaseMeta, artifacts []string, sums map[string]string, metaErr error) g4Check {
	c := g4Check{Item: "provenance"}
	if metaErr != nil {
		c.Detail = metaErr.Error()
		return c
	}
	var core, windows []string
	for _, name := range artifacts {
		if isWindowsChain(name) {
			windows = append(windows, name)
		} else {
			core = append(core, name)
		}
	}
	if err := validateProvenance(filepath.Join(root, "provenance.intoto.jsonl"), core, sums); err != nil {
		c.Detail = "runtime provenance: " + err.Error()
		return c
	}
	if len(windows) > 0 {
		// The MSI/driver chain is built and signed on a different (WDK/WHCP)
		// pipeline, so it carries its own SLSA statement. The gate requires both
		// statements rather than pretending one build produced both.
		if err := validateProvenance(filepath.Join(root, "provenance-windows.intoto.jsonl"), windows, sums); err != nil {
			c.Detail = "Windows installer provenance: " + err.Error()
			return c
		}
	}
	c.OK = true
	c.Detail = fmt.Sprintf("runtime provenance binds %d artifacts; Windows chain binds %d (commit %s)", len(core), len(windows), meta.Commit)
	return c
}

func validateProvenance(path string, artifacts []string, sums map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s is required", filepath.Base(path))
	}
	var stmt provenanceStatement
	line := ""
	for _, candidate := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(candidate) != "" {
			line = candidate
			break
		}
	}
	if line == "" {
		return fmt.Errorf("%s is empty", filepath.Base(path))
	}
	if err := json.Unmarshal([]byte(line), &stmt); err != nil {
		return fmt.Errorf("not valid in-toto JSON: %w", err)
	}
	if !strings.Contains(strings.ToLower(stmt.Type), "in-toto") || !strings.Contains(strings.ToLower(stmt.PredicateType), "slsa") {
		return errors.New("must be an in-toto SLSA statement")
	}
	if len(stmt.Subject) == 0 {
		return errors.New("has no subjects")
	}
	for _, name := range artifacts {
		want := sums[name]
		found := false
		for _, s := range stmt.Subject {
			if filepath.Base(s.Name) == name && strings.EqualFold(s.Digest["sha256"], want) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s is not bound by a subject digest", name)
		}
	}
	return nil
}

func checkInstaller(root string, meta releaseMeta, artifacts []string) g4Check {
	c := g4Check{Item: "安装包/驱动签名"}
	need := map[string]bool{"msi": false, "sys": false, "cat": false, "inf": false}
	for _, name := range artifacts {
		lower := strings.ToLower(name)
		switch {
		case strings.HasSuffix(lower, ".msi"):
			need["msi"] = true
		case strings.HasSuffix(lower, ".sys"):
			need["sys"] = true
		case strings.HasSuffix(lower, ".cat"):
			need["cat"] = true
		case strings.HasSuffix(lower, ".inf"):
			need["inf"] = true
		}
	}
	for kind, ok := range need {
		if !ok {
			c.Detail = fmt.Sprintf("dist/ is missing a .%s artifact; a G4 release must ship the Windows installer and driver chain", kind)
			return c
		}
	}
	for _, path := range []string{
		filepath.Join(root, "driver", "build.log"),
		filepath.Join(root, "driver", "infverif.txt"),
		filepath.Join(root, "driver", "sign", "signtool.txt"),
		filepath.Join(root, "msi", "signtool.txt"),
		filepath.Join(root, "provenance-windows.intoto.jsonl"),
	} {
		if err := requireNonEmpty(path); err != nil {
			c.Detail = err.Error()
			return c
		}
	}
	if meta.Tag != "" {
		raw, err := os.ReadFile(filepath.Join(root, "changelog", "CHANGELOG.md"))
		if err != nil || !strings.Contains(string(raw), meta.Tag) {
			c.Detail = "changelog/CHANGELOG.md must contain a section for " + meta.Tag
			return c
		}
	}
	c.OK = true
	c.Detail = "MSI + driver .sys/.cat/.inf + signtool/InfVerif evidence + changelog + Windows provenance"
	return c
}

func requireNonEmpty(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s is required", path)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return fmt.Errorf("%s is empty", path)
	}
	return nil
}

func checkDependencies(root string) g4Check {
	c := g4Check{Item: "依赖锁定"}
	if err := requireNonEmpty(filepath.Join(root, "deps", "go.mod")); err != nil {
		c.Detail = err.Error()
		return c
	}
	tidy, err := os.ReadFile(filepath.Join(root, "deps", "go-mod-tidy-diff.txt"))
	if err != nil {
		c.Detail = "deps/go-mod-tidy-diff.txt is required"
		return c
	}
	if strings.TrimSpace(string(tidy)) != "" {
		c.Detail = "go mod tidy -diff produced output; go.mod/go.sum are not locked"
		return c
	}
	verify, err := os.ReadFile(filepath.Join(root, "deps", "go-mod-verify.txt"))
	if err != nil {
		c.Detail = "deps/go-mod-verify.txt is required"
		return c
	}
	if strings.Contains(strings.ToLower(string(verify)), "mismatch") || strings.Contains(strings.ToLower(string(verify)), "missing") {
		c.Detail = "go mod verify reported a problem"
		return c
	}
	list, err := os.ReadFile(filepath.Join(root, "deps", "go-list.txt"))
	if err != nil || strings.TrimSpace(string(list)) == "" {
		c.Detail = "deps/go-list.txt is required"
		return c
	}
	lines := 0
	for _, line := range strings.Split(string(list), "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	if lines > 1 {
		if _, err := os.Stat(filepath.Join(root, "deps", "go.sum")); err != nil {
			c.Detail = "go list -m all contains external modules but deps/go.sum is absent"
			return c
		}
	}
	c.OK = true
	c.Detail = "go mod tidy -diff empty, go mod verify clean, go.sum present when required"
	return c
}

func checkVulnerabilities(root string) g4Check {
	c := g4Check{Item: "漏洞扫描"}
	govuln, err := os.ReadFile(filepath.Join(root, "vuln", "govulncheck.txt"))
	if err != nil {
		c.Detail = "vuln/govulncheck.txt is required"
		return c
	}
	if strings.Contains(string(govuln), "Vulnerability #") || strings.Contains(string(govuln), "Vulnerability affecting your code") {
		c.Detail = "govulncheck found a reachable vulnerability"
		return c
	}
	grypeRaw, err := os.ReadFile(filepath.Join(root, "vuln", "grype.json"))
	if err != nil {
		c.Detail = "vuln/grype.json is required"
		return c
	}
	var grype struct {
		Matches []struct {
			Vulnerability struct {
				Severity string `json:"severity"`
				Fix      struct {
					State string `json:"state"`
				} `json:"fix"`
			} `json:"vulnerability"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(grypeRaw, &grype); err != nil {
		c.Detail = "vuln/grype.json is not valid JSON: " + err.Error()
		return c
	}
	for _, m := range grype.Matches {
		sev := strings.ToLower(m.Vulnerability.Severity)
		if sev == "critical" || (sev == "high" && strings.EqualFold(m.Vulnerability.Fix.State, "fixed")) {
			c.Detail = fmt.Sprintf("grype found a blocking %s vulnerability with a fix", m.Vulnerability.Severity)
			return c
		}
	}
	if err := checkGitleaks(filepath.Join(root, "vuln")); err != nil {
		c.Detail = err.Error()
		return c
	}
	c.OK = true
	c.Detail = "govulncheck clean, no blocking grype finding, gitleaks clean"
	return c
}

func checkGitleaks(dir string) error {
	for _, name := range []string{"gitleaks.json", "gitleaks.sarif"} {
		path := filepath.Join(dir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(raw)) == "" {
			return fmt.Errorf("%s is empty", path)
		}
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) == nil {
			if len(arr) > 0 {
				return errors.New("gitleaks reported findings")
			}
			return nil
		}
		var obj struct {
			Results []json.RawMessage `json:"results"`
		}
		if json.Unmarshal(raw, &obj) == nil {
			if len(obj.Results) > 0 {
				return errors.New("gitleaks reported findings")
			}
			return nil
		}
	}
	return errors.New("vuln/gitleaks.json or vuln/gitleaks.sarif is required")
}
