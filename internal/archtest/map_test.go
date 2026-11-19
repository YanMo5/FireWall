package archtest

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fileMapPath is the index this test keeps honest. A map that lists files which
// no longer exist sends the next reader to a dead end; a map that misses a file
// the project actually contains is worse, because the reader concludes it is
// irrelevant.
const fileMapPath = "docs/file-map.md"

var (
	// mapRowRE matches the first cell of a row in a "### 3.x" table: a backticked
	// repo-relative path, optionally a glob such as `internal/policy/*_test.go`.
	mapRowRE    = regexp.MustCompile("^\\|\\s*`([^`]+)`\\s*\\|")
	mapSections = []string{"## 1. ", "## 2. ", "## 3. ", "## 4. ", "## 5. ", "## 6. ", "## 7. "}
	// mapSourceRoots are the trees whose files must all appear in the map.
	mapSourceRoots = []string{"cmd", "internal"}
	mapMinRows     = 60
)

// TestFileMapListsExistingFiles enforces both directions of docs/file-map.md:
//
//  1. every path the map shows in section 3 exists (globs must match at least
//     one file), so a rename or a deletion cannot leave a stale entry behind;
//  2. every .go file under cmd/ and internal/ is covered either literally or by
//     its package's *_test.go glob, so a new file cannot silently escape the map.
//
// Without (2) the map degrades into a snapshot of whatever the last editor
// remembered; without (1) it degrades into a wish list.
func TestFileMapListsExistingFiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, fileMapPath))
	if err != nil {
		t.Fatalf("read %s: %v", fileMapPath, err)
	}
	doc := string(raw)

	for _, section := range mapSections {
		if !strings.Contains(doc, section) {
			t.Errorf("missing section %q", section)
		}
	}

	body := sectionBetween(t, doc, "## 3. ", "## 4. ")
	literal := map[string]bool{} // paths listed one by one
	globbed := map[string]bool{} // per-package globs such as internal/policy/*_test.go
	checked := 0
	for i, line := range strings.Split(body, "\n") {
		m := mapRowRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		rel := m[1]
		if cells := strings.Split(line, "|"); len(cells) != 5 {
			t.Errorf("%s (section line %d): row has %d cells, want 3 (a bare pipe inside a cell breaks the table)", rel, i+1, len(cells)-2)
			continue
		}
		if strings.Contains(rel, "*") {
			matches, err := filepath.Glob(filepath.Join(moduleRoot, filepath.FromSlash(rel)))
			if err != nil {
				t.Errorf("%s (section line %d): bad glob: %v", rel, i+1, err)
				continue
			}
			if len(matches) == 0 {
				t.Errorf("%s (section line %d): glob matches no file; update the map", rel, i+1)
				continue
			}
			globbed[rel] = true
		} else {
			if _, err := os.Stat(filepath.Join(moduleRoot, filepath.FromSlash(rel))); err != nil {
				t.Errorf("%s (section line %d): does not exist; the map points at a dead end", rel, i+1)
				continue
			}
			literal[rel] = true
		}
		checked++
	}
	if checked < mapMinRows {
		t.Fatalf("section 3 lists %d paths, want at least %d: the map must cover the whole tree", checked, mapMinRows)
	}

	for _, root := range mapSourceRoots {
		err := filepath.WalkDir(filepath.Join(moduleRoot, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return fs.SkipDir
				}
				return nil
			}
			rel, relErr := filepath.Rel(moduleRoot, p)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			if strings.HasSuffix(rel, "_test.go") {
				// Tests are described per package; either the glob row or the file
				// itself has to be present.
				glob := path.Dir(rel) + "/*_test.go"
				if !globbed[glob] && !literal[rel] {
					t.Errorf("%s: section 3 has neither a %q row nor a row for this file", rel, glob)
				}
				return nil
			}
			if !literal[rel] {
				t.Errorf("%s exists but is not listed in %s section 3; an unlisted file reads as irrelevant", rel, fileMapPath)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}
