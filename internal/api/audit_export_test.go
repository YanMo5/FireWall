package api

import (
	"bufio"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAuditExportIsNDJSONAndRoleGated(t *testing.T) {
	env := newTestEnv(t, nil)
	auditor := env.token("auditor")
	viewer := env.token("viewer")

	req, err := http.NewRequest(http.MethodGet, env.base+"/api/v1/audit/export?order=desc&limit=100", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+auditor)
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("content-type = %q, want application/x-ndjson", ct)
	}
	lines := 0
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row AuditEntry
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("export line is not JSON: %v (%s)", err, line)
		}
		if row.Seq == 0 {
			t.Fatalf("export row has no seq: %s", line)
		}
		lines++
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read export: %v", err)
	}
	if lines == 0 {
		t.Fatal("export returned no rows")
	}

	req, _ = http.NewRequest(http.MethodGet, env.base+"/api/v1/audit/export", nil)
	req.Header.Set("Authorization", "Bearer "+viewer)
	resp2, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("viewer export: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer export status = %d, want 403", resp2.StatusCode)
	}
}
