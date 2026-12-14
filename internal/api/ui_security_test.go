package api

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// inlineEventHandler matches an HTML event attribute (onclick=, onload=, ...).
// The dashboard ships under a CSP with no 'unsafe-inline', so such an attribute
// is dead code at best and a sign that behaviour escaped app.js at worst.
var inlineEventHandler = regexp.MustCompile(`(?is)\son[a-z]+\s*=`)

// TestDashboardHasNoInlineHandlers guards F-07 in docs/audit-2026-12-02.md: the
// CSP forbids inline script, so a close button written as onclick="closeDetail()"
// silently does nothing. All behaviour lives in app.js.
func TestDashboardHasNoInlineHandlers(t *testing.T) {
	if m := inlineEventHandler.FindString(uiIndexHTML); m != "" {
		t.Fatalf("index.html contains an inline event handler %q; bind it in app.js instead", strings.TrimSpace(m))
	}
	if strings.Contains(strings.ToLower(uiIndexHTML), "javascript:") {
		t.Fatal("index.html contains a javascript: URL")
	}
	if !strings.Contains(uiIndexHTML, `<script src="/ui/app.js" defer></script>`) {
		t.Fatal("index.html must load exactly the same-origin app.js with defer")
	}
	if strings.Count(uiIndexHTML, "<script") != 1 {
		t.Fatalf("index.html has %d script tags; the CSP permits one same-origin script", strings.Count(uiIndexHTML, "<script"))
	}
}

// TestDashboardUsesNoHTMLSinks is the source-level half of the XSS rule: the
// dossier says every server string is written with textContent. A stray
// innerHTML assignment would silently turn a hostname or rule id into markup, so
// the build checks for the sink itself, not only for its consequences.
func TestDashboardUsesNoHTMLSinks(t *testing.T) {
	sink := regexp.MustCompile(`(?i)\.(innerHTML|outerHTML|insertAdjacentHTML)\s*=|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\(`)
	if m := sink.FindString(uiAppJS); m != "" {
		t.Fatalf("app.js contains an HTML/script sink %q; use textContent or createElement", m)
	}
}

// TestDashboardAssetsCarryHardenedHeaders pins the response policy of the
// embedded assets: the page may run only its own script and stylesheet, may not
// be framed, and is never cached (a stale console after an upgrade is its own
// incident).
func TestDashboardAssetsCarryHardenedHeaders(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		body        string
		contentType string
	}{
		{uiIndexHTML, "text/html; charset=utf-8"},
		{uiAppCSS, "text/css; charset=utf-8"},
		{uiAppJS, "text/javascript; charset=utf-8"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/ui", nil)
		s.serveUIAsset(tc.body, tc.contentType)(rec, req)

		if got := rec.Header().Get("Content-Type"); got != tc.contentType {
			t.Errorf("content type = %q, want %q", got, tc.contentType)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if csp != uiCSP {
			t.Errorf("CSP = %q, want %q", csp, uiCSP)
		}
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("CSP is missing %q", want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") {
			t.Error("CSP allows inline script or style")
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
		}
	}
}

// TestSecurityHeadersBaseline pins the browser-side floor applied to every
// response, including the API's JSON-only CSP and the capability denials.
func TestSecurityHeadersBaseline(t *testing.T) {
	s := &Server{}
	h := s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ops/summary", nil))

	want := map[string]string{
		"Strict-Transport-Security":         "max-age=63072000; includeSubDomains",
		"Content-Security-Policy":           "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
		"X-Content-Type-Options":            "nosniff",
		"X-Frame-Options":                   "DENY",
		"Referrer-Policy":                   "no-referrer",
		"Cache-Control":                     "no-store",
		"Cross-Origin-Resource-Policy":      "same-origin",
		"Cross-Origin-Opener-Policy":        "same-origin",
		"X-Permitted-Cross-Domain-Policies": "none",
		"X-Robots-Tag":                      "noindex, nofollow",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if pp := rec.Header().Get("Permissions-Policy"); !strings.Contains(pp, "camera=()") || !strings.Contains(pp, "geolocation=()") {
		t.Errorf("Permissions-Policy = %q, want camera and geolocation denied", pp)
	}
}
