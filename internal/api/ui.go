package api

import (
	_ "embed"
	"io"
	"net/http"
)

// The dashboard is three embedded static files: no build step, no CDN, no session
// data in the HTML. It is served without authentication because it contains nothing
// secret - every number it shows comes from an authenticated API call the browser
// makes afterwards.
//
//go:embed ui/index.html
var uiIndexHTML string

//go:embed ui/app.css
var uiAppCSS string

//go:embed ui/app.js
var uiAppJS string

// uiCSP is stricter than the API's policy: the page needs its own script and
// stylesheet, and nothing else. No inline script, no eval, no external origin, and
// no framing.
const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; manifest-src 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// registerUIRoutes mounts the dashboard on the same mux as the API, outside the
// authenticated chain: the HTML, CSS and JS are static assets, and the data they
// display is fetched from /api/v1/traffic with the operator's own session.
func (s *Server) registerUIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /ui", s.serveUIAsset(uiIndexHTML, "text/html; charset=utf-8"))
	mux.HandleFunc("GET /ui/", s.serveUIAsset(uiIndexHTML, "text/html; charset=utf-8"))
	mux.HandleFunc("GET /ui/app.css", s.serveUIAsset(uiAppCSS, "text/css; charset=utf-8"))
	mux.HandleFunc("GET /ui/app.js", s.serveUIAsset(uiAppJS, "text/javascript; charset=utf-8"))
}

func (s *Server) serveUIAsset(body, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", contentType)
		// Override the API's JSON-only policy: this page legitimately needs its own
		// same-origin script and stylesheet.
		h.Set("Content-Security-Policy", uiCSP)
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		_, _ = io.WriteString(w, body)
	}
}
