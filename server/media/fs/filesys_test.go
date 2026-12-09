package fs

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tinode/chat/server/media"
)

// A web client served from another origin uploads and downloads through CORS:
// the preflight must allow the method, and the response must carry the origin.
func TestHeadersCORS(t *testing.T) {
	origins, err := media.ParseCORSAllow([]string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	fh := &fshandler{corsOrigins: origins}
	u, _ := url.Parse("http://localhost/v0/file/u/")
	const origin = "http://localhost:8093"

	preflight := http.Header{"Origin": {origin}}
	preflight.Set("Access-Control-Request-Method", "POST")
	h, _, err := fh.Headers(http.MethodOptions, u, preflight, false)
	if err != nil || h.Get("Access-Control-Allow-Origin") != origin {
		t.Fatalf("upload preflight: %v %v", h, err)
	}
	for _, m := range []string{"POST", "PUT", "HEAD", "OPTIONS"} {
		if !strings.Contains(h.Get("Access-Control-Allow-Methods"), m) {
			t.Errorf("upload preflight: %s not allowed: %q", m, h.Get("Access-Control-Allow-Methods"))
		}
	}
	// A download is served: its preflight allows GET, not POST.
	preflight.Set("Access-Control-Request-Method", "GET")
	if h, _, _ = fh.Headers(http.MethodOptions, u, preflight, true); !strings.Contains(h.Get("Access-Control-Allow-Methods"), "GET") || strings.Contains(h.Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("download preflight: %q", h.Get("Access-Control-Allow-Methods"))
	}

	// The upload itself carries the origin back, or the browser drops the response.
	h, _, err = fh.Headers(http.MethodPost, u, http.Header{"Origin": {origin}}, false)
	if err != nil || h.Get("Access-Control-Allow-Origin") != origin || h.Get("Vary") == "" {
		t.Errorf("upload response: %v %v", h, err)
	}

	// A request from an origin that is not allowed gets no CORS headers.
	narrow, err := media.ParseCORSAllow([]string{"https://app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	fh.corsOrigins = narrow
	if h, _, _ = fh.Headers(http.MethodPost, u, http.Header{"Origin": {"https://evil.example"}}, false); h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("disallowed origin allowed: %v", h)
	}
	if h, _, _ = fh.Headers(http.MethodOptions, u, preflight, false); h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("disallowed origin allowed in the preflight: %v", h)
	}
}
