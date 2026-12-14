package registry

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidRegistry(t *testing.T) {
	for _, tt := range []struct {
		host  string
		valid bool
	}{
		{"registry.example", true}, {"localhost:5000", true}, {"registry.example.com:443", true},
		{"", false}, {"https://example.com", false}, {"example.com/path", false}, {"user@example.com", false}, {"example.com:bad", false},
	} {
		t.Run(tt.host, func(t *testing.T) {
			if got := validRegistry(tt.host); got != tt.valid {
				t.Fatalf("validRegistry(%q) = %t", tt.host, got)
			}
		})
	}
}

func TestInvalidNamespace(t *testing.T) {
	h := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, query := range []string{"ns=", "ns=foo%2Fbar", "ns=a.example&ns=b.example"} {
		r := httptest.NewRequest(http.MethodGet, "/v2/repo/manifests/tag?"+query, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d", query, w.Code)
		}
	}
}
