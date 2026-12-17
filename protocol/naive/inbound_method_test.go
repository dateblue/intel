package naive

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMissingResource(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		r := httptest.NewRequest(method, "https://example.invalid/", nil)
		w := httptest.NewRecorder()
		new(Inbound).ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || w.Header().Get("Proxy-Authenticate") != "" {
			t.Fatalf("%s: %d %v", method, w.Code, w.Header())
		}
	}
}
