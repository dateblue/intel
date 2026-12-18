package hysteria2

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestBandwidthBytesPerSecond(t *testing.T) {
	for _, tc := range []struct {
		up, down      int
		send, receive uint64
	}{
		{0, 0, 0, 0},
		{100, 600, 12500000, 75000000},
		{0, 40000, 0, 5000000000}, // The conversion must not overflow a 32-bit int.
	} {
		send, receive, err := bandwidthBytesPerSecond(tc.up, tc.down)
		if err != nil || send != tc.send || receive != tc.receive {
			t.Fatalf("bandwidth (%d, %d): got (%d, %d, %v)", tc.up, tc.down, send, receive, err)
		}
	}
	maxMbps := int64(math.MaxInt64 / 125000)
	if maxMbps <= math.MaxInt {
		send, _, err := bandwidthBytesPerSecond(int(maxMbps), 0)
		if err != nil || send != uint64(maxMbps)*125000 {
			t.Fatalf("max bandwidth: got (%d, %v)", send, err)
		}
		for _, field := range []string{"up_mbps", "down_mbps"} {
			up, down := int(maxMbps+1), 0
			if field == "down_mbps" {
				up, down = down, up
			}
			_, _, err := bandwidthBytesPerSecond(up, down)
			if err == nil || !strings.Contains(err.Error(), field) {
				t.Fatalf("expected %s overflow error, got %v", field, err)
			}
		}
	}
}

func TestNegativeBandwidthRejectedAtSetup(t *testing.T) {
	in := option.Hysteria2InboundOptions{UpMbps: -1}
	in.TLS = &option.InboundTLSOptions{Enabled: true}
	if _, err := NewInbound(t.Context(), nil, nil, "test", in); err == nil || !strings.Contains(err.Error(), "up_mbps") {
		t.Fatalf("expected inbound up_mbps error, got %v", err)
	}
	out := option.Hysteria2OutboundOptions{DownMbps: -1}
	out.TLS = &option.OutboundTLSOptions{Enabled: true}
	if _, err := NewOutbound(t.Context(), nil, nil, "test", out); err == nil || !strings.Contains(err.Error(), "down_mbps") {
		t.Fatalf("expected outbound down_mbps error, got %v", err)
	}
}

func TestStaticMasquerade(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{C.Hysterai2MasqueradeTypeFile, C.Hysterai2MasqueradeTypeString} {
		t.Run(kind, func(t *testing.T) {
			h, err := newMasqueradeHandler(t.Context(), &option.Hysteria2Masquerade{
				Type:          kind,
				FileOptions:   option.Hysteria2MasqueradeFile{Directory: dir},
				StringOptions: option.Hysteria2MasqueradeString{Content: "hello"},
			})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodConnect, "example.org:443", nil))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("CONNECT returned %d", rec.Code)
			}
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hello.txt", nil))
			if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
				t.Fatalf("GET returned %d %q", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestStringMasqueradeHeadersBeforeStatus(t *testing.T) {
	h, err := newMasqueradeHandler(t.Context(), &option.Hysteria2Masquerade{
		Type: C.Hysterai2MasqueradeTypeString,
		StringOptions: option.Hysteria2MasqueradeString{
			StatusCode: http.StatusNotFound,
			Headers:    badoption.HTTPHeader{"X-Test": {"one", "two"}},
			Content:    "missing",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	response := rec.Result()
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound || rec.Body.String() != "missing" ||
		!slices.Equal(response.Header.Values("X-Test"), []string{"one", "two"}) {
		t.Fatalf("unexpected committed response: %d %v %q", response.StatusCode, response.Header, rec.Body.String())
	}
}

func TestNonStaticMasqueradeUnchanged(t *testing.T) {
	if h, err := newMasqueradeHandler(t.Context(), nil); err != nil || h != nil {
		t.Fatalf("disabled masquerade returned %T, %v", h, err)
	}
	h, err := newMasqueradeHandler(t.Context(), &option.Hysteria2Masquerade{
		Type:         C.Hysterai2MasqueradeTypeProxy,
		ProxyOptions: option.Hysteria2MasqueradeProxy{URL: "https://example.org"},
	})
	if _, ok := h.(*httputil.ReverseProxy); !ok || err != nil {
		t.Fatalf("proxy masquerade returned %T, %v", h, err)
	}
}

func TestHY2RejectMissingOrDuplicatePassword(t *testing.T) {
	for _, users := range [][]option.Hysteria2User{
		{{Password: ""}}, {{Name: "a", Password: "sensitive"}, {Name: "b", Password: "sensitive"}},
	} {
		if err := validateHY2Users(users); err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("expected a credential-free error")
		}
	}
	if err := validateHY2Users([]option.Hysteria2User{{Password: "one"}, {Password: "two"}}); err != nil {
		t.Fatal(err)
	}
}

func TestHY2NoCredentialsToMasquerade(t *testing.T) {
	h, err := newMasqueradeHandler(t.Context(), &option.Hysteria2Masquerade{
		Type:         C.Hysterai2MasqueradeTypeProxy,
		ProxyOptions: option.Hysteria2MasqueradeProxy{URL: "https://example.org", RewriteHost: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := httptest.NewRequest(http.MethodPost, "https://hysteria/auth", nil)
	in.Trailer = make(http.Header)
	in.Header.Set("Accept", "text/plain")
	keys := []string{"Hysteria-Auth", "Hysteria-CC-RX", "Hysteria-Padding", "Hysteria-UDP", "Proxy-Authorization"}
	for _, k := range keys {
		in.Header.Set(k, "sensitive")
		in.Trailer.Set(k, "sensitive")
	}
	out := in.Clone(t.Context())
	h.(*httputil.ReverseProxy).Rewrite(&httputil.ProxyRequest{In: in, Out: out})
	for _, k := range keys {
		if out.Header.Get(k) != "" || out.Trailer.Get(k) != "" || in.Header.Get(k) != "sensitive" {
			t.Fatalf("header handling for %s", k)
		}
	}
	if out.URL.Host != "example.org" || out.Header.Get("Accept") != "text/plain" {
		t.Fatal("lost normal proxy settings")
	}
}

func TestHY2RejectInvalidMasquerade(t *testing.T) {
	for _, opt := range []*option.Hysteria2Masquerade{
		{Type: C.Hysterai2MasqueradeTypeString, StringOptions: option.Hysteria2MasqueradeString{StatusCode: 233}},
		{Type: C.Hysterai2MasqueradeTypeProxy, ProxyOptions: option.Hysteria2MasqueradeProxy{URL: "file:///not-a-web-host"}},
		{Type: C.Hysterai2MasqueradeTypeFile},
	} {
		if _, err := newMasqueradeHandler(t.Context(), opt); err == nil {
			t.Fatal("invalid masquerade accepted")
		}
	}
}
