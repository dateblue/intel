package sniff

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestHTTPHostStopsAtHeaderBoundary(t *testing.T) {
	const body = "Host: body.invalid\r\n\r\n"
	for _, domain := range []string{"", "header.invalid"} {
		header := ""
		if domain != "" {
			header = "Host: " + domain + "\r\n"
		}
		request := fmt.Sprintf("POST / HTTP/1.0\r\n%sContent-Length: %d\r\n\r\n%s", header, len(body), body)
		var m adapter.InboundContext
		if err := HTTPHost(t.Context(), &m, strings.NewReader(request)); err != nil || m.Domain != domain {
			t.Fatalf("wrong domain %q, want %q: %v", m.Domain, domain, err)
		}
	}
}
