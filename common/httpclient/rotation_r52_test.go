package httpclient

import (
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type r52Transport struct {
	fallback *versionFallback
	closed   bool
}

func (f *r52Transport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}
func (*r52Transport) CloseIdleConnections() {}
func (f *r52Transport) Close() error        { f.closed = true; return nil }

func TestR52RotationDrainsBodiesAndPreservesFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var created []*r52Transport
		m := &ManagedTransport{allowFallback: true, rotationInterval: time.Minute, cheapRebuild: true,
			factory: func(state *versionFallback) (innerTransport, error) {
				f := &r52Transport{fallback: state}
				created = append(created, f)
				return f, nil
			}}
		defer m.close()
		req, err := http.NewRequest(http.MethodGet, "https://loopback.invalid/", nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := m.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Minute)
		b, err := m.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if len(created) != 2 || created[0].closed || created[0].fallback == nil || created[0].fallback != created[1].fallback {
			t.Fatal("rotation interrupted an active body or lost the fallback cache")
		}
		_ = a.Body.Close()
		if !created[0].closed || created[1].closed {
			t.Fatal("wrong epoch released")
		}
		_ = b.Body.Close()
		m.Reset()
		if len(created) != 3 || created[1].fallback == created[2].fallback {
			t.Fatal("network switch retained fallback state")
		}
	})
}
