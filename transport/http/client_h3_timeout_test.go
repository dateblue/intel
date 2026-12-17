//go:build with_quic

package http

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// Wait behind another dial to exercise the actual stream-opening budget
// without using an external QUIC server or changing the caller's deadline.
func TestHTTP3FallbackDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		fallback     bool
		budget, want time.Duration
	}{
		{"short", true, 4 * time.Second, 2 * time.Second},
		{"long", true, time.Minute, 5 * time.Second},
		{"no-parent-deadline", true, 0, 5 * time.Second},
		{"disabled", false, 8 * time.Second, 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				if tc.budget > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.budget)
					defer cancel()
				}
				c := http3ClientImpl{allowFallback: tc.fallback, dial: &dialOffer{done: make(chan struct{})}}
				start := time.Now()
				_, _, err := c.openStream(ctx, &http.Request{}, false, false)
				if time.Since(start) != tc.want || errors.Is(err, ErrHTTP3Unavailable) != tc.fallback || (tc.fallback && ctx.Err() != nil) || (!tc.fallback && !errors.Is(err, context.DeadlineExceeded)) {
					t.Fatalf("elapsed=%s error=%v parent=%v", time.Since(start), err, ctx.Err())
				}
			})
		})
	}
}
