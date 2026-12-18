package libbox

import (
	"context"
	"testing"
	"time"
)

func TestStreamEndMayCloseSession(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &streamSession{ctx: ctx, cancel: cancel, closeDone: make(chan struct{})}
	done := make(chan struct{})
	new(CommandClient).receiveStream(s, func() func() {
		return func() { _ = s.Close(); close(done) }
	})
	select {
	case <-done:
		if ctx.Err() == nil {
			t.Fatal("session context still live")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reentrant close blocked the terminal callback")
	}
}
