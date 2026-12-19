package sbxhttp

import (
	"io"
	"sync"
	"time"
)

// The H2 ping and socket write timers cannot see DATA waiting for flow
// credit. Watch one bounded chunk at a time. An empty stream has no expiry.
// A running timer is reused across chunks without resetting it on every write.
type directProgress struct {
	mu      sync.Mutex
	limit   time.Duration
	abort   func()
	due     time.Time
	timer   *time.Timer
	stopped bool
}

func (w *directProgress) begin() {
	if w.limit <= 0 {
		return
	}
	w.mu.Lock()
	if !w.stopped {
		w.due = time.Now().Add(w.limit)
		if w.timer == nil {
			w.timer = time.AfterFunc(w.limit, w.check)
		}
	}
	w.mu.Unlock()
}

func (w *directProgress) end() {
	if w.limit <= 0 {
		return
	}
	w.mu.Lock()
	w.due = time.Time{}
	w.mu.Unlock()
}

func (w *directProgress) check() {
	w.mu.Lock()
	if w.stopped || w.due.IsZero() {
		w.timer = nil
		w.mu.Unlock()
		return
	}
	if left := time.Until(w.due); left > 0 {
		w.timer.Reset(left)
		w.mu.Unlock()
		return
	}
	w.stopped = true
	w.timer = nil
	w.mu.Unlock()
	w.abort()
}

func (w *directProgress) stop() {
	w.mu.Lock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	w.mu.Unlock()
}

// The single H2 request-body consumer calls Read again only after handing
// the previous chunk to the transport. Arm after a nonempty read, so even
// the last chunk before a quiet period is covered. Never replay POST data.
type directUpload struct {
	io.ReadCloser
	progress *directProgress
}

func (u *directUpload) Read(p []byte) (int, error) {
	u.progress.end()
	n, err := u.ReadCloser.Read(p)
	if n > 0 && err == nil {
		u.progress.begin()
	}
	return n, err
}

func (u *directUpload) Close() error {
	u.progress.stop()
	return u.ReadCloser.Close()
}
