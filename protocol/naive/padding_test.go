package naive

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/sagernet/sing/common/uot"
)

func TestNaiveLastPadding(t *testing.T) {
	c := paddingConn{readPadding: paddingCount - 1}
	r := bytes.NewReader([]byte{0, 2, 3, 'a', 'b', 7, 8, 9, 'z'})
	if n, err := c.readWithPadding(r, nil); n != 0 || err != nil || r.Len() != 9 {
		t.Fatal("empty read consumed data")
	}
	for i, b := range []byte("abz") {
		var dst [1]byte
		n, err := c.readWithPadding(r, dst[:])
		if n != 1 || err != nil || dst[0] != b || c.readerReplaceable() != (i == 2) {
			t.Fatalf("byte %d: n=%d payload=%x replaceable=%v err=%v", i, n, dst, c.readerReplaceable(), err)
		}
	}
}

type partialNaiveHeader struct {
	first bool
	rest  *bytes.Reader
}

func (r *partialNaiveHeader) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		p[0] = 0
		return 1, os.ErrDeadlineExceeded
	}
	return r.rest.Read(p)
}
func TestNaivePartialAndEmptyFrame(t *testing.T) {
	var c paddingConn
	r := &partialNaiveHeader{rest: bytes.NewReader([]byte{0, 2, 11, 12, 0, 1, 0, 'x'})}
	b := make([]byte, 16)
	if n, err := c.readWithPadding(r, b); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline lost: %d %v", n, err)
	}
	if n, err := c.readWithPadding(r, b); n != 1 || err != nil || b[0] != 'x' || c.readPadding != 2 {
		t.Fatalf("framing after retry: %d %v %x", n, err, b)
	}
}

type naiveShortWriter struct{}

func (naiveShortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestNaiveShortWrites(t *testing.T) {
	for _, k := range []int{0, paddingCount} {
		c := paddingConn{writePadding: k}
		if _, err := c.writeChunked(naiveShortWriter{}, []byte("payload")); !errors.Is(err, io.ErrShortWrite) || c.writePadding != k {
			t.Fatal("short write accepted")
		}
	}
}
func TestNaiveCONNECTPort(t *testing.T) {
	for _, s := range []string{"example.org:443", "[::1]:80", uot.MagicAddress + ":0", uot.LegacyMagicAddress + ":0"} {
		if _, ok := parseCONNECTDestination(s); !ok {
			t.Fatalf("rejected %q", s)
		}
	}
	for _, s := range []string{"example.org", "example.org:0", "example.org:-1", "example.org:65537", ":443", "u@example.org:80"} {
		if _, ok := parseCONNECTDestination(s); ok {
			t.Fatalf("accepted %q", s)
		}
	}
}
