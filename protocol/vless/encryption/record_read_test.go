package encryption

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

type recordReadSource struct {
	net.Conn
	r *bytes.Reader
}

func (s recordReadSource) Read(b []byte) (int, error) { return s.r.Read(b) }

func recordReadPair(t *testing.T, aes bool, first, second []byte, edit func([]byte) []byte) (*CommonConn, *bytes.Reader) {
	t.Helper()
	var b bytes.Buffer
	key, tx, rx := []byte("test"), []byte("tx"), []byte("rx")
	send, err := deriveCommon(recordWriter{write: b.Write}, aes, key, tx, rx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{first, second} {
		if n, err := send.Write(p); err != nil || n != len(p) {
			t.Fatalf("write failed %d %v", n, err)
		}
	}
	wire := b.Bytes()
	if edit != nil {
		wire = edit(wire)
	}
	reader := bytes.NewReader(wire)
	recv, err := deriveCommon(recordReadSource{r: reader}, aes, key, rx, tx)
	if err != nil {
		t.Fatal(err)
	}
	return recv, reader
}

func TestRecordReadInPlaceAndRemainder(t *testing.T) {
	for _, aes := range []bool{true, false} {
		a, b := bytes.Repeat([]byte{0xa5}, maxRecordPlaintext), []byte("split over three reads")
		recv, src := recordReadPair(t, aes, a, b, nil)
		p := make([]byte, recordWireSize)
		n, err := recv.Read(p)
		if err != nil || !bytes.Equal(a, p[:n]) || recv.rawInput.Cap() != 0 || src.Len() != len(b)+21 {
			t.Fatalf("in-place read or record boundary failed, aes=%v n=%d err=%v remaining=%d", aes, n, err, src.Len())
		}
		var dst bytes.Buffer
		for dst.Len() < len(b) {
			n, err = recv.Read(p[:8])
			if n == 0 || err != nil {
				t.Fatalf("remainder failed: %d %v", n, err)
			}
			dst.Write(p[:n])
		}
		if !bytes.Equal(dst.Bytes(), b) || src.Len() != 0 {
			t.Fatal("incorrect buffered read")
		}
	}
}

func TestRecordReadFailureIsTerminal(t *testing.T) {
	for _, aes := range []bool{true, false} {
		for _, edit := range []func([]byte) []byte{
			func(p []byte) []byte { p[21] ^= 1; return p }, // invalid first tag
			func(p []byte) []byte { p[0] = 0; return p },
			func(p []byte) []byte { return p[:3] },
			func(p []byte) []byte { return p[:7] },
		} {
			c, src := recordReadPair(t, aes, []byte{1}, []byte{2}, edit)
			n, err := c.Read(make([]byte, 32))
			if n != 0 || err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("bad error: n=%d err=%v", n, err)
			}
			unread := src.Len()
			if n, again := c.Read(make([]byte, 1)); n != 0 || again != err || unread != src.Len() {
				t.Fatal("read continued after terminal error")
			}
		}
	}
}
