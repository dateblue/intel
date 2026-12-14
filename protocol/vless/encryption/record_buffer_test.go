package encryption

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestConsumedRecordIsNotVisionReadAhead(t *testing.T) {
	for _, aes := range []bool{true, false} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		deadline := time.Now().Add(4 * time.Second)
		if err := a.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := b.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		secret := []byte("test record key")
		left, err := deriveCommon(a, aes, secret, []byte("a"), []byte("b"))
		if err != nil {
			t.Fatal(err)
		}
		right, err := deriveCommon(b, aes, secret, []byte("b"), []byte("a"))
		if err != nil {
			t.Fatal(err)
		}
		want := bytes.Repeat([]byte("0123456789"), 1500)
		done := make(chan error, 1)
		go func() { _, e := left.Write(want); done <- e }()
		got := make([]byte, len(want))
		n, err := right.Read(got[:3])
		if err != nil || n != 3 {
			t.Fatal(n, err)
		}
		if right.rawInput.Len() != 0 || right.input.Len() != maxRecordPlaintext-3 {
			t.Fatalf("raw=%d remaining=%d", right.rawInput.Len(), right.input.Len())
		}
		if _, err = io.ReadFull(right, got[3:]); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) || right.input.Len() != 0 || right.rawInput.Len() != 0 {
			t.Fatal("bytes lost or repeated across record boundary")
		}
	}
}
