package encryption

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
)

type recordWriter struct {
	net.Conn
	write func([]byte) (int, error)
}

func (w recordWriter) Write(p []byte) (int, error) { return w.write(p) }

func TestWriteRecordWire(t *testing.T) {
	// Check the old record layout and nonce progression independently of Read.
	for _, useAES := range []bool{true, false} {
		var got, want bytes.Buffer
		writer := recordWriter{write: func(p []byte) (int, error) {
			return got.Write(p[:min(len(p), 701)]) // force short writes
		}}
		key, tx := []byte("test key"), []byte("tx")
		conn, err := deriveCommon(writer, useAES, key, tx, []byte("rx"))
		if err != nil {
			t.Fatal(err)
		}
		ref, err := newRecordAEAD(tx, key, useAES)
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, 1, 8191, 8192, 8193, 131073, 73} {
			p := bytes.Repeat([]byte{byte(size)}, size)
			if n, err := conn.Write(p); err != nil || n != size {
				t.Fatalf("write %d/%d: %v", n, size, err)
			}
			for len(p) > 0 {
				n := min(len(p), 8192)
				header := []byte{23, 3, 3, 0, 0}
				binary.BigEndian.PutUint16(header[3:], uint16(n+16))
				want.Write(header)
				want.Write(ref.seal(nil, p[:n], header))
				p = p[n:]
			}
			if !bytes.Equal(got.Bytes(), want.Bytes()) {
				t.Fatalf("wire mismatch for AES=%v and write size %d", useAES, size)
			}
			got.Reset()
			want.Reset()
		}
	}
}

func TestWriteReturnsCompletedPlaintext(t *testing.T) {
	calls := 0
	writer := recordWriter{write: func(p []byte) (int, error) {
		calls++
		if calls == 1 {
			return len(p), nil
		}
		return 1, io.ErrClosedPipe
	}}
	conn, err := deriveCommon(writer, true, []byte("test"), []byte("tx"), []byte("rx"))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write(make([]byte, 8193)); n != 8192 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
}

func BenchmarkWriteRecord(b *testing.B) {
	for _, size := range []int{8192, 131072} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			conn, err := deriveCommon(recordWriter{write: io.Discard.Write}, true, []byte("test"), []byte("tx"), []byte("rx"))
			if err != nil {
				b.Fatal(err)
			}
			p := make([]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				if n, err := conn.Write(p); err != nil || n != size {
					b.Fatalf("write %d/%d: %v", n, size, err)
				}
			}
		})
	}
}

type directRecordWriter struct{ recordWriter }

func (directRecordWriter) DirectRecordBatching() {}

func TestDirectRecordBatching(t *testing.T) {
	for _, aes := range []bool{true, false} {
		var legacy, batch bytes.Buffer
		calls := 0
		old := recordWriter{write: legacy.Write}
		fast := directRecordWriter{recordWriter{write: func(p []byte) (int, error) {
			calls++
			return batch.Write(p)
		}}}
		key, tx, rx := []byte("wire-test"), []byte("tx"), []byte("rx")
		one, err := deriveCommon(old, aes, key, tx, rx)
		if err != nil {
			t.Fatal(err)
		}
		many, err := deriveCommon(fast, aes, key, tx, rx)
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{1, 8192, 8193, 32767, 32768, 32769, 65536, 131073, 7} {
			calls = 0
			input := bytes.Repeat([]byte{byte(size)}, size)
			if n, e := one.Write(input); n != size || e != nil {
				t.Fatal(n, e)
			}
			if n, e := many.Write(input); n != size || e != nil {
				t.Fatal(n, e)
			}
			if !bytes.Equal(legacy.Bytes(), batch.Bytes()) || calls != (size+32767)/32768 {
				t.Fatalf("aes=%v size=%d calls=%d", aes, size, calls)
			}
		}
	}
}

func TestDirectPartialRecordFailure(t *testing.T) {
	calls := 0
	w := directRecordWriter{recordWriter{write: func(p []byte) (int, error) {
		calls++
		if calls == 1 {
			return 10, nil
		}
		return recordWireSize - 9, io.ErrClosedPipe
	}}}
	c, err := deriveCommon(w, true, []byte("test"), []byte("tx"), []byte("rx"))
	if err != nil {
		t.Fatal(err)
	}
	if n, e := c.Write(make([]byte, 32768)); n != 8192 || !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal(n, e)
	}
	if n, e := c.Write([]byte("late")); n != 0 || !errors.Is(e, io.ErrClosedPipe) || calls != 2 {
		t.Fatal(n, e, calls)
	}
}
