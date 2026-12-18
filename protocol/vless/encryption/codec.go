// SPDX-License-Identifier: GPL-3.0-or-later
// Experimental VLESS Encryption (1-RTT/native) protocol implementation.
// Xray wire reference: XTLS/Xray-core proxy/vless/encryption.
package encryption

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const maxRecordPlaintext = 8192
const maxRecordCiphertext = 16640

// Pool only public headers and ciphertext. Keep the additional data separate
// from the destination passed to AEAD.Seal, including its five-byte prefix.
type recordOutput struct {
	header [5]byte
	frame  []byte
}

const recordWireSize = 5 + maxRecordPlaintext + 16

var recordOutputPool = sync.Pool{New: func() any { return &recordOutput{frame: make([]byte, 0, recordWireSize)} }}
var directOutputPool = sync.Pool{New: func() any { return &recordOutput{frame: make([]byte, 0, 4*recordWireSize)} }}

var maxNonce = [12]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}

type recordAEAD struct {
	aead  cipher.AEAD
	nonce [12]byte
}

func newRecordAEAD(context, secret []byte, useAES bool) (*recordAEAD, error) {
	key := make([]byte, 32)
	blake3.DeriveKey(key, string(context), secret)
	var a cipher.AEAD
	var err error
	if useAES {
		var block cipher.Block
		block, err = aes.NewCipher(key)
		if err == nil {
			a, err = cipher.NewGCM(block)
		}
	} else {
		a, err = chacha20poly1305.New(key)
	}
	if err != nil {
		return nil, err
	}
	return &recordAEAD{aead: a}, nil
}
func (r *recordAEAD) next() []byte {
	for i := 11; i >= 0; i-- {
		r.nonce[i]++
		if r.nonce[i] != 0 {
			break
		}
	}
	return r.nonce[:]
}
func (r *recordAEAD) seal(dst, plaintext, additional []byte) []byte {
	return r.aead.Seal(dst, r.next(), plaintext, additional)
}
func (r *recordAEAD) open(dst, ciphertext, additional []byte) ([]byte, error) {
	return r.aead.Open(dst, r.next(), ciphertext, additional)
}
func (r *recordAEAD) sealFixed(dst, plaintext, additional []byte) []byte {
	return r.aead.Seal(dst, maxNonce[:], plaintext, additional)
}
func (r *recordAEAD) openFixed(dst, ciphertext, additional []byte) ([]byte, error) {
	return r.aead.Open(dst, maxNonce[:], ciphertext, additional)
}

func writeAll(w io.Writer, b []byte) error {
	_, err := writeFull(w, b)
	return err
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return total, fmt.Errorf("invalid write length")
		}
		total += n
		b = b[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
func readAll(r io.Reader, b []byte) error { _, err := io.ReadFull(r, b); return err }

// CommonConn implements the Xray VLESS Encryption record wire format.
// It intentionally keeps an embedded net.Conn for Vision's underlying-link path.
// Callers must NOT use the underlying Conn directly unless the Vision protocol
// has negotiated an explicit bypass of the encryption record layer.
// Concurrent Write calls and concurrent Read calls are serialized separately.
type CommonConn struct {
	net.Conn
	tx, rx       *recordAEAD
	txMu, rxMu   sync.Mutex
	txErr, rxErr error
	rxHeader     [5]byte
	// Match the exact field types of Xray/sing-box-lx SPEC 105: Vision
	// reflectively accesses these unexported fields via the TLS registry.
	rawInput bytes.Buffer
	input    bytes.Reader
}

func (c *CommonConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.txErr != nil {
		return 0, c.txErr
	}
	// Only combine records from this one Write on an independent direct
	// carrier. No timer, no wire format change and no cross-session queue.
	pool := &recordOutputPool
	if len(b) > maxRecordPlaintext {
		if _, direct := c.Conn.(interface{ DirectRecordBatching() }); direct {
			pool = &directOutputPool
		}
	}
	out := pool.Get().(*recordOutput)
	defer pool.Put(out)
	header := out.header[:]
	header[0], header[1], header[2] = 23, 3, 3
	total := 0
	for len(b) > 0 {
		wire := out.frame[:0]
		plain := 0
		for len(b) > 0 && cap(wire)-len(wire) >= recordWireSize {
			n := min(len(b), maxRecordPlaintext)
			binary.BigEndian.PutUint16(header[3:], uint16(n+16))
			wire = append(wire, header...)
			wire = c.tx.seal(wire, b[:n], header)
			plain += n
			b = b[n:]
		}
		written, err := writeFull(c.Conn, wire)
		if err != nil {
			// A partial record breaks the byte stream. Never retry with
			// advanced nonces. Count only fully emitted records.
			c.txErr = err
			if written == len(wire) {
				return total + plain, err
			}
			return total + written/recordWireSize*maxRecordPlaintext, err
		}
		total += plain
	}
	return total, nil
}
func (c *CommonConn) Read(p []byte) (int, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if c.rxErr != nil {
		return 0, c.rxErr
	}
	if c.input.Len() > 0 {
		return c.input.Read(p)
	}
	header := c.rxHeader[:]
	if n, err := io.ReadFull(c.Conn, header); err != nil {
		// No bytes consumed: a read deadline can be reset and retried.
		// A truncated header cannot be recovered by treating its tail as a new one.
		if n != 0 {
			c.rxErr = err
		}
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != 23 || header[1] != 3 || header[2] != 3 || size < 17 || size > maxRecordCiphertext {
		c.rxErr = errors.New("invalid VLESS Encryption record header")
		return 0, c.rxErr
	}
	// Read exactly one complete record. Vision can switch to raw traffic
	// after it, so neither path may speculatively consume the next header.
	// Never retain caller memory beyond the call.
	inPlace := len(p) >= size
	var ciphertext []byte
	if inPlace {
		ciphertext = p[:size]
	} else {
		c.rawInput.Reset()
		c.rawInput.Grow(size)
		ciphertext = c.rawInput.AvailableBuffer()[:size]
	}
	if _, err := io.ReadFull(c.Conn, ciphertext); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		c.rxErr = err
		return 0, err
	}
	decoded, err := c.rx.open(ciphertext[:0], ciphertext, header)
	if err != nil {
		// An authentication failure is terminal, including on a subsequent Read.
		c.rxErr = err
		return 0, err
	}
	if inPlace {
		return len(decoded), nil
	}
	n := copy(p, decoded)
	if n < len(decoded) {
		c.input.Reset(decoded[n:])
	}
	return n, nil
}

func encryptLen(r *recordAEAD, n int) []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, uint16(n))
	return r.seal(nil, buf, nil)
}
func decryptLen(r *recordAEAD, in []byte) (int, error) {
	b, err := r.open(in[:0], in, nil)
	if err != nil {
		return 0, err
	}
	if len(b) != 2 {
		return 0, errors.New("invalid length ciphertext")
	}
	return int(binary.BigEndian.Uint16(b)), nil
}
