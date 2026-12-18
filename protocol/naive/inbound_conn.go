package naive

import (
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"os"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const paddingCount = 8

func generatePaddingHeader() string {
	paddingLen := rand.Intn(32) + 30
	padding := make([]byte, paddingLen)
	bits := rand.Uint64()
	for i := range 16 {
		padding[i] = "!#$()+<>?@[]^`{}"[bits&15]
		bits >>= 4
	}
	for i := 16; i < paddingLen; i++ {
		padding[i] = '~'
	}
	return string(padding)
}

type paddingConn struct {
	readHeader       [3]byte
	readHeaderN      int
	readPadding      int
	writePadding     int
	readRemaining    int
	paddingRemaining int
}

func (p *paddingConn) readWithPadding(reader io.Reader, buffer []byte) (n int, err error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	// Each of the first eight frames has a header, payload and padding.
	// Keep partial state across short reads, and never expose padding as data.
	for {
		if p.readRemaining > 0 {
			n, err = reader.Read(buffer[:min(p.readRemaining, len(buffer))])
			p.readRemaining -= n
			if err == io.EOF && (p.readRemaining > 0 || p.paddingRemaining > 0) {
				err = io.ErrUnexpectedEOF
			}
			return
		}
		if p.paddingRemaining > 0 {
			skipped, e := io.ReadFull(reader, buffer[:min(p.paddingRemaining, len(buffer))])
			p.paddingRemaining -= skipped
			if e == io.EOF {
				e = io.ErrUnexpectedEOF
			}
			if e != nil {
				return 0, e
			}
			continue
		}
		if p.readPadding >= paddingCount {
			return reader.Read(buffer)
		}
		got, e := io.ReadFull(reader, p.readHeader[p.readHeaderN:])
		p.readHeaderN += got
		if e != nil {
			if e == io.EOF && p.readHeaderN != 0 {
				e = io.ErrUnexpectedEOF
			}
			return 0, e
		}
		p.readHeaderN = 0
		p.readRemaining = int(binary.BigEndian.Uint16(p.readHeader[:2]))
		p.paddingRemaining = int(p.readHeader[2])
		p.readPadding++
	}
}

func writeNaiveFrame(writer io.Writer, frame []byte) error {
	n, err := writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (p *paddingConn) writeWithPadding(writer io.Writer, data []byte) (n int, err error) {
	if p.writePadding < paddingCount {
		paddingSize := rand.Intn(256)
		buffer := buf.NewSize(3 + len(data) + paddingSize)
		defer buffer.Release()
		header := buffer.Extend(3)
		binary.BigEndian.PutUint16(header, uint16(len(data)))
		header[2] = byte(paddingSize)
		common.Must1(buffer.Write(data))
		common.Must(buffer.WriteZeroN(paddingSize))
		err = writeNaiveFrame(writer, buffer.Bytes())
		if err != nil {
			return 0, err
		}
		p.writePadding++
		return len(data), nil
	}
	return writer.Write(data)
}

func (p *paddingConn) writeBufferWithPadding(writer io.Writer, buffer *buf.Buffer) error {
	if p.writePadding < paddingCount {
		bufferLen := buffer.Len()
		if bufferLen > 65535 {
			_, err := p.writeChunked(writer, buffer.Bytes())
			return err
		}
		paddingSize := rand.Intn(256)
		header := buffer.ExtendHeader(3)
		binary.BigEndian.PutUint16(header, uint16(bufferLen))
		header[2] = byte(paddingSize)
		common.Must(buffer.WriteZeroN(paddingSize))
		if err := writeNaiveFrame(writer, buffer.Bytes()); err != nil {
			return err
		}
		p.writePadding++
		return nil
	}
	return writeNaiveFrame(writer, buffer.Bytes())
}

func (p *paddingConn) writeChunked(writer io.Writer, data []byte) (n int, err error) {
	for len(data) > 0 {
		if p.writerReplaceable() {
			written, e := writer.Write(data)
			if e == nil && written != len(data) {
				e = io.ErrShortWrite
			}
			return n + written, e
		}
		var chunk []byte
		if len(data) > 65535 {
			chunk = data[:65535]
			data = data[65535:]
		} else {
			chunk = data
			data = nil
		}
		var written int
		written, err = p.writeWithPadding(writer, chunk)
		n += written
		if err != nil {
			return
		}
	}
	return
}

func (p *paddingConn) frontHeadroom() int {
	if p.writePadding < paddingCount {
		return 3
	}
	return 0
}

func (p *paddingConn) rearHeadroom() int {
	if p.writePadding < paddingCount {
		return 255
	}
	return 0
}

func (p *paddingConn) writerMTU() int {
	if p.writePadding < paddingCount {
		return 65535
	}
	return 0
}

func (p *paddingConn) readerReplaceable() bool {
	return p.readPadding == paddingCount && p.readRemaining == 0 && p.paddingRemaining == 0
}

func (p *paddingConn) writerReplaceable() bool {
	return p.writePadding == paddingCount
}

type naiveConn struct {
	net.Conn
	paddingConn
}

func (c *naiveConn) Read(p []byte) (n int, err error) {
	n, err = c.readWithPadding(c.Conn, p)
	return n, wrapError(err)
}

func (c *naiveConn) Write(p []byte) (n int, err error) {
	n, err = c.writeChunked(c.Conn, p)
	return n, wrapError(err)
}

func (c *naiveConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	err := c.writeBufferWithPadding(c.Conn, buffer)
	return wrapError(err)
}

func (c *naiveConn) FrontHeadroom() int      { return c.frontHeadroom() }
func (c *naiveConn) RearHeadroom() int       { return c.rearHeadroom() }
func (c *naiveConn) WriterMTU() int          { return c.writerMTU() }
func (c *naiveConn) Upstream() any           { return c.Conn }
func (c *naiveConn) ReaderReplaceable() bool { return c.readerReplaceable() }
func (c *naiveConn) WriterReplaceable() bool { return c.writerReplaceable() }

type naiveH2Conn struct {
	reader        io.Reader
	writer        io.Writer
	flush         func() error
	remoteAddress net.Addr
	paddingConn
}

func (c *naiveH2Conn) Read(p []byte) (n int, err error) {
	n, err = c.readWithPadding(c.reader, p)
	return n, wrapError(err)
}

func (c *naiveH2Conn) Write(p []byte) (n int, err error) {
	n, err = c.writeChunked(c.writer, p)
	if err == nil {
		err = c.flush()
	}
	return n, wrapError(err)
}

func (c *naiveH2Conn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	err := c.writeBufferWithPadding(c.writer, buffer)
	if err == nil {
		err = c.flush()
	}
	return wrapError(err)
}

func wrapError(err error) error {
	err = baderror.WrapH2(err)
	if WrapError != nil {
		err = WrapError(err)
	}
	return err
}

func (c *naiveH2Conn) Close() error {
	return common.Close(c.reader, c.writer)
}

func (c *naiveH2Conn) LocalAddr() net.Addr                { return M.Socksaddr{} }
func (c *naiveH2Conn) RemoteAddr() net.Addr               { return c.remoteAddress }
func (c *naiveH2Conn) SetDeadline(t time.Time) error      { return os.ErrInvalid }
func (c *naiveH2Conn) SetReadDeadline(t time.Time) error  { return os.ErrInvalid }
func (c *naiveH2Conn) SetWriteDeadline(t time.Time) error { return os.ErrInvalid }
func (c *naiveH2Conn) NeedAdditionalReadDeadline() bool   { return true }
func (c *naiveH2Conn) UpstreamReader() any                { return c.reader }
func (c *naiveH2Conn) UpstreamWriter() any                { return c.writer }
func (c *naiveH2Conn) FrontHeadroom() int                 { return c.frontHeadroom() }
func (c *naiveH2Conn) RearHeadroom() int                  { return c.rearHeadroom() }
func (c *naiveH2Conn) WriterMTU() int                     { return c.writerMTU() }
func (c *naiveH2Conn) ReaderReplaceable() bool            { return c.readerReplaceable() }

// The HTTP response still needs a flush after the padding phase.
func (c *naiveH2Conn) WriterReplaceable() bool { return false }
