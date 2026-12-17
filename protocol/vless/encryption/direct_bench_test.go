package encryption

import (
	"fmt"
	"net"
	"testing"
)

type benchDirect struct {
	net.Conn
	calls int64
}

func (*benchDirect) DirectRecordBatching()         {}
func (d *benchDirect) Write(b []byte) (int, error) { d.calls++; return len(b), nil }
func BenchmarkDirectCarrier(b *testing.B) {
	for _, size := range []int{2546, 8192, 65536, 131072} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			d := new(benchDirect)
			c, err := deriveCommon(d, true, []byte("local benchmark"), []byte("tx"), []byte("rx"))
			if err != nil {
				b.Fatal(err)
			}
			p := make([]byte, size)
			b.ReportAllocs()
			for b.Loop() {
				if n, err := c.Write(p); n != size || err != nil {
					b.Fatal(n, err)
				}
			}
			b.ReportMetric(float64(d.calls)/float64(b.N), "writes/op")
		})
	}
}
