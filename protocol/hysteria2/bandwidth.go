package hysteria2

import (
	"math"

	"github.com/sagernet/sing-quic/hysteria"
	E "github.com/sagernet/sing/common/exceptions"
)

func bandwidthBytesPerSecond(upMbps, downMbps int) (uint64, uint64, error) {
	// Brutal stores the resulting byte rate in a signed 64-bit QUIC ByteCount.
	const maxMbps = math.MaxInt64 / hysteria.MbpsToBps
	if upMbps < 0 || uint64(upMbps) > maxMbps {
		return 0, 0, E.New("up_mbps out of range: ", upMbps)
	}
	if downMbps < 0 || uint64(downMbps) > maxMbps {
		return 0, 0, E.New("down_mbps out of range: ", downMbps)
	}
	return uint64(upMbps) * hysteria.MbpsToBps, uint64(downMbps) * hysteria.MbpsToBps, nil
}
