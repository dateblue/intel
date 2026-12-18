package rule

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type gatewayTestManager struct {
	adapter.NetworkManager
	gateways []string
}

func (m *gatewayTestManager) GatewayMACAddresses() []string { return m.gateways }
func TestGatewayMACAcrossNetworkChange(t *testing.T) {
	m := &gatewayTestManager{gateways: []string{"02:ab:cd:01:02:03"}}
	item := NewGatewayMACAddressItem(m, []string{"02-AB-CD-01-02-03"})
	if !item.Match(&adapter.InboundContext{}) {
		t.Fatal("gateway normalization failed")
	}
	m.gateways = nil
	if item.Match(&adapter.InboundContext{}) {
		t.Fatal("old network still matched")
	}
}
