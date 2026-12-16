package dns

import (
	"net/netip"
	"runtime"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
)

// Deliberately conservative: only a known IPv4-capable interface with no
// non-link-local IPv6 unicast address qualifies. Unknown state fails open.
func r4IPv4OnlyInterface(addresses []netip.Prefix) bool {
	hasIPv4 := false
	for _, p := range addresses {
		a := p.Addr()
		if !a.IsGlobalUnicast() || a.IsLinkLocalUnicast() {
			continue
		}
		if a.Is4() {
			hasIPv4 = true
		}
		if a.Is6() {
			return false
		}
	}
	return hasIPv4
}

// Windows-only compatibility candidate for this fork's existing dns_direct tag.
// Operates after final DNS-rule selection, never modifies the cached response.
func (r *Router) r4AdaptDirectAAAA(message, response *mDNS.Msg, transport adapter.DNSTransport) *mDNS.Msg {
	if runtime.GOOS != "windows" || transport == nil || transport.Tag() != "dns_direct" || transport.Type() == C.DNSTypeFakeIP || message == nil || response == nil || len(message.Question) != 1 || message.Question[0].Qtype != mDNS.TypeAAAA || response.Rcode != mDNS.RcodeSuccess {
		return response
	}
	// Do not synthesize unsigned answers to explicit DNSSEC queries.
	if opt := message.IsEdns0(); opt != nil && opt.Do() {
		return response
	}
	if response.AuthenticatedData {
		return response
	}
	// Only suppress public IPv6 answers, not LAN/private IPv6 destinations.
	public := netip.MustParsePrefix("2000::/3")
	hasAAAA := false
	for _, rr := range response.Answer {
		if aaaa, ok := rr.(*mDNS.AAAA); ok {
			a, ok := netip.AddrFromSlice(aaaa.AAAA)
			if !ok || !public.Contains(a) {
				return response
			}
			hasAAAA = true
		}
	}
	if !hasAAAA {
		return response
	}
	nm := service.FromContext[adapter.NetworkManager](r.ctx)
	if nm == nil || nm.InterfaceMonitor() == nil {
		return response
	}
	iface := nm.DefaultNetworkInterface()
	if iface == nil {
		return response
	}
	for _, name := range nm.InterfaceMonitor().MyInterfaces() {
		if name == iface.Name {
			return response
		}
	}
	if !r4IPv4OnlyInterface(iface.Addresses) {
		return response
	}
	// NOERROR/NODATA, not NXDOMAIN. No synthetic SOA/negative cache TTL.
	// Preserve the original upstream cache and its optimistic-refresh state.
	reply := new(mDNS.Msg)
	reply.SetReply(message)
	reply.RecursionAvailable = response.RecursionAvailable
	return reply
}
