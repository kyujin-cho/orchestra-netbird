//go:build !android && !ios && !js

package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/route"
)

func TestUpstreamNeedsTunnel(t *testing.T) {
	addr := wgaddr.Address{
		IP:      netip.MustParseAddr("100.64.0.1"),
		Network: netip.MustParsePrefix("100.64.0.0/16"),
		IPv6:    netip.MustParseAddr("fd00:1234::1"),
		IPv6Net: netip.MustParsePrefix("fd00:1234::/64"),
	}
	selected := func() route.HAMap {
		return route.HAMap{
			"routed": {{Network: netip.MustParsePrefix("10.10.0.0/24")}},
			"dyn":    {{NetworkType: route.DomainNetwork, Domains: nil}},
		}
	}

	tests := []struct {
		name     string
		selected func() route.HAMap
		ip       netip.Addr
		want     bool
	}{
		{name: "overlay v4", selected: selected, ip: netip.MustParseAddr("100.64.3.4"), want: true},
		{name: "overlay v6", selected: selected, ip: netip.MustParseAddr("fd00:1234::53"), want: true},
		{name: "routed prefix", selected: selected, ip: netip.MustParseAddr("10.10.0.53"), want: true},
		{name: "public upstream", selected: selected, ip: netip.MustParseAddr("9.9.9.9"), want: false},
		{name: "dynamic route alone does not match", selected: selected, ip: netip.MustParseAddr("10.20.0.53"), want: false},
		{name: "no route source", selected: nil, ip: netip.MustParseAddr("10.10.0.53"), want: false},
		{name: "no route source, overlay", selected: nil, ip: netip.MustParseAddr("100.64.0.53"), want: true},
		{name: "invalid ip", selected: selected, ip: netip.Addr{}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, upstreamNeedsTunnel(addr, tc.selected, tc.ip))
		})
	}
}

// netstackWGIface is a WGIface backed by a real userspace network stack.
type netstackWGIface struct {
	mockNetstackProvider
	addr  wgaddr.Address
	nsNet *wgbackend.NetstackNet
}

func (m *netstackWGIface) Address() wgaddr.Address        { return m.addr }
func (m *netstackWGIface) IsUserspaceBind() bool          { return true }
func (m *netstackWGIface) GetNet() *wgbackend.NetstackNet { return m.nsNet }

// serveDNS answers every A query with answer on conn until the test ends.
func serveDNS(t *testing.T, conn net.PacketConn, answer string) {
	t.Helper()
	srv := &dns.Server{
		PacketConn: conn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			rr, err := dns.NewRR(r.Question[0].Name + " 60 IN A " + answer)
			if err == nil {
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
}

func queryA(t *testing.T, u *upstreamResolver, upstream string) (*dns.Msg, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion("peer.netbird.test.", dns.TypeA)
	reply, _, err := u.exchange(ctx, upstream, m)
	return reply, err
}

// TestUpstreamResolver_NetstackPathSelection checks that, in netstack mode,
// overlay and routed upstreams are queried through the userspace network
// stack while public upstreams keep using the host network.
func TestUpstreamResolver_NetstackPathSelection(t *testing.T) {
	overlayDNS := netip.MustParseAddr("100.64.0.1")
	routedDNS := netip.MustParseAddr("10.10.0.53")

	// Both addresses are local to the userspace stack, so a query only
	// reaches them through it; the host network has no route to either.
	_, nsNet, err := wgbackend.CreateNetTUN([]netip.Addr{overlayDNS, routedDNS}, nil, 1280)
	require.NoError(t, err)

	overlayConn, err := nsNet.ListenUDPAddrPort(netip.AddrPortFrom(overlayDNS, 53))
	require.NoError(t, err)
	serveDNS(t, overlayConn, "100.64.1.1")

	routedConn, err := nsNet.ListenUDPAddrPort(netip.AddrPortFrom(routedDNS, 53))
	require.NoError(t, err)
	serveDNS(t, routedConn, "10.10.1.1")

	hostConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	serveDNS(t, hostConn, "192.0.2.1")

	wgIface := &netstackWGIface{
		addr: wgaddr.Address{
			IP:      netip.MustParseAddr("100.64.0.2"),
			Network: netip.MustParsePrefix("100.64.0.0/16"),
		},
		nsNet: nsNet,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resolver, err := newUpstreamResolver(ctx, wgIface, nil, nil, ".")
	require.NoError(t, err)
	resolver.selectedRoutes = func() route.HAMap {
		return route.HAMap{"routed": {{Network: netip.MustParsePrefix("10.10.0.0/24")}}}
	}

	tests := []struct {
		name     string
		upstream string
		want     string
	}{
		{name: "overlay upstream via netstack", upstream: netip.AddrPortFrom(overlayDNS, 53).String(), want: "100.64.1.1"},
		{name: "routed upstream via netstack", upstream: netip.AddrPortFrom(routedDNS, 53).String(), want: "10.10.1.1"},
		{name: "public upstream via host", upstream: hostConn.LocalAddr().String(), want: "192.0.2.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reply, err := queryA(t, resolver, tc.upstream)
			require.NoError(t, err)
			require.Len(t, reply.Answer, 1)
			a, ok := reply.Answer[0].(*dns.A)
			require.True(t, ok)
			assert.Equal(t, tc.want, a.A.String())
		})
	}
}
