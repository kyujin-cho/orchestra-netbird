package internal

import (
	"net/netip"
	"sync/atomic"

	"github.com/netbirdio/netbird/client/internal/dns"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// networkMapRevision numbers every network map applied by any engine in the
// process. It is process-wide so the revision keeps increasing across the
// engine restarts ConnectClient performs after a management stream failure.
var networkMapRevision atomic.Uint64

// networkMapSnapshot is an applied network map with its serial and revision.
type networkMapSnapshot struct {
	networkMap *mgmProto.NetworkMap
	serial     uint64
	revision   uint64
}

// storeLatestNetworkMap records nm as the latest applied network map and wakes
// status subscribers. The caller holds syncMsgMux.
func (e *Engine) storeLatestNetworkMap(nm *mgmProto.NetworkMap, serial uint64) {
	e.latestNetworkMap.Store(&networkMapSnapshot{
		networkMap: nm,
		serial:     serial,
		revision:   networkMapRevision.Add(1),
	})
	if e.statusRecorder != nil {
		e.statusRecorder.NotifyStateChange()
	}
}

// LatestNetworkMap returns the most recently applied network map, already
// decoded from a NetworkMapEnvelope when management sent the component
// format, along with its serial and a process-wide revision that increases
// with every applied map (also when the serial does not change). ok is false
// until the engine has applied a network map.
//
// The returned map is shared with the engine and must be treated as
// read-only; callers that need to modify it must clone it first.
func (e *Engine) LatestNetworkMap() (nm *mgmProto.NetworkMap, serial, revision uint64, ok bool) {
	snap := e.latestNetworkMap.Load()
	if snap == nil {
		return nil, 0, 0, false
	}
	return snap.networkMap, snap.serial, snap.revision, true
}

// dnsPortProvider is implemented by DNS servers that know their listen port.
type dnsPortProvider interface {
	DnsPort() int
}

// DNSAddress returns the address of NetBird's own DNS resolver: in netstack
// mode the in-memory resolver on the overlay network's last usable IP. ok is
// false while the engine has no DNS server.
func (e *Engine) DNSAddress() (netip.AddrPort, bool) {
	e.syncMsgMux.Lock()
	server := e.dnsServer
	e.syncMsgMux.Unlock()

	if server == nil {
		return netip.AddrPort{}, false
	}

	ip := server.DnsIP()
	if !ip.IsValid() {
		return netip.AddrPort{}, false
	}

	port := dns.DefaultPort
	if p, ok := server.(dnsPortProvider); ok {
		port = p.DnsPort()
	}
	if port <= 0 || port > 0xffff {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}
