//go:build !android && !ios

package dns

import (
	"context"
	"net/netip"
	"runtime"
	"time"

	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/shared/management/domain"
)

type upstreamResolver struct {
	*upstreamResolverBase
	wgIface WGIface
	nsNet   *wgbackend.NetstackNet
}

func newUpstreamResolver(
	ctx context.Context,
	wgIface WGIface,
	statusRecorder *peer.Status,
	_ *hostsDNSHolder,
	d domain.Domain,
) (*upstreamResolver, error) {
	upstreamResolverBase := newUpstreamResolverBase(ctx, statusRecorder, d)
	nonIOS := &upstreamResolver{
		upstreamResolverBase: upstreamResolverBase,
		wgIface:              wgIface,
		nsNet:                wgIface.GetNet(),
	}
	upstreamResolverBase.upstreamClient = nonIOS
	return nonIOS, nil
}

func (u *upstreamResolver) exchange(ctx context.Context, upstream string, r *dns.Msg) (rm *dns.Msg, t time.Duration, err error) {
	// In netstack mode, overlay and routed upstreams are only reachable
	// through the userspace network stack; on JS everything goes through it.
	if u.nsNet != nil && (runtime.GOOS == "js" || u.needsTunnel(upstream)) {
		log.Tracef("using netstack to query %s via upstream %s", r.Question[0].Name, upstream)
		start := time.Now()
		reply, err := ExchangeWithNetstack(ctx, u.nsNet, r, upstream)
		return reply, time.Since(start), err
	}

	client := &dns.Client{
		Timeout: ClientTimeout,
	}
	return ExchangeWithFallback(ctx, client, r, upstream)
}

// needsTunnel reports whether upstream lies in the overlay network or behind a
// selected client route, so it must be dialled through the tunnel.
func (u *upstreamResolver) needsTunnel(upstream string) bool {
	addrPort, err := netip.ParseAddrPort(upstream)
	if err != nil {
		return false
	}
	return upstreamNeedsTunnel(u.wgIface.Address(), u.selectedRoutes, addrPort.Addr().Unmap())
}

func GetClientPrivate(_ privateClientIface, _ netip.Addr, dialTimeout time.Duration) (*dns.Client, error) {
	return &dns.Client{
		Timeout: dialTimeout,
		Net:     "udp",
	}, nil
}
