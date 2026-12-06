package embed

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/client/internal"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/routemanager"
	"github.com/netbirdio/netbird/route"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

var (
	// ErrNoNetworkMap is returned by LatestNetworkMap until the engine has
	// applied a network map from management.
	ErrNoNetworkMap = errors.New("no network map received yet")
	// ErrRoutesUnavailable is returned by the route accessors when the engine
	// has no route manager.
	ErrRoutesUnavailable = errors.New("route manager not available")
	// ErrNotExitNode is returned by SelectExitNode when the network ID is not
	// an available exit node.
	ErrNotExitNode = errors.New("not an available exit node")
)

// The accessors in this file never take c.mu, which Start holds until the
// engine is up: they read the running client through c.running instead, so
// callers on other goroutines (status UI, DNS transport) are never parked
// behind a slow Start. Before Start and after Stop they return
// ErrClientNotStarted (or zero values), and ErrEngineNotStarted while the
// connect loop is rebuilding the engine or after management required a new
// login.

// runningEngine returns the engine of the started client without waiting for
// an in-progress Start or Stop.
func (c *Client) runningEngine() (*internal.Engine, error) {
	connect := c.running.Load()
	if connect == nil {
		return nil, ErrClientNotStarted
	}
	engine := connect.Engine()
	if engine == nil {
		return nil, ErrEngineNotStarted
	}
	return engine, nil
}

// LatestNetworkMap returns a copy of the network map the engine last applied,
// and its serial. The map is the engine's own decoded result, so it is
// populated for both the legacy NetworkMap and the component-format
// NetworkMapEnvelope sync responses, unlike GetLatestSyncResponse which
// returns the raw response. The returned map is a deep copy that the caller
// owns. Use NetworkMapRevision to check cheaply whether a new map arrived.
func (c *Client) LatestNetworkMap() (*mgmProto.NetworkMap, uint64, error) {
	engine, err := c.runningEngine()
	if err != nil {
		return nil, 0, err
	}
	nm, serial, _, ok := engine.LatestNetworkMap()
	if !ok {
		return nil, 0, ErrNoNetworkMap
	}
	return proto.Clone(nm).(*mgmProto.NetworkMap), serial, nil
}

// NetworkMapRevision returns a number that increases every time the engine
// applies a network map, including a map whose serial did not change (the
// management server can resend a changed map under the same serial). It is
// zero when no map is available. It is cheap: it neither copies the map nor
// touches the network.
func (c *Client) NetworkMapRevision() uint64 {
	engine, err := c.runningEngine()
	if err != nil {
		return 0
	}
	_, _, revision, _ := engine.LatestNetworkMap()
	return revision
}

// SubscribeStatus returns a channel that receives a tick whenever the
// client's state may have changed: peer connection state, management and
// signal connectivity, connect-loop state (including NeedsLogin), the session
// deadline, the route selection, and every newly applied network map.
//
// Ticks are coalesced: the channel holds at most one pending tick and further
// notifications are dropped while it is full, so a slow subscriber never
// blocks the engine. A tick carries no data; read CachedStatus, AuthState or
// LatestNetworkMap afterwards. None of them run network probes.
//
// It may be called before Start; the subscription survives Stop and Start.
// Call unsubscribe when done; it closes the channel and is idempotent.
func (c *Client) SubscribeStatus() (<-chan struct{}, func()) {
	id, ch := c.recorder.SubscribeToStateChanges()
	var once sync.Once
	return ch, func() {
		once.Do(func() { c.recorder.UnsubscribeFromStateChanges(id) })
	}
}

// CachedStatus returns the status recorder's current snapshot. Unlike Status
// it runs no management, signal, STUN or TURN health probes, so it is cheap
// enough to call on every SubscribeStatus tick.
func (c *Client) CachedStatus() peer.FullStatus {
	return c.recorder.GetFullStatus()
}

// AuthState reports whether management requires a new login and when the
// peer's SSO session expires. It reads only cached state and runs no network
// probes. needsLogin is true when the last Start failed with a login error or
// the connect loop stopped because management rejected the peer (expired or
// missing login); recovery needs Stop and a Start with a fresh JWT or setup
// key. sessionExpiresAt is nil when management reported no deadline (login
// expiration disabled, or the peer was not registered through SSO).
func (c *Client) AuthState() (needsLogin bool, sessionExpiresAt *time.Time) {
	needsLogin = c.loginRequired.Load() || c.recorder.IsLoginRequired()
	if state := c.stateCtx.Load(); state != nil {
		switch internal.CtxGetState(*state).CurrentStatus() {
		case internal.StatusNeedsLogin, internal.StatusLoginFailed, internal.StatusSessionExpired:
			needsLogin = true
		}
	}
	if deadline := c.recorder.GetSessionExpiresAt(); !deadline.IsZero() {
		sessionExpiresAt = &deadline
	}
	return needsLogin, sessionExpiresAt
}

// ExtendAuthSession asks management to extend the peer's SSO session using a
// fresh JWT from the identity provider, without reconnecting the tunnel. The
// new deadline is reported by AuthState and wakes SubscribeStatus
// subscribers. It needs a running engine, so it cannot recover a session that
// has already expired (see AuthState). The management call has its own
// timeout; ctx cancellation makes this return early but does not abort a call
// already in flight.
func (c *Client) ExtendAuthSession(ctx context.Context, jwtToken string) error {
	if jwtToken == "" {
		return errors.New("jwt token is required")
	}
	engine, err := c.runningEngine()
	if err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		_, err := engine.ExtendAuthSession(c.withSystemIdentity(ctx), jwtToken)
		done <- err
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

// DNSAddress returns the address of NetBird's own DNS resolver, as used by the
// engine: in netstack mode the in-memory resolver on the overlay network's
// last usable IP, port 53. Queries for NetBird names, custom zones, match
// domains and DNS routes must be sent here through the tunnel (for example
// with DialContext). ok is false when the client is not running.
func (c *Client) DNSAddress() (netip.AddrPort, bool) {
	engine, err := c.runningEngine()
	if err != nil {
		return netip.AddrPort{}, false
	}
	return engine.DNSAddress()
}

// RouteInfo describes a network route offered by management. An exit node is
// a route to 0.0.0.0/0 (or ::/0); a v4 exit node's synthesized ::/0 partner
// is folded into it and not listed separately.
type RouteInfo struct {
	// NetID is the route's network identifier, used for selection.
	NetID string
	// Network is the routed prefix. It is the zero value for domain routes.
	Network netip.Prefix
	// Domains holds the routed domains (punycode) of a domain route.
	Domains []string
	// ExitNode reports whether the route is an exit node.
	ExitNode bool
	// Selected reports whether the route is currently selected for use.
	Selected bool
}

// Routes lists the client routes management offers to this peer, with their
// current selection, sorted by prefix length, address and NetID. Domain
// routes sort first.
func (c *Client) Routes() ([]RouteInfo, error) {
	rm, err := c.routeManager()
	if err != nil {
		return nil, err
	}

	routesMap := rm.GetClientRoutesWithNetID()
	selected := selectedNetIDs(rm.GetSelectedClientRoutes())
	v6Merged := route.V6ExitMergeSet(routesMap)

	infos := make([]RouteInfo, 0, len(routesMap))
	for id, routes := range routesMap {
		if len(routes) == 0 {
			continue
		}
		if _, ok := v6Merged[id]; ok {
			continue
		}
		info := RouteInfo{
			NetID:    string(id),
			ExitNode: isExitNodeRoutes(routes),
		}
		_, info.Selected = selected[id]
		if len(routes[0].Domains) > 0 {
			info.Domains = routes[0].Domains.ToPunycodeList()
		} else {
			info.Network = routes[0].Network
		}
		infos = append(infos, info)
	}

	sort.Slice(infos, func(i, j int) bool {
		a, b := infos[i], infos[j]
		if a.Network.Bits() != b.Network.Bits() {
			return a.Network.Bits() < b.Network.Bits()
		}
		if a.Network.Addr() != b.Network.Addr() {
			return a.Network.Addr().Less(b.Network.Addr())
		}
		return a.NetID < b.NetID
	})
	return infos, nil
}

// SelectedRoutes returns the IDs of the client routes currently selected for
// use, including the exit node if one is selected.
func (c *Client) SelectedRoutes() (map[route.HAUniqueID]struct{}, error) {
	rm, err := c.routeManager()
	if err != nil {
		return nil, err
	}
	selected := rm.GetSelectedClientRoutes()
	ids := make(map[route.HAUniqueID]struct{}, len(selected))
	for id := range selected {
		ids[id] = struct{}{}
	}
	return ids, nil
}

// SelectExitNode makes the exit node with the given network ID the only
// selected exit node; its ::/0 partner follows it. Other route selections are
// kept. The choice overrides management's auto-apply flag until changed.
func (c *Client) SelectExitNode(netID string) error {
	rm, err := c.routeManager()
	if err != nil {
		return err
	}
	id := route.NetID(netID)
	if !isExitNodeRoutes(rm.GetClientRoutesWithNetID()[id]) {
		return fmt.Errorf("select exit node %q: %w", netID, ErrNotExitNode)
	}
	if err := rm.SelectRoutes([]route.NetID{id}, true); err != nil {
		return fmt.Errorf("select exit node %q: %w", netID, err)
	}
	return nil
}

// DeselectAllExitNodes deselects every available exit node and leaves other
// routes alone. Without it, the engine selects an exit node management marks
// for auto-apply. The deselection is explicit, so it also holds across later
// network maps for these exit nodes; exit nodes that appear later can still
// be auto-applied, so call it again after a new network map. It is a no-op
// when every exit node is already explicitly deselected.
func (c *Client) DeselectAllExitNodes() error {
	rm, err := c.routeManager()
	if err != nil {
		return err
	}
	selector := rm.GetRouteSelector()
	if selector == nil {
		return ErrRoutesUnavailable
	}
	if selector.IsDeselectAll() {
		return nil
	}

	var pending []route.NetID
	for id, routes := range rm.GetClientRoutesWithNetID() {
		if !isExitNodeRoutes(routes) {
			continue
		}
		if selector.HasUserSelectionForRoute(id) && !selector.IsSelected(id) {
			continue
		}
		pending = append(pending, id)
	}
	if len(pending) == 0 {
		return nil
	}
	slices.Sort(pending)
	if err := rm.DeselectRoutes(pending); err != nil {
		return fmt.Errorf("deselect exit nodes: %w", err)
	}
	return nil
}

func (c *Client) routeManager() (routemanager.Manager, error) {
	engine, err := c.runningEngine()
	if err != nil {
		return nil, err
	}
	rm := engine.GetRouteManager()
	if rm == nil {
		return nil, ErrRoutesUnavailable
	}
	return rm, nil
}

func selectedNetIDs(routes route.HAMap) map[route.NetID]struct{} {
	ids := make(map[route.NetID]struct{}, len(routes))
	for id := range routes {
		ids[id.NetID()] = struct{}{}
	}
	return ids
}

func isExitNodeRoutes(routes []*route.Route) bool {
	return len(routes) > 0 && (route.IsV4DefaultRoute(routes[0].Network) || route.IsV6DefaultRoute(routes[0].Network))
}
