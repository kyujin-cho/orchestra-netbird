package embed

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	mgmt "github.com/netbirdio/netbird/management/server"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
)

const (
	testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
)

// TestClientAccessorsNotStarted checks that every accessor is safe to call on a
// client that was never started, and after Stop, and reports it as such.
func TestClientAccessorsNotStarted(t *testing.T) {
	client, err := New(Options{
		DeviceName:    "embed-accessors-idle",
		SetupKey:      testSetupKey,
		ManagementURL: "http://127.0.0.1:1",
	})
	require.NoError(t, err)

	requireNotRunning(t, client)

	ch, unsubscribe := client.SubscribeStatus()
	require.NotNil(t, ch)
	unsubscribe()
	unsubscribe() // idempotent
	_, open := <-ch
	require.False(t, open, "unsubscribe must close the channel")

	needsLogin, expiresAt := client.AuthState()
	require.False(t, needsLogin)
	require.Nil(t, expiresAt)

	_ = client.CachedStatus()
}

func requireNotRunning(t *testing.T, client *Client) {
	t.Helper()

	_, _, err := client.LatestNetworkMap()
	require.ErrorIs(t, err, ErrClientNotStarted)
	require.Zero(t, client.NetworkMapRevision())

	_, ok := client.DNSAddress()
	require.False(t, ok)

	_, err = client.Routes()
	require.ErrorIs(t, err, ErrClientNotStarted)
	_, err = client.SelectedRoutes()
	require.ErrorIs(t, err, ErrClientNotStarted)
	require.ErrorIs(t, client.SelectExitNode("exit"), ErrClientNotStarted)
	require.ErrorIs(t, client.DeselectAllExitNodes(), ErrClientNotStarted)
	require.ErrorIs(t, client.ExtendAuthSession(context.Background(), "jwt"), ErrClientNotStarted)
	require.Error(t, client.ExtendAuthSession(context.Background(), ""), "an empty JWT is rejected")
}

// TestClientAccessorsLoginRequired checks that a login rejected by management
// is reported by AuthState and wakes status subscribers.
func TestClientAccessorsLoginRequired(t *testing.T) {
	signalAddr := startSignal(t)
	mgmAddr := startManagement(t, signalAddr)

	client, err := New(Options{
		DeviceName:    "embed-accessors-badkey",
		SetupKey:      "00000000-0000-0000-0000-000000000000",
		ManagementURL: "http://" + mgmAddr,
	})
	require.NoError(t, err)

	ch, unsubscribe := client.SubscribeStatus()
	defer unsubscribe()

	startCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.Error(t, client.Start(startCtx), "an unknown setup key must be rejected")

	needsLogin, _ := client.AuthState()
	require.True(t, needsLogin, "a rejected login must be reported as needing login")
	requireTick(t, ch, "a rejected login must wake subscribers")
	requireNotRunning(t, client)
}

// TestClientAccessors starts a client against in-process management and signal
// servers and checks the network map, status subscription, DNS address and
// auth state accessors.
func TestClientAccessors(t *testing.T) {
	signalAddr := startSignal(t)
	mgmAddr := startManagement(t, signalAddr)

	client := newTestClient(t, mgmAddr, "embed-accessors")
	ch, unsubscribe := client.SubscribeStatus()
	defer unsubscribe()

	startTestClient(t, client)
	requireTick(t, ch, "starting the client must wake subscribers")

	nm, serial := waitNetworkMap(t, client)
	require.NotNil(t, nm.GetPeerConfig(), "the map must carry the client's own peer config")
	require.NotEmpty(t, nm.GetPeerConfig().GetFqdn())
	require.Equal(t, nm.GetSerial(), serial)
	require.NotZero(t, client.NetworkMapRevision())

	overlay, err := netip.ParsePrefix(nm.GetPeerConfig().GetAddress())
	require.NoError(t, err)
	_, addr, err := client.getNet()
	require.NoError(t, err)
	require.Equal(t, overlay.Addr(), addr, "the map's peer config must be this client's")

	raw, err := client.GetLatestSyncResponse()
	require.NoError(t, err)
	if raw.GetNetworkMapEnvelope() != nil {
		t.Log("management sent the component-format envelope; LatestNetworkMap returned the decoded map")
		require.Nil(t, raw.GetNetworkMap(), "the raw envelope response has no legacy network map")
	}

	// The returned map is a copy: changing it must not change the engine's.
	nm.PeerConfig.Fqdn = "changed.example"
	again, _, err := client.LatestNetworkMap()
	require.NoError(t, err)
	require.NotEqual(t, "changed.example", again.GetPeerConfig().GetFqdn())

	dnsAddr, ok := client.DNSAddress()
	require.True(t, ok)
	require.Equal(t, netip.AddrPortFrom(lastUsableIP(overlay), 53), dnsAddr)
	require.True(t, overlay.Contains(dnsAddr.Addr()))

	needsLogin, expiresAt := client.AuthState()
	require.False(t, needsLogin)
	require.Nil(t, expiresAt, "a setup-key peer has no SSO session deadline")

	status := client.CachedStatus()
	require.True(t, status.ManagementState.Connected)

	routes, err := client.Routes()
	require.NoError(t, err)
	require.Empty(t, routes)
	selected, err := client.SelectedRoutes()
	require.NoError(t, err)
	require.Empty(t, selected)
	require.ErrorIs(t, client.SelectExitNode("missing"), ErrNotExitNode)
	require.NoError(t, client.DeselectAllExitNodes(), "no exit nodes is not an error")

	// ExtendAuthSession reaches management, which rejects a bogus token.
	require.Error(t, client.ExtendAuthSession(context.Background(), "not-a-jwt"))

	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, client.Stop(stopCtx))
	requireNotRunning(t, client)
}

// TestClientExitNodeSelection adds an exit node route on one client and checks
// that the other client auto-applies it, then that DeselectAllExitNodes and
// SelectExitNode change the selection. It also checks that a new network map
// wakes status subscribers.
func TestClientExitNodeSelection(t *testing.T) {
	signalAddr := startSignal(t)
	mgmAddr, am := startManagementWithManager(t, signalAddr)
	ctx := context.Background()

	router := newTestClient(t, mgmAddr, "embed-exit-router")
	startTestClient(t, router)
	client := newTestClient(t, mgmAddr, "embed-exit-client")
	startTestClient(t, client)
	waitNetworkMap(t, client)

	routerPeer := peerOf(t, am, router)
	clientPeer := peerOf(t, am, client)

	group := &types.Group{ID: "d4b6qkl2fvbs73b2hn40", Name: "embed-exit", Peers: []string{routerPeer.ID, clientPeer.ID}}
	require.NoError(t, am.CreateGroup(ctx, testAccountID, testAdminID, group))
	_, err := am.SavePolicy(ctx, testAccountID, testAdminID, &types.Policy{
		Name:    "embed-exit",
		Enabled: true,
		Rules: []*types.PolicyRule{{
			Name:          "embed-exit",
			Enabled:       true,
			Sources:       []string{group.ID},
			Destinations:  []string{group.ID},
			Bidirectional: true,
			Protocol:      types.PolicyRuleProtocolALL,
			Action:        types.PolicyTrafficActionAccept,
		}},
	}, true)
	require.NoError(t, err)

	ch, unsubscribe := client.SubscribeStatus()
	defer unsubscribe()
	drain(ch)
	revision := client.NetworkMapRevision()

	const exitID = "embed-exit"
	_, err = am.CreateRoute(ctx, testAccountID, netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil,
		routerPeer.ID, nil, "exit node", exitID, true, 9999, []string{group.ID}, nil, true, testAdminID, false, false)
	require.NoError(t, err)

	requireTick(t, ch, "a new network map must wake subscribers")
	exit := waitExitNode(t, client, exitID)
	require.Greater(t, client.NetworkMapRevision(), revision)
	require.True(t, exit.Selected, "management auto-applies an exit node without SkipAutoApply")
	require.Equal(t, netip.MustParsePrefix("0.0.0.0/0"), exit.Network)
	requireExitSelected(t, client, exitID, true)

	nm, _, err := client.LatestNetworkMap()
	require.NoError(t, err)
	require.True(t, mapHasRoute(nm.GetRoutes(), exitID), "the decoded map must carry the exit route")

	require.NoError(t, client.DeselectAllExitNodes())
	requireExitSelected(t, client, exitID, false)
	require.NoError(t, client.DeselectAllExitNodes(), "a repeated deselect is a no-op")
	requireExitSelected(t, client, exitID, false)

	require.NoError(t, client.SelectExitNode(exitID))
	requireExitSelected(t, client, exitID, true)

	require.NoError(t, client.DeselectAllExitNodes())
	requireExitSelected(t, client, exitID, false)
}

func newTestClient(t *testing.T, mgmAddr, name string) *Client {
	t.Helper()
	wgPort := 0
	client, err := New(Options{
		DeviceName:    name,
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmAddr,
		WireguardPort: &wgPort,
	})
	require.NoError(t, err)
	return client
}

func startTestClient(t *testing.T, client *Client) {
	t.Helper()
	startCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, client.Start(startCtx))
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	})
}

func waitNetworkMap(t *testing.T, client *Client) (nmWithSerial *mgmtProto.NetworkMap, serial uint64) {
	t.Helper()
	require.Eventually(t, func() bool {
		var err error
		nmWithSerial, serial, err = client.LatestNetworkMap()
		return err == nil
	}, 30*time.Second, 50*time.Millisecond, "the client must receive a network map")
	return nmWithSerial, serial
}

func waitExitNode(t *testing.T, client *Client, netID string) RouteInfo {
	t.Helper()
	var found RouteInfo
	require.Eventually(t, func() bool {
		routes, err := client.Routes()
		if err != nil {
			return false
		}
		for _, r := range routes {
			if r.NetID == netID && r.ExitNode {
				found = r
				return true
			}
		}
		return false
	}, 30*time.Second, 50*time.Millisecond, "the exit node must reach the client")
	return found
}

func requireExitSelected(t *testing.T, client *Client, netID string, want bool) {
	t.Helper()
	routes, err := client.Routes()
	require.NoError(t, err)
	var listed bool
	for _, r := range routes {
		if r.NetID == netID {
			listed = true
			require.Equal(t, want, r.Selected, "Routes() selection of %s", netID)
		}
	}
	require.True(t, listed, "%s must be listed", netID)

	selected, err := client.SelectedRoutes()
	require.NoError(t, err)
	var inSelected bool
	for id := range selected {
		if id.NetID() == route.NetID(netID) {
			inSelected = true
		}
	}
	require.Equal(t, want, inSelected, "SelectedRoutes() membership of %s", netID)
}

func peerOf(t *testing.T, am *mgmt.DefaultAccountManager, client *Client) *nbpeer.Peer {
	t.Helper()
	cfg, err := client.GetConfig()
	require.NoError(t, err)
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	require.NoError(t, err)
	p, err := am.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, key.PublicKey().String())
	require.NoError(t, err)
	return p
}

func requireTick(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case _, ok := <-ch:
		require.True(t, ok, "subscription channel closed")
	case <-time.After(30 * time.Second):
		t.Fatal(msg)
	}
}

func drain(ch <-chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func mapHasRoute(routes []*mgmtProto.Route, netID string) bool {
	for _, r := range routes {
		if r.GetNetID() == netID {
			return true
		}
	}
	return false
}

// lastUsableIP returns the last address before the broadcast address of p.
func lastUsableIP(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	addr, _ := netip.AddrFromSlice(b)
	return addr.Prev()
}
