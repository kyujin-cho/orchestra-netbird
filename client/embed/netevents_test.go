package embed

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"

	"github.com/netbirdio/netbird/relay/server"
	"github.com/netbirdio/netbird/shared/relay/auth/allow"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
)

// recoveryTimeout bounds how long the control plane may take to come back
// after a network change report. The sweep waits 500 ms and the first retry
// after a recent network change is quick, so recovery takes a few seconds;
// without the reports, recovery waits for keepalives and stream errors.
const recoveryTimeout = 15 * time.Second

// trackedConn records when the server side of one accepted connection ends:
// a failed Read (the client closed it) or a server-side Close.
type trackedConn struct {
	net.Conn
	accepted time.Time
	once     sync.Once
	closed   chan struct{}
}

func (c *trackedConn) markClosed() { c.once.Do(func() { close(c.closed) }) }

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.markClosed()
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.markClosed()
	return c.Conn.Close()
}

func (c *trackedConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// trackingListener records every connection a server accepts, so a test can
// see from the server side which client connections were cut and redialed.
type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*trackedConn
}

func newTrackingListener(t *testing.T) *trackingListener {
	t.Helper()
	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	return &trackingListener{Listener: lis}
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: conn, accepted: time.Now(), closed: make(chan struct{})}
	l.mu.Lock()
	l.conns = append(l.conns, tc)
	l.mu.Unlock()
	return tc, nil
}

// open returns the connections that are still open.
func (l *trackingListener) open() []*trackedConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	var open []*trackedConn
	for _, c := range l.conns {
		if !c.isClosed() {
			open = append(open, c)
		}
	}
	return open
}

// openSince returns the open connections accepted after since.
func (l *trackingListener) openSince(since time.Time) []*trackedConn {
	var fresh []*trackedConn
	for _, c := range l.open() {
		if c.accepted.After(since) {
			fresh = append(fresh, c)
		}
	}
	return fresh
}

func allClosed(conns []*trackedConn) bool {
	for _, c := range conns {
		if !c.isClosed() {
			return false
		}
	}
	return true
}

// controlPlane is an in-process management, signal and relay server set whose
// listeners record the client connections.
type controlPlane struct {
	mgm, signal, relay *trackingListener
	mgmAddr            string
}

// startControlPlane starts signal, a WebSocket relay behind a tracking TCP
// proxy, and management handing out both. The relay is pinned to WebSocket so
// its connection is TCP and visible to the proxy.
func startControlPlane(t *testing.T) *controlPlane {
	t.Helper()
	t.Setenv(relayClient.EnvRelayTransport, string(relayClient.TransportModeWS))

	cp := &controlPlane{
		mgm:    newTrackingListener(t),
		signal: newTrackingListener(t),
		relay:  newTrackingListener(t),
	}
	signalAddr := startSignalOn(t, cp.signal)
	startRelayBehind(t, cp.relay)
	cp.mgmAddr, _ = startManagementOn(t, cp.mgm, signalAddr, "rel://"+cp.relay.Addr().String())
	return cp
}

// startRelayBehind starts a relay server and forwards the connections front
// accepts to it.
func startRelayBehind(t *testing.T, front *trackingListener) {
	t.Helper()

	// The relay server listens on a fixed address only: borrow a free port.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	relayAddr := probe.Addr().String()
	require.NoError(t, probe.Close())

	srv, err := server.NewServer(server.Config{
		Meter:          otel.Meter(""),
		ExposedAddress: "rel://" + front.Addr().String(),
		AuthValidator:  &allow.Auth{},
	})
	require.NoError(t, err)
	listenErr := make(chan error, 1)
	go func() { listenErr <- srv.Listen(server.ListenerConfig{Address: relayAddr}) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	require.Eventually(t, func() bool {
		select {
		case err := <-listenErr:
			t.Fatalf("relay server listen: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", relayAddr, time.Second)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 10*time.Second, 50*time.Millisecond, "relay server must start listening")

	go func() {
		for {
			conn, err := front.Accept()
			if err != nil {
				return
			}
			go proxyTo(conn, relayAddr)
		}
	}()
	t.Cleanup(func() { _ = front.Close() })
}

// proxyTo pipes conn to a new connection to addr until either side ends.
func proxyTo(conn net.Conn, addr string) {
	defer conn.Close()
	upstream, err := net.Dial("tcp", addr)
	if err != nil {
		return
	}
	defer upstream.Close()

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	<-done
}

// startControlPlaneClient starts an embed client against cp and stops it on cleanup.
func startControlPlaneClient(t *testing.T, cp *controlPlane, name string) *Client {
	t.Helper()
	wgPort := 0
	client, err := New(Options{
		DeviceName:    name,
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + cp.mgmAddr,
		WireguardPort: &wgPort,
	})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		require.NoError(t, client.Stop(stopCtx))
	})
	return client
}

func controlPlaneConnected(client *Client) bool {
	st := client.CachedStatus()
	return st.ManagementState.Connected && st.SignalState.Connected
}

// waitControlPlaneUp waits until the client holds management, signal and relay
// connections and reports management and signal connected.
func waitControlPlaneUp(t *testing.T, cp *controlPlane, client *Client, since time.Time) {
	t.Helper()
	require.Eventually(t, func() bool {
		return len(cp.mgm.openSince(since)) > 0 &&
			len(cp.signal.openSince(since)) > 0 &&
			len(cp.relay.openSince(since)) > 0 &&
			controlPlaneConnected(client)
	}, recoveryTimeout, 20*time.Millisecond,
		"management, signal and relay must be connected (open since %s: mgm=%d signal=%d relay=%d, status=%+v/%+v)",
		since.Format(time.StampMilli), len(cp.mgm.openSince(since)), len(cp.signal.openSince(since)),
		len(cp.relay.openSince(since)), client.CachedStatus().ManagementState, client.CachedStatus().SignalState)
}

// TestNotifyNetworkChangeReconnects checks that NotifyNetworkChange makes the
// running client cut its management, signal and relay connections and redial
// all three at once, as on a Wi-Fi/cellular handoff.
func TestNotifyNetworkChangeReconnects(t *testing.T) {
	cp := startControlPlane(t)
	client := startControlPlaneClient(t, cp, "embed-netchange-test")
	waitControlPlaneUp(t, cp, client, time.Time{})

	oldMgm, oldSignal, oldRelay := cp.mgm.open(), cp.signal.open(), cp.relay.open()

	notified := time.Now()
	client.NotifyNetworkChange()
	require.Less(t, time.Since(notified), 100*time.Millisecond, "NotifyNetworkChange must not wait for the sweep or the redials")

	require.Eventually(t, func() bool {
		return allClosed(oldMgm) && allClosed(oldSignal) && allClosed(oldRelay)
	}, recoveryTimeout, 20*time.Millisecond, "the connections dialed before the network change must be cut")
	waitControlPlaneUp(t, cp, client, notified)
	t.Logf("management, signal and relay reconnected %s after NotifyNetworkChange", time.Since(notified).Round(time.Millisecond))
}

// TestSetNetworkAvailableRecovers checks that reporting the network lost cuts
// the control plane connections and keeps the client from redialing them, and
// that reporting it back brings all three back.
func TestSetNetworkAvailableRecovers(t *testing.T) {
	cp := startControlPlane(t)
	client := startControlPlaneClient(t, cp, "embed-netavail-test")
	waitControlPlaneUp(t, cp, client, time.Time{})

	oldMgm, oldSignal, oldRelay := cp.mgm.open(), cp.signal.open(), cp.relay.open()

	lost := time.Now()
	client.SetNetworkAvailable(false)
	require.Eventually(t, func() bool {
		return allClosed(oldMgm) && allClosed(oldSignal) && allClosed(oldRelay)
	}, recoveryTimeout, 20*time.Millisecond, "losing the network must cut the control plane connections")

	// While offline the management and signal loops are parked: nothing is redialed.
	time.Sleep(2 * time.Second)
	require.Empty(t, cp.mgm.openSince(lost), "management must not be redialed while the network is unavailable")
	require.Empty(t, cp.signal.openSince(lost), "signal must not be redialed while the network is unavailable")

	restored := time.Now()
	client.SetNetworkAvailable(true)
	waitControlPlaneUp(t, cp, client, restored)
	t.Logf("management, signal and relay reconnected %s after SetNetworkAvailable(true)", time.Since(restored).Round(time.Millisecond))
}

// TestNetworkReportsOutsideRun checks that the reports are safe on a client
// that is not running, while Start is in progress and after Stop, and that a
// Start begun offline waits for the network to come back.
func TestNetworkReportsOutsideRun(t *testing.T) {
	var nilClient *Client
	nilClient.SetNetworkAvailable(false)
	nilClient.NotifyNetworkChange()
	(&Client{}).SetNetworkAvailable(false)
	(&Client{}).NotifyNetworkChange()

	cp := startControlPlane(t)
	wgPort := 0
	client, err := New(Options{
		DeviceName:    "embed-netreports-test",
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + cp.mgmAddr,
		WireguardPort: &wgPort,
	})
	require.NoError(t, err)

	// Before Start: recorded, nothing to sweep.
	client.NotifyNetworkChange()
	client.SetNetworkAvailable(false)

	// A Start begun offline must not dial management until the network is back.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = client.Start(ctx)
	cancel()
	require.True(t, errors.Is(err, context.DeadlineExceeded), "Start offline must wait for the network, got %v", err)
	require.Eventually(t, func() bool { return len(cp.mgm.open()) == 0 }, 5*time.Second, 20*time.Millisecond,
		"a Start that gave up offline must leave no management connection behind")

	// Reports racing a Start that comes up once the network is back.
	stopReports := make(chan struct{})
	var reporters sync.WaitGroup
	for i := 0; i < 4; i++ {
		reporters.Add(1)
		go func() {
			defer reporters.Done()
			for {
				select {
				case <-stopReports:
					return
				case <-time.After(5 * time.Millisecond):
					client.SetNetworkAvailable(true)
				}
			}
		}()
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() {
		time.Sleep(500 * time.Millisecond)
		client.NotifyNetworkChange()
	}()
	require.NoError(t, client.Start(ctx), "Start must come up once the network is reported available")
	close(stopReports)
	reporters.Wait()
	waitControlPlaneUp(t, cp, client, time.Time{})

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()
	require.NoError(t, client.Stop(stopCtx))

	// After Stop: no panic, and a later Start still comes up.
	client.NotifyNetworkChange()
	client.SetNetworkAvailable(false)
	client.SetNetworkAvailable(true)
	restart := time.Now()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	require.NoError(t, client.Start(ctx2))
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		require.NoError(t, client.Stop(stopCtx))
	})
	waitControlPlaneUp(t, cp, client, restart)
}
