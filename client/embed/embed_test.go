package embed

import (
	"context"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	mgmt "github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/activity"
	mgmtauth "github.com/netbirdio/netbird/management/server/auth"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	sig "github.com/netbirdio/netbird/signal/server"
	"github.com/netbirdio/netbird/util"
)

const testSetupKey = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"

// TestClientStartTimeoutRollback reproduces a deadlock between Engine.Start and
// Engine.Stop. The signal endpoint accepts gRPC connections but never serves the
// SignalExchange service, so Engine.Start parks in WaitStreamConnected while
// holding the engine mutex. When the Start context expires, the rollback path
// calls ConnectClient.Stop, which must not block forever acquiring that mutex.
func TestClientStartTimeoutRollback(t *testing.T) {
	signalAddr := startBlackholeSignal(t)
	mgmAddr := startManagement(t, signalAddr)

	wgPort := 0
	client, err := New(Options{
		DeviceName:    "embed-rollback-test",
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmAddr,
		WireguardPort: &wgPort,
	})
	require.NoError(t, err, "embed client creation must succeed")

	startCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErr := make(chan error, 1)
	go func() {
		startErr <- client.Start(startCtx)
	}()

	select {
	case err := <-startErr:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(60 * time.Second):
		t.Fatal("client.Start did not return after its context expired: Engine.Stop deadlocked against Engine.Start waiting for the signal stream")
	}
}

// TestClientStartNetstack starts an embed client in netstack mode against
// in-process management and signal servers and checks that Start returns
// with the engine up on the userspace network stack.
func TestClientStartNetstack(t *testing.T) {
	signalAddr := startSignal(t)
	mgmAddr := startManagement(t, signalAddr)

	wgPort := 0
	client, err := New(Options{
		DeviceName:    "embed-netstack-test",
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmAddr,
		WireguardPort: &wgPort,
	})
	require.NoError(t, err, "embed client creation must succeed")

	startCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, client.Start(startCtx), "engine must come up in netstack mode")
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		require.NoError(t, client.Stop(stopCtx))
	})

	nsNet, addr, err := client.getNet()
	require.NoError(t, err)
	require.NotNil(t, nsNet, "engine must run on the netstack device")
	require.True(t, addr.IsValid(), "engine must have an overlay address")

	conn, err := client.ListenUDP(":0")
	require.NoError(t, err, "listening on the overlay address must work")
	require.NoError(t, conn.Close())
}

// startSignal starts an in-process signal server.
func startSignal(t *testing.T) string {
	t.Helper()

	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	return startSignalOn(t, lis)
}

// startSignalOn starts an in-process signal server serving lis.
func startSignalOn(t *testing.T, lis net.Listener) string {
	t.Helper()

	s := grpc.NewServer()
	srv, err := sig.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	sigProto.RegisterSignalExchangeServer(s, srv)
	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(s.Stop)

	return lis.Addr().String()
}

// startBlackholeSignal starts a gRPC server without the SignalExchange service
// registered. Connections succeed, but the signal stream can never be
// established, which keeps Engine.Start parked in WaitStreamConnected.
func startBlackholeSignal(t *testing.T) string {
	t.Helper()

	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)

	s := grpc.NewServer()
	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(s.Stop)

	return lis.Addr().String()
}

func startManagement(t *testing.T, signalAddr string) string {
	t.Helper()
	addr, _ := startManagementWithManager(t, signalAddr)
	return addr
}

// startManagementWithManager starts an in-process management server and also
// returns its account manager, so tests can change the account (groups,
// policies, routes) while clients are connected.
func startManagementWithManager(t *testing.T, signalAddr string) (string, *mgmt.DefaultAccountManager) {
	t.Helper()

	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	return startManagementOn(t, lis, signalAddr, "127.0.0.1:1234")
}

// startManagementOn starts an in-process management server serving lis that
// hands out signalAddr and relayAddr to its peers.
func startManagementOn(t *testing.T, lis net.Listener, signalAddr, relayAddr string) (string, *mgmt.DefaultAccountManager) {
	t.Helper()
	return startManagementWithOptions(t, lis, signalAddr, relayAddr, managementOptions{})
}

// managementOptions adjusts the in-process management server.
type managementOptions struct {
	// configure edits the server config before the server is built, e.g. to
	// add PKCE or device authorization flow settings.
	configure func(cfg *config.Config)
	// authManager builds the JWT validator; without it the server rejects
	// every JWT login.
	authManager func(s store.Store) mgmtauth.Manager
}

// passThroughFlowValidator answers ValidateFlowResponse, which
// mgmt.MockIntegratedValidator leaves unimplemented, with the flow unchanged.
type passThroughFlowValidator struct {
	mgmt.MockIntegratedValidator
}

func (passThroughFlowValidator) ValidateFlowResponse(_ context.Context, _ string, flow *mgmtProto.PKCEAuthorizationFlow) *mgmtProto.PKCEAuthorizationFlow {
	return flow
}

// startManagementWithOptions is startManagementOn with opts applied.
func startManagementWithOptions(t *testing.T, lis net.Listener, signalAddr, relayAddr string, opts managementOptions) (string, *mgmt.DefaultAccountManager) {
	t.Helper()

	cfg := &config.Config{
		Stuns:      []*config.Host{},
		TURNConfig: &config.TURNConfig{},
		Relay: &config.Relay{
			Addresses:      []string{relayAddr},
			CredentialsTTL: util.Duration{Duration: time.Hour},
			Secret:         "222222222222222222",
		},
		Signal: &config.Host{
			Proto: "http",
			URI:   signalAddr,
		},
		Datadir:    t.TempDir(),
		HttpConfig: nil,
	}
	if opts.configure != nil {
		opts.configure(cfg)
	}

	s := grpc.NewServer()

	testStore, cleanUp, err := store.NewTestStoreFromSQL(context.Background(), testStoreSQLPath(t), cfg.Datadir)
	require.NoError(t, err)
	t.Cleanup(cleanUp)

	eventStore := &activity.InMemoryEventStore{}

	permissionsManager := permissions.NewManager(testStore)
	peerLiveness := peerlivenesstest.NewStarted(t, testStore)
	peersManager := peers.NewManager(testStore, permissionsManager, peerLiveness)
	jobManager := job.NewJobManager(nil, testStore, peersManager)

	cacheStore, err := nbcache.NewStore(context.Background(), 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)

	iv, err := validator.NewIntegratedValidator(context.Background(), peersManager, nil, eventStore, cacheStore)
	require.NoError(t, err)
	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.EXPECT().
		GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&types.Settings{}, nil).
		AnyTimes()
	settingsMockManager.EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()

	groupsManager := groups.NewManagerMock()

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := mgmt.NewAccountRequestBuffer(context.Background(), testStore)
	networkMapController := controller.NewController(context.Background(), testStore, metrics, updateManager, requestBuffer, mgmt.MockIntegratedValidator{}, settingsMockManager, "netbird.selfhosted", manager.NewEphemeralManager(testStore, peersManager), cfg, nil)
	accountManager, err := mgmt.BuildManager(context.Background(), cfg, testStore, networkMapController, jobManager, nil, "", eventStore, nil, false, iv, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	require.NoError(t, err)

	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, cfg.TURNConfig, cfg.Relay, settingsMockManager, groupsManager)
	require.NoError(t, err)

	var authManager mgmtauth.Manager
	if opts.authManager != nil {
		authManager = opts.authManager(testStore)
	}

	mgmtServer, err := nbgrpc.NewServer(cfg, accountManager, settingsMockManager, jobManager, secretsManager, nil, authManager, passThroughFlowValidator{}, networkMapController, nil, nil)
	require.NoError(t, err)
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)

	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(s.Stop)

	return lis.Addr().String(), accountManager
}

// testStoreSQLPath locates client/testdata/store.sql from this source file
// rather than the working directory, so the test binary also runs where the
// working directory is not the package directory (e.g. an iOS simulator).
func testStoreSQLPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok, "locate test source file")
	return filepath.Join(filepath.Dir(file), "..", "testdata", "store.sql")
}
