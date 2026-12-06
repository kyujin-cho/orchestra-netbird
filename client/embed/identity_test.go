package embed

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/system"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/posture"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/version"
)

// Realistic values an iOS embedder passes from UIDevice.
const (
	testOSName    = "iOS"
	testOSVersion = "26.1"
)

// TestClientSystemIdentityContext checks that the OS name and version from
// Options reach the context system.GetInfo reads, and that empty values leave
// the platform default in place.
func TestClientSystemIdentityContext(t *testing.T) {
	client, err := New(Options{
		DeviceName:    "embed-identity",
		SetupKey:      testSetupKey,
		ManagementURL: "http://127.0.0.1:1",
		OSName:        testOSName,
		OSVersion:     testOSVersion,
	})
	require.NoError(t, err)

	ctx := client.withSystemIdentity(context.Background())
	assert.Equal(t, "embed-identity", ctx.Value(system.DeviceNameCtxKey))
	assert.Equal(t, testOSName, ctx.Value(system.OsNameCtxKey))
	assert.Equal(t, testOSVersion, ctx.Value(system.OsVersionCtxKey))

	info := system.GetInfo(ctx)
	assert.Equal(t, runtime.GOOS, info.GoOS)
	assert.Equal(t, "embed-identity", info.Hostname)
	assert.Empty(t, info.UIVersion, "the embed client must not claim a NetBird UI")
	if runtime.GOOS == "ios" {
		assert.Equal(t, testOSName, info.OS)
		assert.Equal(t, testOSName, info.Kernel)
		assert.Equal(t, testOSVersion, info.OSVersion)
		assert.Equal(t, testOSVersion, info.KernelVersion)
	}

	unset, err := New(Options{
		DeviceName:    "embed-identity-unset",
		SetupKey:      testSetupKey,
		ManagementURL: "http://127.0.0.1:1",
	})
	require.NoError(t, err)
	ctx = unset.withSystemIdentity(context.Background())
	assert.Nil(t, ctx.Value(system.OsNameCtxKey), "an empty OSName must not override the platform value")
	assert.Nil(t, ctx.Value(system.OsVersionCtxKey), "an empty OSVersion must not override the platform value")
}

// TestClientReportedIdentity logs in to an in-process management server and
// reads the peer's stored meta back: what the dashboard shows and what posture
// checks evaluate. The NB version check passes only for a stamped build (see
// BUILD_TAGS.md); an unstamped "development" build must fail it.
func TestClientReportedIdentity(t *testing.T) {
	signalAddr := startSignal(t)
	mgmAddr, am := startManagementWithManager(t, signalAddr)
	ctx := context.Background()

	client := newIdentityTestClient(t, mgmAddr, "embed-identity-iphone-orchestra")
	startTestClient(t, client)

	p := peerOf(t, am, client)
	meta := p.Meta
	assert.Equal(t, runtime.GOOS, meta.GoOS)
	assert.Equal(t, "embed-identity-iphone-orchestra", meta.Hostname)
	assert.Equal(t, version.NetbirdVersion(), meta.WtVersion)
	assert.Empty(t, meta.UIVersion, "the embed client must not claim a NetBird UI")
	assert.True(t, meta.Flags.DisableServerRoutes)
	t.Logf("reported meta: goOS=%q os=%q osVersion=%q kernel=%q kernelVersion=%q netbirdVersion=%q hostname=%q",
		meta.GoOS, meta.OS, meta.OSVersion, meta.Kernel, meta.KernelVersion, meta.WtVersion, meta.Hostname)

	nbBase := requireNBVersionCheck(t, ctx, p)
	if nbBase != "" {
		above := bumpMinor(t, nbBase)
		ok, err := (&posture.NBVersionCheck{MinVersion: above}).Check(ctx, *p)
		require.NoError(t, err)
		assert.False(t, ok, "a minimum above the fork's NetBird base (%s) must fail", above)
	}

	if runtime.GOOS != "ios" {
		return
	}
	assert.Equal(t, testOSName, meta.OS)
	assert.Equal(t, testOSName, meta.Kernel)
	assert.Equal(t, testOSVersion, meta.OSVersion)
	assert.Equal(t, testOSVersion, meta.KernelVersion)

	for _, tc := range []struct {
		name  string
		check posture.OSVersionCheck
		want  bool
	}{
		{name: "ios minimum below", check: posture.OSVersionCheck{Ios: &posture.MinVersionCheck{MinVersion: "18.0"}}, want: true},
		{name: "ios minimum equal", check: posture.OSVersionCheck{Ios: &posture.MinVersionCheck{MinVersion: testOSVersion}}, want: true},
		{name: "ios minimum above", check: posture.OSVersionCheck{Ios: &posture.MinVersionCheck{MinVersion: "27.0"}}, want: false},
		{name: "no ios entry", check: posture.OSVersionCheck{Darwin: &posture.MinVersionCheck{MinVersion: "10.0"}}, want: false},
	} {
		ok, err := tc.check.Check(ctx, *p)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, ok, tc.name)
	}
}

// TestClientPostureGatedPolicy checks posture enforcement end to end: a policy
// whose source posture checks require the fork's NetBird base (and, on iOS, an
// iOS minimum) lets the client see its destination peer, and raising the NB
// version minimum above the base takes that peer away again. It needs a
// stamped build, because "development" fails the NB version check.
func TestClientPostureGatedPolicy(t *testing.T) {
	if version.IsDevelopmentVersion(version.NetbirdVersion()) {
		t.Skip("needs -ldflags \"-X github.com/netbirdio/netbird/version.version=0.84.1-orchestra\"")
	}
	signalAddr := startSignal(t)
	mgmAddr, am := startManagementWithManager(t, signalAddr)
	ctx := context.Background()

	client := newIdentityTestClient(t, mgmAddr, "embed-posture-client")
	startTestClient(t, client)
	other := newTestClient(t, mgmAddr, "embed-posture-other")
	startTestClient(t, other)
	waitNetworkMap(t, client)

	clientPeer := peerOf(t, am, client)
	otherPeer := peerOf(t, am, other)

	// The account starts with the "Default" all-to-all policy, which would
	// connect the peers regardless of posture.
	policies, err := am.ListPolicies(ctx, testAccountID, testAdminID)
	require.NoError(t, err)
	for _, p := range policies {
		require.NoError(t, am.DeletePolicy(ctx, testAccountID, p.ID, testAdminID))
	}
	requireRemotePeer(t, client, otherPeer.Key, false, "without a policy the peers must not see each other")

	nbBase, _, _ := strings.Cut(version.NetbirdVersion(), "-")
	checks := &posture.Checks{
		Name: "orchestra",
		Checks: posture.ChecksDefinition{
			NBVersionCheck: &posture.NBVersionCheck{MinVersion: nbBase},
		},
	}
	if runtime.GOOS == "ios" {
		checks.Checks.OSVersionCheck = &posture.OSVersionCheck{Ios: &posture.MinVersionCheck{MinVersion: "18.0"}}
	}
	checks, err = am.SavePostureChecks(ctx, testAccountID, testAdminID, checks, true)
	require.NoError(t, err)

	src := &types.Group{ID: "d4b6qkl2fvbs73b2hn50", Name: "embed-posture-src", Peers: []string{clientPeer.ID}}
	dst := &types.Group{ID: "d4b6qkl2fvbs73b2hn51", Name: "embed-posture-dst", Peers: []string{otherPeer.ID}}
	require.NoError(t, am.CreateGroup(ctx, testAccountID, testAdminID, src))
	require.NoError(t, am.CreateGroup(ctx, testAccountID, testAdminID, dst))
	_, err = am.SavePolicy(ctx, testAccountID, testAdminID, &types.Policy{
		Name:                "embed-posture",
		Enabled:             true,
		SourcePostureChecks: []string{checks.ID},
		Rules: []*types.PolicyRule{{
			Name:          "embed-posture",
			Enabled:       true,
			Sources:       []string{src.ID},
			Destinations:  []string{dst.ID},
			Bidirectional: true,
			Protocol:      types.PolicyRuleProtocolALL,
			Action:        types.PolicyTrafficActionAccept,
		}},
	}, true)
	require.NoError(t, err)

	requireRemotePeer(t, client, otherPeer.Key, true, "a client that passes the posture checks must see the destination peer")

	checks.Checks.NBVersionCheck = &posture.NBVersionCheck{MinVersion: bumpMinor(t, nbBase)}
	_, err = am.SavePostureChecks(ctx, testAccountID, testAdminID, checks, false)
	require.NoError(t, err)
	requireRemotePeer(t, client, otherPeer.Key, false, "a minimum above the fork's NetBird base must take the peer away")
}

func newIdentityTestClient(t *testing.T, mgmAddr, name string) *Client {
	t.Helper()
	wgPort := 0
	client, err := New(Options{
		DeviceName:    name,
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmAddr,
		WireguardPort: &wgPort,
		OSName:        testOSName,
		OSVersion:     testOSVersion,
	})
	require.NoError(t, err)
	return client
}

// requireNBVersionCheck evaluates management's NB version check against the
// stored peer and returns the NetBird base of a stamped build, or "" for a
// development build, which must fail the check.
func requireNBVersionCheck(t *testing.T, ctx context.Context, p *nbpeer.Peer) string {
	t.Helper()
	if version.IsDevelopmentVersion(p.Meta.WtVersion) {
		ok, err := (&posture.NBVersionCheck{MinVersion: "0.0.1"}).Check(ctx, *p)
		assert.Error(t, err, "development is not a version")
		assert.False(t, ok, "an unstamped build must fail every NB version check")
		return ""
	}
	nbBase, _, _ := strings.Cut(p.Meta.WtVersion, "-")
	for _, minVer := range []string{"0.26.0", nbBase} {
		ok, err := (&posture.NBVersionCheck{MinVersion: minVer}).Check(ctx, *p)
		require.NoError(t, err)
		assert.True(t, ok, "%s must pass an NB version minimum of %s", p.Meta.WtVersion, minVer)
	}
	return nbBase
}

// bumpMinor returns the next minor release after v, e.g. 0.85.0 for 0.84.1.
func bumpMinor(t *testing.T, v string) string {
	t.Helper()
	parts := strings.Split(v, ".")
	require.Len(t, parts, 3, "version %q", v)
	minor, err := strconv.Atoi(parts[1])
	require.NoError(t, err, "version %q", v)
	return parts[0] + "." + strconv.Itoa(minor+1) + ".0"
}

func requireRemotePeer(t *testing.T, client *Client, pubKey string, want bool, msg string) {
	t.Helper()
	require.Eventually(t, func() bool {
		nm, _, err := client.LatestNetworkMap()
		if err != nil {
			return false
		}
		found := false
		for _, rp := range nm.GetRemotePeers() {
			if rp.GetWgPubKey() == pubKey {
				found = true
			}
		}
		return found == want
	}, 30*time.Second, 50*time.Millisecond, msg)
}
