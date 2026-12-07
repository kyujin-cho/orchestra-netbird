package embed

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/server/config"
	mgmt "github.com/netbirdio/netbird/management/server"
	mgmtauth "github.com/netbirdio/netbird/management/server/auth"
	"github.com/netbirdio/netbird/management/server/store"
	nbauth "github.com/netbirdio/netbird/shared/auth"
)

const (
	fakeIdPClientID = "orchestra-test-client"
	fakeIdPAudience = "orchestra-test-audience"
	fakeIdPKeyID    = "test-key"
	fakeIdPSubject  = "sso-user-1"
	fakeIdPEmail    = "sso-user@example.com"
)

// fakeIdP is a minimal OIDC provider: an authorize endpoint that redirects
// with a code, a token endpoint that checks the PKCE verifier and serves the
// device code grant, a device authorization endpoint, and a JWKS endpoint for
// management's token validation. Tokens are RS256 JWTs.
type fakeIdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu      sync.Mutex
	codes   map[string]pkceGrant
	devices map[string]*deviceGrant
	polls   int
}

type pkceGrant struct {
	challenge   string
	redirectURI string
}

type deviceGrant struct {
	userCode string
	approved bool
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	idp := &fakeIdP{
		t:       t,
		key:     key,
		codes:   map[string]pkceGrant{},
		devices: map[string]*deviceGrant{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", idp.authorize)
	mux.HandleFunc("/token", idp.token)
	mux.HandleFunc("/device/authorize", idp.deviceAuthorize)
	mux.HandleFunc("/jwks", idp.jwks)
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (f *fakeIdP) issuer() string { return f.srv.URL }

func randomString(t *testing.T) string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *fakeIdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirectURI := q.Get("redirect_uri")
	switch {
	case q.Get("response_type") != "code",
		q.Get("client_id") != fakeIdPClientID,
		q.Get("code_challenge_method") != "S256",
		q.Get("code_challenge") == "",
		q.Get("state") == "",
		redirectURI == "":
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}

	code := randomString(f.t)
	f.mu.Lock()
	f.codes[code] = pkceGrant{challenge: q.Get("code_challenge"), redirectURI: redirectURI}
	f.mu.Unlock()

	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	tq := target.Query()
	tq.Set("code", code)
	tq.Set("state", q.Get("state"))
	target.RawQuery = tq.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, "invalid_request")
		return
	}
	clientID := r.PostForm.Get("client_id")
	if user, _, ok := r.BasicAuth(); ok {
		clientID, _ = url.QueryUnescape(user)
	}
	if clientID != fakeIdPClientID {
		writeOAuthError(w, "invalid_client")
		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		f.mu.Lock()
		grant, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok ||
			grant.redirectURI != r.PostForm.Get("redirect_uri") ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge {
			writeOAuthError(w, "invalid_grant")
			return
		}
	case "urn:ietf:params:oauth:grant-type:device_code":
		f.mu.Lock()
		grant, ok := f.devices[r.PostForm.Get("device_code")]
		f.polls++
		approved := ok && grant.approved
		f.mu.Unlock()
		if !ok {
			writeOAuthError(w, "invalid_grant")
			return
		}
		if !approved {
			writeOAuthError(w, "authorization_pending")
			return
		}
	default:
		writeOAuthError(w, "unsupported_grant_type")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": f.signToken(),
		"id_token":     f.signToken(),
		"token_type":   "Bearer",
		"expires_in":   300,
	})
}

func writeOAuthError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": code})
}

func (f *fakeIdP) deviceAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") != fakeIdPClientID {
		writeOAuthError(w, "invalid_client")
		return
	}
	deviceCode := randomString(f.t)
	userCode := strings.ToUpper(randomString(f.t)[:8])
	f.mu.Lock()
	f.devices[deviceCode] = &deviceGrant{userCode: userCode}
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          f.srv.URL + "/device",
		"verification_uri_complete": f.srv.URL + "/device?user_code=" + userCode,
		"expires_in":                60,
		"interval":                  1,
	})
}

// approve marks the device grant with userCode as approved by the user.
func (f *fakeIdP) approve(userCode string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, g := range f.devices {
		if g.userCode == userCode {
			g.approved = true
			return true
		}
	}
	return false
}

func (f *fakeIdP) pollCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

func (f *fakeIdP) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := f.key.PublicKey
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"kid": fakeIdPKeyID,
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

func (f *fakeIdP) signToken() string {
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   f.issuer(),
		"sub":   fakeIdPSubject,
		"aud":   fakeIdPAudience,
		"email": fakeIdPEmail,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"jti":   randomString(f.t),
	})
	tok.Header["kid"] = fakeIdPKeyID
	signed, err := tok.SignedString(f.key)
	require.NoError(f.t, err)
	return signed
}

// freeLoopbackPort returns a TCP port that is free on 127.0.0.1 right now.
func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

type ssoHarness struct {
	idp          *fakeIdP
	mgmAddr      string
	signalAddr   string
	redirectPort int
	accounts     *mgmt.DefaultAccountManager
}

// startSSOManagement starts the fake IdP, a signal server and management
// configured to advertise the IdP's PKCE and/or device flow and to validate
// its JWTs against the IdP's JWKS.
func startSSOManagement(t *testing.T, pkce, device bool) *ssoHarness {
	t.Helper()

	idp := newFakeIdP(t)
	h := &ssoHarness{idp: idp, redirectPort: freeLoopbackPort(t)}
	h.signalAddr = startSignal(t)

	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	addr, am := startManagementWithOptions(t, lis, h.signalAddr, "127.0.0.1:1234", managementOptions{
		configure: func(cfg *config.Config) {
			if pkce {
				cfg.PKCEAuthorizationFlow = &config.PKCEAuthorizationFlow{ProviderConfig: config.ProviderConfig{
					ClientID:              fakeIdPClientID,
					Audience:              fakeIdPAudience,
					AuthorizationEndpoint: idp.issuer() + "/authorize",
					TokenEndpoint:         idp.issuer() + "/token",
					Scope:                 "openid email",
					RedirectURLs:          []string{fmt.Sprintf("http://localhost:%d/", h.redirectPort)},
				}}
			}
			if device {
				cfg.DeviceAuthorizationFlow = &config.DeviceAuthorizationFlow{Provider: "hosted", ProviderConfig: config.ProviderConfig{
					ClientID:           fakeIdPClientID,
					Audience:           fakeIdPAudience,
					DeviceAuthEndpoint: idp.issuer() + "/device/authorize",
					TokenEndpoint:      idp.issuer() + "/token",
					Scope:              "openid email",
				}}
			}
		},
		authManager: func(s store.Store) mgmtauth.Manager {
			return mgmtauth.NewManager(s, idp.issuer(), fakeIdPAudience, idp.issuer()+"/jwks", "sub", []string{fakeIdPAudience}, false, nil)
		},
	})
	h.mgmAddr = addr
	h.accounts = am
	return h
}

func (h *ssoHarness) managementURL() string { return "http://" + h.mgmAddr }

// browse plays the browser: it opens url and follows redirects, which for
// PKCE ends at the flow's loopback listener.
func browse(t *testing.T, target string) {
	t.Helper()
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Get(target)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "localhost", resp.Request.URL.Hostname(), "browser must end at the loopback redirect")
}

// tokenClaims decodes a JWT payload without verifying it.
func tokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	claims := map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

func newTestLoginFlow(t *testing.T, opts LoginOptions) *LoginFlow {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	flow, err := NewLoginFlow(ctx, opts)
	require.NoError(t, err)
	t.Cleanup(flow.Close)
	return flow
}

func TestLoginFlowPKCE(t *testing.T) {
	h := startSSOManagement(t, true, true)
	flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL(), LoginHint: fakeIdPEmail})
	require.Equal(t, LoginFlowPKCE, flow.Kind())

	info, err := flow.Start(context.Background())
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(info.URL, h.idp.issuer()+"/authorize?"), "URL must be the IdP authorize endpoint")
	require.Contains(t, info.URL, "login_hint=")
	require.Empty(t, info.UserCode)
	require.WithinDuration(t, time.Now().Add(5*time.Minute), info.ExpiresAt, time.Minute)

	_, err = flow.Start(context.Background())
	require.ErrorIs(t, err, ErrLoginAlreadyStarted)

	browse(t, info.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	token, err := flow.Wait(ctx)
	require.NoError(t, err)
	claims := tokenClaims(t, token)
	require.Equal(t, fakeIdPSubject, claims["sub"])
	require.Equal(t, fakeIdPAudience, claims["aud"])

	again, err := flow.Wait(ctx)
	require.NoError(t, err)
	require.Equal(t, token, again, "a finished flow returns the same result")
}

func TestLoginFlowDevice(t *testing.T) {
	h := startSSOManagement(t, true, true)
	flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL(), PreferDeviceFlow: true})
	require.Equal(t, LoginFlowDevice, flow.Kind(), "PreferDeviceFlow must win over an available PKCE flow")

	info, err := flow.Start(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, info.UserCode)
	require.Equal(t, h.idp.issuer()+"/device?user_code="+info.UserCode, info.URL)

	type result struct {
		token string
		err   error
	}
	resCh := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		token, err := flow.Wait(ctx)
		resCh <- result{token, err}
	}()

	// The flow must keep polling through authorization_pending.
	require.Eventually(t, func() bool { return h.idp.pollCount() >= 1 }, 10*time.Second, 50*time.Millisecond)
	select {
	case res := <-resCh:
		t.Fatalf("Wait returned before approval: %v", res.err)
	default:
	}

	require.True(t, h.idp.approve(info.UserCode))
	res := <-resCh
	require.NoError(t, res.err)
	require.Equal(t, fakeIdPSubject, tokenClaims(t, res.token)["sub"])
}

func TestLoginFlowFallsBackToDevice(t *testing.T) {
	t.Run("pkce not configured", func(t *testing.T) {
		h := startSSOManagement(t, false, true)
		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
		require.Equal(t, LoginFlowDevice, flow.Kind())
	})

	t.Run("pkce redirect port taken", func(t *testing.T) {
		h := startSSOManagement(t, true, true)
		busy, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(h.redirectPort))
		require.NoError(t, err)
		defer busy.Close()

		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
		require.Equal(t, LoginFlowDevice, flow.Kind())
	})

	t.Run("no sso configured", func(t *testing.T) {
		h := startSSOManagement(t, false, false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := NewLoginFlow(ctx, LoginOptions{ManagementURL: h.managementURL()})
		require.Error(t, err)
	})
}

func TestLoginFlowConfigPathIsReadOnly(t *testing.T) {
	h := startSSOManagement(t, true, true)
	path := filepath.Join(t.TempDir(), "config.json")

	flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL(), ConfigPath: path})
	require.Equal(t, LoginFlowPKCE, flow.Kind())
	_, err := os.Stat(path)
	require.True(t, os.IsNotExist(err), "the login flow must not create the profile config")

	_, err = NewLoginFlow(context.Background(), LoginOptions{ConfigPath: path})
	require.Error(t, err, "a management URL is required")
}

// loginGoroutines lists the goroutines that belong to a login flow: the flow's
// own, the PKCE callback server's and the device flow's poller.
func loginGoroutines() []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	var found []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "embed.(*LoginFlow)") ||
			strings.Contains(g, "internal/auth.serveCallback") ||
			strings.Contains(g, "internal/auth.(*PKCEAuthorizationFlow)") ||
			strings.Contains(g, "internal/auth.(*DeviceAuthorizationFlow)") {
			found = append(found, g)
		}
	}
	return found
}

func requireNoLoginGoroutines(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool { return len(loginGoroutines()) == 0 }, 10*time.Second, 50*time.Millisecond,
		"login flow goroutines left behind: %v", loginGoroutines())
}

func requirePortClosed(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err == nil {
		_ = conn.Close()
	}
	require.Error(t, err, "redirect listener on port %d must be closed", port)
}

func TestLoginFlowCloseAndCancel(t *testing.T) {
	h := startSSOManagement(t, true, true)

	t.Run("wait before start", func(t *testing.T) {
		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
		_, err := flow.Wait(context.Background())
		require.ErrorIs(t, err, ErrLoginNotStarted)
		flow.Close()
		flow.Close()
		_, err = flow.Start(context.Background())
		require.ErrorIs(t, err, ErrLoginClosed)
		_, err = flow.Wait(context.Background())
		require.ErrorIs(t, err, ErrLoginClosed)
	})

	t.Run("pkce close", func(t *testing.T) {
		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
		require.Equal(t, LoginFlowPKCE, flow.Kind())
		_, err := flow.Start(context.Background())
		require.NoError(t, err)

		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(h.redirectPort)), time.Second)
		require.NoError(t, err, "redirect listener must be up once Start returns")
		require.NoError(t, conn.Close())

		waitErr := make(chan error, 1)
		go func() {
			_, err := flow.Wait(context.Background())
			waitErr <- err
		}()
		require.Eventually(t, func() bool { return len(loginGoroutines()) > 0 }, 5*time.Second, 10*time.Millisecond,
			"the goroutine check must see a running flow")
		flow.Close()
		flow.Close()
		select {
		case err := <-waitErr:
			require.ErrorIs(t, err, ErrLoginClosed)
		case <-time.After(10 * time.Second):
			t.Fatal("Wait did not return after Close")
		}
		requirePortClosed(t, h.redirectPort)
		requireNoLoginGoroutines(t)
	})

	t.Run("pkce wait cancelled", func(t *testing.T) {
		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
		_, err := flow.Start(context.Background())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err = flow.Wait(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		requirePortClosed(t, h.redirectPort)
		requireNoLoginGoroutines(t)
	})

	t.Run("device wait cancelled", func(t *testing.T) {
		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL(), PreferDeviceFlow: true})
		_, err := flow.Start(context.Background())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		_, err = flow.Wait(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		requireNoLoginGoroutines(t)
	})

	t.Run("restart after close", func(t *testing.T) {
		// The port is free again: a new flow can take it and complete.
		flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
		require.Equal(t, LoginFlowPKCE, flow.Kind())
		info, err := flow.Start(context.Background())
		require.NoError(t, err)
		browse(t, info.URL)
		_, err = flow.Wait(context.Background())
		require.NoError(t, err)
		requireNoLoginGoroutines(t)
	})
}

// TestLoginFlowTokenRegistersPeer runs the PKCE login and starts an embedded
// client with the resulting token: management validates it against the fake
// IdP's JWKS and registers the peer under the IdP user.
func TestLoginFlowTokenRegistersPeer(t *testing.T) {
	h := startSSOManagement(t, true, true)
	flow := newTestLoginFlow(t, LoginOptions{ManagementURL: h.managementURL()})
	info, err := flow.Start(context.Background())
	require.NoError(t, err)
	browse(t, info.URL)
	token, err := flow.Wait(context.Background())
	require.NoError(t, err)

	wgPort := 0
	client, err := New(Options{
		DeviceName:    "embed-sso-test",
		JWTToken:      token,
		ManagementURL: h.managementURL(),
		WireguardPort: &wgPort,
	})
	require.NoError(t, err)

	startCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, client.Start(startCtx), "the SSO token must register the peer")
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		require.NoError(t, client.Stop(stopCtx))
	})

	accountID, err := h.accounts.GetAccountIDByUserID(context.Background(), nbauth.UserAuth{UserId: fakeIdPSubject})
	require.NoError(t, err, "management must have created the IdP user's account")
	require.NotEmpty(t, accountID)

	peers, err := h.accounts.GetPeers(context.Background(), accountID, fakeIdPSubject, "", "", "")
	require.NoError(t, err)
	require.Len(t, peers, 1)
	require.Equal(t, fakeIdPSubject, peers[0].UserID, "peer must belong to the IdP user")
}
