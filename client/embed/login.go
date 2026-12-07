package embed

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/netbirdio/netbird/client/internal/auth"
	"github.com/netbirdio/netbird/client/internal/profilemanager"
	"github.com/netbirdio/netbird/client/mdm"
)

// Login flow kinds reported by LoginFlow.Kind.
const (
	// LoginFlowPKCE is the OAuth 2.0 authorization code flow with PKCE. The
	// IdP redirects the browser to a loopback listener in this process.
	LoginFlowPKCE = "pkce"
	// LoginFlowDevice is the OAuth 2.0 device authorization grant (RFC 8628).
	// The user enters a code on the IdP's verification page; no redirect.
	LoginFlowDevice = "device"
)

var (
	// ErrLoginNotStarted is returned by LoginFlow.Wait before Start.
	ErrLoginNotStarted = errors.New("login flow not started")
	// ErrLoginAlreadyStarted is returned by a second LoginFlow.Start.
	ErrLoginAlreadyStarted = errors.New("login flow already started")
	// ErrLoginClosed is returned once the login flow has been closed.
	ErrLoginClosed = errors.New("login flow closed")
)

// LoginOptions configures NewLoginFlow.
type LoginOptions struct {
	// ManagementURL is the management server to fetch the SSO configuration
	// from. Required.
	ManagementURL string
	// PreferDeviceFlow uses the device authorization flow even when
	// management offers PKCE.
	PreferDeviceFlow bool
	// LoginHint pre-fills the account at the IdP (login_hint), e.g. the email
	// of the account the profile was last registered with.
	LoginHint string
	// SessionExtend marks the login as renewing the session of an already
	// registered peer. Management then makes the IdP ask for the account
	// instead of answering from whatever session it holds, so the token
	// belongs to the peer's user (see PKCEAuthorizationFlowRequest).
	SessionExtend bool
	// ConfigPath optionally names the profile config.json. It is only read,
	// never written: the flow reuses its WireGuard key to talk to management
	// and its mTLS client certificate, if any, for the IdP token request.
	// Without it an ephemeral key is used, which works just as well.
	ConfigPath string
}

// LoginInfo is what the user needs to complete the login.
type LoginInfo struct {
	// URL is the page to open in a browser: the IdP authorize URL for PKCE,
	// the verification URI (with the code filled in where the IdP supports
	// it) for the device flow.
	URL string
	// UserCode is the code the user confirms on the verification page.
	// Empty for PKCE.
	UserCode string
	// ExpiresAt is when the flow gives up waiting for the user.
	ExpiresAt time.Time
}

// LoginFlow runs an interactive SSO login against the IdP that a NetBird
// management server advertises, and yields the JWT that Options.JWTToken and
// Client.ExtendAuthSession take. It does not register the peer: the token is
// handed to whoever does (an embed Client, possibly in another process).
//
// Use it from a foreground app: NewLoginFlow, Start, show LoginInfo, Wait,
// Close. A LoginFlow runs once; start a new one to retry.
type LoginFlow struct {
	flow auth.OAuthFlow
	kind string

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	started bool

	done  chan struct{}
	token string
	err   error
}

// NewLoginFlow asks management for its SSO configuration and prepares the
// flow to use: PKCE unless PreferDeviceFlow is set, with a fallback to the
// device flow when management offers no usable PKCE configuration (none
// configured, or none of its redirect ports free). ctx bounds the management
// request.
func NewLoginFlow(ctx context.Context, opts LoginOptions) (*LoginFlow, error) {
	if opts.ManagementURL == "" {
		return nil, errors.New("management URL is required")
	}

	config, err := loginConfig(opts)
	if err != nil {
		return nil, err
	}

	// isUnixDesktopClient=true: only PreferDeviceFlow decides, not whether
	// this is a headless Linux host.
	flow, err := auth.NewOAuthFlow(ctx, config, true, opts.PreferDeviceFlow, opts.LoginHint, opts.SessionExtend)
	if err != nil {
		return nil, fmt.Errorf("get SSO login flow from management: %w", err)
	}

	var kind string
	switch f := flow.(type) {
	case *auth.PKCEAuthorizationFlow:
		kind = LoginFlowPKCE
		// The browser that follows the redirect runs on this device.
		f.SetLoopbackOnly()
	case *auth.DeviceAuthorizationFlow:
		kind = LoginFlowDevice
	default:
		return nil, fmt.Errorf("unsupported login flow %T", flow)
	}

	flowCtx, cancel := context.WithCancel(context.Background())
	return &LoginFlow{
		flow:   flow,
		kind:   kind,
		ctx:    flowCtx,
		cancel: cancel,
		done:   make(chan struct{}),
	}, nil
}

// loginConfig builds the in-memory profile the auth package needs: a
// WireGuard key for the management request, and the optional mTLS client
// certificate for the IdP. Nothing is written to disk.
func loginConfig(opts LoginOptions) (*profilemanager.Config, error) {
	var config *profilemanager.Config
	var err error
	if opts.ConfigPath != "" {
		config, err = profilemanager.ReadConfigOrDefault(opts.ConfigPath)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		mgmURL, err := profilemanager.ParseServiceURL("Management URL", opts.ManagementURL)
		if err != nil {
			return nil, err
		}
		config.ManagementURL = mgmURL
	} else {
		config, err = profilemanager.CreateInMemoryConfig(profilemanager.ConfigInput{ManagementURL: opts.ManagementURL})
		if err != nil {
			return nil, fmt.Errorf("create config: %w", err)
		}
	}
	// Same management URL the embedded client would use under a managed
	// policy that forces one.
	config.ApplyMDMPolicy(mdm.NewLoader(nil).Load())
	if _, err := config.EnsureIdentity(); err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return config, nil
}

// Kind reports the flow management selected: LoginFlowPKCE or LoginFlowDevice.
func (l *LoginFlow) Kind() string {
	return l.kind
}

// Start begins the login and returns what to show the user. For PKCE the
// loopback redirect listener is already accepting when Start returns, so the
// URL can be opened right away. Start may be called once; ctx bounds the
// device authorization request, and if it ends first the flow is closed.
func (l *LoginFlow) Start(ctx context.Context) (LoginInfo, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil {
		return LoginInfo{}, ErrLoginClosed
	}
	if l.started {
		return LoginInfo{}, ErrLoginAlreadyStarted
	}

	// The PKCE flow builds its URL locally; the device flow asks the IdP and
	// does not take a context, so honour ctx around it. Giving up leaves the
	// request running, so the flow is closed rather than left to a second
	// Start that would race it.
	type result struct {
		info auth.AuthFlowInfo
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		info, err := l.flow.RequestAuthInfo(ctx)
		resCh <- result{info, err}
	}()
	var res result
	select {
	case res = <-resCh:
	case <-ctx.Done():
		l.cancel()
		return LoginInfo{}, ctx.Err()
	case <-l.ctx.Done():
		return LoginInfo{}, ErrLoginClosed
	}
	if res.err != nil {
		return LoginInfo{}, fmt.Errorf("request login info: %w", res.err)
	}
	info := res.info

	var wait func() (auth.TokenInfo, error)
	if pkce, ok := l.flow.(*auth.PKCEAuthorizationFlow); ok {
		w, err := pkce.ListenCallback(l.ctx, info)
		if err != nil {
			return LoginInfo{}, fmt.Errorf("listen for the login redirect: %w", err)
		}
		wait = w
	} else {
		wait = func() (auth.TokenInfo, error) {
			return l.flow.WaitToken(l.ctx, info)
		}
	}

	l.started = true
	go l.finish(wait)

	return LoginInfo{
		URL:       info.VerificationURIComplete,
		UserCode:  info.UserCode,
		ExpiresAt: time.Now().Add(time.Duration(info.ExpiresIn) * time.Second),
	}, nil
}

func (l *LoginFlow) finish(wait func() (auth.TokenInfo, error)) {
	tokenInfo, err := wait()
	if err == nil {
		l.token = tokenInfo.GetTokenToUse()
		if l.token == "" {
			err = errors.New("identity provider returned no token")
		}
	} else if l.ctx.Err() != nil {
		err = ErrLoginClosed
	}
	l.err = err
	close(l.done)
}

// Wait blocks until the user completes the login and returns the JWT to pass
// as Options.JWTToken or to Client.ExtendAuthSession: the ID or the access
// token, whichever management's IdP configuration selects. It returns an error
// if the login fails or expires, ErrLoginClosed after Close, and ctx.Err()
// when ctx is done, which also ends the flow and releases its listener.
// After the flow has finished, Wait returns the same result again.
//
// The token is a credential: do not log or persist it.
func (l *LoginFlow) Wait(ctx context.Context) (string, error) {
	l.mu.Lock()
	started := l.started
	l.mu.Unlock()
	if !started {
		if l.ctx.Err() != nil {
			return "", ErrLoginClosed
		}
		return "", ErrLoginNotStarted
	}

	select {
	case <-l.done:
	case <-ctx.Done():
		l.Close()
		<-l.done
		return "", ctx.Err()
	}
	return l.token, l.err
}

// Close ends the flow: it stops polling the IdP or closes the redirect
// listener, and makes a pending Wait return ErrLoginClosed. It does not wait
// for the flow's goroutine; a later Wait does. Safe to call more than once and
// concurrently with Wait.
func (l *LoginFlow) Close() {
	l.cancel()
}
