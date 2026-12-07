package libbox

import (
	"context"
	"errors"
	"net/url"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// NetBirdLoginKindPKCE is the OAuth 2.0 authorization code flow with
	// PKCE: open NetBirdLoginInfo.URL in a browser on this device; the IdP
	// redirects it to a loopback listener in this process.
	NetBirdLoginKindPKCE = "pkce"
	// NetBirdLoginKindDevice is the device authorization grant (RFC 8628):
	// show NetBirdLoginInfo.UserCode and open NetBirdLoginInfo.URL; there is
	// no redirect.
	NetBirdLoginKindDevice = "device"

	// NetBirdLoginErrorCancelled is the message of the error Start and Wait
	// return once the login was closed.
	NetBirdLoginErrorCancelled = "netbird login cancelled"
)

// netBirdLoginRequestTimeout bounds Start: the management request for the SSO
// configuration and, for the device flow, the device authorization request.
var netBirdLoginRequestTimeout = 30 * time.Second

var errNetBirdLoginCancelled = errors.New(NetBirdLoginErrorCancelled)

// NetBirdLoginInfo is what the user needs to complete a NetBird SSO login.
type NetBirdLoginInfo struct {
	// Kind is NetBirdLoginKindPKCE or NetBirdLoginKindDevice.
	Kind string
	// URL is the page to open: the IdP authorize URL for PKCE, the
	// verification URI (with the code filled in where the IdP supports it)
	// for the device flow.
	URL string
	// UserCode is the code to confirm on the verification page, empty for
	// PKCE.
	UserCode string
	// ExpiresAtUnixMilli is when the login stops waiting for the user, in
	// Unix milliseconds.
	ExpiresAtUnixMilli int64
}

// netBirdLoginOptions are the NewNetBirdLogin arguments.
type netBirdLoginOptions struct {
	managementURL    string
	preferDeviceFlow bool
	sessionExtend    bool
	loginHint        string
	configPath       string
}

// netBirdLoginFlow is the embedded client's login flow (with_netbird).
type netBirdLoginFlow interface {
	kind() string
	start(ctx context.Context) (*NetBirdLoginInfo, error)
	wait(ctx context.Context) (string, error)
	close()
}

// NetBirdLogin runs a NetBird SSO login in the containing app, decision D8
// (orchestra#23): it asks the NetBird management server for its identity
// provider's PKCE or device flow, and yields the JWT to hand to the netbird
// endpoint with CommandClient.NetBirdSubmitJWT. It runs in the app process,
// not through the extension, and does not register the peer.
//
// Use: NewNetBirdLogin, Start (show the info: open the URL, and for the device
// flow the user code), Wait on a background thread, then Close. A login runs
// once; create a new one to retry. Close may be called from any thread at any
// time and makes a pending Start or Wait return NetBirdLoginErrorCancelled;
// for PKCE it also closes the loopback redirect listener.
//
// The token Wait returns is a credential: never log or persist it.
type NetBirdLogin struct {
	options netBirdLoginOptions

	ctx    context.Context
	cancel context.CancelFunc

	access  sync.Mutex
	started bool
	flow    netBirdLoginFlow
}

// NewNetBirdLogin prepares an SSO login against the NetBird management server
// managementURL (the endpoint's management_url). It does no network I/O;
// Start does.
//
// preferDeviceFlow uses the device flow even when management offers PKCE;
// otherwise PKCE is used, falling back to the device flow when management has
// no usable PKCE configuration. sessionExtend marks a re-login of an already
// registered peer, so the IdP asks for the account instead of reusing its own
// session: set it when renewing an expired or expiring session. loginHint
// pre-fills the account at the IdP, or is empty.
//
// configPath is optional: the absolute path of the endpoint's NetBird config
// file (config_path, in the App Group container). The login only reads it,
// never writes it, to talk to management with the peer's WireGuard key and to
// present its mTLS client certificate, if any, to the IdP; a missing file is
// not an error. Empty uses a throwaway key, which works just as well for the
// login itself.
func NewNetBirdLogin(managementURL string, preferDeviceFlow bool, sessionExtend bool, loginHint string, configPath string) (*NetBirdLogin, error) {
	if !netBirdIncluded {
		return nil, E.New("NetBird is not included in this build, rebuild with -tags with_netbird")
	}
	if managementURL == "" {
		return nil, E.New("missing netbird management URL")
	}
	parsedURL, err := url.Parse(managementURL)
	if err != nil {
		return nil, E.Cause(err, "parse netbird management URL")
	}
	if (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, E.New("invalid netbird management URL: ", managementURL)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &NetBirdLogin{
		options: netBirdLoginOptions{
			managementURL:    managementURL,
			preferDeviceFlow: preferDeviceFlow,
			sessionExtend:    sessionExtend,
			loginHint:        loginHint,
			configPath:       configPath,
		},
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

// Kind reports the flow management selected, NetBirdLoginKindPKCE or
// NetBirdLoginKindDevice, once Start has returned; it is empty before.
func (l *NetBirdLogin) Kind() string {
	l.access.Lock()
	defer l.access.Unlock()
	if l.flow == nil {
		return ""
	}
	return l.flow.kind()
}

// Start fetches the SSO configuration from management and begins the login.
// For PKCE the loopback redirect listener is already accepting when it
// returns, so the URL can be opened right away. It blocks on the network (up
// to 30 seconds): call it off the main thread. Start may be called once.
func (l *NetBirdLogin) Start() (*NetBirdLoginInfo, error) {
	l.access.Lock()
	if l.ctx.Err() != nil {
		l.access.Unlock()
		return nil, errNetBirdLoginCancelled
	}
	if l.started {
		l.access.Unlock()
		return nil, E.New("netbird login already started")
	}
	l.started = true
	l.access.Unlock()

	ctx, cancel := context.WithTimeout(l.ctx, netBirdLoginRequestTimeout)
	defer cancel()
	flow, err := newNetBirdLoginFlow(ctx, l.options)
	if err != nil {
		if l.ctx.Err() != nil {
			return nil, errNetBirdLoginCancelled
		}
		return nil, E.Cause(err, "netbird login")
	}
	l.access.Lock()
	if l.ctx.Err() != nil {
		l.access.Unlock()
		flow.close()
		return nil, errNetBirdLoginCancelled
	}
	l.flow = flow
	l.access.Unlock()

	info, err := flow.start(ctx)
	if err != nil {
		if l.ctx.Err() != nil {
			return nil, errNetBirdLoginCancelled
		}
		return nil, E.Cause(err, "netbird login")
	}
	return info, nil
}

// Wait blocks until the user completes the login and returns the JWT for
// CommandClient.NetBirdSubmitJWT. Call it on a background thread after Start;
// Close makes it return NetBirdLoginErrorCancelled. It also returns an error
// when the login fails or expires. After the login has finished, Wait returns
// the same result again.
func (l *NetBirdLogin) Wait() (string, error) {
	l.access.Lock()
	flow := l.flow
	l.access.Unlock()
	if flow == nil {
		if l.ctx.Err() != nil {
			return "", errNetBirdLoginCancelled
		}
		return "", E.New("netbird login not started")
	}
	token, err := flow.wait(l.ctx)
	if err != nil {
		if l.ctx.Err() != nil {
			return "", errNetBirdLoginCancelled
		}
		return "", E.Cause(err, "netbird login")
	}
	return token, nil
}

// Close ends the login: it stops polling the IdP or closes the redirect
// listener, and makes a pending Start or Wait return
// NetBirdLoginErrorCancelled. Safe to call more than once, from any thread.
func (l *NetBirdLogin) Close() {
	l.access.Lock()
	l.cancel()
	flow := l.flow
	l.access.Unlock()
	if flow != nil {
		flow.close()
	}
}
