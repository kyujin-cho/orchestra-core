//go:build with_netbird

package netbird

import (
	"context"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/stretchr/testify/require"
)

// fakePlatform records the notifications the endpoint sends. Only the
// notification methods and UnderNetworkExtension are implemented.
type fakePlatform struct {
	adapter.PlatformInterface
	usePlatformNotification bool

	access    sync.Mutex
	sent      []*adapter.Notification
	cancelled []string
}

func (p *fakePlatform) UnderNetworkExtension() bool {
	return false
}

func (p *fakePlatform) UsePlatformNotification() bool {
	return p.usePlatformNotification
}

func (p *fakePlatform) SendNotification(notification *adapter.Notification) error {
	p.access.Lock()
	defer p.access.Unlock()
	p.sent = append(p.sent, notification)
	return nil
}

func (p *fakePlatform) CancelNotification(identifier string, typeID int32) error {
	p.access.Lock()
	defer p.access.Unlock()
	p.cancelled = append(p.cancelled, identifier+"/"+strconv.Itoa(int(typeID)))
	return nil
}

func (p *fakePlatform) counts() (sent int, cancelled int) {
	p.access.Lock()
	defer p.access.Unlock()
	return len(p.sent), len(p.cancelled)
}

// newStatusTestEndpoint creates an endpoint that is not started, with
// jwt_from_platform and no credential, against a management URL nothing
// listens on.
func newStatusTestEndpoint(t *testing.T, platform adapter.PlatformInterface) *Endpoint {
	t.Helper()
	ctx := context.Background()
	if platform != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	}
	instance, err := NewEndpoint(ctx, nil, testLogger(), "nb", option.NetBirdEndpointOptions{
		ManagementURL:   "http://127.0.0.1:1",
		JWTFromPlatform: true,
		DeviceName:      "status-test",
		ConfigPath:      filepath.Join(t.TempDir(), "config.json"),
	})
	require.NoError(t, err)
	return instance.(*Endpoint)
}

func TestNetBirdLoginURL(t *testing.T) {
	t.Parallel()
	require.Equal(t, "orchestra://netbird/login?tag=nb", adapter.NetBirdLoginURL("nb"))
	require.Equal(t, "orchestra://netbird/login?tag=nb+1%2Fx", adapter.NetBirdLoginURL("nb 1/x"))
}

func TestStatusSnapshotNotStarted(t *testing.T) {
	t.Parallel()
	endpoint := newStatusTestEndpoint(t, nil)
	status := endpoint.StatusSnapshot()
	require.Equal(t, &adapter.NetBirdEndpointStatus{
		Tag:           "nb",
		State:         string(StateIdle),
		ManagementURL: "http://127.0.0.1:1",
	}, status)

	endpoint.setState(StateConnecting, E.New("management unreachable"))
	status = endpoint.StatusSnapshot()
	require.Equal(t, string(StateConnecting), status.State)
	require.Equal(t, "management unreachable", status.LastError)
	// Connected-only fields stay empty while not connected.
	require.Empty(t, status.LocalIPv4)
	require.Empty(t, status.AvailableExitNodes)
	require.Zero(t, status.TotalPeers)
}

func TestOverlayAddress(t *testing.T) {
	t.Parallel()
	require.Equal(t, "100.92.17.5", overlayAddress("100.92.17.5/16"))
	require.Equal(t, "fd00::5", overlayAddress("fd00::5/64"))
	require.Equal(t, "", overlayAddress(""))
	require.Equal(t, "100.92.17.5", overlayAddress("100.92.17.5"))
}

func TestStatusEqual(t *testing.T) {
	t.Parallel()
	deadline := time.Unix(1_800_000_000, 0)
	sameDeadline := deadline.In(time.FixedZone("x", 3600))
	base := adapter.NetBirdEndpointStatus{Tag: "nb", State: "Connected", AvailableExitNodes: []string{"a"}, SessionExpiresAt: &deadline}
	other := base
	other.SessionExpiresAt = &sameDeadline
	require.True(t, statusEqual(&base, &other))
	other.AvailableExitNodes = []string{"a", "b"}
	require.False(t, statusEqual(&base, &other))
	other = base
	other.SessionExpiresAt = nil
	require.False(t, statusEqual(&base, &other))
	other = base
	other.ConnectedPeers = 1
	require.False(t, statusEqual(&base, &other))
}

func expectStatus(t *testing.T, updates <-chan *adapter.NetBirdEndpointStatus, state State) *adapter.NetBirdEndpointStatus {
	t.Helper()
	select {
	case status := <-updates:
		require.Equal(t, string(state), status.State)
		return status
	case <-time.After(5 * time.Second):
		t.Fatal("no status update for ", state)
		return nil
	}
}

func expectNoStatus(t *testing.T, updates <-chan *adapter.NetBirdEndpointStatus) {
	t.Helper()
	select {
	case status := <-updates:
		t.Fatalf("unexpected status update: %+v", status)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestSubscribeStatusTransitions(t *testing.T) {
	t.Parallel()
	endpoint := newStatusTestEndpoint(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	updates := make(chan *adapter.NetBirdEndpointStatus, 16)
	done := make(chan error, 1)
	go func() {
		done <- endpoint.SubscribeStatus(ctx, func(status *adapter.NetBirdEndpointStatus) {
			updates <- status
		})
	}()
	expectStatus(t, updates, StateIdle)

	dialErr := E.New("dial management")
	endpoint.setState(StateConnecting, dialErr)
	require.Equal(t, "dial management", expectStatus(t, updates, StateConnecting).LastError)
	// A notification that changes nothing visible is not reported.
	endpoint.setState(StateConnecting, dialErr)
	endpoint.status.notify()
	expectNoStatus(t, updates)

	endpoint.setState(StateConnecting, E.New("dial management again"))
	require.Equal(t, "dial management again", expectStatus(t, updates, StateConnecting).LastError)

	endpoint.enterNeedsLogin(E.New("login rejected"), false)
	require.Equal(t, "login rejected", expectStatus(t, updates, StateNeedsLogin).LastError)

	// Several subscribers see the same transitions.
	second := make(chan *adapter.NetBirdEndpointStatus, 16)
	go func() {
		_ = endpoint.SubscribeStatus(ctx, func(status *adapter.NetBirdEndpointStatus) {
			second <- status
		})
	}()
	expectStatus(t, second, StateNeedsLogin)
	endpoint.setState(StateIdle, nil)
	expectStatus(t, updates, StateIdle)
	expectStatus(t, second, StateIdle)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("SubscribeStatus did not return after cancel")
	}
}

func TestLoginNotificationOncePerTransition(t *testing.T) {
	t.Parallel()
	platform := &fakePlatform{usePlatformNotification: true}
	endpoint := newStatusTestEndpoint(t, platform)

	endpoint.enterNeedsLogin(E.New("login expired"), true)
	sent, cancelled := platform.counts()
	require.Equal(t, 1, sent)
	require.Zero(t, cancelled)
	notification := platform.sent[0]
	require.Equal(t, "netbird-authentication", notification.Identifier)
	require.Equal(t, int32(adapter.NetBirdAuthenticationNotificationTypeID), notification.TypeID)
	require.Equal(t, "orchestra://netbird/login?tag=nb", notification.OpenURL)
	require.Contains(t, notification.Body, "nb")
	require.NotEmpty(t, notification.Title)

	// A user logout enters NeedsLogin without a notification.
	endpoint.enterNeedsLogin(E.New("logged out"), false)
	sent, _ = platform.counts()
	require.Equal(t, 1, sent)

	// Connecting again withdraws it once.
	endpoint.cancelLoginNotification()
	endpoint.cancelLoginNotification()
	sent, cancelled = platform.counts()
	require.Equal(t, 1, sent)
	require.Equal(t, 1, cancelled)
	require.Equal(t, "netbird-authentication/12", platform.cancelled[0])

	// Without platform notifications nothing is sent.
	quiet := &fakePlatform{}
	quietEndpoint := newStatusTestEndpoint(t, quiet)
	quietEndpoint.enterNeedsLogin(E.New("login expired"), true)
	quietEndpoint.cancelLoginNotification()
	sent, cancelled = quiet.counts()
	require.Zero(t, sent)
	require.Zero(t, cancelled)

	// Nor without a platform.
	newStatusTestEndpoint(t, nil).enterNeedsLogin(E.New("login expired"), true)
}

func TestSetExitNodeNotConnected(t *testing.T) {
	t.Parallel()
	endpoint := newStatusTestEndpoint(t, nil)
	require.Empty(t, endpoint.configuredExitNode())

	require.NoError(t, endpoint.SetExitNode("exit-a"))
	require.Equal(t, "exit-a", endpoint.configuredExitNode())
	require.True(t, endpoint.routes.forceSync.Load())
	select {
	case <-endpoint.resync:
	default:
		t.Fatal("SetExitNode must wake the serve loop")
	}

	endpoint.routes.forceSync.Store(false)
	require.NoError(t, endpoint.SetExitNode("exit-a"))
	require.False(t, endpoint.routes.forceSync.Load(), "an unchanged exit node needs no resync")

	require.NoError(t, endpoint.SetExitNode(""))
	require.Empty(t, endpoint.configuredExitNode())
	require.True(t, endpoint.routes.forceSync.Load())

	// A zero endpoint (as the snapshot tests build) has no exit node.
	require.Empty(t, (&Endpoint{}).configuredExitNode())
}

func TestTriggerReauthBranches(t *testing.T) {
	endpoint := newStatusTestEndpoint(t, nil)
	ctx := context.Background()

	require.ErrorContains(t, endpoint.TriggerReauth(ctx, ""), "missing jwt token")
	for _, state := range []State{StateIdle, StateConnecting} {
		endpoint.setState(state, nil)
		require.ErrorContains(t, endpoint.TriggerReauth(ctx, "jwt"), "a login can only be submitted when it is connected or needs a login")
	}

	// Connected: the session is extended in place. This client never
	// started, so the embedded client refuses, which shows the path taken.
	var created []embed.Options
	endpoint.newClient = func(options embed.Options) (*embed.Client, error) {
		created = append(created, options)
		return embed.New(options)
	}
	clientOptions := endpoint.embedOptions
	clientOptions.SetupKey = "setup-key"
	client, err := embed.New(clientOptions)
	require.NoError(t, err)
	endpoint.client.Store(client)
	endpoint.connected.Store(true)
	endpoint.setState(StateConnected, nil)
	err = endpoint.TriggerReauth(ctx, "jwt-extend")
	require.ErrorContains(t, err, "extend netbird session")
	require.Empty(t, created, "extending must not restart the client")
	endpoint.connected.Store(false)

	// NeedsLogin before the endpoint ran: nothing to restart.
	endpoint.setState(StateNeedsLogin, E.New("login expired"))
	require.ErrorContains(t, endpoint.TriggerReauth(ctx, "jwt"), "not running")

	// NeedsLogin after the run loop ended: a new client logs in with the
	// JWT and the persisted key, never with the original setup key.
	endpoint.embedOptions.SetupKey = "original-setup-key"
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	finished := make(chan struct{})
	close(finished)
	endpoint.lifecycleAccess.Lock()
	endpoint.baseCtx = runCtx
	endpoint.cancel = cancelRun
	endpoint.loopDone = finished
	endpoint.lifecycleAccess.Unlock()
	require.NoError(t, endpoint.TriggerReauth(ctx, "jwt-login"))
	require.Len(t, created, 1)
	require.Equal(t, "jwt-login", created[0].JWTToken)
	require.Empty(t, created[0].SetupKey)
	require.Equal(t, endpoint.embedOptions.ConfigPath, created[0].ConfigPath)
	require.Equal(t, endpoint.embedOptions.DeviceName, created[0].DeviceName)
	require.NotSame(t, client, endpoint.client.Load())
	state, lastErr := endpoint.State()
	require.Equal(t, StateConnecting, state)
	require.NoError(t, lastErr, "the previous login error is cleared")

	// The restarted loop retries against the unreachable management; the
	// endpoint is not waiting for a login any more.
	require.ErrorContains(t, endpoint.TriggerReauth(ctx, "jwt-again"), "a login can only be submitted")

	// A configured private_key cannot be combined with a JWT login.
	endpoint.embedOptions.PrivateKey = "configured"
	endpoint.setState(StateNeedsLogin, nil)
	require.ErrorContains(t, endpoint.TriggerReauth(ctx, "jwt"), "private_key")
	endpoint.embedOptions.PrivateKey = ""

	require.NoError(t, endpoint.close())
	require.ErrorContains(t, endpoint.restartWithJWT(ctx, "jwt"), "not running")
	require.ErrorContains(t, endpoint.Logout(ctx), "not running")
}

func TestSubmitSetupKeyBranches(t *testing.T) {
	endpoint := newStatusTestEndpoint(t, nil)
	ctx := context.Background()

	require.ErrorContains(t, endpoint.SubmitSetupKey(ctx, ""), "missing setup key")
	for _, state := range []State{StateIdle, StateConnecting, StateConnected} {
		endpoint.setState(state, nil)
		require.ErrorContains(t, endpoint.SubmitSetupKey(ctx, "setup-key"), "a setup key can only be submitted when it needs a login")
	}

	// NeedsLogin before the endpoint ran: nothing to restart.
	endpoint.setState(StateNeedsLogin, E.New("peer is not registered"))
	require.ErrorContains(t, endpoint.SubmitSetupKey(ctx, "setup-key"), "not running")

	// NeedsLogin after the run loop ended: a new client registers with the
	// setup key and the persisted key, never with a configured JWT.
	var created []embed.Options
	endpoint.newClient = func(options embed.Options) (*embed.Client, error) {
		created = append(created, options)
		return embed.New(options)
	}
	endpoint.embedOptions.JWTToken = "configured-jwt"
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	finished := make(chan struct{})
	close(finished)
	endpoint.lifecycleAccess.Lock()
	endpoint.baseCtx = runCtx
	endpoint.cancel = cancelRun
	endpoint.loopDone = finished
	endpoint.lifecycleAccess.Unlock()
	require.NoError(t, endpoint.SubmitSetupKey(ctx, "submitted-setup-key"))
	require.Len(t, created, 1)
	require.Equal(t, "submitted-setup-key", created[0].SetupKey)
	require.Empty(t, created[0].JWTToken)
	require.Empty(t, created[0].PrivateKey)
	require.Equal(t, endpoint.embedOptions.ConfigPath, created[0].ConfigPath)
	state, lastErr := endpoint.State()
	require.Equal(t, StateConnecting, state)
	require.NoError(t, lastErr, "the previous login error is cleared")

	// The restarted loop retries against the unreachable management; the
	// endpoint is not waiting for a login any more.
	require.ErrorContains(t, endpoint.SubmitSetupKey(ctx, "again"), "a setup key can only be submitted")

	// A configured private_key cannot be combined with a setup key.
	endpoint.embedOptions.PrivateKey = "configured"
	endpoint.setState(StateNeedsLogin, nil)
	require.ErrorContains(t, endpoint.SubmitSetupKey(ctx, "setup-key"), "a setup key login cannot replace the configured private_key")
	endpoint.embedOptions.PrivateKey = ""

	require.NoError(t, endpoint.close())
	require.ErrorContains(t, endpoint.restartWithCredential(ctx, credential{setupKey: "setup-key"}), "not running")
}

// TestPersistedPrivateKey checks how a jwt_from_platform endpoint without a
// credential finds its WireGuard key: the embedded client creates the config
// file once, and later starts reuse its key.
func TestPersistedPrivateKey(t *testing.T) {
	endpoint := newStatusTestEndpoint(t, nil)
	options := endpoint.embedOptions
	key, err := endpoint.persistedPrivateKey(options)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	fileKey, err := readConfigPrivateKey(endpoint.configPath)
	require.NoError(t, err)
	require.Equal(t, key, fileKey)
	again, err := endpoint.persistedPrivateKey(options)
	require.NoError(t, err)
	require.Equal(t, key, again)
	// The key works as the client's single credential.
	options.PrivateKey = key
	client, err := embed.New(options)
	require.NoError(t, err)
	config, err := client.GetConfig()
	require.NoError(t, err)
	require.Equal(t, key, config.PrivateKey)
}

func TestLogoutNotStarted(t *testing.T) {
	t.Parallel()
	endpoint := newStatusTestEndpoint(t, nil)
	require.ErrorContains(t, endpoint.Logout(context.Background()), "not running")
}
