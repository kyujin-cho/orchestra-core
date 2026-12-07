//go:build with_netbird

package netbird

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"github.com/netbirdio/netbird/client/embed"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// statusBroadcast wakes every SubscribeStatus subscriber at once: notify
// closes the channel the subscribers wait on, and the next wait gets a new
// one.
type statusBroadcast struct {
	access  sync.Mutex
	changed chan struct{}
}

func (b *statusBroadcast) wait() <-chan struct{} {
	b.access.Lock()
	defer b.access.Unlock()
	if b.changed == nil {
		b.changed = make(chan struct{})
	}
	return b.changed
}

func (b *statusBroadcast) notify() {
	b.access.Lock()
	defer b.access.Unlock()
	if b.changed != nil {
		close(b.changed)
		b.changed = nil
	}
}

// StatusSnapshot returns the endpoint's status for the app (orchestra#20).
// It reads cached state only and runs no network probes.
func (e *Endpoint) StatusSnapshot() *adapter.NetBirdEndpointStatus {
	state, lastErr := e.State()
	result := &adapter.NetBirdEndpointStatus{
		Tag:              e.Tag(),
		State:            string(state),
		ManagementURL:    e.embedOptions.ManagementURL,
		CollisionWarning: e.CollisionWarning(),
	}
	if lastErr != nil {
		result.LastError = lastErr.Error()
	}
	client := e.client.Load()
	if client == nil {
		return result
	}
	_, result.SessionExpiresAt = client.AuthState()
	fullStatus := client.CachedStatus()
	if fullStatus.ManagementState.URL != "" {
		result.ManagementURL = fullStatus.ManagementState.URL
	}
	if state != StateConnected {
		return result
	}
	localState := fullStatus.LocalPeerState
	result.LocalIPv4 = overlayAddress(localState.IP)
	result.LocalIPv6 = overlayAddress(localState.IPv6)
	result.FQDN = localState.FQDN
	result.TotalPeers = len(fullStatus.Peers)
	for _, peerState := range fullStatus.Peers {
		if peerState.ConnStatus.String() == "Connected" {
			result.ConnectedPeers++
		}
	}
	routes, err := client.Routes()
	if err == nil {
		for _, route := range routes {
			if !route.ExitNode {
				continue
			}
			result.AvailableExitNodes = append(result.AvailableExitNodes, route.NetID)
			if route.Selected && result.SelectedExitNode == "" {
				result.SelectedExitNode = route.NetID
			}
		}
		slices.Sort(result.AvailableExitNodes)
	}
	return result
}

// overlayAddress strips the prefix length from an overlay address.
func overlayAddress(value string) string {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Addr().String()
	}
	return value
}

// SubscribeStatus calls fn with the current status and again on every change,
// until ctx is done. Changes are state transitions, status ticks of the
// embedded client (peers, network map, session deadline) and exit node
// changes; a tick that changes nothing visible is not reported.
func (e *Endpoint) SubscribeStatus(ctx context.Context, fn func(*adapter.NetBirdEndpointStatus)) error {
	var last *adapter.NetBirdEndpointStatus
	for {
		changed := e.status.wait()
		current := e.StatusSnapshot()
		if last == nil || !statusEqual(last, current) {
			fn(current)
			last = current
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
}

func statusEqual(a, b *adapter.NetBirdEndpointStatus) bool {
	return a.Tag == b.Tag &&
		a.State == b.State &&
		a.ManagementURL == b.ManagementURL &&
		a.LocalIPv4 == b.LocalIPv4 &&
		a.LocalIPv6 == b.LocalIPv6 &&
		a.FQDN == b.FQDN &&
		a.ConnectedPeers == b.ConnectedPeers &&
		a.TotalPeers == b.TotalPeers &&
		a.SelectedExitNode == b.SelectedExitNode &&
		slices.Equal(a.AvailableExitNodes, b.AvailableExitNodes) &&
		timeEqual(a.SessionExpiresAt, b.SessionExpiresAt) &&
		a.CollisionWarning == b.CollisionWarning &&
		a.LastError == b.LastError
}

func timeEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// sendLoginNotification asks the platform to show the "needs login"
// notification, which opens the app's NetBird login view.
func (e *Endpoint) sendLoginNotification() {
	if e.platform == nil || !e.platform.UsePlatformNotification() {
		return
	}
	err := e.platform.SendNotification(&adapter.Notification{
		Identifier: adapter.NetBirdAuthenticationNotificationIdentifier,
		TypeName:   "NetBird Authentication Notifications",
		TypeID:     adapter.NetBirdAuthenticationNotificationTypeID,
		Title:      "NetBird Login Required",
		Body:       F.ToString("NetBird endpoint[", e.Tag(), "] needs a new login."),
		OpenURL:    adapter.NetBirdLoginURL(e.Tag()),
	})
	if err != nil {
		e.logger.Error("send login notification: ", err)
		return
	}
	e.loginNotified.Store(true)
}

// cancelLoginNotification withdraws the login notification once the
// endpoint is connected again.
func (e *Endpoint) cancelLoginNotification() {
	if !e.loginNotified.Swap(false) || e.platform == nil {
		return
	}
	err := e.platform.CancelNotification(adapter.NetBirdAuthenticationNotificationIdentifier, adapter.NetBirdAuthenticationNotificationTypeID)
	if err != nil {
		e.logger.Debug("cancel login notification: ", err)
	}
}

func (e *Endpoint) configuredExitNode() string {
	exitNode := e.exitNode.Load()
	if exitNode == nil {
		return ""
	}
	return *exitNode
}

// SetExitNode selects the exit node netID, or none when netID is empty
// (decision D5 with a runtime choice). While connected, netID must be an exit
// node management offers to this peer; the serve loop applies the choice at
// once and on every later network map. It replaces the configured exit_node
// for the lifetime of the endpoint.
func (e *Endpoint) SetExitNode(netID string) error {
	if netID != "" {
		if client, err := e.connectedClient(); err == nil {
			routes, err := client.Routes()
			if err == nil && !slices.ContainsFunc(routes, func(route embed.RouteInfo) bool {
				return route.ExitNode && route.NetID == netID
			}) {
				return E.New("not an exit node offered to this peer: ", netID)
			}
		}
	}
	previous := e.exitNode.Swap(&netID)
	if previous != nil && *previous == netID {
		return nil
	}
	if netID == "" {
		e.logger.Info("netbird exit node cleared")
	} else {
		e.logger.Info("netbird exit node set to ", netID)
	}
	e.routes.forceSync.Store(true)
	select {
	case e.resync <- struct{}{}:
	default:
	}
	e.status.notify()
	return nil
}

// TriggerReauth hands a fresh JWT from the app's SSO login to the endpoint
// (decision D8-A). Connected: the session is extended in place
// (ExtendAuthSession). NeedsLogin: the embedded client is gone, so a new one
// is started with the JWT (and the persisted WireGuard key); the outcome
// shows in the status. Other states reject the JWT, which is single use.
func (e *Endpoint) TriggerReauth(ctx context.Context, jwtToken string) error {
	if jwtToken == "" {
		return E.New("missing jwt token")
	}
	state, _ := e.State()
	switch state {
	case StateConnected:
		client, err := e.connectedClient()
		if err != nil {
			return err
		}
		err = client.ExtendAuthSession(ctx, jwtToken)
		if err != nil {
			return E.Cause(err, "extend netbird session")
		}
		e.logger.Info("netbird session extended")
		e.status.notify()
		return nil
	case StateNeedsLogin:
		return e.restartWithJWT(ctx, jwtToken)
	default:
		return E.New("netbird endpoint is ", string(state), ": a login can only be submitted when it is connected or needs a login")
	}
}

// SubmitSetupKey registers the peer with a setup key entered in the app
// (decision D8, setup-key mode). Only a peer that needs a login takes one: the
// embedded client is gone, so a new one is started with the setup key and the
// WireGuard key in config_path, and the outcome shows in the status. Setup
// keys register a peer once; later starts authenticate with the persisted
// WireGuard key alone, so the setup key is never stored. A connected peer is
// already registered and rejects it: log out first to register it again.
func (e *Endpoint) SubmitSetupKey(ctx context.Context, setupKey string) error {
	if setupKey == "" {
		return E.New("missing setup key")
	}
	state, _ := e.State()
	if state != StateNeedsLogin {
		return E.New("netbird endpoint is ", string(state), ": a setup key can only be submitted when it needs a login")
	}
	return e.restartWithCredential(ctx, credential{setupKey: setupKey})
}

// credential is the one login credential a restarted client gets.
type credential struct {
	jwtToken string
	setupKey string
}

func (c credential) kind() string {
	if c.setupKey != "" {
		return "setup key"
	}
	return "jwt"
}

// restartWithJWT replaces the stopped client with one that logs in with
// jwtToken and starts it.
func (e *Endpoint) restartWithJWT(ctx context.Context, jwtToken string) error {
	return e.restartWithCredential(ctx, credential{jwtToken: jwtToken})
}

// restartWithCredential replaces the stopped client with one that logs in
// with login and starts it.
func (e *Endpoint) restartWithCredential(ctx context.Context, login credential) error {
	e.lifecycleAccess.Lock()
	defer e.lifecycleAccess.Unlock()
	if e.closing.Load() || e.baseCtx == nil {
		return E.New("netbird endpoint is not running")
	}
	if state, _ := e.State(); state != StateNeedsLogin {
		return E.New("netbird endpoint is ", string(state), ", not waiting for a login")
	}
	if e.embedOptions.PrivateKey != "" {
		return E.New("a ", login.kind(), " login cannot replace the configured private_key")
	}
	// The run loop ends right after it enters NeedsLogin.
	timer := time.NewTimer(closeTimeout)
	defer timer.Stop()
	select {
	case <-e.loopDone:
	case <-timer.C:
		return E.New("netbird client is still stopping, try again later")
	case <-ctx.Done():
		return ctx.Err()
	}
	options := e.embedOptions
	// The embedded client takes exactly one credential: the submitted one,
	// with the WireGuard key from the config file.
	options.SetupKey = login.setupKey
	options.JWTToken = login.jwtToken
	options.LogOutput = installLogHook()
	client, err := e.newClient(options)
	if err != nil {
		return E.Cause(err, "create netbird client")
	}
	e.client.Store(client)
	e.reportNetwork(client, true)
	e.setState(StateConnecting, nil)
	e.logger.Info("netbird ", login.kind(), " login submitted, restarting the client")
	e.startLoopLocked(client)
	return nil
}

// Logout stops the client, deregisters this peer from management as
// NetBird's own logout does, and leaves the endpoint in NeedsLogin without a
// notification. The WireGuard key stays in the config file; a later login
// registers it again. When deregistration fails, the client stays stopped and
// the error is returned.
func (e *Endpoint) Logout(ctx context.Context) error {
	e.lifecycleAccess.Lock()
	if e.closing.Load() || e.baseCtx == nil {
		e.lifecycleAccess.Unlock()
		return E.New("netbird endpoint is not running")
	}
	e.cancel()
	timer := time.NewTimer(closeTimeout)
	select {
	case <-e.loopDone:
		timer.Stop()
	case <-timer.C:
		e.lifecycleAccess.Unlock()
		return E.New("netbird client is still starting, try again later")
	case <-ctx.Done():
		timer.Stop()
		e.lifecycleAccess.Unlock()
		return ctx.Err()
	}
	client := e.client.Load()
	e.loginNotified.Store(false)
	e.enterNeedsLogin(E.New("logged out"), false)
	e.lifecycleAccess.Unlock()
	e.logger.Info("netbird logged out")
	err := deregisterPeer(ctx, client)
	if err != nil {
		return E.Cause(err, "deregister netbird peer")
	}
	return nil
}

// deregisterPeer sends management the logout request for client's peer, as
// the NetBird daemon does (client/server sendLogoutRequestWithConfig). A peer
// that is already gone counts as logged out.
func deregisterPeer(ctx context.Context, client *embed.Client) error {
	config, err := client.GetConfig()
	if err != nil {
		return err
	}
	if config.PrivateKey == "" || config.ManagementURL == nil {
		return nil
	}
	key, err := wgtypes.ParseKey(config.PrivateKey)
	if err != nil {
		return E.Cause(err, "parse private key")
	}
	managementClient, err := mgm.NewClient(ctx, config.ManagementURL.Host, key, config.ManagementURL.Scheme == "https")
	if err != nil {
		return E.Cause(err, "connect to management")
	}
	defer managementClient.Close()
	err = managementClient.Logout()
	if err != nil && !peerGone(err) {
		return err
	}
	return nil
}

// peerGone mirrors NetBird's logoutPeerGone: management answered NotFound
// somewhere in the wrap chain.
func peerGone(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if grpcStatus, ok := status.FromError(err); ok && grpcStatus.Code() == codes.NotFound {
			return true
		}
	}
	return false
}
