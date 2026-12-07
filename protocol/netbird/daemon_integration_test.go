//go:build with_netbird && netbird_integration

package netbird_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/protocol/netbird"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
)

// recordingPlatform records the notifications the endpoint sends. Only the
// notification methods and UnderNetworkExtension are implemented.
type recordingPlatform struct {
	adapter.PlatformInterface
	access    sync.Mutex
	sent      []*adapter.Notification
	cancelled int
}

func (p *recordingPlatform) UnderNetworkExtension() bool { return false }

func (p *recordingPlatform) UsePlatformNotification() bool { return true }

func (p *recordingPlatform) SendNotification(notification *adapter.Notification) error {
	p.access.Lock()
	defer p.access.Unlock()
	p.sent = append(p.sent, notification)
	return nil
}

func (p *recordingPlatform) CancelNotification(string, int32) error {
	p.access.Lock()
	defer p.access.Unlock()
	p.cancelled++
	return nil
}

func (p *recordingPlatform) cancelledCount() int {
	p.access.Lock()
	defer p.access.Unlock()
	return p.cancelled
}

func (p *recordingPlatform) notifications() []*adapter.Notification {
	p.access.Lock()
	defer p.access.Unlock()
	return slices.Clone(p.sent)
}

// startDaemon runs content in an in-process StartedService and returns a
// gRPC client for it, as the app's command client would use it.
func startDaemon(t *testing.T, content string) daemon.StartedServiceClient {
	t.Helper()
	client, _ := startStoppableDaemon(t, content)
	return client
}

// startStoppableDaemon is startDaemon that also returns a function stopping
// the daemon before the test ends; it may be called more than once.
func startStoppableDaemon(t *testing.T, content string) (daemon.StartedServiceClient, func()) {
	t.Helper()
	startedService := daemon.NewStartedService(daemon.ServiceOptions{
		Context:     include.Context(context.Background()),
		LogMaxLines: 100,
	})
	require.NoError(t, startedService.StartOrReloadService(context.Background(), content, nil))
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	daemon.RegisterStartedServiceServer(server, startedService)
	go func() { _ = server.Serve(listener) }()
	conn, err := grpc.NewClient("passthrough:///netbird-test",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			_ = conn.Close()
			server.Stop()
			require.NoError(t, startedService.CloseService())
			startedService.Close()
		})
	}
	t.Cleanup(stop)
	return daemon.NewStartedServiceClient(conn), stop
}

// subscribeNetBirdStatus streams the status of the endpoint tag.
func subscribeNetBirdStatus(t *testing.T, client daemon.StartedServiceClient, tag string) <-chan *daemon.NetBirdEndpointStatus {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stream, err := client.SubscribeNetBirdStatus(ctx, &emptypb.Empty{})
	require.NoError(t, err)
	statuses := make(chan *daemon.NetBirdEndpointStatus, 64)
	go func() {
		defer close(statuses)
		for {
			update, err := stream.Recv()
			if err != nil {
				return
			}
			for _, endpointStatus := range update.Endpoints {
				if endpointStatus.EndpointTag != tag {
					continue
				}
				select {
				case statuses <- endpointStatus:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return statuses
}

// waitStatus reads statuses until one matches, and returns it with the
// states seen on the way.
func waitStatus(t *testing.T, statuses <-chan *daemon.NetBirdEndpointStatus, timeout time.Duration, description string, match func(*daemon.NetBirdEndpointStatus) bool) (*daemon.NetBirdEndpointStatus, []string) {
	t.Helper()
	deadline := time.After(timeout)
	var states []string
	for {
		select {
		case endpointStatus, ok := <-statuses:
			require.True(t, ok, "status stream ended while waiting for ", description)
			if len(states) == 0 || states[len(states)-1] != endpointStatus.State {
				states = append(states, endpointStatus.State)
			}
			t.Logf("status: state=%s v4=%s peers=%d/%d exit=%q available=%v error=%q", endpointStatus.State, endpointStatus.LocalIPv4, endpointStatus.ConnectedPeers, endpointStatus.TotalPeers, endpointStatus.SelectedExitNode, endpointStatus.AvailableExitNodes, endpointStatus.LastError)
			if match(endpointStatus) {
				return endpointStatus, states
			}
		case <-deadline:
			t.Fatal("no status for ", description, " within ", timeout, ", states seen: ", states)
		}
	}
}

// harnessJWT is the only JWT the harness management accepts (testJWT in
// testdata/nbharness); it rejects every other JWT as invalid.
const harnessJWT = "nbh-valid-jwt"

// TestIntegrationDaemonRPC drives the NetBird RPCs of the daemon over gRPC
// against a real management server: the status stream from Connecting to
// Connected, selecting and clearing the exit node, a JWT on a connected
// endpoint (extend path), logout (deregistration), and a JWT on an endpoint
// that needs a login (restart path).
func TestIntegrationDaemonRPC(t *testing.T) {
	// Management comes up after the daemon, so the stream starts in
	// Connecting.
	h := startHarness(t, 3*time.Second, "NBH_ROUTES=1")
	directory := t.TempDir()
	// The daemon always opens a cache file; keep it out of the working
	// directory.
	content := `{
		"log": {"level": "info"},
		"endpoints": [` + endpointConfig("nb", filepath.Join(directory, "netbird", "config.json"), h.managementURL, `, "device_name": "sing-box-daemon"`) + `],
		"experimental": {"cache_file": {"path": "` + filepath.Join(directory, "cache.db") + `"}}
	}`
	client := startDaemon(t, content)
	statuses := subscribeNetBirdStatus(t, client, "nb")

	connected, states := waitStatus(t, statuses, 3*time.Minute, "Connected", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connected" && s.LocalIPv4 != "" && s.TotalPeers >= 1
	})
	require.Contains(t, states, "Connecting")
	require.Less(t, slices.Index(states, "Connecting"), slices.Index(states, "Connected"))
	require.Equal(t, h.managementURL, connected.ManagementURL)
	require.NotEmpty(t, connected.Fqdn)
	require.NotContains(t, connected.LocalIPv4, "/")
	h.waitPeer(t, 90*time.Second)

	fields := h.expect(t, "ROUTES", 3*time.Minute)
	exitID := fields[3]
	waitStatus(t, statuses, time.Minute, "exit node offered and deselected", func(s *daemon.NetBirdEndpointStatus) bool {
		return slices.Contains(s.AvailableExitNodes, exitID) && s.SelectedExitNode == "" && s.ConnectedPeers >= 1
	})

	ctx := context.Background()
	_, err := client.SetNetBirdExitNode(ctx, &daemon.SetNetBirdExitNodeRequest{EndpointTag: "nb", NetID: exitID})
	require.NoError(t, err)
	waitStatus(t, statuses, 30*time.Second, "exit node selected", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.SelectedExitNode == exitID
	})
	_, err = client.SetNetBirdExitNode(ctx, &daemon.SetNetBirdExitNodeRequest{EndpointTag: "nb"})
	require.NoError(t, err)
	waitStatus(t, statuses, 30*time.Second, "exit node cleared", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.SelectedExitNode == ""
	})
	// The auto-applied exit node does not come back.
	quiet := time.After(3 * time.Second)
	for waiting := true; waiting; {
		select {
		case endpointStatus := <-statuses:
			require.Empty(t, endpointStatus.SelectedExitNode)
		case <-quiet:
			waiting = false
		}
	}

	_, err = client.SetNetBirdExitNode(ctx, &daemon.SetNetBirdExitNodeRequest{EndpointTag: "nb", NetID: "no-such-exit-node"})
	require.ErrorContains(t, err, "not an exit node offered to this peer")
	_, err = client.SetNetBirdExitNode(ctx, &daemon.SetNetBirdExitNodeRequest{EndpointTag: "missing", NetID: exitID})
	require.Equal(t, codes.NotFound, status.Code(err))

	// Connected: a JWT extends the session in place; management rejects
	// an invalid one.
	_, err = client.NetBirdSubmitJWT(ctx, &daemon.NetBirdSubmitJWTRequest{EndpointTag: "nb"})
	require.ErrorContains(t, err, "missing jwt token")
	_, err = client.NetBirdSubmitJWT(ctx, &daemon.NetBirdSubmitJWTRequest{EndpointTag: "nb", JwtToken: "not-a-jwt"})
	require.ErrorContains(t, err, "extend netbird session")
	require.ErrorContains(t, err, "invalid jwt token")

	_, err = client.NetBirdLogout(ctx, &daemon.NetBirdLogoutRequest{EndpointTag: "nb"})
	require.NoError(t, err)
	waitStatus(t, statuses, 30*time.Second, "logged out", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "NeedsLogin" && s.LastError == "logged out"
	})

	// NeedsLogin: a JWT restarts the client, which registers the
	// deregistered peer again as the JWT's user.
	_, err = client.NetBirdSubmitJWT(ctx, &daemon.NetBirdSubmitJWTRequest{EndpointTag: "nb", JwtToken: harnessJWT})
	require.NoError(t, err)
	reconnected, states := waitStatus(t, statuses, 2*time.Minute, "connected again after the JWT login", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connected" && s.LocalIPv4 != ""
	})
	require.Contains(t, states, "Connecting")
	require.Empty(t, reconnected.LastError)
	_, err = client.NetBirdSubmitJWT(ctx, &daemon.NetBirdSubmitJWTRequest{EndpointTag: "missing", JwtToken: harnessJWT})
	require.Equal(t, codes.NotFound, status.Code(err))
}

// TestIntegrationLoginNotification starts a jwt_from_platform endpoint with
// no credential and no config file against a management with SSO login
// expiration: the peer is not registered, so it needs a login, and the
// platform gets exactly one notification for it. A rejected JWT is a new
// NeedsLogin transition with a new notification; the valid JWT registers the
// peer, connects, withdraws the notification and reports the session
// deadline, which a second JWT extends.
func TestIntegrationLoginNotification(t *testing.T) {
	h := startHarness(t, 0, "NBH_LOGIN_EXPIRATION=24h")
	configPath := filepath.Join(t.TempDir(), "netbird", "config.json")
	content := `{
		"log": {"level": "info"},
		"endpoints": [{
			"type": "netbird",
			"tag": "nb",
			"management_url": "` + h.managementURL + `",
			"jwt_from_platform": true,
			"config_path": "` + configPath + `",
			"device_name": "sing-box-login",
			"wireguard_port": 0
		}]
	}`
	instance, err := newBox(t, content)
	require.NoError(t, err)
	outbound, _ := instance.Endpoint().Get("nb")
	endpoint := outbound.(*netbird.Endpoint)
	platform := &recordingPlatform{}
	netbird.SetPlatformForTest(endpoint, platform)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { require.NoError(t, instance.Close()) })

	waitState(t, endpoint, netbird.StateNeedsLogin, 60*time.Second)
	_, lastErr := endpoint.State()
	t.Log("login error: ", lastErr)
	_, err = os.Stat(configPath)
	require.NoError(t, err, "the config file with the new key exists")
	require.Eventually(t, func() bool { return len(platform.notifications()) == 1 }, 5*time.Second, 50*time.Millisecond)
	notification := platform.notifications()[0]
	require.Equal(t, "netbird-authentication", notification.Identifier)
	require.Equal(t, "orchestra://netbird/login?tag=nb", notification.OpenURL)
	require.Equal(t, "NeedsLogin", endpoint.StatusSnapshot().State)

	// Once per transition: no retry, no repeat.
	time.Sleep(6 * time.Second)
	require.Len(t, platform.notifications(), 1)
	state, _ := endpoint.State()
	require.Equal(t, netbird.StateNeedsLogin, state)

	ctx := context.Background()
	require.NoError(t, endpoint.TriggerReauth(ctx, "not-a-jwt"))
	require.Eventually(t, func() bool {
		state, _ := endpoint.State()
		return state == netbird.StateNeedsLogin && len(platform.notifications()) == 2
	}, time.Minute, 50*time.Millisecond, "a rejected JWT login ends in NeedsLogin with a second notification")
	_, lastErr = endpoint.State()
	require.ErrorContains(t, lastErr, "invalid jwt token")

	require.NoError(t, endpoint.TriggerReauth(ctx, harnessJWT))
	waitState(t, endpoint, netbird.StateConnected, time.Minute)
	require.Eventually(t, func() bool {
		return platform.cancelledCount() == 1
	}, 5*time.Second, 50*time.Millisecond, "connecting withdraws the login notification")
	var deadline time.Time
	require.Eventually(t, func() bool {
		status := endpoint.StatusSnapshot()
		if status.SessionExpiresAt == nil {
			return false
		}
		deadline = *status.SessionExpiresAt
		return status.LocalIPv4 != ""
	}, 30*time.Second, 100*time.Millisecond, "the JWT peer reports its session deadline")
	require.WithinDuration(t, time.Now().Add(24*time.Hour), deadline, time.Hour)

	// Connected: the next JWT extends the session without a restart.
	time.Sleep(1100 * time.Millisecond)
	require.NoError(t, endpoint.TriggerReauth(ctx, harnessJWT))
	require.Eventually(t, func() bool {
		status := endpoint.StatusSnapshot()
		return status.SessionExpiresAt != nil && status.SessionExpiresAt.After(deadline)
	}, 30*time.Second, 100*time.Millisecond, "the extended deadline is later")
	state, _ = endpoint.State()
	require.Equal(t, netbird.StateConnected, state)
	require.Len(t, platform.notifications(), 2)
}
