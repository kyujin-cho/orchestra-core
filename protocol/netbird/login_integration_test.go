//go:build with_netbird && netbird_integration

package netbird_test

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/libbox"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// harnessSetupKey is the harness account's reusable setup key.
const harnessSetupKey = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"

// jwtFromPlatformDaemonConfig is a daemon config with one jwt_from_platform
// netbird endpoint "nb" that has no credential.
func jwtFromPlatformDaemonConfig(t *testing.T, managementURL string, directory string, deviceName string) string {
	t.Helper()
	return `{
		"log": {"level": "info"},
		"endpoints": [{
			"type": "netbird",
			"tag": "nb",
			"management_url": "` + managementURL + `",
			"jwt_from_platform": true,
			"config_path": "` + filepath.Join(directory, "netbird", "config.json") + `",
			"device_name": "` + deviceName + `",
			"wireguard_port": 0
		}],
		"experimental": {"cache_file": {"path": "` + filepath.Join(directory, "cache.db") + `"}}
	}`
}

// browse plays the user's browser: it opens target and follows redirects,
// which for PKCE end at the login's loopback listener. It returns the host
// the browser ended at.
func browse(t *testing.T, target string) string {
	t.Helper()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	response, err := client.Get(target)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusOK, response.StatusCode)
	return response.Request.URL.Hostname()
}

// requireListenerClosed checks that nothing accepts on the loopback port.
func requireListenerClosed(t *testing.T, port int) {
	t.Helper()
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
		if err != nil {
			return true
		}
		_ = conn.Close()
		return false
	}, 5*time.Second, 50*time.Millisecond, "the PKCE redirect listener on port %d must be closed", port)
}

func startLogin(t *testing.T, managementURL string, preferDeviceFlow bool, sessionExtend bool, loginHint string, configPath string) (*libbox.NetBirdLogin, *libbox.NetBirdLoginInfo) {
	t.Helper()
	login, err := libbox.NewNetBirdLogin(managementURL, preferDeviceFlow, sessionExtend, loginHint, configPath)
	require.NoError(t, err)
	t.Cleanup(login.Close)
	info, err := login.Start()
	require.NoError(t, err)
	require.Equal(t, info.Kind, login.Kind())
	require.WithinDuration(t, time.Now().Add(2*time.Minute), time.UnixMilli(info.ExpiresAtUnixMilli), 4*time.Minute)
	return login, info
}

// waitToken runs Wait in the background, as the app does, bounded by timeout.
func waitToken(t *testing.T, login *libbox.NetBirdLogin, timeout time.Duration) (string, error) {
	t.Helper()
	type result struct {
		token string
		err   error
	}
	results := make(chan result, 1)
	go func() {
		token, err := login.Wait()
		results <- result{token, err}
	}()
	select {
	case r := <-results:
		return r.token, r.err
	case <-time.After(timeout):
		t.Fatal("Wait did not return within ", timeout)
		return "", nil
	}
}

// TestIntegrationSSOLogin runs the app-side libbox SSO login against
// management advertising a fake OIDC provider (harness NBH_SSO): a PKCE login
// (the browser follows the redirect to the loopback listener) yields a JWT
// that registers a fresh jwt_from_platform endpoint through the daemon's
// NetBirdSubmitJWT, and a device flow login yields a JWT that extends its
// session. A login closed while waiting frees its redirect listener, and the
// next login can use the port.
func TestIntegrationSSOLogin(t *testing.T) {
	h := startHarness(t, 0, "NBH_SSO=1", "NBH_LOGIN_EXPIRATION=24h")
	redirectPort, err := strconv.Atoi(h.expect(t, "SSO", 10*time.Second)[1])
	require.NoError(t, err)
	directory := t.TempDir()
	configPath := filepath.Join(directory, "netbird", "config.json")
	client := startDaemon(t, jwtFromPlatformDaemonConfig(t, h.managementURL, directory, "sing-box-sso"))
	statuses := subscribeNetBirdStatus(t, client, "nb")
	waitStatus(t, statuses, time.Minute, "NeedsLogin", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "NeedsLogin"
	})

	// Closing a PKCE login while the app waits frees the redirect listener.
	cancelled, cancelledInfo := startLogin(t, h.managementURL, false, false, "", "")
	require.Equal(t, libbox.NetBirdLoginKindPKCE, cancelledInfo.Kind)
	go func() {
		time.Sleep(300 * time.Millisecond)
		cancelled.Close()
	}()
	_, err = waitToken(t, cancelled, 10*time.Second)
	require.EqualError(t, err, libbox.NetBirdLoginErrorCancelled)
	requireListenerClosed(t, redirectPort)

	// First registration with PKCE. The login reads the endpoint's config
	// file (the App Group copy on iOS) without changing it.
	login, info := startLogin(t, h.managementURL, false, false, "sso-user@example.com", configPath)
	require.Equal(t, libbox.NetBirdLoginKindPKCE, info.Kind)
	require.Contains(t, info.URL, "/authorize?")
	require.Contains(t, info.URL, "login_hint=")
	require.Empty(t, info.UserCode)
	require.Equal(t, "localhost", browse(t, info.URL), "the browser must end at the loopback redirect")
	token, err := waitToken(t, login, 15*time.Second)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(token, "."), "the token is a JWT")
	login.Close()
	requireListenerClosed(t, redirectPort)

	ctx := context.Background()
	_, err = client.NetBirdSubmitJWT(ctx, &daemon.NetBirdSubmitJWTRequest{EndpointTag: "nb", JwtToken: token})
	require.NoError(t, err)
	connected, _ := waitStatus(t, statuses, 2*time.Minute, "connected after the PKCE login", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connected" && s.LocalIPv4 != "" && s.SessionExpiresAt > 0
	})
	require.Empty(t, connected.LastError)

	// Re-login with the device flow (session extension).
	deviceLogin, deviceInfo := startLogin(t, h.managementURL, true, true, "", configPath)
	require.Equal(t, libbox.NetBirdLoginKindDevice, deviceInfo.Kind)
	require.NotEmpty(t, deviceInfo.UserCode)
	require.Contains(t, deviceInfo.URL, deviceInfo.UserCode)
	require.Equal(t, "127.0.0.1", browse(t, deviceInfo.URL), "the device flow has no redirect")
	deviceToken, err := waitToken(t, deviceLogin, 30*time.Second)
	require.NoError(t, err)
	require.NotEqual(t, token, deviceToken)
	time.Sleep(1100 * time.Millisecond)
	_, err = client.NetBirdSubmitJWT(ctx, &daemon.NetBirdSubmitJWTRequest{EndpointTag: "nb", JwtToken: deviceToken})
	require.NoError(t, err)
	waitStatus(t, statuses, 30*time.Second, "session extended", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connected" && s.SessionExpiresAt > connected.SessionExpiresAt
	})
}

// TestIntegrationSetupKeyRPC registers a fresh jwt_from_platform endpoint with
// a setup key over the daemon's NetBirdSubmitSetupKey RPC: a rejected key ends
// in NeedsLogin again, the valid key connects, a connected endpoint rejects a
// setup key, and a restarted daemon connects with the persisted WireGuard key
// alone, without the setup key.
func TestIntegrationSetupKeyRPC(t *testing.T) {
	h := startHarness(t, 0)
	directory := t.TempDir()
	content := jwtFromPlatformDaemonConfig(t, h.managementURL, directory, "sing-box-setup-key")
	client, stop := startStoppableDaemon(t, content)
	statuses := subscribeNetBirdStatus(t, client, "nb")
	waitStatus(t, statuses, time.Minute, "NeedsLogin", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "NeedsLogin"
	})

	ctx := context.Background()
	_, err := client.NetBirdSubmitSetupKey(ctx, &daemon.NetBirdSubmitSetupKeyRequest{EndpointTag: "nb"})
	require.ErrorContains(t, err, "missing setup key")
	_, err = client.NetBirdSubmitSetupKey(ctx, &daemon.NetBirdSubmitSetupKeyRequest{EndpointTag: "missing", SetupKey: harnessSetupKey})
	require.Equal(t, codes.NotFound, status.Code(err))

	_, err = client.NetBirdSubmitSetupKey(ctx, &daemon.NetBirdSubmitSetupKeyRequest{EndpointTag: "nb", SetupKey: "00000000-0000-0000-0000-000000000000"})
	require.NoError(t, err)
	waitStatus(t, statuses, 30*time.Second, "Connecting with the rejected key", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connecting"
	})
	rejected, _ := waitStatus(t, statuses, time.Minute, "NeedsLogin after the rejected key", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "NeedsLogin"
	})
	require.NotEmpty(t, rejected.LastError)
	t.Log("rejected setup key: ", rejected.LastError)

	_, err = client.NetBirdSubmitSetupKey(ctx, &daemon.NetBirdSubmitSetupKeyRequest{EndpointTag: "nb", SetupKey: harnessSetupKey})
	require.NoError(t, err)
	connected, _ := waitStatus(t, statuses, 2*time.Minute, "connected with the setup key", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connected" && s.LocalIPv4 != ""
	})
	require.Empty(t, connected.LastError)
	require.Zero(t, connected.SessionExpiresAt, "setup-key peers have no session deadline")

	_, err = client.NetBirdSubmitSetupKey(ctx, &daemon.NetBirdSubmitSetupKeyRequest{EndpointTag: "nb", SetupKey: harnessSetupKey})
	require.ErrorContains(t, err, "a setup key can only be submitted when it needs a login")

	// The setup key is not stored anywhere: the restarted endpoint has no
	// credential and logs in with the registered key from config_path.
	stop()
	client = startDaemon(t, content)
	statuses = subscribeNetBirdStatus(t, client, "nb")
	reconnected, states := waitStatus(t, statuses, 2*time.Minute, "connected again with the persisted key", func(s *daemon.NetBirdEndpointStatus) bool {
		return s.State == "Connected" && s.LocalIPv4 != ""
	})
	require.NotContains(t, states, "NeedsLogin")
	require.Equal(t, connected.LocalIPv4, reconnected.LocalIPv4, "the same peer")
}
