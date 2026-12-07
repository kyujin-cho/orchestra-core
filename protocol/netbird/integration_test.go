//go:build with_netbird && netbird_integration

package netbird_test

// Integration tests against a real NetBird management + signal server and a
// real NetBird peer. NetBird's management server (AGPL, and a large dependency
// tree) must not enter this module's dependency graph, so they run it in a
// helper binary: a test binary built from a scratch module that reuses the
// in-process harness of the NetBird fork's client/embed tests. The harness
// prints "MGMT <url>", then "PEER <overlay-ip> <tcp-port> <udp-port>" once an
// embedded NetBird peer serves TCP and UDP echo on its overlay address, and
// exits when stdin closes. It honours NBH_STORE_SQL (the fork's
// client/testdata/store.sql) and NBH_MGMT_DELAY (delay before management
// listens). Its module is named under github.com/netbirdio/netbird/management/
// so it may import management/internals; it requires the fork through the
// same replace as this module.
//
// TestIntegrationPreferredRoutes runs the harness with NBH_ROUTES.
// TestIntegrationSSOLogin runs it with NBH_SSO (a fake OIDC provider).
//
// Run with:
//
//	NB_HARNESS_BIN=/path/to/nbharness.test \
//	NB_HARNESS_STORE_SQL=/path/to/orchestra-netbird/client/testdata/store.sql \
//	go test -race -tags "with_netbird,netbird_integration,nb_omit_acme,..." \
//	  -run Integration ./protocol/netbird/
//
// Without NB_HARNESS_BIN the tests skip.

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/netbird"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

type harness struct {
	managementURL string
	peerIP        string
	tcpPort       string
	udpPort       string
	lines         chan []string
}

func startHarness(t *testing.T, managementDelay time.Duration, environment ...string) *harness {
	t.Helper()
	binary := os.Getenv("NB_HARNESS_BIN")
	storeSQL := os.Getenv("NB_HARNESS_STORE_SQL")
	if binary == "" || storeSQL == "" {
		t.Skip("NB_HARNESS_BIN and NB_HARNESS_STORE_SQL are not set")
	}
	command := exec.Command(binary, "-test.run", "^TestServe$", "-test.timeout", "15m")
	command.Env = append(os.Environ(), "NBH_STORE_SQL="+storeSQL, "NBH_MGMT_DELAY="+managementDelay.String())
	command.Env = append(command.Env, environment...)
	stdin, err := command.StdinPipe()
	require.NoError(t, err)
	stdout, err := command.StdoutPipe()
	require.NoError(t, err)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "harness.log"))
	require.NoError(t, err)
	command.Stderr = logFile
	require.NoError(t, command.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		done := make(chan struct{})
		go func() {
			_ = command.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = command.Process.Kill()
			<-done
		}
		_ = logFile.Close()
		if t.Failed() {
			content, _ := os.ReadFile(logFile.Name())
			t.Log("harness log tail:\n", tail(string(content), 4000))
		}
	})
	h := &harness{lines: make(chan []string, 8)}
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			h.lines <- strings.Fields(scanner.Text())
		}
		close(h.lines)
	}()
	fields := h.expect(t, "MGMT", 30*time.Second)
	h.managementURL = fields[1]
	return h
}

func (h *harness) waitPeer(t *testing.T, timeout time.Duration) {
	t.Helper()
	fields := h.expect(t, "PEER", timeout)
	h.peerIP, h.tcpPort, h.udpPort = fields[1], fields[2], fields[3]
}

func (h *harness) expect(t *testing.T, kind string, timeout time.Duration) []string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case fields, ok := <-h.lines:
			require.True(t, ok, "harness exited before printing ", kind)
			if len(fields) > 0 && fields[0] == kind {
				return fields
			}
		case <-deadline:
			t.Fatal("harness did not print ", kind, " within ", timeout)
		}
	}
}

func tail(content string, size int) string {
	if len(content) > size {
		return content[len(content)-size:]
	}
	return content
}

func waitState(t *testing.T, endpoint *netbird.Endpoint, expected netbird.State, timeout time.Duration) {
	t.Helper()
	require.Eventually(t, func() bool {
		state, _ := endpoint.State()
		return state == expected
	}, timeout, 200*time.Millisecond, "endpoint did not reach %s", expected)
}

// checkEcho dials the echo peer over the overlay through the endpoint, by each
// of hosts (its IP, or a domain the DNS router resolves to it), and checks TCP
// and UDP round trips. The first dial can race the WireGuard handshake, so it retries.
func checkEcho(t *testing.T, endpoint *netbird.Endpoint, h *harness, hosts ...string) {
	t.Helper()
	for _, host := range hosts {
		destination := M.ParseSocksaddrHostPortStr(host, h.tcpPort)
		var conn net.Conn
		require.Eventually(t, func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var err error
			conn, err = endpoint.DialContext(ctx, N.NetworkTCP, destination)
			if err != nil {
				t.Log("dial ", destination, ": ", err)
			}
			return err == nil
		}, 60*time.Second, time.Second, "dial %s through the netbird endpoint", destination)
		message := []byte("hello over netbird via " + host)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		_, err := conn.Write(message)
		require.NoError(t, err)
		reply := make([]byte, len(message))
		_, err = io.ReadFull(conn, reply)
		require.NoError(t, err)
		require.Equal(t, message, reply)
		require.NoError(t, conn.Close())
	}

	destination := M.ParseSocksaddrHostPortStr(h.peerIP, h.udpPort)
	packetConn, err := endpoint.ListenPacket(context.Background(), destination)
	require.NoError(t, err)
	defer packetConn.Close()
	message := []byte("udp over netbird")
	reply := make([]byte, 1500)
	require.Eventually(t, func() bool {
		_, err := packetConn.WriteTo(message, destination.UDPAddr())
		if err != nil {
			t.Log("udp write: ", err)
			return false
		}
		_ = packetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := packetConn.ReadFrom(reply)
		return err == nil && string(reply[:n]) == string(message)
	}, 30*time.Second, 100*time.Millisecond, "UDP echo through the netbird endpoint")
}

func integrationConfig(t *testing.T, h *harness, peerIP string) string {
	return `{
		"log": {"level": "info"},
		"dns": {
			"servers": [{"type": "hosts", "tag": "hosts", "predefined": {"echo.netbird.test": "` + peerIP + `"}}],
			"final": "hosts"
		},
		"endpoints": [` + endpointConfig("nb", filepath.Join(t.TempDir(), "netbird", "config.json"), h.managementURL, `, "device_name": "sing-box-integration"`) + `]
	}`
}

func TestIntegrationDial(t *testing.T) {
	h := startHarness(t, 0)
	h.waitPeer(t, 90*time.Second)

	instance, err := newBox(t, integrationConfig(t, h, h.peerIP))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	outbound, _ := instance.Endpoint().Get("nb")
	endpoint := outbound.(*netbird.Endpoint)

	waitState(t, endpoint, netbird.StateConnected, 90*time.Second)
	checkEcho(t, endpoint, h, h.peerIP, "echo.netbird.test")
}

// TestIntegrationManagementDownAtStart starts the box while management is not
// listening yet: the box must start at once, dials must fail cleanly, and the
// endpoint must connect once management comes up.
//
// NB_MGMT_DELAY overrides the default 20 s delay. A delay under 30 s is absorbed
// by the embedded client's management dial timeout; a longer one (e.g. 150s)
// makes embed.Client.Start fail and exercises the endpoint's retry backoff.
func TestIntegrationManagementDownAtStart(t *testing.T) {
	managementDelay := 20 * time.Second
	if value := os.Getenv("NB_MGMT_DELAY"); value != "" {
		var err error
		managementDelay, err = time.ParseDuration(value)
		require.NoError(t, err)
	}
	h := startHarness(t, managementDelay)

	// The echo peer's IP is only known once management is up, so the DNS
	// mapping gets a placeholder and the test dials by IP only.
	instance, err := newBox(t, integrationConfig(t, h, "100.64.0.1"))
	require.NoError(t, err)
	startedAt := time.Now()
	require.NoError(t, instance.Start())
	require.Less(t, time.Since(startedAt), 5*time.Second, "box start must not wait for management")
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	outbound, _ := instance.Endpoint().Get("nb")
	endpoint := outbound.(*netbird.Endpoint)

	state, _ := endpoint.State()
	require.Equal(t, netbird.StateConnecting, state)
	_, err = endpoint.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("100.64.0.1:80"))
	require.ErrorContains(t, err, "netbird endpoint not connected")

	h.waitPeer(t, managementDelay+90*time.Second)
	waitState(t, endpoint, netbird.StateConnected, managementDelay+3*time.Minute)
	t.Log("connected ", time.Since(startedAt), " after box start")
	// The domain maps to a placeholder here, so dial by IP only.
	checkEcho(t, endpoint, h, h.peerIP)
}

// TestIntegrationRejectedLogin checks that a setup key management rejects puts
// the endpoint in NeedsLogin for good instead of retrying.
func TestIntegrationRejectedLogin(t *testing.T) {
	h := startHarness(t, 0)
	content := strings.Replace(integrationConfig(t, h, "100.64.0.1"), "A2C8E62B-38F5-4553-B31E-DD66C696CEBB", "00000000-0000-0000-0000-000000000000", 1)
	instance, err := newBox(t, content)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	outbound, _ := instance.Endpoint().Get("nb")
	endpoint := outbound.(*netbird.Endpoint)

	waitState(t, endpoint, netbird.StateNeedsLogin, 60*time.Second)
	_, lastErr := endpoint.State()
	require.Error(t, lastErr)
	t.Log("login error: ", lastErr)
	_, err = endpoint.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("100.64.0.1:80"))
	require.ErrorContains(t, err, "NeedsLogin")
	// No retry: the state stays NeedsLogin past the first retry delay.
	time.Sleep(6 * time.Second)
	state, _ := endpoint.State()
	require.Equal(t, netbird.StateNeedsLogin, state)
}

// TestIntegrationPreferredRoutes has the echo peer route a subnet and serve
// as an auto-applied exit node, then checks the endpoint's preferred sets (the
// overlay and the routed subnet match, the internet does not, the exit node is
// deselected by default) and that a route rule with preferred_by sends overlay
// and routed-subnet connections to the endpoint and everything else to direct.
func TestIntegrationPreferredRoutes(t *testing.T) {
	h := startHarness(t, 0, "NBH_ROUTES=1")
	h.waitPeer(t, 90*time.Second)

	localEcho := startLocalEcho(t)
	mixedPort := closedPort(t)
	logPath := filepath.Join(t.TempDir(), "box.log")
	t.Cleanup(func() {
		if t.Failed() {
			logContent, _ := os.ReadFile(logPath)
			t.Log("box log tail:\n", tail(string(logContent), 4000))
		}
	})
	content := `{
		"log": {"level": "debug", "output": "` + logPath + `"},
		"inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(mixedPort) + `}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"endpoints": [` + endpointConfig("nb", filepath.Join(t.TempDir(), "netbird", "config.json"), h.managementURL, `, "device_name": "sing-box-routes"`) + `],
		"route": {
			"rules": [{"preferred_by": ["nb"], "outbound": "nb"}],
			"final": "direct"
		}
	}`
	instance, err := newBox(t, content)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	outbound, _ := instance.Endpoint().Get("nb")
	endpoint := outbound.(*netbird.Endpoint)
	waitState(t, endpoint, netbird.StateConnected, 90*time.Second)

	fields := h.expect(t, "ROUTES", 3*time.Minute)
	subnet := netip.MustParsePrefix(fields[1])
	subnetID, exitID := fields[2], fields[3]
	subnetHost := subnet.Addr().Next().Next()

	peerAddress := netip.MustParseAddr(h.peerIP)
	require.Eventually(t, func() bool {
		return endpoint.PreferredAddress(nil, peerAddress) && endpoint.PreferredAddress(nil, subnetHost)
	}, 60*time.Second, 100*time.Millisecond, "overlay peer and routed subnet must be preferred")
	require.Eventually(t, func() bool {
		routes, err := endpoint.Routes()
		if err != nil {
			return false
		}
		var subnetSelected, exitListed, exitSelected bool
		for _, route := range routes {
			switch route.NetID {
			case subnetID:
				subnetSelected = route.Selected
			case exitID:
				exitListed = route.ExitNode
				exitSelected = route.Selected
			}
		}
		return subnetSelected && exitListed && !exitSelected
	}, 60*time.Second, 100*time.Millisecond, "the auto-applied exit node must be deselected")
	for _, address := range []string{"1.1.1.1", "8.8.8.8", "192.0.2.0", "2606:4700:4700::1111"} {
		require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr(address)), address)
	}
	// Only NetBird peers' exact addresses and the resolver are preferred,
	// not the whole overlay /16 (D10). The harness account uses a /16.
	overlay := netip.PrefixFrom(peerAddress, 16).Masked()
	resolver := overlay.Addr().As4()
	resolver[2], resolver[3] = 255, 254
	require.True(t, endpoint.PreferredAddress(nil, netip.AddrFrom4(resolver)), "NetBird's resolver address")
	ownAddress := netip.MustParsePrefix(endpointAddress(t, endpoint)).Addr()
	stranger := overlay.Addr().As4()
	stranger[2], stranger[3] = 77, 77
	strangerAddress := netip.AddrFrom4(stranger)
	require.NotEqual(t, peerAddress, strangerAddress)
	require.NotEqual(t, ownAddress, strangerAddress)
	require.False(t, endpoint.PreferredAddress(nil, strangerAddress), "an address inside the NetBird /16 that is no NetBird peer")
	require.False(t, endpoint.PreferredAddress(nil, ownAddress), "this peer's own address")
	require.True(t, endpoint.PreferredDomain(nil, "harness-echo-peer.netbird.selfhosted"))
	require.False(t, endpoint.PreferredDomain(nil, "example.com"))
	require.Empty(t, endpoint.CollisionWarning())

	// The exit node stays deselected: a later status tick must not let
	// the auto-apply come back.
	time.Sleep(3 * time.Second)
	routes, err := endpoint.Routes()
	require.NoError(t, err)
	for _, route := range routes {
		if route.NetID == exitID {
			require.False(t, route.Selected, "exit node must stay deselected")
		}
	}
	require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("1.1.1.1")))

	socksClient := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(mixedPort)), socks.Version5, "", "")
	// Overlay traffic reaches the echo peer through nb.
	overlayDestination := M.ParseSocksaddrHostPortStr(h.peerIP, h.tcpPort)
	require.Eventually(t, func() bool {
		return echoThrough(t, socksClient, overlayDestination) == nil
	}, 60*time.Second, time.Second, "echo through the mixed inbound to the overlay peer")
	// Other traffic goes to direct.
	require.NoError(t, echoThrough(t, socksClient, localEcho))
	// Routed-subnet traffic is sent to nb. Nothing listens behind the
	// routing peer, so only the routing decision is checked.
	subnetDestination := M.SocksaddrFrom(subnetHost, 7777)
	_ = echoThrough(t, socksClient, subnetDestination)

	require.Eventually(t, func() bool {
		logContent, err := os.ReadFile(logPath)
		if err != nil {
			return false
		}
		lines := strings.Split(string(logContent), "\n")
		return hasLogLine(lines, "endpoint/netbird[nb]", "outbound connection to "+overlayDestination.String()) &&
			hasLogLine(lines, "endpoint/netbird[nb]", "outbound connection to "+subnetDestination.String()) &&
			hasLogLine(lines, "outbound/direct[direct]", "outbound connection to "+localEcho.String()) &&
			!hasLogLine(lines, "outbound/direct[direct]", "outbound connection to "+overlayDestination.String()) &&
			!hasLogLine(lines, "outbound/direct[direct]", "outbound connection to "+subnetDestination.String()) &&
			!hasLogLine(lines, "endpoint/netbird[nb]", "outbound connection to "+localEcho.String())
	}, 10*time.Second, 200*time.Millisecond, "overlay and routed-subnet connections must go to nb, the rest to direct")
}

// endpointAddress returns the endpoint's own overlay address with its prefix
// length.
func endpointAddress(t *testing.T, endpoint *netbird.Endpoint) string {
	t.Helper()
	address := endpoint.LocalAddress()
	require.NotEmpty(t, address)
	return address
}

func hasLogLine(lines []string, tag string, message string) bool {
	for _, line := range lines {
		if strings.Contains(line, tag) && strings.Contains(line, message) {
			return true
		}
	}
	return false
}

// echoThrough dials destination through the SOCKS client and checks a round
// trip.
func echoThrough(t *testing.T, client *socks.Client, destination M.Socksaddr) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return err
	}
	defer conn.Close()
	message := []byte("hello via mixed to " + destination.String())
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write(message); err != nil {
		return err
	}
	reply := make([]byte, len(message))
	if _, err = io.ReadFull(conn, reply); err != nil {
		return err
	}
	if string(reply) != string(message) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// startLocalEcho serves TCP echo on a local port, the "internet" destination
// that must go direct.
func startLocalEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return M.SocksaddrFromNet(listener.Addr())
}
