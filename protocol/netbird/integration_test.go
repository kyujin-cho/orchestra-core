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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/netbird"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type harness struct {
	managementURL string
	peerIP        string
	tcpPort       string
	udpPort       string
	lines         chan []string
}

func startHarness(t *testing.T, managementDelay time.Duration) *harness {
	t.Helper()
	binary := os.Getenv("NB_HARNESS_BIN")
	storeSQL := os.Getenv("NB_HARNESS_STORE_SQL")
	if binary == "" || storeSQL == "" {
		t.Skip("NB_HARNESS_BIN and NB_HARNESS_STORE_SQL are not set")
	}
	command := exec.Command(binary, "-test.run", "^TestServe$", "-test.timeout", "15m")
	command.Env = append(os.Environ(), "NBH_STORE_SQL="+storeSQL, "NBH_MGMT_DELAY="+managementDelay.String())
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
	h := &harness{lines: make(chan []string, 4)}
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
