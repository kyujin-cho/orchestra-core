//go:build with_netbird

package netbird_test

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/netbird"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func parseOptions(t *testing.T, ctx context.Context, content string) option.Options {
	t.Helper()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	require.NoError(t, err)
	return options
}

func newBox(t *testing.T, content string) (*box.Box, error) {
	t.Helper()
	ctx := include.Context(context.Background())
	return box.New(box.Options{Context: ctx, Options: parseOptions(t, ctx, content)})
}

// closedPort returns a local TCP port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	return port
}

func endpointConfig(tag string, configPath string, managementURL string, extra string) string {
	return `{
		"type": "netbird",
		"tag": "` + tag + `",
		"management_url": "` + managementURL + `",
		"setup_key": "A2C8E62B-38F5-4553-B31E-DD66C696CEBB",
		"config_path": "` + configPath + `",
		"wireguard_port": 0` + extra + `
	}`
}

func TestBlockInboundDefault(t *testing.T) {
	ctx := include.Context(context.Background())
	options := parseOptions(t, ctx, `{"endpoints": [
		{"type": "netbird", "tag": "a", "setup_key": "k"},
		{"type": "netbird", "tag": "b", "setup_key": "k", "block_inbound": false},
		{"type": "netbird", "tag": "c", "setup_key": "k", "block_inbound": true}
	]}`)
	require.Len(t, options.Endpoints, 3)
	expected := []bool{true, false, true}
	for i, endpointOptions := range options.Endpoints {
		netbirdOptions, ok := endpointOptions.Options.(*option.NetBirdEndpointOptions)
		require.True(t, ok)
		require.Equal(t, expected[i], netbirdOptions.BlockInboundEnabled(), endpointOptions.Tag)
	}
}

func TestRejectDialerOptions(t *testing.T) {
	for field, value := range map[string]string{
		"detour":             `"direct"`,
		"bind_interface":     `"en0"`,
		"inet4_bind_address": `"192.0.2.1"`,
		"routing_mark":       `1`,
		"connect_timeout":    `"5s"`,
		"domain_resolver":    `"local"`,
		"network_strategy":   `"fallback"`,
		"tcp_fast_open":      `true`,
	} {
		t.Run(field, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "config.json")
			_, err := newBox(t, `{
				"dns": {"servers": [{"type": "local", "tag": "local"}]},
				"outbounds": [{"type": "direct", "tag": "direct"}],
				"endpoints": [`+endpointConfig("nb", configPath, "http://127.0.0.1:1", `, "`+field+`": `+value)+`]
			}`)
			require.ErrorContains(t, err, "does not support dialer options")
			require.ErrorContains(t, err, field)
		})
	}
}

func TestSingleEndpointPerBox(t *testing.T) {
	directory := t.TempDir()
	_, err := newBox(t, `{"endpoints": [`+
		endpointConfig("nb1", filepath.Join(directory, "1.json"), "http://127.0.0.1:1", "")+`,`+
		endpointConfig("nb2", filepath.Join(directory, "2.json"), "http://127.0.0.1:1", "")+`]}`)
	require.ErrorContains(t, err, "only one netbird endpoint is supported per process")
}

// TestStartWithoutManagement checks that the box starts while management is
// unreachable, that dials fail cleanly instead of blocking or panicking, and
// that a second box in the same process cannot start another netbird endpoint.
func TestStartWithoutManagement(t *testing.T) {
	managementURL := "http://127.0.0.1:" + strconv.Itoa(closedPort(t))
	instance, err := newBox(t, `{
		"log": {"level": "warn"},
		"endpoints": [`+endpointConfig("nb", filepath.Join(t.TempDir(), "config.json"), managementURL, "")+`]
	}`)
	require.NoError(t, err)
	startedAt := time.Now()
	require.NoError(t, instance.Start())
	require.Less(t, time.Since(startedAt), 5*time.Second, "box start must not wait for the netbird client")
	t.Cleanup(func() {
		closedAt := time.Now()
		require.NoError(t, instance.Close())
		t.Log("box closed in ", time.Since(closedAt))
	})

	outbound, loaded := instance.Endpoint().Get("nb")
	require.True(t, loaded)
	endpoint := outbound.(*netbird.Endpoint)
	state, _ := endpoint.State()
	require.Equal(t, netbird.StateConnecting, state)

	_, err = endpoint.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("100.64.0.1:80"))
	require.ErrorContains(t, err, "netbird endpoint not connected")
	_, err = endpoint.ListenPacket(context.Background(), M.ParseSocksaddr("100.64.0.1:53"))
	require.ErrorContains(t, err, "netbird endpoint not connected")

	second, err := newBox(t, `{
		"log": {"level": "warn"},
		"endpoints": [`+endpointConfig("nb-second", filepath.Join(t.TempDir(), "config.json"), managementURL, "")+`]
	}`)
	require.NoError(t, err)
	err = second.Start()
	require.ErrorContains(t, err, "only one netbird endpoint is supported per process")
	require.NoError(t, second.Close())
}
