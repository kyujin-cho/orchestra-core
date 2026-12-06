//go:build with_netbird && netbird_integration

package netbird_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/protocol/netbird"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// TestIntegrationDNS runs the harness with NBH_DNS: a custom zone, a
// match-domain nameserver group served by the echo peer (reachable only
// through the overlay) and a domain route via the echo peer. Through a box
// whose DNS rules send preferred_by nb-dns names to the netbird DNS server
// before the final resolver, the peer FQDN, the custom zone name, the
// match-domain name and the domain route name must resolve through nb-dns, a
// public name must not reach nb-dns, and a connection to the domain route's
// address must be routed to nb by the preferred_by route rule.
func TestIntegrationDNS(t *testing.T) {
	h := startHarness(t, 0, "NBH_DNS=1")
	h.waitPeer(t, 90*time.Second)

	mixedPort := closedPort(t)
	logPath := filepath.Join(t.TempDir(), "box.log")
	t.Cleanup(func() {
		if t.Failed() {
			logContent, _ := os.ReadFile(logPath)
			t.Log("box log tail:\n", tail(string(logContent), 6000))
		}
	})
	content := `{
		"log": {"level": "debug", "output": "` + logPath + `"},
		"dns": {
			"servers": [
				{"type": "hosts", "tag": "local", "predefined": {"example.com": "203.0.113.80"}},
				{"type": "netbird", "tag": "nb-dns", "endpoint": "nb"}
			],
			"rules": [{"preferred_by": ["nb-dns"], "server": "nb-dns"}],
			"final": "local"
		},
		"inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(mixedPort) + `}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"endpoints": [` + endpointConfig("nb", filepath.Join(t.TempDir(), "netbird", "config.json"), h.managementURL, `, "device_name": "sing-box-dns"`) + `],
		"route": {
			"rules": [{"preferred_by": ["nb"], "outbound": "nb"}],
			"final": "direct"
		}
	}`
	ctx := include.Context(context.Background())
	instance, err := box.New(box.Options{Context: ctx, Options: parseOptions(t, ctx, content)})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	outbound, _ := instance.Endpoint().Get("nb")
	endpoint := outbound.(*netbird.Endpoint)
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	require.NotNil(t, dnsRouter)
	waitState(t, endpoint, netbird.StateConnected, 90*time.Second)

	fields := h.expect(t, "DNS", 3*time.Minute)
	zoneName, zoneAddress := fields[1], netip.MustParseAddr(fields[2])
	matchName, matchAddress := fields[3], netip.MustParseAddr(fields[4])
	routedName, routedAddress := fields[5], netip.MustParseAddr(fields[6])
	peerName := "harness-echo-peer.netbird.selfhosted"
	peerAddress := netip.MustParseAddr(h.peerIP)

	lookup := func(name string) ([]netip.Addr, error) {
		lookupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return dnsRouter.Lookup(lookupCtx, name, adapter.DNSQueryOptions{})
	}
	expectLookup := func(name string, expected netip.Addr) {
		t.Helper()
		require.Eventually(t, func() bool {
			addresses, err := lookup(name)
			if err != nil {
				t.Log("lookup ", name, ": ", err)
				return false
			}
			for _, address := range addresses {
				if address == expected {
					return true
				}
			}
			t.Log("lookup ", name, ": ", addresses)
			return false
		}, 90*time.Second, time.Second, "%s must resolve to %s", name, expected)
	}

	// The configuration reaches the client with the network map.
	require.Eventually(t, func() bool {
		return endpoint.PreferredDomain(nil, zoneName) && endpoint.PreferredDomain(nil, matchName) && endpoint.PreferredDomain(nil, routedName)
	}, 90*time.Second, 200*time.Millisecond, "zone, match domain and domain route must be NetBird names")
	require.False(t, endpoint.PreferredAddress(nil, routedAddress), "the domain route address is not known before it is resolved")

	expectLookup(peerName, peerAddress)
	expectLookup(zoneName, zoneAddress)
	expectLookup(matchName, matchAddress)
	expectLookup(routedName, routedAddress)
	// Captured before the answer returned: no waiting here.
	require.True(t, endpoint.PreferredAddress(nil, routedAddress), "the domain route address must be preferred once resolved")
	require.False(t, endpoint.PreferredAddress(nil, zoneAddress), "only domain route answers are captured")

	addresses, err := lookup("example.com")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.80")}, addresses)

	// The connection that follows the lookup goes to nb: by the captured
	// address, and by name. Nothing listens behind the routing peer, so only
	// the routing decision is checked.
	socksClient := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(mixedPort)), socks.Version5, "", "")
	routedDestination := M.SocksaddrFrom(routedAddress, 7777)
	_ = echoThrough(t, socksClient, routedDestination)
	_ = echoThrough(t, socksClient, M.ParseSocksaddrHostPort(routedName, 7777))

	require.Eventually(t, func() bool {
		logContent, err := os.ReadFile(logPath)
		if err != nil {
			return false
		}
		lines := strings.Split(string(logContent), "\n")
		for _, name := range []string{peerName, zoneName, matchName, routedName} {
			if !hasLogLine(lines, "dns/netbird[nb-dns]", "exchange "+name+". ") {
				t.Log("no nb-dns query for ", name)
				return false
			}
		}
		return !hasLogLine(lines, "dns/netbird[nb-dns]", "example.com") &&
			hasLogLine(lines, "endpoint/netbird[nb]", "outbound connection to "+routedDestination.String()) &&
			!hasLogLine(lines, "outbound/direct[direct]", "outbound connection to "+routedDestination.String()) &&
			hasLogLine(lines, "endpoint/netbird[nb]", "outbound connection to "+routedName+":7777") &&
			!hasLogLine(lines, "outbound/direct[direct]", routedName)
	}, 10*time.Second, 200*time.Millisecond, "NetBird names must go through nb-dns, example.com must not, and the domain route connection must go to nb")
}
