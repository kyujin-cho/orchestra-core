//go:build with_netbird

package netbird

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"
	"github.com/stretchr/testify/require"
)

const (
	testOwnKey    = "own-public-key"
	testRouterKey = "router-public-key"
	testOtherKey  = "other-router-public-key"
)

func testV6Overlay(t *testing.T) []byte {
	t.Helper()
	encoded, err := netiputil.EncodePrefix(netip.MustParsePrefix("fd00:1234:5678::5/64"))
	require.NoError(t, err)
	return encoded
}

func staticRoute(netID, network, peer string) *mgmProto.Route {
	networkType := int64(routeNetworkIPv4)
	if strings.Contains(network, ":") {
		networkType = routeNetworkIPv6
	}
	return &mgmProto.Route{ID: netID + "-" + peer, NetID: netID, Network: network, NetworkType: networkType, Peer: peer}
}

func domainRouteOf(netID string, keepRoute bool, domains ...string) *mgmProto.Route {
	return &mgmProto.Route{
		ID: netID, NetID: netID, Network: "192.0.2.0/32", NetworkType: routeNetworkDomain,
		Peer: testRouterKey, Domains: domains, KeepRoute: keepRoute,
	}
}

func testNetworkMap(t *testing.T, routes ...*mgmProto.Route) *mgmProto.NetworkMap {
	return &mgmProto.NetworkMap{
		Serial: 7,
		PeerConfig: &mgmProto.PeerConfig{
			Address:   "100.92.17.5/16",
			AddressV6: testV6Overlay(t),
			Fqdn:      "phone.netbird.cloud",
		},
		RemotePeers: []*mgmProto.RemotePeerConfig{
			{WgPubKey: testRouterKey, AllowedIps: []string{"100.92.1.1/32", "fd00:1234:5678::1/128", "10.10.0.0/16"}},
		},
		OfflinePeers: []*mgmProto.RemotePeerConfig{
			{WgPubKey: "offline", AllowedIps: []string{"100.92.1.2/32"}},
		},
		Routes: routes,
		DNSConfig: &mgmProto.DNSConfig{
			ServiceEnable: true,
			CustomZones:   []*mgmProto.CustomZone{{Domain: "netbird.cloud."}, {Domain: "Corp.Internal."}},
			NameServerGroups: []*mgmProto.NameServerGroup{
				{Primary: true, Domains: []string{"primary-only.example"}},
				{Domains: []string{"match.example.org"}},
			},
		},
	}
}

func selection(netIDs ...string) map[string]struct{} {
	selected := make(map[string]struct{}, len(netIDs))
	for _, netID := range netIDs {
		selected[netID] = struct{}{}
	}
	return selected
}

func requireAddresses(t *testing.T, snapshot *routeSnapshot, expected bool, addresses ...string) {
	t.Helper()
	for _, address := range addresses {
		require.Equal(t, expected, snapshot.containsAddress(netip.MustParseAddr(address)), address)
	}
}

func TestSnapshotPeerAddresses(t *testing.T) {
	t.Parallel()
	dnsAddress := netip.MustParseAddr("100.92.255.254")
	snapshot := buildSnapshot(snapshotInput{networkMap: testNetworkMap(t), dnsAddress: dnsAddress})
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.92.0.0/16"), netip.MustParsePrefix("fd00:1234:5678::/64")}, snapshot.overlay)
	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("100.92.1.1"), netip.MustParseAddr("100.92.1.2"), netip.MustParseAddr("fd00:1234:5678::1"),
	}, snapshot.peerAddresses, "online and offline peers' overlay host addresses, not their routed prefixes")
	// Exact peer addresses (online and offline) and the resolver match.
	requireAddresses(t, snapshot, true, "100.92.1.1", "100.92.1.2", "fd00:1234:5678::1", "100.92.255.254", "::ffff:100.92.1.1")
	// Nothing else inside the NetBird /16 or /64 does (D10): a Tailscale
	// peer at such an address must not be captured by preferred_by nb.
	requireAddresses(t, snapshot, false, "100.92.1.3", "100.92.0.0", "100.92.200.1", "fd00:1234:5678::2", "fd00:1234:5678::ffff")
	// This peer's own address is not preferred.
	requireAddresses(t, snapshot, false, "100.92.17.5", "fd00:1234:5678::5")
	// A routing peer's AllowedIps prefix is not a peer address.
	requireAddresses(t, snapshot, false, "10.10.0.1")
	requireAddresses(t, snapshot, false, "100.93.0.1", "100.64.0.1", "8.8.8.8", "192.0.2.0")
	require.Equal(t, uint64(7), snapshot.serial)

	// Without the resolver address only the peers match.
	snapshot = buildSnapshot(snapshotInput{networkMap: testNetworkMap(t)})
	requireAddresses(t, snapshot, false, "100.92.255.254")
	requireAddresses(t, snapshot, true, "100.92.1.1")

	// Without a v6 overlay address v6 peer addresses are not overlay
	// addresses.
	networkMap := testNetworkMap(t)
	networkMap.PeerConfig.AddressV6 = nil
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap})
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.92.0.0/16")}, snapshot.overlay)
	requireAddresses(t, snapshot, false, "fd00:1234:5678::1")

	// No map content, no matches.
	snapshot = buildSnapshot(snapshotInput{networkMap: &mgmProto.NetworkMap{}})
	requireAddresses(t, snapshot, false, "100.92.1.1")
	require.False(t, snapshot.matchDomain("phone.netbird.cloud"))
	var nilSnapshot *routeSnapshot
	require.False(t, nilSnapshot.containsAddress(netip.MustParseAddr("100.92.1.1")))
	require.False(t, nilSnapshot.matchDomain("phone.netbird.cloud"))
}

func TestSnapshotStaticRoutes(t *testing.T) {
	t.Parallel()
	networkMap := testNetworkMap(t,
		staticRoute("lan", "10.10.0.0/16", testRouterKey),
		// An HA group with a second routing peer.
		staticRoute("lan", "10.10.0.0/16", testOtherKey),
		staticRoute("lab6", "fd99::/48", testRouterKey),
		// A route this peer serves itself, and the other member of its
		// HA group: both are server routes for this peer.
		staticRoute("served", "172.20.0.0/16", testOwnKey),
		staticRoute("served", "172.20.0.0/16", testRouterKey),
		staticRoute("unselected", "192.168.50.0/24", testRouterKey),
		staticRoute("bogus", "not-a-prefix", testRouterKey),
	)
	snapshot := buildSnapshot(snapshotInput{
		networkMap:   networkMap,
		ownPublicKey: testOwnKey,
		selected:     selection("lan", "lab6", "served"),
	})
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16"), netip.MustParsePrefix("fd99::/48")}, snapshot.routes)
	requireAddresses(t, snapshot, true, "10.10.3.4", "fd99::1")
	requireAddresses(t, snapshot, false, "172.20.0.1", "192.168.50.1", "10.11.0.1")

	// With the selection unknown every non-exit route counts as selected.
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, ownPublicKey: testOwnKey})
	requireAddresses(t, snapshot, true, "10.10.3.4", "192.168.50.1")
	requireAddresses(t, snapshot, false, "172.20.0.1")

	// Without a v6 overlay, v6 routes cannot be carried.
	networkMap.PeerConfig.AddressV6 = nil
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, ownPublicKey: testOwnKey})
	requireAddresses(t, snapshot, false, "fd99::1")
}

func TestSnapshotNeverInsertsPlaceholder(t *testing.T) {
	t.Parallel()
	networkMap := testNetworkMap(t,
		domainRouteOf("dns", false, "app.example.com"),
		// A route that claims the placeholder as a static network is
		// still never inserted.
		staticRoute("odd", "192.0.2.0/32", testRouterKey),
		// A covering route must not bring the placeholder in either.
		staticRoute("doc", "192.0.2.0/24", testRouterKey),
	)
	for _, input := range []snapshotInput{
		{networkMap: networkMap},
		{networkMap: networkMap, selected: selection("dns", "odd", "doc")},
	} {
		snapshot := buildSnapshot(input)
		requireAddresses(t, snapshot, false, "192.0.2.0")
		requireAddresses(t, snapshot, true, "192.0.2.1", "192.0.2.255")
		require.NotContains(t, snapshot.routes, netip.MustParsePrefix("192.0.2.0/32"))
		require.Contains(t, snapshot.domainRoutes, "dns")
	}
}

func TestSnapshotExitNodes(t *testing.T) {
	t.Parallel()
	networkMap := testNetworkMap(t,
		staticRoute("exit", "0.0.0.0/0", testRouterKey),
		staticRoute("exit-v6", "::/0", testRouterKey),
		staticRoute("other-exit", "0.0.0.0/0", testOtherKey),
		staticRoute("lan", "10.10.0.0/16", testRouterKey),
	)
	public := []string{"8.8.8.8", "2001:4860:4860::8888"}

	// Off by default: an auto-applied (selected) exit node is not preferred.
	snapshot := buildSnapshot(snapshotInput{networkMap: networkMap, selected: selection("exit", "exit-v6", "lan")})
	requireAddresses(t, snapshot, false, public...)
	requireAddresses(t, snapshot, true, "10.10.0.1")
	require.Equal(t, selection("exit", "exit-v6", "other-exit"), snapshot.exitNodes)

	// Configured but not selected (the selection failed or lags).
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, exitNode: "exit", selected: selection("lan")})
	requireAddresses(t, snapshot, false, public...)

	// Configured but the selection is unknown.
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, exitNode: "exit"})
	requireAddresses(t, snapshot, false, public...)

	// Another exit node is selected, not the configured one.
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, exitNode: "exit", selected: selection("other-exit", "lan")})
	requireAddresses(t, snapshot, false, public...)

	// Configured and selected: the default routes, v6 partner included.
	snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, exitNode: "exit", selected: selection("exit", "exit-v6", "lan")})
	requireAddresses(t, snapshot, true, public...)
	require.Contains(t, snapshot.routes, netip.MustParsePrefix("0.0.0.0/0"))
	require.Contains(t, snapshot.routes, netip.MustParsePrefix("::/0"))
	// Even then the placeholder stays out.
	requireAddresses(t, snapshot, false, "192.0.2.0")
}

func TestSnapshotDisableClientRoutes(t *testing.T) {
	t.Parallel()
	networkMap := testNetworkMap(t,
		staticRoute("lan", "10.10.0.0/16", testRouterKey),
		staticRoute("exit", "0.0.0.0/0", testRouterKey),
		domainRouteOf("dns", false, "app.example.com"),
	)
	snapshot := buildSnapshot(snapshotInput{
		networkMap:          networkMap,
		exitNode:            "exit",
		selected:            selection("lan", "exit", "dns"),
		disableClientRoutes: true,
	})
	require.Empty(t, snapshot.routes)
	require.Empty(t, snapshot.domainRoutes)
	requireAddresses(t, snapshot, true, "100.92.1.1", "fd00:1234:5678::1")
	requireAddresses(t, snapshot, false, "10.10.0.1", "8.8.8.8", "100.92.1.3")
	require.False(t, snapshot.matchDomain("app.example.com"))
	// The DNS zones stay: NetBird still answers them.
	require.True(t, snapshot.matchDomain("peer.netbird.cloud"))
}

func TestSnapshotDomains(t *testing.T) {
	t.Parallel()
	networkMap := testNetworkMap(t,
		domainRouteOf("dns", false, "exact.example.com", "*.wild.example.net"),
		domainRouteOf("unicode", true, "bücher.example"),
		domainRouteOf("unselected", false, "unselected.example.com"),
		&mgmProto.Route{ID: "own", NetID: "own", Network: "192.0.2.0/32", NetworkType: routeNetworkDomain, Peer: testOwnKey, Domains: []string{"served.example.com"}},
	)
	snapshot := buildSnapshot(snapshotInput{
		networkMap:   networkMap,
		ownPublicKey: testOwnKey,
		selected:     selection("dns", "unicode", "own"),
	})
	for name, expected := range map[string]bool{
		// Peer zone (from the FQDN) and custom zones match with subdomains.
		"netbird.cloud":            true,
		"peer.netbird.cloud":       true,
		"PEER.NetBird.Cloud.":      true,
		"corp.internal":            true,
		"git.corp.internal":        true,
		"netbird.cloud.evil.com":   false,
		"xnetbird.cloud":           false,
		"match.example.org":        true,
		"a.b.match.example.org":    true,
		"example.org":              false,
		"primary-only.example":     false,
		"exact.example.com":        true,
		"sub.exact.example.com":    false,
		"wild.example.net":         false,
		"a.wild.example.net":       true,
		"a.b.wild.example.net":     true,
		"xn--bcher-kva.example":    true,
		"bücher.example":           true,
		"unselected.example.com":   false,
		"served.example.com":       false,
		"":                         false,
		"unrelated.example.com":    false,
		"phone":                    false,
		"another.peer.netbird.dev": false,
	} {
		require.Equal(t, expected, snapshot.matchDomain(name), name)
	}
	require.Equal(t, map[string]domainRoute{
		"dns":     {domains: []string{"exact.example.com", "*.wild.example.net"}},
		"unicode": {domains: []string{"bücher.example"}, keepRoute: true},
	}, snapshot.domainRoutes)
	// Domain routes add no static address.
	requireAddresses(t, snapshot, false, "192.0.2.0")
}

func TestPeerZone(t *testing.T) {
	t.Parallel()
	require.Equal(t, "netbird.cloud", peerZone("phone.netbird.cloud"))
	require.Equal(t, "netbird.selfhosted", peerZone("phone.netbird.selfhosted."))
	require.Equal(t, "", peerZone("phone"))
	require.Equal(t, "", peerZone(""))
}

func TestDynamicAddresses(t *testing.T) {
	t.Parallel()
	endpoint := &Endpoint{}
	address := netip.MustParseAddr("203.0.113.10")
	require.False(t, endpoint.AddDynamicAddresses("dns", "app.example.com", []netip.Addr{address}, false), "no snapshot yet")
	require.False(t, endpoint.PreferredAddress(nil, address))

	snapshot := buildSnapshot(snapshotInput{networkMap: testNetworkMap(t,
		domainRouteOf("dns", false, "app.example.com", "*.cdn.example.com"),
		domainRouteOf("keep", true, "keep.example.com"),
	)})
	endpoint.routes.snapshot.Store(snapshot)
	require.False(t, endpoint.AddDynamicAddresses("missing", "app.example.com", []netip.Addr{address}, false), "unknown route")

	// keepRoute false: a new answer for a name replaces its addresses.
	second := netip.MustParseAddr("203.0.113.11")
	require.True(t, endpoint.AddDynamicAddresses("dns", "app.example.com", []netip.Addr{address, netip.MustParseAddr("::ffff:203.0.113.12")}, false))
	require.True(t, endpoint.PreferredAddress(nil, address))
	require.True(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("203.0.113.12")), "mapped addresses are unmapped")
	require.True(t, endpoint.AddDynamicAddresses("dns", "APP.example.com.", []netip.Addr{second}, false))
	require.False(t, endpoint.PreferredAddress(nil, address))
	require.True(t, endpoint.PreferredAddress(nil, second))
	// Another name of the same route keeps its own addresses.
	third := netip.MustParseAddr("198.51.100.7")
	require.True(t, endpoint.AddDynamicAddresses("dns", "img.cdn.example.com", []netip.Addr{third}, false))
	require.True(t, endpoint.PreferredAddress(nil, second))
	require.True(t, endpoint.PreferredAddress(nil, third))

	// keepRoute true: addresses accumulate.
	kept := []netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8::20")}
	require.True(t, endpoint.AddDynamicAddresses("keep", "keep.example.com", kept[:1], true))
	require.True(t, endpoint.AddDynamicAddresses("keep", "keep.example.com", kept[1:], true))
	for _, address := range kept {
		require.True(t, endpoint.PreferredAddress(nil, address), address)
	}

	// The placeholder is never inserted.
	require.True(t, endpoint.AddDynamicAddresses("dns", "odd.cdn.example.com", []netip.Addr{netip.MustParseAddr("192.0.2.0")}, false))
	require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("192.0.2.0")))

	// A route that leaves the map loses its addresses.
	next := buildSnapshot(snapshotInput{networkMap: testNetworkMap(t, domainRouteOf("keep", true, "keep.example.com"))})
	endpoint.routes.snapshot.Store(next)
	endpoint.routes.dynamic.prune(next.domainRoutes)
	require.False(t, endpoint.PreferredAddress(nil, second))
	require.False(t, endpoint.PreferredAddress(nil, third))
	require.True(t, endpoint.PreferredAddress(nil, kept[0]))

	endpoint.resetRoutes()
	require.False(t, endpoint.PreferredAddress(nil, kept[0]))
	require.False(t, endpoint.PreferredDomain(nil, "keep.example.com"))
}

func TestPreferredMethodsUseSnapshot(t *testing.T) {
	t.Parallel()
	endpoint := &Endpoint{}
	require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("100.92.1.1")))
	require.False(t, endpoint.PreferredDomain(nil, "peer.netbird.cloud"))
	endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{networkMap: testNetworkMap(t, staticRoute("lan", "10.10.0.0/16", testRouterKey))}))
	require.True(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("::ffff:100.92.1.1")))
	require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("100.92.1.3")), "inside the NetBird /16 but not a NetBird peer")
	require.True(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("10.10.9.9")))
	require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("1.1.1.1")))
	require.True(t, endpoint.PreferredDomain(nil, "peer.netbird.cloud"))
}

func testLogger() log.ContextLogger {
	return log.NewNOPFactory().Logger()
}

type fakeTailscale struct {
	adapter.Endpoint
	tag   string
	nodes map[netip.Addr]bool // address → self
}

func (f *fakeTailscale) Type() string { return C.TypeTailscale }
func (f *fakeTailscale) Tag() string  { return f.tag }

func (f *fakeTailscale) LookupNodeAddress(address netip.Addr) (bool, bool) {
	self, found := f.nodes[address]
	return found, self
}

// predicateTailscale only offers PreferredAddress, which also matches subnet
// routes.
type predicateTailscale struct {
	adapter.Endpoint
	tag    string
	prefix netip.Prefix
}

func (p *predicateTailscale) Type() string                                         { return C.TypeTailscale }
func (p *predicateTailscale) Tag() string                                          { return p.tag }
func (p *predicateTailscale) PreferredDomain(*adapter.InboundContext, string) bool { return false }
func (p *predicateTailscale) PreferredAddress(_ *adapter.InboundContext, address netip.Addr) bool {
	return p.prefix.Contains(address)
}

type otherEndpoint struct {
	adapter.Endpoint
}

func (o *otherEndpoint) Type() string { return C.TypeWireGuard }

type fakeEndpointManager struct {
	adapter.EndpointManager
	endpoints []adapter.Endpoint
}

func (m *fakeEndpointManager) Endpoints() []adapter.Endpoint { return m.endpoints }

func TestCollisionDetection(t *testing.T) {
	t.Parallel()
	snapshot := buildSnapshot(snapshotInput{networkMap: testNetworkMap(t)})
	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("100.92.1.1"), netip.MustParseAddr("100.92.1.2"), netip.MustParseAddr("100.92.17.5"),
		netip.MustParseAddr("fd00:1234:5678::1"), netip.MustParseAddr("fd00:1234:5678::5"),
	}, snapshot.hostAddresses, "own and peer overlay host addresses, not routed prefixes")

	// No tailscale endpoint, or no shared address: no warning.
	require.Empty(t, findCollisions(snapshot, nil))
	require.Empty(t, tailscaleEndpoints(nil))
	disjoint := &fakeTailscale{tag: "ts", nodes: map[netip.Addr]bool{netip.MustParseAddr("100.92.1.3"): false, netip.MustParseAddr("100.101.0.1"): true}}
	manager := &fakeEndpointManager{endpoints: []adapter.Endpoint{&otherEndpoint{}, disjoint}}
	require.Empty(t, findCollisions(snapshot, tailscaleEndpoints(manager)), "a tailscale node inside the NetBird /16 is not a collision")
	require.Empty(t, collisionWarning(nil))

	// A tailscale peer with a NetBird peer's address, and this device with
	// the same address on both overlays.
	colliding := &fakeTailscale{tag: "ts", nodes: map[netip.Addr]bool{
		netip.MustParseAddr("100.92.1.1"):  false,
		netip.MustParseAddr("100.92.17.5"): true,
	}}
	manager.endpoints = []adapter.Endpoint{colliding}
	collisions := findCollisions(snapshot, tailscaleEndpoints(manager))
	require.Equal(t, []overlayCollision{
		{tailscaleTag: "ts", address: netip.MustParseAddr("100.92.1.1")},
		{tailscaleTag: "ts", address: netip.MustParseAddr("100.92.17.5"), netbirdSelf: true, tailscaleSelf: true},
	}, collisions)
	warning := collisionWarning(collisions)
	require.Contains(t, warning, "tailscale [ts]: 100.92.1.1, 100.92.17.5 (this device on both)")
	require.Contains(t, warning, "goes to netbird")
	require.Contains(t, warning, "re-address")

	// An endpoint with only the PreferredAddress predicate is checked
	// through it.
	manager.endpoints = []adapter.Endpoint{&predicateTailscale{tag: "ts2", prefix: netip.MustParsePrefix("100.92.1.2/32")}}
	collisions = findCollisions(snapshot, tailscaleEndpoints(manager))
	require.Equal(t, []overlayCollision{{tailscaleTag: "ts2", address: netip.MustParseAddr("100.92.1.2")}}, collisions)
	require.False(t, strings.Contains(collisionWarning(collisions), "re-address"))

	// The endpoint publishes the warning.
	endpoint := &Endpoint{endpointManager: manager, logger: testLogger()}
	endpoint.checkCollisions(snapshot)
	require.Contains(t, endpoint.CollisionWarning(), "100.92.1.2")
	manager.endpoints = nil
	endpoint.checkCollisions(snapshot)
	require.Empty(t, endpoint.CollisionWarning())
}
