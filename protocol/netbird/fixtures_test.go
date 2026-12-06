//go:build with_netbird

package netbird

import (
	"context"
	"embed"
	"encoding/base64"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"

	"github.com/netbirdio/netbird/shared/management/networkmap"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Recorded management SyncResponses (testdata/fixtures/README.md): the
// "routes" scenario is the integration harness's NBH_ROUTES account, "full"
// has every element the endpoint interprets. Each is recorded in both wire
// forms: the legacy NetworkMap (sync message version 0) and the component
// NetworkMapEnvelope (version 1).
//
//go:embed testdata/fixtures/*.json
var fixtureFiles embed.FS

var fixtureScenarios = []string{"routes", "full"}

var fixtureForms = []string{"legacy", "envelope"}

// fixtureKey mirrors FixtureKey in testdata/nbharness/record_test.go: the
// redacted WireGuard public key of a fixture peer.
func fixtureKey(name string) string {
	var raw [32]byte
	copy(raw[:], "nbfixture/"+name)
	return base64.StdEncoding.EncodeToString(raw[:])
}

// fixtureResolver is NetBird's resolver address for the fixture accounts'
// 100.64.0.0/16 overlay (embed.Client.DNSAddress, the last usable IP).
var fixtureResolver = netip.MustParseAddr("100.64.255.254")

func loadFixture(t *testing.T, name string) *mgmProto.SyncResponse {
	t.Helper()
	content, err := fixtureFiles.ReadFile(path.Join("testdata/fixtures", name+".json"))
	require.NoError(t, err)
	var response mgmProto.SyncResponse
	require.NoError(t, protojson.Unmarshal(content, &response), name)
	return &response
}

// decodeFixture returns the network map of a recorded response the way the
// NetBird engine decodes it (client/internal/engine.go handleSync): the
// envelope is expanded with the receiving peer's key and the DNS domain of
// its FQDN, the legacy map is used as is.
func decodeFixture(t *testing.T, response *mgmProto.SyncResponse, ownKey string) *mgmProto.NetworkMap {
	t.Helper()
	if response.GetVersion() != 1 {
		require.NotNil(t, response.GetNetworkMap())
		require.Nil(t, response.GetNetworkMapEnvelope())
		return response.GetNetworkMap()
	}
	require.Nil(t, response.GetNetworkMap())
	require.NotNil(t, response.GetNetworkMapEnvelope())
	_, dnsDomain, _ := strings.Cut(response.GetPeerConfig().GetFqdn(), ".")
	result, err := networkmap.EnvelopeToNetworkMap(context.Background(), response.GetNetworkMapEnvelope(), ownKey, dnsDomain, true)
	require.NoError(t, err)
	return result.NetworkMap
}

func fixtureMap(t *testing.T, scenario string, form string) *mgmProto.NetworkMap {
	t.Helper()
	response := loadFixture(t, scenario+"_"+form)
	if form == "legacy" {
		require.EqualValues(t, 0, response.GetVersion())
	} else {
		require.EqualValues(t, 1, response.GetVersion())
	}
	return decodeFixture(t, response, fixtureKey("phone"))
}

// fixtureInput is a snapshot input for the phone peer of a fixture map.
func fixtureInput(networkMap *mgmProto.NetworkMap) snapshotInput {
	return snapshotInput{networkMap: networkMap, ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver}
}

// fixtureSelections are the route selections the cases run with: unknown,
// NetBird's default (every route, the auto-applied exit node included), the
// default after the exit node policy deselected the exit nodes, and a
// partial one.
var fixtureSelections = map[string]map[string]struct{}{
	"unknown":    nil,
	"auto":       selection("lab-lan", "lab-v6", "lab-ha", "phone-lan", "exit-a", "exit-a-v6", "dom-app", "dom-internal", "wiki", "services", "subnet", "sb-lan", "sb-exit"),
	"no-exit":    selection("lab-lan", "lab-v6", "lab-ha", "phone-lan", "dom-app", "dom-internal", "wiki", "services", "subnet", "sb-lan"),
	"ha-only":    selection("lab-ha"),
	"configured": selection("lab-lan", "exit-b", "exit-b-v6"),
}

// probeAddresses and probeDomains cover every element of the fixtures plus
// near misses.
var probeAddresses = []string{
	"100.64.1.1", "100.64.1.2", "100.64.2.9", "100.64.10.5", "100.64.77.77", "100.64.0.0", "100.64.255.254", "100.64.255.253",
	"fd00:1234:5678::101", "fd00:1234:5678::102", "fd00:1234:5678::209", "fd00:1234:5678::a05", "fd00:1234:5678::7777",
	"10.99.0.1", "10.99.1.1", "10.88.3.4", "10.77.0.9", "10.77.1.9", "172.20.0.1", "fd99:1::1", "fd99:2::1",
	"192.0.2.0", "192.0.2.1", "198.51.100.53", "8.8.8.8", "2001:4860:4860::8888", "::ffff:100.64.1.1",
}

var probeDomains = []string{
	"netbird.selfhosted", "router-a.netbird.selfhosted", "harness-echo-peer.netbird.selfhosted", "netbird.selfhosted.evil.example",
	"lab.example", "db.lab.example", "www.lab.example", "match.example.org", "a.b.match.example.org", "example.org",
	"corp.test", "host.corp.test", "app.corp.example", "x.app.corp.example", "corp.example", "internal.example",
	"git.internal.example", "a.b.internal.example", "wiki.corp.example", "svc.corp.example", "api.svc.corp.example",
	"example.com", "",
}

// TestFixturesDecodeBothForms checks that the legacy and the component form
// of each recorded response yield the same snapshot, for every selection and
// exit node configuration.
func TestFixturesDecodeBothForms(t *testing.T) {
	t.Parallel()
	for _, scenario := range fixtureScenarios {
		legacy := fixtureMap(t, scenario, "legacy")
		envelope := fixtureMap(t, scenario, "envelope")
		// The serials may differ by one: the second sync's metadata update
		// bumps the account serial between the two recordings.
		for selectionName, selected := range fixtureSelections {
			for _, exitNode := range []string{"", "exit-a", "exit-b", "sb-exit"} {
				for _, disableClientRoutes := range []bool{false, true} {
					build := func(networkMap *mgmProto.NetworkMap) *routeSnapshot {
						input := fixtureInput(networkMap)
						input.selected, input.exitNode, input.disableClientRoutes = selected, exitNode, disableClientRoutes
						return buildSnapshot(input)
					}
					name := scenario + "/" + selectionName + "/exit=" + exitNode
					a, b := build(legacy), build(envelope)
					require.Equal(t, a.overlay, b.overlay, name)
					require.Equal(t, a.peerAddresses, b.peerAddresses, name)
					require.Equal(t, a.routes, b.routes, name)
					require.Equal(t, a.selfAddresses, b.selfAddresses, name)
					require.Equal(t, a.hostAddresses, b.hostAddresses, name)
					require.Equal(t, a.exitNodes, b.exitNodes, name)
					require.Equal(t, sortedDomainRoutes(a.domainRoutes), sortedDomainRoutes(b.domainRoutes), name)
					require.Equal(t, a.addresses.Prefixes(), b.addresses.Prefixes(), name)
					for _, address := range probeAddresses {
						require.Equal(t, a.containsAddress(netip.MustParseAddr(address)), b.containsAddress(netip.MustParseAddr(address)), name+" "+address)
					}
					for _, domain := range probeDomains {
						require.Equal(t, a.matchDomain(domain), b.matchDomain(domain), name+" "+domain)
					}
				}
			}
		}
	}
}

// sortedDomainRoutes makes domain route lists order-insensitive: the two
// forms may list a route's domains in a different order.
func sortedDomainRoutes(routes map[string]domainRoute) map[string]domainRoute {
	sorted := make(map[string]domainRoute, len(routes))
	for netID, route := range routes {
		route.domains = slices.Sorted(slices.Values(route.domains))
		sorted[netID] = route
	}
	return sorted
}

func forEachFixtureForm(t *testing.T, scenario string, run func(t *testing.T, networkMap *mgmProto.NetworkMap)) {
	for _, form := range fixtureForms {
		t.Run(scenario+"/"+form, func(t *testing.T) {
			t.Parallel()
			run(t, fixtureMap(t, scenario, form))
		})
	}
}

func TestFixturesOverlayPeers(t *testing.T) {
	t.Parallel()
	forEachFixtureForm(t, "full", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		require.Len(t, networkMap.GetRemotePeers(), 2)
		require.Len(t, networkMap.GetOfflinePeers(), 1, "laptop-offline's login expired")
		snapshot := buildSnapshot(fixtureInput(networkMap))
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16"), netip.MustParsePrefix("fd00:1234:5678::/64")}, snapshot.overlay)
		require.Equal(t, []netip.Addr{
			netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("100.64.1.2"), netip.MustParseAddr("100.64.2.9"),
			netip.MustParseAddr("fd00:1234:5678::101"), netip.MustParseAddr("fd00:1234:5678::102"), netip.MustParseAddr("fd00:1234:5678::209"),
		}, snapshot.peerAddresses, "online and offline peers, /32 and /128")
		require.Equal(t, []netip.Addr{netip.MustParseAddr("100.64.10.5"), netip.MustParseAddr("fd00:1234:5678::a05")}, snapshot.selfAddresses)
		for _, testCase := range []struct {
			address  string
			expected bool
			reason   string
		}{
			{"100.64.1.1", true, "online peer"},
			{"fd00:1234:5678::101", true, "online peer v6"},
			{"100.64.2.9", true, "offline peer"},
			{"fd00:1234:5678::209", true, "offline peer v6"},
			{"::ffff:100.64.1.2", true, "v4-mapped peer address"},
			{"100.64.255.254", true, "NetBird's resolver"},
			{"100.64.10.5", false, "this peer"},
			{"fd00:1234:5678::a05", false, "this peer v6"},
			{"100.64.77.77", false, "inside the overlay /16, not a NetBird peer (D10)"},
			{"100.64.0.0", false, "overlay network address"},
			{"fd00:1234:5678::7777", false, "inside the overlay /64, not a NetBird peer"},
			{"100.65.0.1", false, "outside the overlay"},
		} {
			require.Equal(t, testCase.expected, snapshot.containsAddress(netip.MustParseAddr(testCase.address)), testCase.address+": "+testCase.reason)
		}
	})
	forEachFixtureForm(t, "routes", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		snapshot := buildSnapshot(fixtureInput(networkMap))
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}, snapshot.overlay, "the routes account has no v6 overlay")
		require.Equal(t, []netip.Addr{netip.MustParseAddr("100.64.1.1")}, snapshot.peerAddresses)
		requireAddresses(t, snapshot, true, "100.64.1.1", "100.64.255.254")
		requireAddresses(t, snapshot, false, "100.64.10.5", "100.64.77.77")
	})
}

func TestFixturesRoutes(t *testing.T) {
	t.Parallel()
	prefixes := func(values ...string) []netip.Prefix {
		result := make([]netip.Prefix, 0, len(values))
		for _, value := range values {
			result = append(result, netip.MustParsePrefix(value))
		}
		return result
	}
	forEachFixtureForm(t, "full", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		haPeers := map[string]struct{}{}
		for _, route := range networkMap.GetRoutes() {
			if route.GetNetID() == "lab-ha" {
				haPeers[route.GetPeer()] = struct{}{}
			}
		}
		require.Equal(t, map[string]struct{}{fixtureKey("router-a"): {}, fixtureKey("router-b"): {}}, haPeers, "lab-ha is served by two routing peers")
		for _, testCase := range []struct {
			name     string
			selected string
			routes   []netip.Prefix
			yes, no  []string
		}{
			{
				name:     "selection unknown",
				selected: "unknown",
				routes:   prefixes("10.77.0.0/24", "10.88.0.0/16", "10.99.0.0/24", "fd99:1::/48"),
				yes:      []string{"10.77.0.9", "10.88.3.4", "10.99.0.1", "fd99:1::1"},
				no:       []string{"172.20.0.1", "10.77.1.9", "10.99.1.1", "fd99:2::1", "8.8.8.8", "192.0.2.0"},
			},
			{
				name:     "all selected",
				selected: "no-exit",
				routes:   prefixes("10.77.0.0/24", "10.88.0.0/16", "10.99.0.0/24", "fd99:1::/48"),
				yes:      []string{"10.77.0.9", "10.88.3.4", "10.99.0.1", "fd99:1::1"},
				no:       []string{"172.20.0.1", "8.8.8.8"},
			},
			{
				name:     "HA group only",
				selected: "ha-only",
				routes:   prefixes("10.88.0.0/16"),
				yes:      []string{"10.88.3.4", "100.64.1.1"},
				no:       []string{"10.99.0.1", "10.77.0.9", "fd99:1::1"},
			},
		} {
			snapshot := buildSnapshot(snapshotInput{
				networkMap: networkMap, ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver,
				selected: fixtureSelections[testCase.selected],
			})
			require.Equal(t, testCase.routes, snapshot.routes, testCase.name)
			requireAddresses(t, snapshot, true, testCase.yes...)
			requireAddresses(t, snapshot, false, testCase.no...)
		}

		// phone-lan is served by this peer (its HA group): excluded. Without
		// the own key it is an ordinary route.
		snapshot := buildSnapshot(snapshotInput{networkMap: networkMap})
		requireAddresses(t, snapshot, true, "172.20.0.1")

		// disable_client_routes leaves the peers and the resolver.
		snapshot = buildSnapshot(snapshotInput{
			networkMap: networkMap, ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver,
			selected: fixtureSelections["auto"], exitNode: "exit-a", disableClientRoutes: true,
		})
		require.Empty(t, snapshot.routes)
		require.Empty(t, snapshot.domainRoutes)
		requireAddresses(t, snapshot, true, "100.64.1.1", "fd00:1234:5678::209", "100.64.255.254")
		requireAddresses(t, snapshot, false, "10.99.0.1", "10.88.3.4", "8.8.8.8")
	})
	forEachFixtureForm(t, "routes", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		snapshot := buildSnapshot(snapshotInput{networkMap: networkMap, ownPublicKey: fixtureKey("phone"), selected: selection("sb-lan")})
		require.Equal(t, prefixes("10.99.0.0/24"), snapshot.routes)
		require.Equal(t, selection("sb-exit"), snapshot.exitNodes)
	})
}

func TestFixturesExitNodes(t *testing.T) {
	t.Parallel()
	public := []string{"8.8.8.8", "2001:4860:4860::8888"}
	forEachFixtureForm(t, "full", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		autoApplied := map[string]bool{}
		for _, route := range networkMap.GetRoutes() {
			if strings.HasPrefix(route.GetNetID(), "exit-") {
				autoApplied[route.GetNetID()] = !route.GetSkipAutoApply()
			}
		}
		require.Equal(t, map[string]bool{"exit-a": true, "exit-a-v6": true, "exit-b": false, "exit-b-v6": false}, autoApplied,
			"management pairs each exit node with a ::/0 route, exit-b is not auto-applied")
		for _, testCase := range []struct {
			name      string
			exitNode  string
			selected  string
			preferred bool
		}{
			{"off, auto-applied exit node selected", "", "auto", false},
			{"off, deselected", "", "no-exit", false},
			{"configured, selection unknown", "exit-a", "unknown", false},
			{"configured, not selected", "exit-a", "no-exit", false},
			{"configured, another one selected", "exit-b", "auto", false},
			{"configured and selected", "exit-a", "auto", true},
			{"configured and selected, not auto-applied", "exit-b", "configured", true},
		} {
			snapshot := buildSnapshot(snapshotInput{
				networkMap: networkMap, ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver,
				selected: fixtureSelections[testCase.selected], exitNode: testCase.exitNode,
			})
			require.Equal(t, selection("exit-a", "exit-a-v6", "exit-b", "exit-b-v6"), snapshot.exitNodes, testCase.name)
			requireAddresses(t, snapshot, testCase.preferred, public...)
			require.Equal(t, testCase.preferred, slices.Contains(snapshot.routes, netip.MustParsePrefix("::/0")), testCase.name)
			requireAddresses(t, snapshot, false, "192.0.2.0")
		}
	})
	forEachFixtureForm(t, "routes", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		// The NBH_ROUTES exit node is auto-applied; the account has no v6
		// overlay, so its ::/0 partner is never carried.
		snapshot := buildSnapshot(snapshotInput{networkMap: networkMap, ownPublicKey: fixtureKey("phone"), selected: selection("sb-lan", "sb-exit")})
		requireAddresses(t, snapshot, false, public...)
		snapshot = buildSnapshot(snapshotInput{networkMap: networkMap, ownPublicKey: fixtureKey("phone"), selected: selection("sb-lan", "sb-exit"), exitNode: "sb-exit"})
		requireAddresses(t, snapshot, true, "8.8.8.8")
		requireAddresses(t, snapshot, false, "2001:4860:4860::8888")
	})
}

func TestFixturesDomainRoutes(t *testing.T) {
	t.Parallel()
	forEachFixtureForm(t, "full", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		for _, route := range networkMap.GetRoutes() {
			if len(route.GetDomains()) > 0 {
				require.Equal(t, "192.0.2.0/32", route.GetNetwork(), "management's domain route placeholder")
				require.EqualValues(t, routeNetworkDomain, route.GetNetworkType())
			}
		}
		for _, selectionName := range []string{"unknown", "auto", "no-exit"} {
			snapshot := buildSnapshot(snapshotInput{
				networkMap: networkMap, ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver,
				selected: fixtureSelections[selectionName],
			})
			require.Equal(t, map[string]domainRoute{
				"dom-app":      {domains: []string{"app.corp.example"}},
				"dom-internal": {domains: []string{"*.internal.example"}, keepRoute: true},
				"wiki":         {domains: []string{"wiki.corp.example"}, keepRoute: true},
				"services":     {domains: []string{"*.svc.corp.example"}, keepRoute: true},
			}, snapshot.domainRoutes, selectionName)
			// The placeholder never enters PreferredAddress.
			requireAddresses(t, snapshot, false, "192.0.2.0")
			require.NotContains(t, snapshot.routes, domainRoutePlaceholder)
			for name, expected := range map[string]bool{
				"app.corp.example":      true,
				"x.app.corp.example":    false,
				"corp.example":          false,
				"git.internal.example":  true,
				"a.b.internal.example":  true,
				"internal.example":      false,
				"wiki.corp.example":     true,
				"api.svc.corp.example":  true,
				"svc.corp.example":      false,
				"WIKI.Corp.Example.":    true,
				"other.corp.example":    false,
				"internal.example.evil": false,
			} {
				require.Equal(t, expected, snapshot.matchDomain(name), selectionName+" "+name)
			}
		}
		// Unselected domain routes do not match.
		snapshot := buildSnapshot(snapshotInput{networkMap: networkMap, ownPublicKey: fixtureKey("phone"), selected: selection("wiki")})
		require.Equal(t, []string{"wiki"}, slices.Sorted(mapKeys(snapshot.domainRoutes)))
		require.False(t, snapshot.matchDomain("app.corp.example"))
		require.False(t, snapshot.matchDomain("git.internal.example"))
		require.True(t, snapshot.matchDomain("wiki.corp.example"))

		// The netbird DNS server feeds resolved addresses of selected domain
		// routes in; the placeholder still never matches.
		endpoint := &Endpoint{}
		endpoint.routes.snapshot.Store(buildSnapshot(fixtureInput(networkMap)))
		resolved := netip.MustParseAddr("10.77.5.5")
		require.True(t, endpoint.AddDynamicAddresses("wiki", "wiki.corp.example", []netip.Addr{resolved, netip.MustParseAddr("192.0.2.0")}, true))
		require.True(t, endpoint.PreferredAddress(nil, resolved))
		require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("192.0.2.0")))
		require.False(t, endpoint.AddDynamicAddresses("lab-lan", "wiki.corp.example", []netip.Addr{resolved}, true), "not a domain route")
	})
}

func mapKeys[V any](values map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for key := range values {
			if !yield(key) {
				return
			}
		}
	}
}

func TestFixturesDNS(t *testing.T) {
	t.Parallel()
	forEachFixtureForm(t, "full", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		var primary, matchDomains int
		for _, group := range networkMap.GetDNSConfig().GetNameServerGroups() {
			if group.GetPrimary() {
				primary++
			} else {
				matchDomains++
			}
		}
		require.Equal(t, 1, primary)
		require.Equal(t, 1, matchDomains)
		for _, disableClientRoutes := range []bool{false, true} {
			snapshot := buildSnapshot(snapshotInput{
				networkMap: networkMap, ownPublicKey: fixtureKey("phone"), disableClientRoutes: disableClientRoutes,
			})
			for name, expected := range map[string]bool{
				// The peer zone and the custom zone, with subdomains.
				"netbird.selfhosted":                 true,
				"router-a.netbird.selfhosted":        true,
				"laptop-offline.netbird.selfhosted.": true,
				"netbird.selfhosted.evil.example":    false,
				"lab.example":                        true,
				"db.lab.example":                     true,
				"www.lab.example":                    true,
				// The match-domain nameserver group.
				"match.example.org":     true,
				"a.b.match.example.org": true,
				"example.org":           false,
				"corp.test":             true,
				"host.corp.test":        true,
				// The primary group answers ".": not a routing match (D6).
				"example.com": false,
				"":            false,
			} {
				require.Equal(t, expected, snapshot.matchDomain(name), name)
			}
		}
	})
	forEachFixtureForm(t, "routes", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		snapshot := buildSnapshot(fixtureInput(networkMap))
		require.True(t, snapshot.matchDomain("harness-echo-peer.netbird.selfhosted"))
		require.False(t, snapshot.matchDomain("example.com"))
	})
}

func TestFixturesCollision(t *testing.T) {
	t.Parallel()
	forEachFixtureForm(t, "full", func(t *testing.T, networkMap *mgmProto.NetworkMap) {
		snapshot := buildSnapshot(fixtureInput(networkMap))
		for _, testCase := range []struct {
			name     string
			nodes    map[netip.Addr]bool
			expected []overlayCollision
		}{
			{
				name:  "inside the NetBird /16 but no shared address",
				nodes: map[netip.Addr]bool{netip.MustParseAddr("100.64.77.77"): false, netip.MustParseAddr("100.64.10.6"): true},
			},
			{
				name:     "a tailscale peer at a NetBird peer's address",
				nodes:    map[netip.Addr]bool{netip.MustParseAddr("100.64.1.1"): false},
				expected: []overlayCollision{{tailscaleTag: "ts", address: netip.MustParseAddr("100.64.1.1")}},
			},
			{
				name:     "a tailscale peer at an offline NetBird peer's v6 address",
				nodes:    map[netip.Addr]bool{netip.MustParseAddr("fd00:1234:5678::209"): false},
				expected: []overlayCollision{{tailscaleTag: "ts", address: netip.MustParseAddr("fd00:1234:5678::209")}},
			},
			{
				name:     "this device on both overlays with the same address",
				nodes:    map[netip.Addr]bool{netip.MustParseAddr("100.64.10.5"): true},
				expected: []overlayCollision{{tailscaleTag: "ts", address: netip.MustParseAddr("100.64.10.5"), netbirdSelf: true, tailscaleSelf: true}},
			},
			{
				name:     "a tailscale peer at this device's NetBird address",
				nodes:    map[netip.Addr]bool{netip.MustParseAddr("100.64.10.5"): false},
				expected: []overlayCollision{{tailscaleTag: "ts", address: netip.MustParseAddr("100.64.10.5"), netbirdSelf: true}},
			},
		} {
			manager := &fakeEndpointManager{endpoints: []adapter.Endpoint{&fakeTailscale{tag: "ts", nodes: testCase.nodes}}}
			collisions := findCollisions(snapshot, tailscaleEndpoints(manager))
			require.Equal(t, testCase.expected, collisions, testCase.name)
			endpoint := &Endpoint{endpointManager: manager, logger: testLogger()}
			endpoint.checkCollisions(snapshot)
			if len(testCase.expected) == 0 {
				require.Empty(t, endpoint.CollisionWarning(), testCase.name)
			} else {
				require.Contains(t, endpoint.CollisionWarning(), testCase.expected[0].address.String(), testCase.name)
			}
		}
	})
}

// TestFixturesSnapshotSwap swaps between the two recorded maps (as syncRoutes
// does on a new network map) while readers call PreferredAddress and
// PreferredDomain and the DNS side records dynamic addresses. Every read
// must see one whole snapshot: addresses common to both always match,
// addresses in neither never do, and an address read twice from one loaded
// snapshot agrees with that snapshot. Run with -race.
func TestFixturesSnapshotSwap(t *testing.T) {
	t.Parallel()
	full := buildSnapshot(snapshotInput{
		networkMap: fixtureMap(t, "full", "envelope"), ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver,
		selected: fixtureSelections["no-exit"],
	})
	routes := buildSnapshot(snapshotInput{
		networkMap: fixtureMap(t, "routes", "legacy"), ownPublicKey: fixtureKey("phone"), dnsAddress: fixtureResolver,
		selected: selection("sb-lan"),
	})
	// Both maps have router-a / the echo peer at 100.64.1.1, the resolver
	// and 10.99.0.0/24; only the full map has 10.88.0.0/16 and lab.example.
	always := []netip.Addr{netip.MustParseAddr("100.64.1.1"), fixtureResolver, netip.MustParseAddr("10.99.0.1")}
	never := []netip.Addr{netip.MustParseAddr("192.0.2.0"), netip.MustParseAddr("100.64.10.5"), netip.MustParseAddr("100.64.77.77"), netip.MustParseAddr("8.8.8.8")}
	fullOnly := netip.MustParseAddr("10.88.3.4")
	require.True(t, full.containsAddress(fullOnly))
	require.False(t, routes.containsAddress(fullOnly))

	endpoint := &Endpoint{}
	endpoint.routes.snapshot.Store(routes)
	var (
		stop    atomic.Bool
		readers sync.WaitGroup
		reads   atomic.Int64
	)
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for !stop.Load() {
				for _, address := range always {
					if !endpoint.PreferredAddress(nil, address) {
						t.Errorf("%s not preferred mid-swap", address)
						return
					}
				}
				for _, address := range never {
					if endpoint.PreferredAddress(nil, address) {
						t.Errorf("%s preferred mid-swap", address)
						return
					}
				}
				if !endpoint.PreferredDomain(nil, "router-a.netbird.selfhosted") {
					t.Error("peer zone not matched mid-swap")
					return
				}
				snapshot := endpoint.routes.snapshot.Load()
				isFull := snapshot == full
				if snapshot.containsAddress(fullOnly) != isFull || snapshot.matchDomain("db.lab.example") != isFull {
					t.Error("a loaded snapshot is not consistent with itself")
					return
				}
				reads.Add(1)
			}
		}()
	}
	readers.Add(1)
	go func() {
		defer readers.Done()
		resolved := []netip.Addr{netip.MustParseAddr("10.77.5.5")}
		for !stop.Load() {
			endpoint.AddDynamicAddresses("wiki", "wiki.corp.example", resolved, true)
		}
	}()
	swaps := 0
	for ; swaps < 2000 || reads.Load() < 2000; swaps++ {
		next := full
		if swaps%2 == 1 {
			next = routes
		}
		endpoint.routes.snapshot.Store(next)
		endpoint.routes.dynamic.prune(next.domainRoutes)
		if t.Failed() {
			break
		}
	}
	// Stop the readers and the dynamic-address writer before installing the
	// final map: a writer still running after the last prune could add
	// 10.77.5.5 back and make the assertions below flaky.
	stop.Store(true)
	readers.Wait()
	endpoint.routes.snapshot.Store(routes)
	endpoint.routes.dynamic.prune(routes.domainRoutes)
	t.Logf("%d swaps, %d consistent reads", swaps, reads.Load())

	// The routes map is installed last: the full map's routes and
	// domain routes are gone, with their dynamic addresses.
	require.False(t, endpoint.PreferredAddress(nil, fullOnly))
	require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("10.77.5.5")))
	require.False(t, endpoint.PreferredDomain(nil, "db.lab.example"))
	require.True(t, endpoint.PreferredDomain(nil, "harness-echo-peer.netbird.selfhosted"))
}

// Fixture hygiene: recorded fixtures must hold no credentials and no
// addresses outside private, shared, loopback and documentation space.

var (
	jwtPattern      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	base64Token     = regexp.MustCompile(`"([A-Za-z0-9+/_-]{43}=?)"`)
	ipv4Candidate   = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	ipv6Candidate   = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`)
	secretFieldName = regexp.MustCompile(`"(?i:[a-z]*(?:token[a-z]*|password|secret|privatekey|presharedkey|setupkey|user))"\s*:\s*"([^"]*)"`)
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	allowedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"), cgnatPrefix,
	}
)

// harnessSetupKey is the public setup key of NetBird's test store, which the
// recorder registers with. It must not appear in fixtures either.
const harnessSetupKey = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"

func allowedFixtureAddress(address netip.Addr) bool {
	address = address.Unmap()
	if address.IsPrivate() || address.IsLoopback() || address.IsUnspecified() || address.IsLinkLocalUnicast() {
		return true
	}
	for _, prefix := range allowedPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// fixtureProblems lists what makes content unfit to commit.
func fixtureProblems(content string) []string {
	var problems []string
	for _, match := range base64Token.FindAllStringSubmatch(content, -1) {
		token := match[1]
		raw, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			raw, err = base64.RawURLEncoding.DecodeString(token)
		}
		if err == nil && len(raw) == 32 && !strings.HasPrefix(string(raw), "nbfixture/") {
			problems = append(problems, "32-byte key that is not a fixture key: "+token)
		}
	}
	for _, token := range jwtPattern.FindAllString(content, -1) {
		problems = append(problems, "JWT: "+token)
	}
	if strings.Contains(content, "PRIVATE KEY") {
		problems = append(problems, "PEM private key")
	}
	if strings.Contains(strings.ToUpper(content), harnessSetupKey) {
		problems = append(problems, "setup key")
	}
	for _, match := range secretFieldName.FindAllStringSubmatch(content, -1) {
		if match[1] != "" && match[1] != "REDACTED" {
			problems = append(problems, "credential field: "+match[0])
		}
	}
	for _, candidate := range ipv4Candidate.FindAllString(content, -1) {
		if address, err := netip.ParseAddr(candidate); err == nil && !allowedFixtureAddress(address) {
			problems = append(problems, "public IPv4 address: "+candidate)
		}
	}
	for _, candidate := range ipv6Candidate.FindAllString(content, -1) {
		if address, err := netip.ParseAddr(candidate); err == nil && address.Is6() && !allowedFixtureAddress(address) {
			problems = append(problems, "public IPv6 address: "+candidate)
		}
	}
	return problems
}

// binaryAddressProblems checks the addresses that the component form carries
// as bytes (4 or 16 bytes, or a compact prefix with one more byte).
func binaryAddressProblems(message protoreflect.Message) []string {
	var problems []string
	check := func(field protoreflect.FieldDescriptor, raw []byte) {
		if len(raw) == 5 || len(raw) == 17 {
			raw = raw[:len(raw)-1]
		}
		if len(raw) != 4 && len(raw) != 16 {
			return
		}
		address, _ := netip.AddrFromSlice(raw)
		if !allowedFixtureAddress(address) {
			problems = append(problems, "public address in "+string(field.FullName())+": "+address.String())
		}
	}
	var walk func(message protoreflect.Message)
	walk = func(message protoreflect.Message) {
		message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
			switch {
			case field.IsMap():
				value.Map().Range(func(_ protoreflect.MapKey, entry protoreflect.Value) bool {
					switch field.MapValue().Kind() {
					case protoreflect.MessageKind, protoreflect.GroupKind:
						walk(entry.Message())
					case protoreflect.BytesKind:
						check(field, entry.Bytes())
					}
					return true
				})
			case field.IsList():
				list := value.List()
				for i := 0; i < list.Len(); i++ {
					switch field.Kind() {
					case protoreflect.MessageKind, protoreflect.GroupKind:
						walk(list.Get(i).Message())
					case protoreflect.BytesKind:
						check(field, list.Get(i).Bytes())
					}
				}
			case field.Kind() == protoreflect.MessageKind || field.Kind() == protoreflect.GroupKind:
				walk(value.Message())
			case field.Kind() == protoreflect.BytesKind:
				check(field, value.Bytes())
			}
			return true
		})
	}
	walk(message)
	return problems
}

func TestFixturesContainNoSecrets(t *testing.T) {
	t.Parallel()
	entries, err := fixtureFiles.ReadDir("testdata/fixtures")
	require.NoError(t, err)
	require.Len(t, entries, len(fixtureScenarios)*len(fixtureForms))
	for _, entry := range entries {
		content, err := fixtureFiles.ReadFile(path.Join("testdata/fixtures", entry.Name()))
		require.NoError(t, err)
		require.Empty(t, fixtureProblems(string(content)), entry.Name())
		response := loadFixture(t, strings.TrimSuffix(entry.Name(), ".json"))
		require.Empty(t, binaryAddressProblems(response.ProtoReflect()), entry.Name())
		// The decoded map, whatever the form, holds only fixture keys.
		networkMap := decodeFixture(t, response, fixtureKey("phone"))
		mapContent, err := protojson.Marshal(networkMap)
		require.NoError(t, err)
		require.Empty(t, fixtureProblems(string(mapContent)), entry.Name()+" decoded")
	}
}

// TestFixtureProblems checks that the fixture check catches what it must.
func TestFixtureProblems(t *testing.T) {
	t.Parallel()
	realKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	for _, content := range []string{
		`{"wgPubKey": "` + realKey + `"}`,
		`{"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl"}`,
		`{"tokenPayload": "1700000000:abc"}`,
		`{"password": "hunter2"}`,
		`{"setupKey": "` + strings.ToLower(harnessSetupKey) + `"}`,
		`{"allowedIps": ["8.8.8.8/32"]}`,
		`{"RData": "2606:4700:4700::1111"}`,
		`{"uri": "203.0.112.1:443"}`,
		"-----BEGIN OPENSSH PRIVATE KEY-----",
	} {
		require.NotEmpty(t, fixtureProblems(content), content)
	}
	for _, content := range []string{
		`{"wgPubKey": "` + fixtureKey("phone") + `"}`,
		`{"tokenPayload": "REDACTED", "tokenSignature": "REDACTED", "userIdClaim": "sub", "UserIDClaim": "sub"}`,
		`{"allowedIps": ["100.64.1.1/32", "fd00:1234:5678::101/128", "10.0.0.0/8", "0.0.0.0/0", "::/0"]}`,
		`{"IP": "198.51.100.53", "RData": "2001:db8::1", "uri": "127.0.0.1:10000", "network": "192.0.2.0/32"}`,
	} {
		require.Empty(t, fixtureProblems(content), content)
	}
	address := &mgmProto.PeerConfig{AddressV6: append(netip.MustParseAddr("2606:4700::1").AsSlice(), 64)}
	require.NotEmpty(t, binaryAddressProblems(address.ProtoReflect()))
	address.AddressV6 = append(netip.MustParseAddr("fd00::1").AsSlice(), 64)
	require.Empty(t, binaryAddressProblems(address.ProtoReflect()))
}
