package sbharness

// TestRecordFixtures records the SyncResponse fixtures of the sing-box netbird
// endpoint tests (../fixtures). For each scenario it starts a fresh management
// server from NBH_STORE_SQL, registers peers with deterministic overlay
// addresses, builds the account through the account manager, then syncs the
// "phone" peer twice: once announcing sync message version 0 (legacy
// NetworkMap) and once with the default version (NetworkMapEnvelope). Each
// response is redacted and written as indented protojson to NBH_RECORD_DIR.
// See ../fixtures/README.md.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/client/system"
	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/internals/modules/zones"
	zonesManager "github.com/netbirdio/netbird/management/internals/modules/zones/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones/records"
	recordsManager "github.com/netbirdio/netbird/management/internals/modules/zones/records/manager"
	mgmt "github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/networks"
	"github.com/netbirdio/netbird/management/server/networks/resources"
	resourceTypes "github.com/netbirdio/netbird/management/server/networks/resources/types"
	"github.com/netbirdio/netbird/management/server/networks/routers"
	routerTypes "github.com/netbirdio/netbird/management/server/networks/routers/types"
	networkTypes "github.com/netbirdio/netbird/management/server/networks/types"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	mgmClient "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/domain"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
)

// Group IDs of the recorded accounts (xid shaped, fixed for stable fixtures).
const (
	groupAll       = "d4b6qkl2fvbs73b2hn50"
	groupRouters   = "d4b6qkl2fvbs73b2hn51"
	groupPhoneHA   = "d4b6qkl2fvbs73b2hn52"
	groupResources = "d4b6qkl2fvbs73b2hn53"
)

// FixtureKey returns the redacted stand-in for the WireGuard public key of the
// fixture peer name: 32 bytes starting with "nbfixture/<name>", zero padded,
// in base64. The fixture check in the sing-box tests rejects any other 32-byte
// base64 value.
func FixtureKey(name string) string {
	var raw [32]byte
	copy(raw[:], "nbfixture/"+name)
	return base64.StdEncoding.EncodeToString(raw[:])
}

func TestRecordFixtures(t *testing.T) {
	outputDir := os.Getenv("NBH_RECORD_DIR")
	if outputDir == "" {
		t.Skip("NBH_RECORD_DIR is not set")
	}
	storeSQL := os.Getenv("NBH_STORE_SQL")
	require.NotEmpty(t, storeSQL, "NBH_STORE_SQL is required")
	require.NoError(t, os.MkdirAll(outputDir, 0o755))

	for _, scenario := range []struct {
		name  string
		build func(r *recorder)
	}{
		{"routes", buildRoutesScenario},
		{"full", buildFullScenario},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := newRecorder(t, storeSQL)
			scenario.build(r)
			// Let the account changes settle before the initial syncs.
			time.Sleep(time.Second)
			legacy := r.sync("phone", 0)
			envelope := r.sync("phone", -1)
			require.EqualValues(t, 0, legacy.GetVersion())
			require.NotNil(t, legacy.GetNetworkMap())
			require.EqualValues(t, 1, envelope.GetVersion())
			require.NotNil(t, envelope.GetNetworkMapEnvelope())
			r.writeFixtures(map[string]*mgmtProto.SyncResponse{
				filepath.Join(outputDir, scenario.name+"_legacy.json"):   legacy,
				filepath.Join(outputDir, scenario.name+"_envelope.json"): envelope,
			})
		})
	}
}

// buildRoutesScenario mirrors NBH_ROUTES: the echo peer routes routesSubnet
// and is an auto-applied exit node for the phone, both in one group with an
// allow-all policy. The account has no IPv6 overlay.
func buildRoutesScenario(r *recorder) {
	echo := r.register("harness-echo-peer", "linux", "100.64.1.1", "")
	phone := r.register("phone", "ios", "100.64.10.5", "")
	r.group(groupAll, "sb-routes", echo, phone)
	r.policy("sb-routes", groupAll, groupAll)
	r.route(netip.MustParsePrefix(routesSubnet), route.IPv4Network, nil, echo, nil, routesSubnetID, false, false)
	r.route(netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil, echo, nil, routesExitID, false, false)
}

// buildFullScenario builds an account with every map element the netbird
// endpoint interprets: online and login-expired (offline) peers with v4 and
// v6 overlay addresses, a static v4 and v6 route, an HA route served by two
// routing peers, an HA route this peer serves, two exit nodes (one
// auto-applied, one not), legacy domain routes (keepRoute false and true), a
// Network with a domain resource and a subnet resource, a custom DNS zone
// with records, a match-domain nameserver group and a primary nameserver
// group.
func buildFullScenario(r *recorder) {
	phone := r.register("phone", "ios", "100.64.10.5", "fd00:1234:5678::a05")
	routerA := r.register("router-a", "linux", "100.64.1.1", "fd00:1234:5678::101")
	routerB := r.register("router-b", "linux", "100.64.1.2", "fd00:1234:5678::102")
	offline := r.register("laptop-offline", "darwin", "100.64.2.9", "fd00:1234:5678::209")

	r.group(groupAll, "sb-all", phone, routerA, routerB, offline)
	r.group(groupRouters, "sb-routers", routerA, routerB)
	r.group(groupPhoneHA, "sb-phone-ha", phone, routerB)
	r.group(groupResources, "sb-resources")
	r.policy("sb-all", groupAll, groupAll)
	r.policy("sb-resources", groupAll, groupResources)

	ctx := context.Background()
	settings, err := r.accounts.Store.GetAccountSettings(ctx, store.LockingStrengthNone, testAccountID)
	require.NoError(r.t, err)
	settings.IPv6EnabledGroups = []string{groupAll}
	settings.NetworkRangeV6 = netip.MustParsePrefix("fd00:1234:5678::/64")
	settings.PeerLoginExpirationEnabled = true
	settings.PeerLoginExpiration = 24 * time.Hour
	// Leave the extra settings alone (the settings manager is a mock).
	settings.Extra = nil
	_, err = r.accounts.UpdateAccountSettings(ctx, testAccountID, testAdminID, settings)
	require.NoError(r.t, err)
	r.setAddresses()

	// laptop-offline logged in with SSO two days ago: its login expired, so
	// management lists it among the offline peers.
	peer, err := r.accounts.Store.GetPeerByID(ctx, store.LockingStrengthNone, testAccountID, offline)
	require.NoError(r.t, err)
	lastLogin := time.Now().Add(-48 * time.Hour).UTC()
	peer.UserID = testAdminID
	peer.LoginExpirationEnabled = true
	peer.LastLogin = &lastLogin
	peer.Status.LoginExpired = true
	require.NoError(r.t, r.accounts.Store.SavePeer(ctx, testAccountID, peer))

	r.route(netip.MustParsePrefix("10.99.0.0/24"), route.IPv4Network, nil, routerA, nil, "lab-lan", false, false)
	r.route(netip.MustParsePrefix("fd99:1::/48"), route.IPv6Network, nil, routerA, nil, "lab-v6", false, false)
	r.route(netip.MustParsePrefix("10.88.0.0/16"), route.IPv4Network, nil, "", []string{groupRouters}, "lab-ha", false, false)
	r.route(netip.MustParsePrefix("172.20.0.0/16"), route.IPv4Network, nil, "", []string{groupPhoneHA}, "phone-lan", false, false)
	r.route(netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil, routerA, nil, "exit-a", false, false)
	r.route(netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil, routerB, nil, "exit-b", false, true)
	r.route(netip.Prefix{}, route.DomainNetwork, domain.List{"app.corp.example"}, routerA, nil, "dom-app", false, false)
	r.route(netip.Prefix{}, route.DomainNetwork, domain.List{"*.internal.example"}, routerB, nil, "dom-internal", true, false)

	_, err = r.accounts.CreateNameServerGroup(ctx, testAccountID, "corp", "match-domain nameservers",
		[]nbdns.NameServer{{IP: netip.MustParseAddr("10.99.0.53"), NSType: nbdns.UDPNameServerType, Port: 53}},
		[]string{groupAll}, false, []string{"match.example.org", "corp.test"}, true, testAdminID, false)
	require.NoError(r.t, err)
	_, err = r.accounts.CreateNameServerGroup(ctx, testAccountID, "primary", "primary nameservers",
		[]nbdns.NameServer{{IP: netip.MustParseAddr("198.51.100.53"), NSType: nbdns.UDPNameServerType, Port: 53}},
		[]string{groupAll}, true, nil, true, testAdminID, false)
	require.NoError(r.t, err)

	zoneManager := zonesManager.NewManager(r.accounts.Store, r.accounts, r.permissions, "netbird.selfhosted")
	zone, err := zoneManager.CreateZone(ctx, testAccountID, testAdminID, &zones.Zone{
		Name: "lab", Domain: "lab.example", Enabled: true, DistributionGroups: []string{groupAll},
	})
	require.NoError(r.t, err)
	recordManager := recordsManager.NewManager(r.accounts.Store, r.accounts, r.permissions)
	for _, record := range []*records.Record{
		{Name: "db.lab.example", Type: records.RecordTypeA, Content: "10.99.0.10", TTL: 300},
		{Name: "db.lab.example", Type: records.RecordTypeAAAA, Content: "fd99:1::10", TTL: 300},
		{Name: "www.lab.example", Type: records.RecordTypeCNAME, Content: "db.lab.example", TTL: 300},
	} {
		_, err = recordManager.CreateRecord(ctx, testAccountID, testAdminID, zone.ID, record)
		require.NoError(r.t, err)
	}

	groupsManager := groups.NewManager(r.accounts.Store, r.permissions, r.accounts)
	resourceManager := resources.NewManager(r.accounts.Store, r.permissions, groupsManager, r.accounts, nil)
	routerManager := routers.NewManager(r.accounts.Store, r.permissions, r.accounts)
	networkManager := networks.NewManager(r.accounts.Store, r.permissions, resourceManager, routerManager, r.accounts)
	network, err := networkManager.CreateNetwork(ctx, testAdminID, &networkTypes.Network{AccountID: testAccountID, Name: "corp-net"})
	require.NoError(r.t, err)
	_, err = routerManager.CreateRouter(ctx, testAdminID, &routerTypes.NetworkRouter{
		NetworkID: network.ID, AccountID: testAccountID, Peer: routerA, Masquerade: true, Metric: 9999, Enabled: true,
	})
	require.NoError(r.t, err)
	for _, resource := range []struct{ name, address string }{
		{"wiki", "wiki.corp.example"},
		{"services", "*.svc.corp.example"},
		{"subnet", "10.77.0.0/24"},
	} {
		_, err = resourceManager.CreateResource(ctx, testAdminID, &resourceTypes.NetworkResource{
			NetworkID: network.ID, AccountID: testAccountID, Name: resource.name, Address: resource.address,
			GroupIDs: []string{groupResources}, Enabled: true,
		})
		require.NoError(r.t, err, resource.name)
	}
}

type fixturePeer struct {
	name string
	id   string
	key  wgtypes.Key
	goos string
	ipv4 string
	ipv6 string
}

type recorder struct {
	t           *testing.T
	accounts    *mgmt.DefaultAccountManager
	permissions permissions.Manager
	mgmtAddr    string
	peers       []*fixturePeer
}

func newRecorder(t *testing.T, storeSQL string) *recorder {
	signalAddr := startSignal(t)
	reserve, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	mgmtAddr := reserve.Addr().String()
	require.NoError(t, reserve.Close())
	accounts, permissionsManager := startManagement(t, signalAddr, mgmtAddr, storeSQL)
	// Peer address changes reload the reverse proxy services targeting the
	// peer; the recorded accounts have none.
	services := service.NewMockManager(gomock.NewController(t))
	services.EXPECT().GetServiceIDByTargetID(gomock.Any(), gomock.Any(), gomock.Any()).Return("", nil).AnyTimes()
	accounts.SetServiceManager(services)
	return &recorder{t: t, accounts: accounts, permissions: permissionsManager, mgmtAddr: mgmtAddr}
}

// fixtureInfo is the system info the fixture peers announce: fixed values,
// nothing from the recording machine.
func fixtureInfo(name string, goos string, syncMessageVersion int) *system.Info {
	info := &system.Info{
		GoOS:           goos,
		Kernel:         goos,
		Platform:       "arm64",
		OS:             goos,
		OSVersion:      "1.0",
		Hostname:       name,
		CPUs:           4,
		NetbirdVersion: "0.84.1",
		KernelVersion:  "1.0",
	}
	if syncMessageVersion >= 0 {
		info.SyncMessageVersion = &syncMessageVersion
	}
	return info
}

func (r *recorder) peer(name string) *fixturePeer {
	for _, peer := range r.peers {
		if peer.name == name {
			return peer
		}
	}
	r.t.Fatalf("unknown fixture peer %s", name)
	return nil
}

// register registers a peer with the setup key and returns its ID. Its
// overlay addresses are set by setAddresses (also called here for v4).
func (r *recorder) register(name string, goos string, ipv4 string, ipv6 string) string {
	ctx := context.Background()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(r.t, err)
	client, err := mgmClient.NewClient(ctx, r.mgmtAddr, key, false)
	require.NoError(r.t, err)
	defer client.Close()
	_, err = client.Register(testSetupKey, "", fixtureInfo(name, goos, -1), nil, nil)
	require.NoError(r.t, err, "register "+name)
	peer, err := r.accounts.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key.PublicKey().String())
	require.NoError(r.t, err)
	r.peers = append(r.peers, &fixturePeer{name: name, id: peer.ID, key: key, goos: goos, ipv4: ipv4, ipv6: ipv6})
	require.NoError(r.t, r.accounts.UpdatePeerIP(ctx, testAccountID, testAdminID, peer.ID, netip.MustParseAddr(ipv4)))
	return peer.ID
}

// setAddresses assigns the fixed v6 overlay addresses once IPv6 is enabled.
func (r *recorder) setAddresses() {
	ctx := context.Background()
	for _, peer := range r.peers {
		if peer.ipv6 == "" {
			continue
		}
		require.NoError(r.t, r.accounts.UpdatePeerIPv6(ctx, testAccountID, testAdminID, peer.id, netip.MustParseAddr(peer.ipv6)), peer.name)
	}
}

func (r *recorder) group(id string, name string, peerIDs ...string) {
	require.NoError(r.t, r.accounts.CreateGroup(context.Background(), testAccountID, testAdminID, &types.Group{ID: id, Name: name, Peers: peerIDs}))
}

func (r *recorder) policy(name string, source string, destination string) {
	_, err := r.accounts.SavePolicy(context.Background(), testAccountID, testAdminID, &types.Policy{
		Name:    name,
		Enabled: true,
		Rules: []*types.PolicyRule{{
			Name:          name,
			Enabled:       true,
			Sources:       []string{source},
			Destinations:  []string{destination},
			Bidirectional: true,
			Protocol:      types.PolicyRuleProtocolALL,
			Action:        types.PolicyTrafficActionAccept,
		}},
	}, true)
	require.NoError(r.t, err)
}

func (r *recorder) route(prefix netip.Prefix, networkType route.NetworkType, domains domain.List, peerID string, peerGroups []string, netID string, keepRoute bool, skipAutoApply bool) {
	_, err := r.accounts.CreateRoute(context.Background(), testAccountID, prefix, networkType, domains, peerID, peerGroups,
		netID, route.NetID(netID), true, 9999, []string{groupAll}, nil, true, testAdminID, keepRoute, skipAutoApply)
	require.NoError(r.t, err, netID)
}

// sync opens a Sync stream as the named peer, announcing syncMessageVersion
// (-1: the client default, the component format), and returns the first
// response that carries a network map.
func (r *recorder) sync(name string, syncMessageVersion int) *mgmtProto.SyncResponse {
	peer := r.peer(name)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := mgmClient.NewClient(ctx, r.mgmtAddr, peer.key, false)
	require.NoError(r.t, err)
	defer client.Close()
	info := fixtureInfo(name, peer.goos, syncMessageVersion)
	var response *mgmtProto.SyncResponse
	err = client.Sync(ctx, func(context.Context) *system.Info { return info }, func(message *mgmtProto.SyncResponse) error {
		if response == nil && (message.GetNetworkMap() != nil || message.GetNetworkMapEnvelope() != nil) {
			response = proto.Clone(message).(*mgmtProto.SyncResponse)
			cancel()
		}
		return nil
	})
	require.NotNil(r.t, response, "no network map from sync: %v", err)
	return response
}

// xidPattern matches the random IDs management gives routes, policies,
// networks and peers (rs/xid: 20 characters of base32hex). They embed the
// recording time, a host hash and the process ID.
var xidPattern = regexp.MustCompile(`\b[0-9a-v]{20}\b`)

var lastLoginPattern = regexp.MustCompile(`"lastLoginUnixNano": "[0-9]+"`)

// base64Pattern matches base64 values, where bytes fields carry IDs.
var base64Pattern = regexp.MustCompile(`"([A-Za-z0-9+/]{16,}={0,2})"`)

// writeFixtures redacts the responses of one scenario and writes them as
// indented protojson: WireGuard keys become FixtureKey stand-ins, random IDs
// become "fixtureidNNNNNNNNNNN" in creation order (consistently across the
// files, so both forms keep matching IDs), credentials become REDACTED and
// login times a fixed date. The order of repeated fields still varies between
// recordings: management fills them from Go maps.
func (r *recorder) writeFixtures(responses map[string]*mgmtProto.SyncResponse) {
	texts := make(map[string]string, len(responses))
	ids := make(map[string]struct{})
	for path, response := range responses {
		redactConfig(response.GetNetbirdConfig())
		// protojson's spacing is deliberately unstable: compact and
		// re-indent it so re-recorded fixtures diff cleanly.
		content, err := protojson.Marshal(response)
		require.NoError(r.t, err)
		var compact, indented bytes.Buffer
		require.NoError(r.t, json.Compact(&compact, content))
		require.NoError(r.t, json.Indent(&indented, compact.Bytes(), "", "  "))
		text := indented.String()
		for _, peer := range r.peers {
			text = strings.ReplaceAll(text, peer.key.PublicKey().String(), FixtureKey(peer.name))
		}
		for _, id := range xidPattern.FindAllString(text, -1) {
			ids[id] = struct{}{}
		}
		for _, match := range base64Pattern.FindAllStringSubmatch(text, -1) {
			decoded, err := base64.StdEncoding.DecodeString(match[1])
			if err == nil && xidPattern.Match(decoded) && len(decoded) == 20 {
				ids[string(decoded)] = struct{}{}
			}
		}
		texts[path] = text
	}
	fixedGroups := map[string]bool{groupAll: true, groupRouters: true, groupPhoneHA: true, groupResources: true}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		if !fixedGroups[id] {
			sorted = append(sorted, id)
		}
	}
	// xids sort by creation time, and the recorder creates everything in a
	// fixed order.
	slices.Sort(sorted)
	var replacements []string
	for i, id := range sorted {
		fake := fmt.Sprintf("fixtureid%011d", i+1)
		replacements = append(replacements, id, fake,
			base64.StdEncoding.EncodeToString([]byte(id)), base64.StdEncoding.EncodeToString([]byte(fake)))
	}
	replacer := strings.NewReplacer(replacements...)
	for path, text := range texts {
		text = replacer.Replace(text)
		// Login times: pinned to 2026-01-01T00:00:00Z. Only peers added with
		// SSO login expire, and laptop-offline stays expired.
		text = lastLoginPattern.ReplaceAllString(text, `"lastLoginUnixNano": "1767225600000000000"`)
		for _, peer := range r.peers {
			for _, secret := range []string{peer.key.PublicKey().String(), peer.key.String()} {
				require.NotContains(r.t, text, secret, "unredacted key of %s", peer.name)
			}
		}
		for _, id := range sorted {
			require.NotContains(r.t, text, id)
		}
		require.True(r.t, json.Valid([]byte(text)))
		require.NoError(r.t, os.WriteFile(path, []byte(text+"\n"), 0o644))
		fmt.Fprintln(os.Stderr, "harness: wrote", path)
	}
}

// redactConfig drops the short-lived credentials and the random local ports
// from the NetBird config part of a sync response.
func redactConfig(config *mgmtProto.NetbirdConfig) {
	if config == nil {
		return
	}
	const redacted = "REDACTED"
	if relay := config.GetRelay(); relay != nil {
		relay.TokenPayload, relay.TokenSignature = redacted, redacted
	}
	if flow := config.GetFlow(); flow != nil {
		flow.TokenPayload, flow.TokenSignature = redacted, redacted
	}
	for _, turn := range config.GetTurns() {
		turn.User, turn.Password = redacted, redacted
	}
	if signal := config.GetSignal(); signal != nil {
		if host, _, err := net.SplitHostPort(signal.GetUri()); err == nil {
			signal.Uri = net.JoinHostPort(host, "10000")
		}
	}
}
