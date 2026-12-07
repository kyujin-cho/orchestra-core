// Package sbharness runs a local NetBird management + signal server and one
// embedded NetBird peer that serves TCP and UDP echo on its overlay address,
// for the sing-box netbird endpoint integration test. It is a test binary so
// it can reuse the in-process management harness from client/embed/embed_test.go.
//
// Environment:
//
//	NBH_STORE_SQL    path to client/testdata/store.sql (required)
//	NBH_MGMT_DELAY   delay before management starts listening (default 0)
//	NBH_MGMT_PORT    management port (default: random)
//	NBH_ROUTES       when set, wait for the next peer to register, then put
//	                 it and the echo peer in a group and have the echo peer
//	                 route routesSubnet (NetID routesSubnetID) and serve as
//	                 an auto-applied exit node (NetID routesExitID) for it
//	NBH_DNS          when set, the echo peer serves DNS for matchDomain on
//	                 its overlay address, and once the next peer registers
//	                 (in the same group as with NBH_ROUTES) the account gets
//	                 routing peer DNS resolution, a custom zone zoneDomain
//	                 with an A record, a match-domain nameserver group for
//	                 matchDomain pointing at the echo peer, and a domain
//	                 route for routedName (NetID routedID) via the echo peer,
//	                 which answers it with routedAddress on the DNS forwarder
//	                 ports in place of NetBird's forwarder.
//	NBH_LOGIN_EXPIRATION  when set (a duration), the account's peer login
//	                 expiration is enabled with it, so peers registered with
//	                 a JWT get a session deadline that a JWT can extend
//	NBH_SSO          when set, management advertises a fake OIDC provider
//	                 (sso_test.go) for both the PKCE flow, redirecting to
//	                 http://localhost:<port>/ on a free port, and the device
//	                 flow; opening the device verification URL approves the
//	                 grant
//
// Management accepts the JWT "nbh-valid-jwt" (testJWT), and with NBH_SSO the
// JWTs the fake OIDC provider issues, as the account's regular user and
// rejects every other JWT, standing in for an identity provider.
//
// Output (stdout): "MGMT <url>" as soon as the port is known, with NBH_SSO
// "SSO <redirect-port>" right after it, then
// "PEER <overlay-ip> <tcp-port> <udp-port>" when the echo peer is up, with
// NBH_ROUTES "ROUTES <subnet> <subnet-netid> <exit-netid>" once the routes
// exist, and with NBH_DNS "DNS <zone-name> <zone-ip> <match-name> <match-ip>
// <routed-name> <routed-ip> <routed-netid>" once the DNS setup exists. It
// runs until stdin is closed.
//
// TestRecordFixtures (record_test.go) records the SyncResponse fixtures in
// ../fixtures instead; see ../fixtures/README.md.
package sbharness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"

	"github.com/miekg/dns"

	"github.com/netbirdio/netbird/client/embed"
	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/service"
	"github.com/netbirdio/netbird/management/internals/modules/zones"
	zonesmanager "github.com/netbirdio/netbird/management/internals/modules/zones/manager"
	"github.com/netbirdio/netbird/management/internals/modules/zones/records"
	recordsmanager "github.com/netbirdio/netbird/management/internals/modules/zones/records/manager"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	mgmt "github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/activity"
	mgmtauth "github.com/netbirdio/netbird/management/server/auth"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	nbauth "github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/domain"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	sig "github.com/netbirdio/netbird/signal/server"
	"github.com/netbirdio/netbird/util"
)

const (
	testSetupKey  = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
	testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
	testUserID    = "f4f6d672-63fb-11ec-90d6-0242ac120003"
	// testJWT is the only JWT management accepts: it logs in (or extends
	// the session) as the account's regular user. Management rejects any
	// other JWT as invalid (InvalidArgument), as with a real identity
	// provider.
	testJWT = "nbh-valid-jwt"
)

const (
	routesSubnet   = "10.99.0.0/24"
	routesSubnetID = "sb-lan"
	routesExitID   = "sb-exit"
)

const (
	echoTCPPort = 7777
	echoUDPPort = 7778
)

// NBH_DNS names and addresses. None of the addresses is routed: each one
// only matches the client's preferred addresses through the DNS server.
const (
	zoneDomain    = "zone.test"
	zoneName      = "web.zone.test"
	zoneAddress   = "10.97.0.30"
	matchDomain   = "match.test"
	matchName     = "svc.match.test"
	matchAddress  = "10.97.0.20"
	routedName    = "app.routed.test"
	routedAddress = "10.98.0.40"
	routedID      = "sb-domain"
)

func TestServe(t *testing.T) {
	storeSQL := os.Getenv("NBH_STORE_SQL")
	require.NotEmpty(t, storeSQL, "NBH_STORE_SQL is required")
	var delay time.Duration
	if value := os.Getenv("NBH_MGMT_DELAY"); value != "" {
		var err error
		delay, err = time.ParseDuration(value)
		require.NoError(t, err)
	}

	signalAddr := startSignal(t)
	withDNS := os.Getenv("NBH_DNS") != ""

	mgmtAddr := "127.0.0.1:" + os.Getenv("NBH_MGMT_PORT")
	if os.Getenv("NBH_MGMT_PORT") == "" {
		reserve, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		mgmtAddr = reserve.Addr().String()
		require.NoError(t, reserve.Close())
	}
	fmt.Println("MGMT http://" + mgmtAddr)
	redirectPort := 0
	if os.Getenv("NBH_SSO") != "" {
		ssoIdP = startFakeIdP(t)
		reserve, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		redirectPort = reserve.Addr().(*net.TCPAddr).Port
		require.NoError(t, reserve.Close())
		fmt.Println("SSO", redirectPort)
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	accountManager, permissionsManager := startManagement(t, signalAddr, mgmtAddr, storeSQL, redirectPort)
	fmt.Fprintln(os.Stderr, "harness: management listening on", mgmtAddr)
	if withDNS {
		// Domain routes go through NetBird's DNS interceptor only with
		// routing peer DNS resolution. The settings manager mock (login)
		// and the store (network map) both carry it.
		settings, err := accountManager.Store.GetAccountSettings(context.Background(), store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		settings.RoutingPeerDNSResolutionEnabled = true
		require.NoError(t, accountManager.Store.SaveAccountSettings(context.Background(), testAccountID, settings))
	}

	wgPort := 0
	client, err := embed.New(embed.Options{
		DeviceName:    "harness-echo-peer",
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmtAddr,
		WireguardPort: &wgPort,
		BlockInbound:  false,
		LogOutput:     echoLogOutput(withDNS),
	})
	require.NoError(t, err)
	startCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	require.NoError(t, client.Start(startCtx))
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = client.Stop(stopCtx)
	}()

	listener, err := client.ListenTCP(":" + strconv.Itoa(echoTCPPort))
	require.NoError(t, err)
	defer listener.Close()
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
	packetConn, err := client.ListenUDP(":" + strconv.Itoa(echoUDPPort))
	require.NoError(t, err)
	defer packetConn.Close()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := packetConn.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = packetConn.WriteTo(buffer[:n], addr)
		}
	}()

	if withDNS {
		// The match-domain nameserver, reachable only through the overlay.
		serveDNS(t, client, 53, map[string]string{matchName: matchAddress})
		// The embedded client cannot serve routes (client/embed sets
		// DisableServerRoutes), so it runs no DNS forwarder for the domain
		// route. Stand in for it on both forwarder ports (dns.ForwarderClientPort
		// and dns.ForwarderServerPort): NetBird's DNS interceptor on the
		// client sends the routed name to the routing peer's forwarder.
		for _, port := range []uint16{nbdns.ForwarderClientPort, nbdns.ForwarderServerPort} {
			serveDNS(t, client, port, map[string]string{routedName: routedAddress})
		}
	}

	overlayIP := strings.Split(client.CachedStatus().LocalPeerState.IP, "/")[0]
	fmt.Println("PEER", overlayIP, echoTCPPort, echoUDPPort)

	withRoutes := os.Getenv("NBH_ROUTES") != ""
	if withRoutes || withDNS {
		go setupAccount(accountManager, permissionsManager, client, overlayIP, withRoutes, withDNS)
	}

	_, _ = io.Copy(io.Discard, os.Stdin)
}

func startSignal(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := grpc.NewServer()
	srv, err := sig.NewServer(context.Background(), otel.Meter(""))
	require.NoError(t, err)
	sigProto.RegisterSignalExchangeServer(s, srv)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

// setupAccount waits for a peer other than the echo peer, puts both in a
// group with an allow-all policy, then creates the NBH_ROUTES routes and the
// NBH_DNS configuration.
func setupAccount(accountManager *mgmt.DefaultAccountManager, permissionsManager permissions.Manager, echo *embed.Client, echoIP string, withRoutes bool, withDNS bool) {
	ctx := context.Background()
	fail := func(step string, err error) {
		fmt.Fprintln(os.Stderr, "harness: setup:", step+":", err)
		if withRoutes {
			fmt.Println("ROUTES-FAILED", step)
		}
		if withDNS {
			fmt.Println("DNS-FAILED", step)
		}
	}
	cfg, err := echo.GetConfig()
	if err != nil {
		fail("echo config", err)
		return
	}
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		fail("echo key", err)
		return
	}
	echoPeer, err := accountManager.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, key.PublicKey().String())
	if err != nil {
		fail("echo peer", err)
		return
	}
	var clientPeerID string
	deadline := time.Now().Add(5 * time.Minute)
	for clientPeerID == "" {
		if time.Now().After(deadline) {
			fail("wait for client peer", fmt.Errorf("no second peer registered"))
			return
		}
		peerList, err := accountManager.Store.GetAccountPeers(ctx, store.LockingStrengthNone, testAccountID, "", "", "")
		if err == nil {
			for _, accountPeer := range peerList {
				if accountPeer.ID != echoPeer.ID {
					clientPeerID = accountPeer.ID
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	group := &types.Group{ID: "d4b6qkl2fvbs73b2hn41", Name: "sb-routes", Peers: []string{echoPeer.ID, clientPeerID}}
	if err := accountManager.CreateGroup(ctx, testAccountID, testAdminID, group); err != nil {
		fail("group", err)
		return
	}
	_, err = accountManager.SavePolicy(ctx, testAccountID, testAdminID, &types.Policy{
		Name:    "sb-routes",
		Enabled: true,
		Rules: []*types.PolicyRule{{
			Name:          "sb-routes",
			Enabled:       true,
			Sources:       []string{group.ID},
			Destinations:  []string{group.ID},
			Bidirectional: true,
			Protocol:      types.PolicyRuleProtocolALL,
			Action:        types.PolicyTrafficActionAccept,
		}},
	}, true)
	if err != nil {
		fail("policy", err)
		return
	}
	if withRoutes {
		if step, err := createRoutes(ctx, accountManager, echoPeer.ID, group.ID); err != nil {
			fail(step, err)
			return
		}
		fmt.Println("ROUTES", routesSubnet, routesSubnetID, routesExitID)
	}
	if withDNS {
		if step, err := createDNS(ctx, accountManager, permissionsManager, echoPeer.ID, echoIP, group.ID); err != nil {
			fail(step, err)
			return
		}
		fmt.Println("DNS", zoneName, zoneAddress, matchName, matchAddress, routedName, routedAddress, routedID)
	}
}

// createRoutes makes the echo peer the routing peer for routesSubnet and an
// exit node. The exit node is auto-applied (SkipAutoApply false), so a client
// that does not deselect it ends up using it.
func createRoutes(ctx context.Context, accountManager *mgmt.DefaultAccountManager, echoPeerID string, groupID string) (string, error) {
	_, err := accountManager.CreateRoute(ctx, testAccountID, netip.MustParsePrefix(routesSubnet), route.IPv4Network, nil,
		echoPeerID, nil, "subnet", routesSubnetID, true, 9999, []string{groupID}, nil, true, testAdminID, false, false)
	if err != nil {
		return "subnet route", err
	}
	_, err = accountManager.CreateRoute(ctx, testAccountID, netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil,
		echoPeerID, nil, "exit node", routesExitID, true, 9999, []string{groupID}, nil, true, testAdminID, false, false)
	if err != nil {
		return "exit route", err
	}
	return "", nil
}

// createDNS creates the custom zone, the match-domain nameserver group and
// the domain route.
func createDNS(ctx context.Context, accountManager *mgmt.DefaultAccountManager, permissionsManager permissions.Manager, echoPeerID string, echoIP string, groupID string) (string, error) {
	zoneManager := zonesmanager.NewManager(accountManager.Store, accountManager, permissionsManager, "netbird.selfhosted")
	zone, err := zoneManager.CreateZone(ctx, testAccountID, testAdminID, &zones.Zone{
		Name: "sb-zone", Domain: zoneDomain, Enabled: true, DistributionGroups: []string{groupID},
	})
	if err != nil {
		return "zone", err
	}
	recordManager := recordsmanager.NewManager(accountManager.Store, accountManager, permissionsManager)
	_, err = recordManager.CreateRecord(ctx, testAccountID, testAdminID, zone.ID, &records.Record{
		Name: zoneName, Type: records.RecordTypeA, Content: zoneAddress, TTL: 300,
	})
	if err != nil {
		return "zone record", err
	}
	_, err = accountManager.CreateNameServerGroup(ctx, testAccountID, "sb-match", "match domain via the echo peer",
		[]nbdns.NameServer{{IP: netip.MustParseAddr(echoIP), NSType: nbdns.UDPNameServerType, Port: 53}},
		[]string{groupID}, false, []string{matchDomain}, true, testAdminID, false)
	if err != nil {
		return "nameserver group", err
	}
	_, err = accountManager.CreateRoute(ctx, testAccountID, netip.Prefix{}, route.DomainNetwork, domain.List{routedName},
		echoPeerID, nil, "domain route", routedID, true, 9999, []string{groupID}, nil, true, testAdminID, false, false)
	if err != nil {
		return "domain route", err
	}
	return "", nil
}

// serveDNS serves staticDNS(records) on the echo peer's overlay UDP port.
func serveDNS(t *testing.T, client *embed.Client, port uint16, records map[string]string) {
	t.Helper()
	packetConn, err := client.ListenUDP(":" + strconv.Itoa(int(port)))
	require.NoError(t, err)
	server := &dns.Server{PacketConn: packetConn, Handler: staticDNS(records)}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})
}

// staticDNS answers A queries for the names in records and NXDOMAIN for the
// rest.
func staticDNS(records map[string]string) dns.Handler {
	return dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(request)
		question := request.Question[0]
		address, found := records[strings.TrimSuffix(strings.ToLower(question.Name), ".")]
		switch {
		case !found:
			response.Rcode = dns.RcodeNameError
		case question.Qtype == dns.TypeA:
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(address).To4(),
			})
		}
		_ = writer.WriteMsg(response)
	})
}

// startManagement mirrors startManagementWithManager in client/embed/embed_test.go.
// With NBH_SSO it advertises ssoIdP's flows, redirecting PKCE to redirectPort.
func startManagement(t *testing.T, signalAddr string, listenAddr string, storeSQL string, redirectPort int) (*mgmt.DefaultAccountManager, permissions.Manager) {
	t.Helper()
	cfg := &config.Config{
		Stuns:      []*config.Host{},
		TURNConfig: &config.TURNConfig{},
		Relay: &config.Relay{
			Addresses:      []string{"127.0.0.1:1234"},
			CredentialsTTL: util.Duration{Duration: time.Hour},
			Secret:         "222222222222222222",
		},
		Signal:  &config.Host{Proto: "http", URI: signalAddr},
		Datadir: t.TempDir(),
	}
	if ssoIdP != nil {
		ssoIdP.configure(cfg, redirectPort)
	}
	lis, err := net.Listen("tcp", listenAddr)
	require.NoError(t, err)
	s := grpc.NewServer()

	testStore, cleanUp, err := store.NewTestStoreFromSQL(context.Background(), storeSQL, cfg.Datadir)
	require.NoError(t, err)
	t.Cleanup(cleanUp)

	eventStore := &activity.InMemoryEventStore{}
	permissionsManager := permissions.NewManager(testStore)
	peerLiveness := peerlivenesstest.NewStarted(t, testStore)
	peersManager := peers.NewManager(testStore, permissionsManager, peerLiveness)
	jobManager := job.NewJobManager(nil, testStore, peersManager)
	cacheStore, err := nbcache.NewStore(context.Background(), 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)
	iv, err := validator.NewIntegratedValidator(context.Background(), peersManager, nil, eventStore, cacheStore)
	require.NoError(t, err)
	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	// NBH_DNS: routing peer DNS resolution, see TestServe.
	accountSettings := &types.Settings{RoutingPeerDNSResolutionEnabled: os.Getenv("NBH_DNS") != ""}
	// NBH_LOGIN_EXPIRATION: SSO peers' sessions expire, see TestServe.
	if value := os.Getenv("NBH_LOGIN_EXPIRATION"); value != "" {
		expiration, err := time.ParseDuration(value)
		require.NoError(t, err)
		accountSettings.PeerLoginExpirationEnabled = true
		accountSettings.PeerLoginExpiration = expiration
		// Session extension reads the settings from the store.
		storedSettings, err := testStore.GetAccountSettings(context.Background(), store.LockingStrengthNone, testAccountID)
		require.NoError(t, err)
		storedSettings.PeerLoginExpirationEnabled = true
		storedSettings.PeerLoginExpiration = expiration
		require.NoError(t, testStore.SaveAccountSettings(context.Background(), testAccountID, storedSettings))
	}
	settingsMockManager.EXPECT().GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).Return(accountSettings, nil).AnyTimes()
	settingsMockManager.EXPECT().GetExtraSettings(gomock.Any(), gomock.Any()).Return(&types.ExtraSettings{}, nil).AnyTimes()
	groupsManager := groups.NewManagerMock()

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := mgmt.NewAccountRequestBuffer(context.Background(), testStore)
	networkMapController := controller.NewController(context.Background(), testStore, metrics, updateManager, requestBuffer, mgmt.MockIntegratedValidator{}, settingsMockManager, "netbird.selfhosted", manager.NewEphemeralManager(testStore, peersManager), cfg, nil)
	accountManager, err := mgmt.BuildManager(context.Background(), cfg, testStore, networkMapController, jobManager, nil, "", eventStore, nil, false, iv, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	require.NoError(t, err)
	// Peer address changes and peer deletion (a peer's logout) check the
	// reverse proxy services targeting the peer; the harness has none.
	services := service.NewMockManager(ctrl)
	services.EXPECT().GetServiceIDByTargetID(gomock.Any(), gomock.Any(), gomock.Any()).Return("", nil).AnyTimes()
	accountManager.SetServiceManager(services)
	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, cfg.TURNConfig, cfg.Relay, settingsMockManager, groupsManager)
	require.NoError(t, err)
	mgmtServer, err := nbgrpc.NewServer(cfg, accountManager, settingsMockManager, jobManager, secretsManager, nil, testAuthManager(), passThroughFlowValidator{}, networkMapController, nil, nil)
	require.NoError(t, err)
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return accountManager, permissionsManager
}

// testAuthManager stands in for the identity provider: it accepts testJWT
// and, with NBH_SSO, the JWTs ssoIdP issued.
func testAuthManager() *mgmtauth.MockManager {
	return &mgmtauth.MockManager{
		ValidateAndParseTokenFunc: func(_ context.Context, value string) (nbauth.UserAuth, *jwt.Token, error) {
			if value != testJWT && !ssoIdP.accepts(value) {
				return nbauth.UserAuth{}, nil, errors.New("not the harness JWT")
			}
			return nbauth.UserAuth{AccountId: testAccountID, UserId: testUserID}, nil, nil
		},
		EnsureUserAccessByJWTGroupsFunc: func(_ context.Context, userAuth nbauth.UserAuth, _ *jwt.Token) (nbauth.UserAuth, error) {
			return userAuth, nil
		},
	}
}

// echoLogOutput sends the echo peer's NetBird logs to stderr (the harness
// log) for NBH_DNS, to debug the overlay DNS servers it runs.
func echoLogOutput(withDNS bool) io.Writer {
	if withDNS {
		return os.Stderr
	}
	return io.Discard
}
