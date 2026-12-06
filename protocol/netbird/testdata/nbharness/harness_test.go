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
//
// Output (stdout): "MGMT <url>" as soon as the port is known, then
// "PEER <overlay-ip> <tcp-port> <udp-port>" when the echo peer is up, and
// with NBH_ROUTES "ROUTES <subnet> <subnet-netid> <exit-netid>" once the
// routes exist. It runs until stdin is closed.
//
// TestRecordFixtures (record_test.go) records the SyncResponse fixtures in
// ../fixtures instead; see ../fixtures/README.md.
package sbharness

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.uber.org/mock/gomock"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	mgmt "github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/activity"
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
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	sig "github.com/netbirdio/netbird/signal/server"
	"github.com/netbirdio/netbird/util"
)

const (
	testSetupKey  = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
	testAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	testAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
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

	mgmtAddr := "127.0.0.1:" + os.Getenv("NBH_MGMT_PORT")
	if os.Getenv("NBH_MGMT_PORT") == "" {
		reserve, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		mgmtAddr = reserve.Addr().String()
		require.NoError(t, reserve.Close())
	}
	fmt.Println("MGMT http://" + mgmtAddr)
	if delay > 0 {
		time.Sleep(delay)
	}
	accountManager, _ := startManagement(t, signalAddr, mgmtAddr, storeSQL)
	fmt.Fprintln(os.Stderr, "harness: management listening on", mgmtAddr)

	wgPort := 0
	client, err := embed.New(embed.Options{
		DeviceName:    "harness-echo-peer",
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmtAddr,
		WireguardPort: &wgPort,
		BlockInbound:  false,
		LogOutput:     io.Discard,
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

	overlayIP := strings.Split(client.CachedStatus().LocalPeerState.IP, "/")[0]
	fmt.Println("PEER", overlayIP, echoTCPPort, echoUDPPort)

	if os.Getenv("NBH_ROUTES") != "" {
		go createRoutes(accountManager, client)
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

// createRoutes waits for a peer other than the echo peer, then makes the echo
// peer its routing peer for routesSubnet and its exit node. The exit node is
// auto-applied (SkipAutoApply false), so a client that does not deselect it
// ends up using it.
func createRoutes(accountManager *mgmt.DefaultAccountManager, echo *embed.Client) {
	ctx := context.Background()
	fail := func(step string, err error) {
		fmt.Fprintln(os.Stderr, "harness: create routes:", step+":", err)
		fmt.Println("ROUTES-FAILED", step)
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
	_, err = accountManager.CreateRoute(ctx, testAccountID, netip.MustParsePrefix(routesSubnet), route.IPv4Network, nil,
		echoPeer.ID, nil, "subnet", routesSubnetID, true, 9999, []string{group.ID}, nil, true, testAdminID, false, false)
	if err != nil {
		fail("subnet route", err)
		return
	}
	_, err = accountManager.CreateRoute(ctx, testAccountID, netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil,
		echoPeer.ID, nil, "exit node", routesExitID, true, 9999, []string{group.ID}, nil, true, testAdminID, false, false)
	if err != nil {
		fail("exit route", err)
		return
	}
	fmt.Println("ROUTES", routesSubnet, routesSubnetID, routesExitID)
}

// startManagement mirrors startManagementWithManager in client/embed/embed_test.go.
func startManagement(t *testing.T, signalAddr string, listenAddr string, storeSQL string) (*mgmt.DefaultAccountManager, permissions.Manager) {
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
	settingsMockManager.EXPECT().GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).Return(&types.Settings{}, nil).AnyTimes()
	settingsMockManager.EXPECT().GetExtraSettings(gomock.Any(), gomock.Any()).Return(&types.ExtraSettings{}, nil).AnyTimes()
	groupsManager := groups.NewManagerMock()

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := mgmt.NewAccountRequestBuffer(context.Background(), testStore)
	networkMapController := controller.NewController(context.Background(), testStore, metrics, updateManager, requestBuffer, mgmt.MockIntegratedValidator{}, settingsMockManager, "netbird.selfhosted", manager.NewEphemeralManager(testStore, peersManager), cfg, nil)
	accountManager, err := mgmt.BuildManager(context.Background(), cfg, testStore, networkMapController, jobManager, nil, "", eventStore, nil, false, iv, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	require.NoError(t, err)
	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, cfg.TURNConfig, cfg.Relay, settingsMockManager, groupsManager)
	require.NoError(t, err)
	mgmtServer, err := nbgrpc.NewServer(cfg, accountManager, settingsMockManager, jobManager, secretsManager, nil, nil, &mgmt.MockIntegratedValidator{}, networkMapController, nil, nil)
	require.NoError(t, err)
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return accountManager, permissionsManager
}
