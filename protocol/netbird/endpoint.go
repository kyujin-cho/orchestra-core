//go:build with_netbird

package netbird

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/netbirdio/netbird/client/embed"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	_ adapter.Endpoint                   = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener    = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination = (*Endpoint)(nil)
	_ adapter.NetBirdEndpoint            = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.NetBirdEndpointOptions](registry, C.TypeNetBird, NewEndpoint)
}

// Endpoint joins a NetBird network through the embedded NetBird client in
// userspace netstack mode and carries TCP and UDP (Design 1, L4 only). It is
// outbound-only: nothing listens on the overlay.
//
// The client starts asynchronously in PostStart (see run.go), so dials fail
// with "netbird endpoint not connected" until it is up.
type Endpoint struct {
	endpoint.Adapter
	ctx       context.Context
	logger    log.ContextLogger
	dnsRouter adapter.DNSRouter
	network   adapter.NetworkManager
	// endpointManager finds the tailscale endpoints for collision
	// detection (D10).
	endpointManager adapter.EndpointManager
	// platform receives the login notification (status.go), when it uses
	// platform notifications.
	platform     adapter.PlatformInterface
	configPath   string
	embedOptions embed.Options
	// newClient is embed.New; tests replace it.
	newClient    func(embed.Options) (*embed.Client, error)
	blockInbound bool
	// exitNode is the exit node network ID (decision D5): the configured
	// exit_node, until SetExitNode replaces it. The network map sync
	// (sync.go) applies it.
	exitNode            atomic.Pointer[string]
	disableClientRoutes bool
	// acceptDefaultResolvers is read by the netbird DNS server (orchestra#15).
	acceptDefaultResolvers bool

	client    atomic.Pointer[embed.Client]
	connected atomic.Bool
	state     stateHolder
	wake      chan struct{}
	// resync wakes the serve loop to apply a changed exit node at once.
	resync chan struct{}

	// lifecycleAccess guards the run loop fields below, which a login
	// (TriggerReauth) or Logout replace while the endpoint runs.
	lifecycleAccess sync.Mutex
	baseCtx         context.Context
	cancel          context.CancelFunc
	loopDone        chan struct{}

	// status notifies SubscribeStatus subscribers (status.go).
	status statusBroadcast
	// loginNotified reports that the login notification was sent and not
	// cancelled yet.
	loginNotified atomic.Bool

	// routes holds the PreferredAddress / PreferredDomain sets (sync.go).
	routes routeState
	// connectGeneration changes every time the client comes up, so the DNS
	// server drops connections to the resolver of an earlier session.
	connectGeneration atomic.Uint64

	// dnsTransport is the netbird DNS server bound to this endpoint, at
	// most one (dns_transport.go).
	dnsTransportAccess sync.Mutex
	dnsTransport       *DNSTransport

	networkAccess    sync.Mutex
	defaultInterface string

	// closing, released and releaseOnce manage the process-global slot (see
	// instance.go).
	closing     atomic.Bool
	released    chan struct{}
	releaseOnce sync.Once
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
	err := validateOptions(options)
	if err != nil {
		return nil, err
	}
	endpointManager := service.FromContext[adapter.EndpointManager](ctx)
	if endpointManager != nil {
		for _, existing := range endpointManager.Endpoints() {
			if existing.Type() == C.TypeNetBird {
				return nil, E.New("only one netbird endpoint is supported per process: [", existing.Tag(), "] is already configured")
			}
		}
	}
	configPath := options.ConfigPath
	if configPath == "" {
		configPath = defaultConfigPath
	}
	configPath = filemanager.BasePath(ctx, os.ExpandEnv(configPath))
	configPath, _ = filepath.Abs(configPath)
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	err = checkPlatform(platformInterface)
	if err != nil {
		return nil, err
	}
	deviceName := options.DeviceName
	if deviceName == "" && platformInterface != nil {
		deviceName = platformInterface.TailscaleHostname()
	}
	if deviceName == "" {
		hostname, _ := os.Hostname()
		deviceName = strings.TrimSpace(hostname)
	}
	if deviceName == "" {
		deviceName = "sing-box"
	}
	options.OSName, options.OSVersion = platformOSInfo(options.OSName, options.OSVersion, platformInterface)
	e := &Endpoint{
		Adapter:                endpoint.NewAdapter(C.TypeNetBird, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:                    ctx,
		logger:                 logger,
		dnsRouter:              service.FromContext[adapter.DNSRouter](ctx),
		network:                service.FromContext[adapter.NetworkManager](ctx),
		endpointManager:        endpointManager,
		platform:               platformInterface,
		configPath:             configPath,
		embedOptions:           embedOptions(options, deviceName, configPath),
		newClient:              embed.New,
		blockInbound:           options.BlockInboundEnabled(),
		disableClientRoutes:    options.DisableClientRoutes,
		acceptDefaultResolvers: options.AcceptDefaultResolvers,
		state:                  stateHolder{state: StateIdle},
		wake:                   make(chan struct{}, 1),
		resync:                 make(chan struct{}, 1),
		released:               make(chan struct{}),
	}
	exitNode := options.ExitNode
	e.exitNode.Store(&exitNode)
	return e, nil
}

// AcceptDefaultResolvers reports whether the netbird DNS server may answer
// every domain when management sets a primary nameserver group (D6).
func (e *Endpoint) AcceptDefaultResolvers() bool {
	return e.acceptDefaultResolvers
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		return e.initialize(scope)
	case adapter.StartStatePostStart:
		e.postStart(scope)
	}
	return nil
}

func (e *Endpoint) initialize(scope *adapter.Scope) error {
	err := e.claimInstance(scope.Context())
	if err != nil {
		return err
	}
	scope.Add(e.close)
	err = filemanager.MkdirAll(e.ctx, filepath.Dir(e.configPath), 0o700)
	if err != nil {
		return E.Cause(err, "create config directory")
	}
	options := e.embedOptions
	options.LogOutput = installLogHook()
	if options.SetupKey == "" && options.JWTToken == "" && options.PrivateKey == "" {
		// jwt_from_platform without a credential.
		options.PrivateKey, err = e.persistedPrivateKey(options)
		if err != nil {
			return err
		}
	}
	client, err := e.newClient(options)
	if err != nil {
		return E.Cause(err, "create netbird client")
	}
	e.client.Store(client)
	e.reportNetwork(client, true)
	if !e.blockInbound {
		e.logger.Warn("block_inbound is disabled, but the netbird endpoint does not accept inbound connections yet")
	}
	return nil
}

// persistedPrivateKey returns the WireGuard key in the config file, so that a
// jwt_from_platform endpoint without a credential logs in with the persisted
// key alone (decision D8-A): the embedded client insists on one credential,
// and passing the key it would read anyway changes nothing. Without a config
// file the embedded client creates one with a new key first.
func (e *Endpoint) persistedPrivateKey(options embed.Options) (string, error) {
	key, err := readConfigPrivateKey(e.configPath)
	if err != nil && !os.IsNotExist(err) {
		return "", E.Cause(err, "read netbird config")
	}
	if key != "" {
		return key, nil
	}
	if err == nil {
		return "", E.New("netbird config ", e.configPath, " has no private key")
	}
	// The key given here is only held in memory; the config file gets a
	// key of its own, which is the one to use.
	placeholder, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", err
	}
	options.PrivateKey = placeholder.String()
	_, err = e.newClient(options)
	if err != nil {
		return "", E.Cause(err, "create netbird config")
	}
	key, err = readConfigPrivateKey(e.configPath)
	if err != nil {
		return "", E.Cause(err, "read netbird config")
	}
	if key == "" {
		return "", E.New("netbird config ", e.configPath, " has no private key")
	}
	e.logger.Info("created netbird config ", e.configPath, ", waiting for a login")
	return key, nil
}

func readConfigPrivateKey(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var config struct {
		PrivateKey string
	}
	err = json.Unmarshal(content, &config)
	if err != nil {
		return "", err
	}
	return config.PrivateKey, nil
}

// postStart launches the client without waiting for it: embed.Client.Start
// blocks for 10-40 s when management is unreachable and up to ~2 min in login
// backoff, and blocking here would stall the whole box start.
func (e *Endpoint) postStart(scope *adapter.Scope) {
	e.lifecycleAccess.Lock()
	defer e.lifecycleAccess.Unlock()
	e.baseCtx = scope.Context()
	e.startLoopLocked(e.client.Load())
}

// startLoopLocked runs client in a new run loop. lifecycleAccess must be held.
func (e *Endpoint) startLoopLocked(client *embed.Client) {
	runCtx, cancel := context.WithCancel(e.baseCtx)
	loopDone := make(chan struct{})
	e.cancel = cancel
	e.loopDone = loopDone
	go e.runLoop(runCtx, client, loopDone)
}

func (e *Endpoint) connectedClient() (*embed.Client, error) {
	client := e.client.Load()
	if !e.connected.Load() || client == nil {
		state, lastErr := e.State()
		if lastErr != nil {
			return nil, E.New("netbird endpoint not connected (", string(state), ": ", lastErr, ")")
		}
		return nil, E.New("netbird endpoint not connected (", string(state), ")")
	}
	return client, nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	client, err := e.connectedClient()
	if err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e, network, destination, destinationAddresses)
	}
	if !destination.IsIP() {
		return nil, E.New("invalid destination: ", destination)
	}
	return client.DialContext(ctx, network, netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port).String())
}

func (e *Endpoint) listenPacketWithAddress(destination M.Socksaddr) (net.PacketConn, error) {
	client, err := e.connectedClient()
	if err != nil {
		return nil, err
	}
	if destination.IsIP() && destination.Addr.Unmap().Is6() {
		// embed.Client.ListenUDP binds the IPv4 overlay address only.
		return nil, E.New("netbird endpoint does not support UDP to IPv6 destinations yet: ", destination)
	}
	return client.ListenUDP(":0")
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsDomain() {
		if _, err := e.connectedClient(); err != nil {
			return nil, netip.Addr{}, err
		}
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		if len(destinationAddresses) == 0 {
			return nil, netip.Addr{}, E.New("no addresses for ", destination.Fqdn)
		}
		var errors []error
		for _, address := range destinationAddresses {
			packetConn, packetErr := e.listenPacketWithAddress(M.SocksaddrFrom(address, destination.Port))
			if packetErr == nil {
				return iponly.NewPacketConn(e.logger, packetConn), address, nil
			}
			errors = append(errors, packetErr)
		}
		return nil, netip.Addr{}, E.Errors(errors...)
	}
	packetConn, err := e.listenPacketWithAddress(destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(e.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(e.logger, packetConn), netip.Addr{}, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}
