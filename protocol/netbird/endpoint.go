//go:build with_netbird

package netbird

import (
	"context"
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
)

var (
	_ adapter.Endpoint                   = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener    = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination = (*Endpoint)(nil)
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
	configPath      string
	embedOptions    embed.Options
	blockInbound    bool
	// exitNode is the configured exit node network ID (decision D5). The
	// network map sync (sync.go) applies it.
	exitNode            string
	disableClientRoutes bool
	// acceptDefaultResolvers is read by the netbird DNS server (orchestra#15).
	acceptDefaultResolvers bool

	client    atomic.Pointer[embed.Client]
	connected atomic.Bool
	state     stateHolder
	wake      chan struct{}
	cancel    context.CancelFunc
	loopDone  chan struct{}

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
	return &Endpoint{
		Adapter:                endpoint.NewAdapter(C.TypeNetBird, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		ctx:                    ctx,
		logger:                 logger,
		dnsRouter:              service.FromContext[adapter.DNSRouter](ctx),
		network:                service.FromContext[adapter.NetworkManager](ctx),
		endpointManager:        endpointManager,
		configPath:             configPath,
		embedOptions:           embedOptions(options, deviceName, configPath),
		blockInbound:           options.BlockInboundEnabled(),
		exitNode:               options.ExitNode,
		disableClientRoutes:    options.DisableClientRoutes,
		acceptDefaultResolvers: options.AcceptDefaultResolvers,
		state:                  stateHolder{state: StateIdle},
		wake:                   make(chan struct{}, 1),
		released:               make(chan struct{}),
	}, nil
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
	client, err := embed.New(options)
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

// postStart launches the client without waiting for it: embed.Client.Start
// blocks for 10-40 s when management is unreachable and up to ~2 min in login
// backoff, and blocking here would stall the whole box start.
func (e *Endpoint) postStart(scope *adapter.Scope) {
	runCtx, cancel := context.WithCancel(scope.Context())
	e.cancel = cancel
	e.loopDone = make(chan struct{})
	go e.runLoop(runCtx, e.client.Load())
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
