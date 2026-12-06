//go:build with_netbird

package netbird

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.DNSTransport                    = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithPreferredDomain = (*DNSTransport)(nil)
	_ adapter.Referrer                        = (*DNSTransport)(nil)
)

// Query timing. A query without a deadline gets C.DNSTimeout. Each UDP attempt
// gets at most dnsAttemptTimeout, and a timed out attempt is retried once
// while the query's deadline allows: a lost datagram on the overlay should not
// cost the whole timeout.
var (
	dnsAttemptTimeout = 4 * time.Second
	dnsMaxAttempts    = 2
)

func RegisterDNSTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.NetBirdDNSServerOptions](registry, C.DNSTypeNetBird, NewDNSTransport)
}

// DNSTransport is the netbird DNS server (03-dns.md, ADR 0003). It forwards
// queries to the bound endpoint's in-memory NetBird resolver
// (embed.Client.DNSAddress, the overlay's last usable IP, port 53) through the
// endpoint's netstack, over UDP with a TCP retry for truncated answers. It
// reimplements no zone: NetBird's handler chain answers, and only NetBird's
// resolver programs the WireGuard AllowedIPs of domain routes.
//
// PreferredDomain selects the names to send here (DNS rule
// {"preferred_by": ["nb-dns"], "server": "nb-dns"}): the peer zone, custom
// zones, match-domain nameserver groups and selected domain routes. When the
// endpoint has accept_default_resolvers and the network map has a primary
// nameserver group, it matches every name (decision D6, off by default).
// NetBird's netstack resolver has no root fallback: a name no handler takes
// is answered REFUSED, which is passed through as is.
//
// For a name that belongs to a selected domain route, the A and AAAA answers
// are added to the endpoint's preferred addresses before the reply is
// returned, so the connection that follows the lookup is routed to the
// endpoint.
type DNSTransport struct {
	dns.TransportAdapter
	ctx             context.Context
	logger          log.ContextLogger
	endpointTag     string
	endpointManager adapter.EndpointManager

	// endpoint, resolverAddress and dialer are set in Start (tests set
	// them directly).
	endpoint        *Endpoint
	resolverAddress func() (netip.AddrPort, uint64, error)
	dialer          N.Dialer

	access        sync.Mutex
	closed        bool
	resolver      *transport.UDPTransport
	resolverKey   resolverKey
	resolverScope *adapter.Scope
}

// resolverKey identifies the upstream a cached UDP transport talks to: the
// resolver address of one client session.
type resolverKey struct {
	address    netip.AddrPort
	generation uint64
}

func NewDNSTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.NetBirdDNSServerOptions) (adapter.DNSTransport, error) {
	if options.Endpoint == "" {
		return nil, E.New("missing endpoint tag")
	}
	return &DNSTransport{
		TransportAdapter: dns.NewTransportAdapter(C.DNSTypeNetBird, tag, nil),
		ctx:              ctx,
		logger:           logger,
		endpointTag:      options.Endpoint,
		endpointManager:  service.FromContext[adapter.EndpointManager](ctx),
	}, nil
}

func (t *DNSTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	if t.endpointManager == nil {
		return E.New("missing endpoint manager")
	}
	rawEndpoint, loaded := t.endpointManager.Get(t.endpointTag)
	if !loaded {
		return E.New("endpoint not found: ", t.endpointTag)
	}
	netBirdEndpoint, isNetBird := rawEndpoint.(*Endpoint)
	if !isNetBird {
		return E.New("endpoint is not NetBird: ", t.endpointTag)
	}
	netBirdEndpoint.dnsTransportAccess.Lock()
	if netBirdEndpoint.dnsTransport != nil && netBirdEndpoint.dnsTransport != t {
		netBirdEndpoint.dnsTransportAccess.Unlock()
		return E.New("only one DNS server is allowed for an endpoint")
	}
	netBirdEndpoint.dnsTransport = t
	netBirdEndpoint.dnsTransportAccess.Unlock()
	scope.Add(func() error {
		netBirdEndpoint.dnsTransportAccess.Lock()
		if netBirdEndpoint.dnsTransport == t {
			netBirdEndpoint.dnsTransport = nil
		}
		netBirdEndpoint.dnsTransportAccess.Unlock()
		return nil
	})
	scope.Add(t.close)
	t.endpoint = netBirdEndpoint
	t.resolverAddress = netBirdEndpoint.dnsResolverAddress
	t.dialer = resolverDialer{netBirdEndpoint}
	return nil
}

func (t *DNSTransport) close() error {
	t.access.Lock()
	t.closed = true
	resolverScope := t.resolverScope
	t.resolver = nil
	t.resolverScope = nil
	t.access.Unlock()
	if resolverScope != nil {
		return resolverScope.Close()
	}
	return nil
}

func (t *DNSTransport) References() ([]string, []string) {
	return []string{t.endpointTag}, nil
}

func (t *DNSTransport) Reset() {
	t.access.Lock()
	resolver := t.resolver
	t.access.Unlock()
	if resolver != nil {
		resolver.Reset()
	}
}

// PreferredDomain reports whether domain is a NetBird name (see DNSTransport).
// It reads the endpoint's last published network map, which is kept while
// the endpoint reconnects: NetBird names then fail here instead of leaking
// to another resolver.
func (t *DNSTransport) PreferredDomain(domain string) bool {
	if t.endpoint == nil {
		return false
	}
	snapshot := t.endpoint.routes.snapshot.Load()
	if snapshot == nil {
		return false
	}
	if t.endpoint.acceptDefaultResolvers && snapshot.primaryNameserver {
		return true
	}
	return snapshot.matchDomain(domain)
}

func (t *DNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if len(message.Question) != 1 {
		return nil, os.ErrInvalid
	}
	question := message.Question[0]
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, C.DNSTimeout)
		defer cancel()
	}
	resolver, err := t.currentResolver()
	if err != nil {
		return nil, err
	}
	t.logger.DebugContext(ctx, "exchange ", question.Name, " ", mDNS.TypeToString[question.Qtype], " with the netbird resolver")
	var response *mDNS.Msg
	for attempt := 1; ; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
		response, err = resolver.Exchange(attemptCtx, message)
		cancel()
		if err == nil || attempt >= dnsMaxAttempts || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
			break
		}
		t.logger.DebugContext(ctx, "netbird resolver timed out, retrying ", question.Name)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, E.Cause(ctx.Err(), "exchange with the netbird resolver")
		}
		return nil, E.Cause(err, "exchange with the netbird resolver")
	}
	switch response.Rcode {
	case mDNS.RcodeSuccess:
		t.captureDomainRoute(ctx, question.Name, response)
	case mDNS.RcodeRefused:
		// NetBird has no handler for the name (no root fallback without a
		// primary nameserver group). Pass it through: falling back to
		// another resolver is the DNS rules' decision, not this server's.
		t.logger.DebugContext(ctx, "netbird resolver refused ", question.Name)
	}
	return response, nil
}

func (t *DNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	go func() {
		callback(t.Exchange(ctx, message))
	}()
}

// captureDomainRoute records the A and AAAA answers for a name of a selected
// domain route in the endpoint's preferred addresses (with the route's
// keepRoute), mirroring what NetBird's DNS interceptor installs as WireGuard
// AllowedIPs. An answer without addresses changes nothing, as in NetBird.
func (t *DNSTransport) captureDomainRoute(ctx context.Context, name string, response *mDNS.Msg) {
	if t.endpoint == nil {
		return
	}
	matches := t.endpoint.routes.snapshot.Load().matchDomainRoutes(name)
	if len(matches) == 0 {
		return
	}
	var addresses []netip.Addr
	for _, record := range response.Answer {
		var address netip.Addr
		switch record := record.(type) {
		case *mDNS.A:
			address, _ = netip.AddrFromSlice(record.A)
		case *mDNS.AAAA:
			address, _ = netip.AddrFromSlice(record.AAAA)
		default:
			continue
		}
		address = address.Unmap()
		if !address.IsValid() || domainRoutePlaceholder.Contains(address) {
			continue
		}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return
	}
	for _, match := range matches {
		if t.endpoint.AddDynamicAddresses(match.netID, name, addresses, match.keepRoute) {
			t.logger.DebugContext(ctx, "domain route ", match.netID, ": ", name, " -> ", joinAddresses(addresses))
		}
	}
}

// currentResolver returns the UDP transport for the endpoint's resolver,
// replacing the cached one when the resolver address or the client session
// changed.
func (t *DNSTransport) currentResolver() (*transport.UDPTransport, error) {
	if t.resolverAddress == nil {
		return nil, E.New("netbird DNS server is not started")
	}
	address, generation, err := t.resolverAddress()
	if err != nil {
		return nil, err
	}
	key := resolverKey{address: address, generation: generation}
	t.access.Lock()
	if t.closed {
		t.access.Unlock()
		return nil, os.ErrClosed
	}
	if t.resolver != nil && t.resolverKey == key {
		resolver := t.resolver
		t.access.Unlock()
		return resolver, nil
	}
	resolver := transport.NewUDPRaw(t.logger, dns.NewTransportAdapter(C.DNSTypeUDP, t.Tag()+"/"+address.String(), nil), t.dialer, M.SocksaddrFromNetIP(address))
	resolverScope := adapter.NewScope(t.ctx, t.logger)
	err = resolver.Start(adapter.StartStateStart, resolverScope)
	if err != nil {
		t.access.Unlock()
		resolverScope.Close()
		return nil, E.Cause(err, "start netbird resolver transport")
	}
	oldScope := t.resolverScope
	t.resolver = resolver
	t.resolverKey = key
	t.resolverScope = resolverScope
	t.access.Unlock()
	if oldScope != nil {
		oldScope.Close()
	}
	return resolver, nil
}

// dnsResolverAddress returns NetBird's resolver address and the current
// client session, or an error when the endpoint is not connected.
func (e *Endpoint) dnsResolverAddress() (netip.AddrPort, uint64, error) {
	client, err := e.connectedClient()
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	address, loaded := client.DNSAddress()
	if !loaded {
		return netip.AddrPort{}, 0, E.New("netbird DNS resolver is not ready")
	}
	return address, e.connectGeneration.Load(), nil
}

// resolverDialer dials NetBird's resolver through the endpoint's netstack.
// It bypasses Endpoint.DialContext, whose per-connection log lines are meant
// for routed traffic.
type resolverDialer struct {
	endpoint *Endpoint
}

func (d resolverDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, err := d.endpoint.connectedClient()
	if err != nil {
		return nil, err
	}
	if !destination.IsIP() {
		return nil, E.New("invalid netbird resolver address: ", destination)
	}
	return client.DialContext(ctx, N.NetworkName(network), destination.AddrPort().String())
}

func (d resolverDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func joinAddresses(addresses []netip.Addr) string {
	values := make([]string, 0, len(addresses))
	for _, address := range addresses {
		values = append(values, address.String())
	}
	return strings.Join(values, ", ")
}
