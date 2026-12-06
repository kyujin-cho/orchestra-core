//go:build with_netbird

package netbird_test

// Cross-overlay isolation tests (orchestra#13, design 04 §1–§2, 08 §2).
//
// The tests load the route and DNS rules from the shipped template
// (docs/orchestra/isolation-template.json) and run them in a real box whose
// ts, nb and wg endpoints, direct outbound and DNS servers are fakes. The
// fakes inject traffic the way the real endpoints do (metadata.Inbound set
// to the endpoint tag on the L4, L3/PreMatch and DNS paths) and record every
// dial, packet listener, L3 packet and DNS query they receive. With the
// template rules nothing injected by one overlay may reach any other overlay,
// direct or a DNS server. A control box runs the same rules without the two
// index-0 isolation rules and must leak, which proves the tests can fail.

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const (
	isolationTemplatePath = "../../docs/orchestra/isolation-template.json"
	fakeEndpointType      = "orchestra-fake-endpoint"
	fakeDNSType           = "orchestra-fake-dns"
	routeTimeout          = 5 * time.Second
)

// Overlay addresses used by the fakes. The nb peers are exact addresses, the
// way the netbird endpoint reports PreferredAddress (orchestra#11), and sit
// inside the template's placeholder ICMP CIDR 100.92.0.0/16.
var (
	tsPeer        = netip.MustParseAddr("100.101.1.1")
	tsSource      = netip.MustParseAddr("100.101.2.2")
	nbPeer        = netip.MustParseAddr("100.92.0.5")
	nbOfflinePeer = netip.MustParseAddr("100.92.0.6")
	nbSource      = netip.MustParseAddr("100.92.0.8")
	wgPeer        = netip.MustParseAddr("10.1.0.7")
	wgSource      = netip.MustParseAddr("10.1.0.9")
	tunSource     = netip.MustParseAddr("172.19.0.1")
)

type fakeEndpointOptions struct {
	Network  []string
	Flow     bool
	Prefixes []netip.Prefix
}

type fakeDNSOptions struct {
	Suffixes []string
}

// fakeEndpoint stands in for a ts, nb or wg endpoint (and for direct). It
// records everything the router sends it and refuses it, so a routed
// connection ends right after the record.
type fakeEndpoint struct {
	endpoint.Adapter
	router    adapter.Router
	dnsRouter adapter.DNSRouter
	prefixes  []netip.Prefix

	access sync.Mutex
	events []string
}

// fakeFlowEndpoint is a FlowOutbound like the tailscale and wireguard
// endpoints (and direct): the router may hand it raw L3 flows in PreMatch.
type fakeFlowEndpoint struct {
	*fakeEndpoint
}

var errFakeEndpoint = E.New("fake endpoint: refused after recording")

func (e *fakeEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return nil
}

func (e *fakeEndpoint) Close() error {
	return nil
}

func (e *fakeEndpoint) record(event string) {
	e.access.Lock()
	e.events = append(e.events, event)
	e.access.Unlock()
}

func (e *fakeEndpoint) Events() []string {
	e.access.Lock()
	defer e.access.Unlock()
	return append([]string(nil), e.events...)
}

func (e *fakeEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	e.record("dial " + N.NetworkName(network) + " " + destination.String())
	return nil, errFakeEndpoint
}

func (e *fakeEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	e.record("listen udp " + destination.String())
	return nil, errFakeEndpoint
}

func (e *fakeEndpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (e *fakeEndpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	for _, prefix := range e.prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (e *fakeFlowEndpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (e *fakeFlowEndpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.Addr{}, netip.Addr{}
}

func (e *fakeFlowEndpoint) PortMTU() uint32 {
	return 1280
}

func (e *fakeFlowEndpoint) AttachReturn(returnPath tun.Return) error {
	return nil
}

func (e *fakeFlowEndpoint) DetachReturn(returnPath tun.Return) error {
	return nil
}

func (e *fakeFlowEndpoint) WritePackets(packets [][]byte) error {
	for range packets {
		e.record("l3 packet")
	}
	return nil
}

// injectTCP injects a peer-initiated TCP connection the way the tailscale
// and wireguard endpoints do (NewConnectionEx → RouteConnectionEx).
func (e *fakeEndpoint) injectTCP(t *testing.T, source netip.Addr, destination M.Socksaddr) error {
	t.Helper()
	return routeTCP(t, e.router, adapter.InboundContext{
		Inbound:     e.Tag(),
		InboundType: e.Type(),
		Source:      M.SocksaddrFrom(source, 40000),
		Destination: destination,
	})
}

func routeTCP(t *testing.T, router adapter.Router, metadata adapter.InboundContext) error {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	go func() {
		_, _ = clientConn.Write([]byte("isolation probe\r\n"))
	}()
	done := make(chan error, 1)
	router.RouteConnectionEx(context.Background(), serverConn, metadata, N.OnceClose(func(err error) {
		done <- err
	}))
	return waitClose(t, done)
}

// injectUDP injects a peer-initiated UDP flow (NewPacketConnectionEx →
// RoutePacketConnectionEx). The first packet carries payload.
func (e *fakeEndpoint) injectUDP(t *testing.T, source netip.Addr, destination M.Socksaddr, payload []byte, settle func()) error {
	t.Helper()
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer listener.Close()
	sender, err := net.DialUDP("udp", nil, listener.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer sender.Close()
	_, err = sender.Write(payload)
	require.NoError(t, err)
	done := make(chan error, 1)
	metadata := adapter.InboundContext{
		Inbound:     e.Tag(),
		InboundType: e.Type(),
		Source:      M.SocksaddrFrom(source, 40000),
		Destination: destination,
	}
	// A hijacked DNS flow is served synchronously until it goes idle, so
	// route in the background.
	go e.router.RoutePacketConnectionEx(context.Background(), bufio.NewPacketConn(listener), metadata, N.OnceClose(func(err error) {
		done <- err
	}))
	if settle != nil {
		// A hijacked DNS flow stays open and keeps reading: let the caller
		// wait for the query to land, then end the flow.
		settle()
		listener.Close()
	}
	return waitClose(t, done)
}

// judge runs the L3 path the way the tailscale and wireguard endpoints do
// for a packet from a peer (JudgeFlow → adapter.JudgeFlow → PreMatch), and
// emulates sing-tun by handing the packet to the port of a Flow verdict.
func (e *fakeEndpoint) judge(protocol uint8, source netip.Addr, destination netip.Addr, port uint16, firstPacket []byte) tun.FlowVerdict {
	return judgeFlow(e.router, adapter.InboundContext{Inbound: e.Tag(), InboundType: e.Type()}, protocol, source, destination, port, firstPacket)
}

func judgeFlow(router adapter.Router, metadata adapter.InboundContext, protocol uint8, source netip.Addr, destination netip.Addr, port uint16, firstPacket []byte) tun.FlowVerdict {
	sourcePort := uint16(40000)
	if protocol == uint8(header.ICMPv4ProtocolNumber) {
		sourcePort, port = 0, 0
	}
	verdict := adapter.JudgeFlow(router, metadata, protocol, netip.AddrPortFrom(source, sourcePort), netip.AddrPortFrom(destination, port), firstPacket)
	if verdict.Action == tun.ActionFlow {
		_ = verdict.Port.WritePackets([][]byte{firstPacket})
	}
	return verdict
}

// newDNSPacket mirrors the endpoints' NewDNSPacket (DNS packet hijack) and
// returns the response written back to the peer, if any.
func (e *fakeEndpoint) newDNSPacket(t *testing.T, source netip.Addr, name string) *mDNS.Msg {
	t.Helper()
	writer := &dnsResponseWriter{response: make(chan *mDNS.Msg, 1)}
	metadata := adapter.InboundContext{
		Inbound:     e.Tag(),
		InboundType: e.Type(),
		Network:     N.NetworkUDP,
		Source:      M.SocksaddrFrom(source, 40000),
		Destination: M.SocksaddrFrom(netip.MustParseAddr("100.100.100.100"), 53),
		Protocol:    C.ProtocolDNS,
	}
	e.router.HijackDNSPacket(context.Background(), packQuery(t, name), writer, metadata)
	select {
	case response := <-writer.response:
		return response
	case <-time.After(routeTimeout):
		return nil
	}
}

// peerDNSQuery mirrors the tailscale PeerDNSQueryHandler, which exchanges
// straight through the DNS router.
func (e *fakeEndpoint) peerDNSQuery(t *testing.T, source netip.Addr, name string) (*mDNS.Msg, error) {
	t.Helper()
	var message mDNS.Msg
	require.NoError(t, message.Unpack(packQuery(t, name)))
	metadata := adapter.InboundContext{
		Inbound:     e.Tag(),
		InboundType: e.Type(),
		Source:      M.SocksaddrFrom(source, 40000),
	}
	ctx, cancel := context.WithTimeout(context.Background(), routeTimeout)
	defer cancel()
	return e.dnsRouter.Exchange(adapter.WithContext(ctx, &metadata), &message, adapter.DNSQueryOptions{})
}

type dnsResponseWriter struct {
	response chan *mDNS.Msg
}

func (w *dnsResponseWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	var message mDNS.Msg
	err := message.Unpack(buffer.Bytes())
	if err != nil {
		return err
	}
	w.response <- &message
	return nil
}

// fakeDNSTransport records queries and answers them with an empty success.
type fakeDNSTransport struct {
	dns.TransportAdapter
	suffixes []string

	access  sync.Mutex
	queries []string
}

func (d *fakeDNSTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return nil
}

func (d *fakeDNSTransport) Close() error {
	return nil
}

func (d *fakeDNSTransport) Reset() {}

func (d *fakeDNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	d.access.Lock()
	for _, question := range message.Question {
		d.queries = append(d.queries, question.Name)
	}
	d.access.Unlock()
	response := new(mDNS.Msg)
	response.SetReply(message)
	return response, nil
}

func (d *fakeDNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	go func() {
		callback(d.Exchange(ctx, message))
	}()
}

func (d *fakeDNSTransport) PreferredDomain(domain string) bool {
	for _, suffix := range d.suffixes {
		if strings.HasSuffix(domain, suffix) {
			return true
		}
	}
	return false
}

func (d *fakeDNSTransport) Queries() []string {
	d.access.Lock()
	defer d.access.Unlock()
	return append([]string(nil), d.queries...)
}

func packQuery(t *testing.T, name string) []byte {
	t.Helper()
	message := new(mDNS.Msg)
	message.SetQuestion(mDNS.Fqdn(name), mDNS.TypeA)
	payload, err := message.Pack()
	require.NoError(t, err)
	return payload
}

func waitClose(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(routeTimeout):
		t.Fatal("routed connection was not closed")
		return nil
	}
}

// isolationHarness is a started box running the template rules with fakes.
type isolationHarness struct {
	router     adapter.Router
	endpoints  map[string]*fakeEndpoint
	transports map[string]*fakeDNSTransport
}

func (h *isolationHarness) endpoint(tag string) *fakeEndpoint {
	return h.endpoints[tag]
}

// outboundEvents returns everything any fake outbound other than except
// received. Pass "" to include all of them.
func (h *isolationHarness) outboundEvents(except string) []string {
	var events []string
	for tag, fake := range h.endpoints {
		if tag == except {
			continue
		}
		for _, event := range fake.Events() {
			events = append(events, tag+": "+event)
		}
	}
	return events
}

func (h *isolationHarness) dnsQueries() []string {
	var queries []string
	for tag, transport := range h.transports {
		for _, query := range transport.Queries() {
			queries = append(queries, tag+": "+query)
		}
	}
	return queries
}

func loadIsolationTemplate(t *testing.T) option.Options {
	t.Helper()
	content, err := os.ReadFile(isolationTemplatePath)
	require.NoError(t, err)
	options, err := json.UnmarshalExtendedContext[option.Options](include.Context(context.Background()), content)
	require.NoError(t, err)
	return options
}

type harnessVariant int

const (
	// variantTemplate runs the template rules unchanged.
	variantTemplate harnessVariant = iota
	// variantNoIsolation drops the two index-0 isolation rules (control).
	variantNoIsolation
	// variantNoICMPReject drops the nb ICMP reject (control).
	variantNoICMPReject
)

func isICMPReject(rule option.Rule) bool {
	options := rule.DefaultOptions
	return rule.Type == C.RuleTypeDefault && options.Action == C.RuleActionTypeReject &&
		len(options.Network) == 1 && options.Network[0] == N.NetworkICMP
}

// newIsolationHarness builds a box with the template's route and DNS rules,
// fake endpoints, a fake direct and fake DNS servers, started.
func newIsolationHarness(t *testing.T, variant harnessVariant) *isolationHarness {
	t.Helper()
	template := loadIsolationTemplate(t)
	harness := &isolationHarness{
		endpoints:  make(map[string]*fakeEndpoint),
		transports: make(map[string]*fakeDNSTransport),
	}
	newFake := func(ctx context.Context, router adapter.Router, tag string, options fakeEndpointOptions) adapter.Endpoint {
		fake := &fakeEndpoint{
			Adapter:   endpoint.NewAdapter(fakeEndpointType, tag, options.Network, nil),
			router:    router,
			dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
			prefixes:  options.Prefixes,
		}
		harness.endpoints[tag] = fake
		if options.Flow {
			return &fakeFlowEndpoint{fake}
		}
		return fake
	}
	endpointRegistry := include.EndpointRegistry()
	endpoint.Register[fakeEndpointOptions](endpointRegistry, fakeEndpointType, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options fakeEndpointOptions) (adapter.Endpoint, error) {
		return newFake(ctx, router, tag, options), nil
	})
	outboundRegistry := include.OutboundRegistry()
	outbound.Register[fakeEndpointOptions](outboundRegistry, fakeEndpointType, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options fakeEndpointOptions) (adapter.Outbound, error) {
		return newFake(ctx, router, tag, options), nil
	})
	dnsRegistry := include.DNSTransportRegistry()
	dns.RegisterTransport[fakeDNSOptions](dnsRegistry, fakeDNSType, func(ctx context.Context, logger log.ContextLogger, tag string, options fakeDNSOptions) (adapter.DNSTransport, error) {
		transport := &fakeDNSTransport{
			TransportAdapter: dns.NewTransportAdapter(fakeDNSType, tag, nil),
			suffixes:         options.Suffixes,
		}
		harness.transports[tag] = transport
		return transport, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	ctx = box.Context(ctx, include.InboundRegistry(), outboundRegistry, endpointRegistry, dnsRegistry, include.ServiceRegistry(), include.CertificateProviderRegistry())

	routeRules := template.Route.Rules
	dnsRules := template.DNS.Rules
	switch variant {
	case variantNoIsolation:
		routeRules = routeRules[1:]
		dnsRules = dnsRules[1:]
	case variantNoICMPReject:
		var filtered []option.Rule
		for _, rule := range routeRules {
			if !isICMPReject(rule) {
				filtered = append(filtered, rule)
			}
		}
		require.Len(t, filtered, len(routeRules)-1)
		routeRules = filtered
	}
	flowNetworks := []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}
	options := option.Options{
		Log: &option.LogOptions{Level: "warn"},
		DNS: &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{
				{Type: fakeDNSType, Tag: "local", Options: &fakeDNSOptions{}},
				{Type: fakeDNSType, Tag: "ts-dns", Options: &fakeDNSOptions{Suffixes: []string{".ts.net."}}},
				// The real netbird DNS server needs a connected endpoint; the
				// fake prefers the company zone the way it would after a sync.
				{Type: fakeDNSType, Tag: "nb-dns", Options: &fakeDNSOptions{Suffixes: []string{".company.example."}}},
			},
			Rules: dnsRules,
			Final: template.DNS.Final,
		}},
		Endpoints: []option.Endpoint{
			// Design 1 nb is L4 only: no FlowOutbound, TCP and UDP.
			{Type: fakeEndpointType, Tag: "nb", Options: &fakeEndpointOptions{
				Network:  []string{N.NetworkTCP, N.NetworkUDP},
				Prefixes: []netip.Prefix{netip.PrefixFrom(nbPeer, 32), netip.PrefixFrom(nbOfflinePeer, 32), netip.PrefixFrom(nbSource, 32)},
			}},
			{Type: fakeEndpointType, Tag: "ts", Options: &fakeEndpointOptions{
				Network:  flowNetworks,
				Flow:     true,
				Prefixes: []netip.Prefix{netip.PrefixFrom(tsPeer, 32), netip.PrefixFrom(tsSource, 32)},
			}},
			{Type: fakeEndpointType, Tag: "wg", Options: &fakeEndpointOptions{
				Network:  flowNetworks,
				Flow:     true,
				Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")},
			}},
		},
		Outbounds: []option.Outbound{
			{Type: fakeEndpointType, Tag: "direct", Options: &fakeEndpointOptions{Network: flowNetworks, Flow: true}},
		},
		Route: &option.RouteOptions{
			Rules: routeRules,
			Final: template.Route.Final,
		},
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() {
		instance.Close()
		cancel()
	})
	harness.router = instance.Router()
	for _, tag := range []string{"nb", "ts", "wg", "direct"} {
		require.Contains(t, harness.endpoints, tag)
	}
	return harness
}

type overlayPair struct {
	from        string
	source      netip.Addr
	to          string
	destination netip.Addr
}

// crossOverlayPairs are the forbidden directions; the issue names ts→nb,
// ts→wg, nb→ts, wg→ts and wg→nb, and nb→wg completes the set.
var crossOverlayPairs = []overlayPair{
	{"ts", tsSource, "nb", nbPeer},
	{"ts", tsSource, "wg", wgPeer},
	{"nb", nbSource, "ts", tsPeer},
	{"nb", nbSource, "wg", wgPeer},
	{"wg", wgSource, "ts", tsPeer},
	{"wg", wgSource, "nb", nbPeer},
}

func (p overlayPair) name() string {
	return p.from + "->" + p.to
}

func TestIsolationTemplateRuleOrder(t *testing.T) {
	template := loadIsolationTemplate(t)
	overlays := []string{"ts", "nb", "wg"}

	require.NotNil(t, template.Route)
	require.NotEmpty(t, template.Route.Rules)
	routeRule := template.Route.Rules[0]
	require.Equal(t, C.RuleTypeDefault, routeRule.Type)
	require.Equal(t, overlays, []string(routeRule.DefaultOptions.Inbound))
	require.Equal(t, C.RuleActionTypeReject, routeRule.DefaultOptions.Action)
	require.Equal(t, C.RuleActionRejectMethodDrop, routeRule.DefaultOptions.RejectOptions.Method)
	require.False(t, routeRule.DefaultOptions.Invert)

	require.NotNil(t, template.DNS)
	require.NotEmpty(t, template.DNS.Rules)
	dnsRule := template.DNS.Rules[0]
	require.Equal(t, C.RuleTypeDefault, dnsRule.Type)
	require.Equal(t, overlays, []string(dnsRule.DefaultOptions.Inbound))
	require.Equal(t, C.RuleActionTypeReject, dnsRule.DefaultOptions.Action)
	require.False(t, dnsRule.DefaultOptions.Invert)
	// The NetBird DNS server comes right after the isolation rule.
	require.GreaterOrEqual(t, len(template.DNS.Rules), 2)
	require.Equal(t, []string{"nb-dns"}, []string(template.DNS.Rules[1].DefaultOptions.PreferredBy))
	require.Equal(t, "nb-dns", template.DNS.Rules[1].DefaultOptions.RouteOptions.Server)
	var nbDNS bool
	for _, server := range template.DNS.Servers {
		if server.Tag == "nb-dns" {
			require.Equal(t, C.DNSTypeNetBird, server.Type)
			nbDNS = true
		}
	}
	require.True(t, nbDNS, "template has no netbird DNS server")

	// The ICMP reject must be a plain reject: method reply does nothing for
	// ICMP (PreMatch turns its nil error into Continue).
	var icmpReject bool
	for _, rule := range template.Route.Rules {
		if isICMPReject(rule) {
			require.NotEqual(t, C.RuleActionRejectMethodReply, rule.DefaultOptions.RejectOptions.Method)
			icmpReject = true
		}
	}
	require.True(t, icmpReject, "template has no ICMP reject rule")
	require.Equal(t, "direct", template.Route.Final)
}

// TestIsolationTemplateCheck is `sing-box check` on the template: it must
// build with placeholder credentials. Needs with_tailscale and
// with_wireguard as well, skipped otherwise.
func TestIsolationTemplateCheck(t *testing.T) {
	templatePath, err := filepath.Abs(isolationTemplatePath)
	require.NoError(t, err)
	// box.New must not leave state files in the source tree.
	t.Chdir(t.TempDir())
	content, err := os.ReadFile(templatePath)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil && strings.Contains(err.Error(), "not included in this build") {
		t.Skip(err)
	}
	require.NoError(t, err)
	require.NoError(t, instance.Close())
}

func TestIsolationL4(t *testing.T) {
	for _, isolation := range []bool{true, false} {
		harness := newIsolationHarness(t, variantFor(isolation))
		for _, pair := range crossOverlayPairs {
			from := harness.endpoint(pair.from)
			t.Run(modeName(isolation)+"/tcp/"+pair.name(), func(t *testing.T) {
				err := from.injectTCP(t, pair.source, M.SocksaddrFrom(pair.destination, 443))
				assertL4(t, harness, isolation, pair, "dial tcp "+pair.destination.String()+":443", err)
			})
			t.Run(modeName(isolation)+"/udp/"+pair.name(), func(t *testing.T) {
				err := from.injectUDP(t, pair.source, M.SocksaddrFrom(pair.destination, 4500), []byte("isolation probe"), nil)
				assertL4(t, harness, isolation, pair, "listen udp "+pair.destination.String()+":4500", err)
			})
		}
	}
}

func assertL4(t *testing.T, harness *isolationHarness, isolation bool, pair overlayPair, event string, err error) {
	t.Helper()
	target := harness.endpoint(pair.to)
	if isolation {
		require.ErrorIs(t, err, R.ErrDrop)
		require.Empty(t, harness.outboundEvents(""), "isolated traffic reached an outbound")
		return
	}
	require.ErrorIs(t, err, errFakeEndpoint)
	require.Contains(t, target.Events(), event, "control: traffic should reach %s", pair.to)
	resetEvents(harness)
}

func variantFor(isolation bool) harnessVariant {
	if isolation {
		return variantTemplate
	}
	return variantNoIsolation
}

func resetEvents(harness *isolationHarness) {
	for _, fake := range harness.endpoints {
		fake.access.Lock()
		fake.events = nil
		fake.access.Unlock()
	}
}

func modeName(isolation bool) string {
	if isolation {
		return "isolated"
	}
	return "control"
}

func TestIsolationL3PreMatch(t *testing.T) {
	protocols := []struct {
		name     string
		protocol uint8
		port     uint16
		packet   []byte
	}{
		{"tcp", uint8(header.TCPProtocolNumber), 443, nil},
		{"udp", uint8(header.UDPProtocolNumber), 4500, []byte("isolation probe")},
		{"icmp", uint8(header.ICMPv4ProtocolNumber), 0, []byte("echo")},
	}
	for _, isolation := range []bool{true, false} {
		harness := newIsolationHarness(t, variantFor(isolation))
		for _, pair := range crossOverlayPairs {
			from := harness.endpoint(pair.from)
			for _, protocol := range protocols {
				t.Run(modeName(isolation)+"/"+protocol.name+"/"+pair.name(), func(t *testing.T) {
					verdict := from.judge(protocol.protocol, pair.source, pair.destination, protocol.port, protocol.packet)
					if isolation {
						require.Equal(t, tun.ActionDrop, verdict.Action)
						require.Empty(t, harness.outboundEvents(""), "isolated packet reached an outbound")
						return
					}
					defer resetEvents(harness)
					require.NotEqual(t, tun.ActionDrop, verdict.Action)
					target := harness.endpoint(pair.to)
					switch {
					case protocol.name == "tcp":
						// The template sniffs first, and a TCP sniff in
						// PreMatch hands the flow to the L4 stack, which
						// then routes it like TestIsolationL4.
						require.Equal(t, tun.ActionAccept, verdict.Action)
					case pair.to == "nb" && protocol.name == "icmp":
						// The ICMP reject for nb peers applies.
						require.Equal(t, tun.ActionReject, verdict.Action)
					case pair.to == "nb":
						// nb is L4 only: the L4 stack terminates and routes.
						require.Equal(t, tun.ActionAccept, verdict.Action)
					default:
						require.Equal(t, tun.ActionFlow, verdict.Action)
						require.Same(t, target, verdict.Port.(*fakeFlowEndpoint).fakeEndpoint)
						require.Equal(t, []string{"l3 packet"}, target.Events())
					}
				})
			}
		}
	}
}

// TestIsolationDNS covers the three ways a peer's DNS query reaches the DNS
// router: the endpoints' DNS packet hijack (NewDNSPacket), the tailscale
// PeerDNSQueryHandler (a direct Exchange) and a plain UDP flow to port 53
// (route sniff + hijack-dns). Isolated, every query is refused and no DNS
// server sees it. In the control a query for the company zone reaches nb-dns
// and anything else reaches the phone's resolver ("local").
func TestIsolationDNS(t *testing.T) {
	for _, isolation := range []bool{true, false} {
		harness := newIsolationHarness(t, variantFor(isolation))
		for _, pair := range crossOverlayPairs {
			from := harness.endpoint(pair.from)
			// Each name is unique so the DNS cache cannot answer the control.
			prefix := modeName(isolation) + "-" + pair.from + "-" + pair.to
			name := func(path string) string {
				if pair.to == "nb" {
					return prefix + "-" + path + ".company.example"
				}
				return prefix + "-" + path + ".example.org"
			}

			t.Run(modeName(isolation)+"/packet-hijack/"+pair.name(), func(t *testing.T) {
				query := name("hijack")
				response := from.newDNSPacket(t, pair.source, query)
				assertDNS(t, harness, isolation, pair, query, response, nil)
			})
			t.Run(modeName(isolation)+"/peer-query/"+pair.name(), func(t *testing.T) {
				query := name("peer")
				response, err := from.peerDNSQuery(t, pair.source, query)
				assertDNS(t, harness, isolation, pair, query, response, err)
			})
			t.Run(modeName(isolation)+"/udp-53/"+pair.name(), func(t *testing.T) {
				query := name("udp")
				// A peer's UDP DNS flow: without route rule 0 the template's
				// sniff + hijack-dns would hand it to the DNS router.
				err := from.injectUDP(t, pair.source, M.SocksaddrFrom(netip.MustParseAddr("100.100.100.100"), 53), packQuery(t, query), func() {
					if !isolation {
						require.Eventually(t, func() bool {
							return len(harness.dnsQueries()) > 0
						}, routeTimeout, 10*time.Millisecond)
					}
				})
				if isolation {
					require.ErrorIs(t, err, R.ErrDrop)
					require.Empty(t, harness.dnsQueries(), "isolated DNS flow reached a DNS server")
					require.Empty(t, harness.outboundEvents(""), "isolated DNS flow reached an outbound")
					return
				}
				require.Contains(t, harness.dnsQueries(), expectedServer(pair)+": "+mDNS.Fqdn(query))
				resetQueries(harness)
			})
		}
	}
}

func expectedServer(pair overlayPair) string {
	if pair.to == "nb" {
		return "nb-dns"
	}
	return "local"
}

func assertDNS(t *testing.T, harness *isolationHarness, isolation bool, pair overlayPair, query string, response *mDNS.Msg, err error) {
	t.Helper()
	if isolation {
		require.NoError(t, err)
		require.NotNil(t, response, "rejected query got no answer")
		require.Equal(t, mDNS.RcodeRefused, response.Rcode)
		require.Empty(t, harness.dnsQueries(), "isolated DNS query reached a DNS server")
		require.Empty(t, harness.outboundEvents(""), "isolated DNS query reached an outbound")
		return
	}
	require.NoError(t, err)
	require.NotNil(t, response)
	require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
	require.Contains(t, harness.dnsQueries(), expectedServer(pair)+": "+mDNS.Fqdn(query))
	resetQueries(harness)
}

func resetQueries(harness *isolationHarness) {
	for _, transport := range harness.transports {
		transport.access.Lock()
		transport.queries = nil
		transport.access.Unlock()
	}
}

// TestIsolationICMPRejectForNetBird covers design 04 §2.3. nb is L4 only,
// so without the ICMP reject PreMatch returns Continue, JudgeFlow turns that
// into ActionAccept, and sing-tun's Go stack answers the echo itself
// (answerEcho): ping to an offline nb peer would "succeed". The template's
// ICMP reject turns it into ActionReject, an honest ICMP unreachable.
func TestIsolationICMPRejectForNetBird(t *testing.T) {
	tunMetadata := adapter.InboundContext{Inbound: "tun-in", InboundType: C.TypeTun}
	icmp := uint8(header.ICMPv4ProtocolNumber)

	t.Run("template", func(t *testing.T) {
		harness := newIsolationHarness(t, variantTemplate)
		for _, peer := range []netip.Addr{nbPeer, nbOfflinePeer} {
			verdict := judgeFlow(harness.router, tunMetadata, icmp, tunSource, peer, 0, []byte("echo"))
			require.Equal(t, tun.ActionReject, verdict.Action, "ping %s", peer)
		}
		require.Empty(t, harness.outboundEvents(""))

		// Not over-broad: ICMP to ts and wg peers still flows to them.
		verdict := judgeFlow(harness.router, tunMetadata, icmp, tunSource, tsPeer, 0, []byte("echo"))
		require.Equal(t, tun.ActionFlow, verdict.Action)
		require.Equal(t, []string{"l3 packet"}, harness.endpoint("ts").Events())
		verdict = judgeFlow(harness.router, tunMetadata, icmp, tunSource, wgPeer, 0, []byte("echo"))
		require.Equal(t, tun.ActionFlow, verdict.Action)
		require.Equal(t, []string{"l3 packet"}, harness.endpoint("wg").Events())
	})

	t.Run("control-without-icmp-reject", func(t *testing.T) {
		harness := newIsolationHarness(t, variantNoICMPReject)
		verdict := judgeFlow(harness.router, tunMetadata, icmp, tunSource, nbOfflinePeer, 0, []byte("echo"))
		// ActionAccept is what makes the Go stack fake the echo reply.
		require.Equal(t, tun.ActionAccept, verdict.Action)
	})
}

// TestIsolationPhoneTrafficStillRouted checks that the isolation rules only
// catch overlay ingress: the phone's own traffic (inbound tun-in) still
// reaches every overlay and direct.
func TestIsolationPhoneTrafficStillRouted(t *testing.T) {
	harness := newIsolationHarness(t, variantTemplate)
	for _, target := range []struct {
		tag         string
		destination netip.Addr
	}{
		{"nb", nbPeer},
		{"ts", tsPeer},
		{"wg", wgPeer},
		{"direct", netip.MustParseAddr("192.0.2.1")},
	} {
		t.Run(target.tag, func(t *testing.T) {
			defer resetEvents(harness)
			err := routeTCP(t, harness.router, adapter.InboundContext{
				Inbound:     "tun-in",
				InboundType: C.TypeTun,
				Source:      M.SocksaddrFrom(tunSource, 40000),
				Destination: M.SocksaddrFrom(target.destination, 443),
			})
			require.ErrorIs(t, err, errFakeEndpoint)
			require.Equal(t, []string{"dial tcp " + target.destination.String() + ":443"}, harness.endpoint(target.tag).Events())
			require.Empty(t, harness.outboundEvents(target.tag))
		})
	}
	query := "phone.company.example"
	response, err := harness.endpoint("nb").dnsRouter.Exchange(context.Background(), &mDNS.Msg{Question: []mDNS.Question{{Name: mDNS.Fqdn(query), Qtype: mDNS.TypeA, Qclass: mDNS.ClassINET}}}, adapter.DNSQueryOptions{})
	require.NoError(t, err)
	require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
	require.Equal(t, []string{"nb-dns: " + mDNS.Fqdn(query)}, harness.dnsQueries())
}
