//go:build with_netbird

package netbird

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/stretchr/testify/require"
)

// testResolverAddress stands in for NetBird's resolver (embed DNSAddress).
var testResolverAddress = netip.MustParseAddrPort("100.92.255.254:53")

// fakeResolver is an in-process DNS server playing NetBird's in-memory
// resolver. The fake dialer connects the transport's UDP and TCP dials for
// testResolverAddress to it.
type fakeResolver struct {
	udpAddr string
	tcpAddr string

	access  sync.Mutex
	queries []string // "udp name" / "tcp name"
	dials   []string // network of each dial

	dropOnce atomic.Bool
	answers  atomic.Pointer[[]string] // A/AAAA contents for routed names
}

func startFakeResolver(t *testing.T) *fakeResolver {
	t.Helper()
	resolver := &fakeResolver{}
	resolver.setAnswers("10.99.0.5", "fd00:99::5")
	handler := mDNS.HandlerFunc(resolver.serve)
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	udpServer := &mDNS.Server{PacketConn: packetConn, Handler: handler}
	tcpServer := &mDNS.Server{Listener: listener, Handler: handler}
	var started sync.WaitGroup
	started.Add(2)
	udpServer.NotifyStartedFunc = started.Done
	tcpServer.NotifyStartedFunc = started.Done
	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	started.Wait()
	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})
	resolver.udpAddr = packetConn.LocalAddr().String()
	resolver.tcpAddr = listener.Addr().String()
	return resolver
}

func (r *fakeResolver) setAnswers(contents ...string) {
	r.answers.Store(&contents)
}

func (r *fakeResolver) serve(writer mDNS.ResponseWriter, request *mDNS.Msg) {
	network := writer.RemoteAddr().Network()
	name := request.Question[0].Name
	r.access.Lock()
	r.queries = append(r.queries, network+" "+name)
	r.access.Unlock()
	response := new(mDNS.Msg)
	response.SetReply(request)
	switch name {
	case "peer.netbird.cloud.":
		response.Answer = append(response.Answer, testRecord(name, "100.92.1.1"))
	case "big.netbird.cloud.":
		if network == "udp" {
			response.Truncated = true
		} else {
			for i := 1; i <= 40; i++ {
				response.Answer = append(response.Answer, testRecord(name, netip.AddrFrom4([4]byte{100, 92, 2, byte(i)}).String()))
			}
		}
	case "lossy.netbird.cloud.":
		if network == "udp" && r.dropOnce.CompareAndSwap(true, false) {
			return
		}
		response.Answer = append(response.Answer, testRecord(name, "100.92.1.3"))
	case "silent.netbird.cloud.":
		return
	case "app.routed.example.", "other.example.":
		for _, content := range *r.answers.Load() {
			response.Answer = append(response.Answer, testRecord(name, content))
		}
	default:
		response.Rcode = mDNS.RcodeRefused
	}
	_ = writer.WriteMsg(response)
}

func (r *fakeResolver) queryLog() []string {
	r.access.Lock()
	defer r.access.Unlock()
	return append([]string(nil), r.queries...)
}

func (r *fakeResolver) dialLog() []string {
	r.access.Lock()
	defer r.access.Unlock()
	return append([]string(nil), r.dials...)
}

func (r *fakeResolver) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.AddrPort() != testResolverAddress {
		return nil, net.UnknownNetworkError("unexpected destination " + destination.String())
	}
	r.access.Lock()
	r.dials = append(r.dials, network)
	r.access.Unlock()
	var dialer net.Dialer
	switch N.NetworkName(network) {
	case N.NetworkUDP:
		return dialer.DialContext(ctx, "udp", r.udpAddr)
	case N.NetworkTCP:
		return dialer.DialContext(ctx, "tcp", r.tcpAddr)
	}
	return nil, net.UnknownNetworkError(network)
}

func (r *fakeResolver) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.UnknownNetworkError("udp")
}

func testRecord(name string, content string) mDNS.RR {
	address := netip.MustParseAddr(content)
	header := mDNS.RR_Header{Name: name, Class: mDNS.ClassINET, Ttl: 60}
	if address.Is4() {
		header.Rrtype = mDNS.TypeA
		return &mDNS.A{Hdr: header, A: address.AsSlice()}
	}
	header.Rrtype = mDNS.TypeAAAA
	return &mDNS.AAAA{Hdr: header, AAAA: address.AsSlice()}
}

// newTestDNSTransport binds a transport to endpoint and the fake resolver,
// as Start does with a connected endpoint.
func newTestDNSTransport(t *testing.T, endpoint *Endpoint, resolver *fakeResolver) *DNSTransport {
	t.Helper()
	transport := &DNSTransport{
		TransportAdapter: dns.NewTransportAdapter(C.DNSTypeNetBird, "nb-dns", nil),
		ctx:              context.Background(),
		logger:           debugLogger(t),
		endpointTag:      "nb",
		endpoint:         endpoint,
		dialer:           resolver,
		resolverAddress: func() (netip.AddrPort, uint64, error) {
			return testResolverAddress, 1, nil
		},
	}
	t.Cleanup(func() { require.NoError(t, transport.close()) })
	return transport
}

func query(name string, qtype uint16) *mDNS.Msg {
	message := new(mDNS.Msg)
	message.SetQuestion(name, qtype)
	return message
}

func answerAddresses(response *mDNS.Msg) []string {
	var addresses []string
	for _, record := range response.Answer {
		switch record := record.(type) {
		case *mDNS.A:
			addresses = append(addresses, record.A.String())
		case *mDNS.AAAA:
			addresses = append(addresses, record.AAAA.String())
		}
	}
	return addresses
}

func TestDNSExchangeUDP(t *testing.T) {
	t.Parallel()
	resolver := startFakeResolver(t)
	transport := newTestDNSTransport(t, &Endpoint{}, resolver)
	response, err := transport.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.NoError(t, err)
	require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
	require.Equal(t, []string{"100.92.1.1"}, answerAddresses(response))
	require.Equal(t, []string{"udp peer.netbird.cloud."}, resolver.queryLog())
	require.NotContains(t, resolver.dialLog(), N.NetworkTCP)

	// ExchangeAsync goes the same way.
	done := make(chan struct{})
	transport.ExchangeAsync(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA), func(response *mDNS.Msg, err error) {
		defer close(done)
		require.NoError(t, err)
		require.Equal(t, []string{"100.92.1.1"}, answerAddresses(response))
	})
	<-done
}

func TestDNSTruncatedFallsBackToTCP(t *testing.T) {
	t.Parallel()
	resolver := startFakeResolver(t)
	transport := newTestDNSTransport(t, &Endpoint{}, resolver)
	response, err := transport.Exchange(context.Background(), query("big.netbird.cloud.", mDNS.TypeA))
	require.NoError(t, err)
	require.False(t, response.Truncated)
	require.Len(t, response.Answer, 40)
	require.Equal(t, []string{"udp big.netbird.cloud.", "tcp big.netbird.cloud."}, resolver.queryLog())
	require.Contains(t, resolver.dialLog(), N.NetworkTCP)
}

func TestDNSRefusedPassthrough(t *testing.T) {
	t.Parallel()
	resolver := startFakeResolver(t)
	transport := newTestDNSTransport(t, &Endpoint{}, resolver)
	response, err := transport.Exchange(context.Background(), query("example.com.", mDNS.TypeA))
	require.NoError(t, err, "REFUSED is an answer, not a transport error")
	require.Equal(t, mDNS.RcodeRefused, response.Rcode)
	// Exactly one query: no retry, no fallback, no loop.
	require.Equal(t, []string{"udp example.com."}, resolver.queryLog())
}

func TestDNSInvalidQuery(t *testing.T) {
	t.Parallel()
	transport := newTestDNSTransport(t, &Endpoint{}, startFakeResolver(t))
	_, err := transport.Exchange(context.Background(), new(mDNS.Msg))
	require.Error(t, err)
}

// The timing tests change the package-level attempt timeout, so they do not
// run in parallel.
func TestDNSTimeoutAndRetry(t *testing.T) {
	oldTimeout := dnsAttemptTimeout
	dnsAttemptTimeout = 300 * time.Millisecond
	t.Cleanup(func() { dnsAttemptTimeout = oldTimeout })

	t.Run("lost datagram is retried", func(t *testing.T) {
		resolver := startFakeResolver(t)
		resolver.dropOnce.Store(true)
		transport := newTestDNSTransport(t, &Endpoint{}, resolver)
		response, err := transport.Exchange(context.Background(), query("lossy.netbird.cloud.", mDNS.TypeA))
		require.NoError(t, err)
		require.Equal(t, []string{"100.92.1.3"}, answerAddresses(response))
		require.Equal(t, []string{"udp lossy.netbird.cloud.", "udp lossy.netbird.cloud."}, resolver.queryLog())
	})

	t.Run("silent resolver fails after the attempts", func(t *testing.T) {
		resolver := startFakeResolver(t)
		transport := newTestDNSTransport(t, &Endpoint{}, resolver)
		startedAt := time.Now()
		_, err := transport.Exchange(context.Background(), query("silent.netbird.cloud.", mDNS.TypeA))
		require.Error(t, err)
		elapsed := time.Since(startedAt)
		require.Less(t, elapsed, 2*time.Second)
		require.Len(t, resolver.queryLog(), dnsMaxAttempts)
	})

	t.Run("query deadline wins", func(t *testing.T) {
		resolver := startFakeResolver(t)
		transport := newTestDNSTransport(t, &Endpoint{}, resolver)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		startedAt := time.Now()
		_, err := transport.Exchange(ctx, query("silent.netbird.cloud.", mDNS.TypeA))
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Less(t, time.Since(startedAt), time.Second)
		require.Len(t, resolver.queryLog(), 1)
	})
}

func TestDNSNotConnected(t *testing.T) {
	t.Parallel()
	endpoint := &Endpoint{state: stateHolder{state: StateConnecting}}
	transport := newTestDNSTransport(t, endpoint, startFakeResolver(t))
	transport.resolverAddress = endpoint.dnsResolverAddress
	transport.dialer = resolverDialer{endpoint}
	_, err := transport.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.ErrorContains(t, err, "netbird endpoint not connected (Connecting)")

	endpoint.setState(StateNeedsLogin, nil)
	_, err = transport.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.ErrorContains(t, err, "NeedsLogin")

	// A transport that never started has no resolver.
	unstarted := &DNSTransport{TransportAdapter: dns.NewTransportAdapter(C.DNSTypeNetBird, "nb-dns", nil), logger: testLogger()}
	_, err = unstarted.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.Error(t, err)
	require.False(t, unstarted.PreferredDomain("peer.netbird.cloud."))
}

func TestDNSClosed(t *testing.T) {
	t.Parallel()
	transport := newTestDNSTransport(t, &Endpoint{}, startFakeResolver(t))
	_, err := transport.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.NoError(t, err)
	require.NoError(t, transport.close())
	_, err = transport.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.Error(t, err)
}

func TestDNSResolverFollowsSession(t *testing.T) {
	t.Parallel()
	resolver := startFakeResolver(t)
	transport := newTestDNSTransport(t, &Endpoint{}, resolver)
	var generation atomic.Uint64
	generation.Store(1)
	transport.resolverAddress = func() (netip.AddrPort, uint64, error) {
		return testResolverAddress, generation.Load(), nil
	}
	first, err := transport.currentResolver()
	require.NoError(t, err)
	again, err := transport.currentResolver()
	require.NoError(t, err)
	require.Same(t, first, again)
	generation.Store(2)
	next, err := transport.currentResolver()
	require.NoError(t, err)
	require.NotSame(t, first, next, "a new client session gets a new resolver connection")
	_, err = transport.Exchange(context.Background(), query("peer.netbird.cloud.", mDNS.TypeA))
	require.NoError(t, err)
}

func primaryNetworkMap(t *testing.T, routes ...*mgmProto.Route) *mgmProto.NetworkMap {
	networkMap := testNetworkMap(t, routes...)
	networkMap.DNSConfig.NameServerGroups[0].NameServers = []*mgmProto.NameServer{{IP: "10.0.0.53", NSType: 1, Port: 53}}
	return networkMap
}

func TestDNSPreferredDomain(t *testing.T) {
	t.Parallel()
	netBirdNames := []string{
		"peer.netbird.cloud.",            // peer zone
		"host.corp.internal.",            // custom zone
		"db.match.example.org.",          // match-domain nameserver group
		"app.routed.example.",            // domain route (wildcard)
		"exact.example.net.",             // domain route (exact)
		"netbird.cloud.",                 // zone apex
		"PEER.NetBird.Cloud.",            // case
		"x.y.match.example.org",          // without the trailing dot
		"deep.app.routed.example.",       // wildcard is any depth
		"primary-only.example.",          // only a domain of the primary group
		"example.com.",                   // public
		"routed.example.",                // wildcard matches strict subdomains only
		"sub.exact.example.net.",         // exact route entries do not match subdomains
		"ts-host.tailnet-1234.ts.net.",   // another overlay
		"single-label.",                  // search domains are not expanded
		"in-addr.arpa.",                  // reverse zones are not claimed
		"netbird.cloud.evil.example.",    // suffix trick
		"notnetbird.cloud.",              // label boundary
		"match.example.org.example.com.", // label boundary
	}
	expectedOwn := map[string]bool{
		"peer.netbird.cloud.":      true,
		"host.corp.internal.":      true,
		"db.match.example.org.":    true,
		"app.routed.example.":      true,
		"exact.example.net.":       true,
		"netbird.cloud.":           true,
		"PEER.NetBird.Cloud.":      true,
		"x.y.match.example.org":    true,
		"deep.app.routed.example.": true,
	}
	routes := []*mgmProto.Route{domainRouteOf("dr", false, "*.routed.example", "exact.example.net")}

	for _, testCase := range []struct {
		name                   string
		networkMap             *mgmProto.NetworkMap
		acceptDefaultResolvers bool
		routeAll               bool
	}{
		{name: "default, no primary", networkMap: testNetworkMap(t, routes...)},
		{name: "default, primary present", networkMap: primaryNetworkMap(t, routes...)},
		{name: "accept_default_resolvers, no primary", networkMap: testNetworkMap(t, routes...), acceptDefaultResolvers: true},
		{name: "accept_default_resolvers, primary present", networkMap: primaryNetworkMap(t, routes...), acceptDefaultResolvers: true, routeAll: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			endpoint := &Endpoint{acceptDefaultResolvers: testCase.acceptDefaultResolvers}
			transport := newTestDNSTransport(t, endpoint, startFakeResolver(t))
			for _, name := range netBirdNames {
				require.False(t, transport.PreferredDomain(name), "no network map yet: %s", name)
			}
			endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{networkMap: testCase.networkMap}))
			for _, name := range netBirdNames {
				expected := expectedOwn[name] || testCase.routeAll
				require.Equal(t, expected, transport.PreferredDomain(name), name)
			}
		})
	}

	// A primary group without nameservers does not route everything.
	endpoint := &Endpoint{acceptDefaultResolvers: true}
	transport := newTestDNSTransport(t, endpoint, startFakeResolver(t))
	endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{networkMap: testNetworkMap(t)}))
	require.False(t, transport.PreferredDomain("example.com."))
}

func TestDNSDomainRouteCapture(t *testing.T) {
	t.Parallel()
	routed := netip.MustParseAddr("10.99.0.5")
	routedV6 := netip.MustParseAddr("fd00:99::5")

	t.Run("answers are preferred before the reply returns", func(t *testing.T) {
		resolver := startFakeResolver(t)
		endpoint := &Endpoint{}
		transport := newTestDNSTransport(t, endpoint, resolver)
		endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{networkMap: testNetworkMap(t, domainRouteOf("dr", false, "*.routed.example"))}))
		require.False(t, endpoint.PreferredAddress(nil, routed))

		response, err := transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		require.Equal(t, []string{"10.99.0.5", "fd00:99::5"}, answerAddresses(response))
		// No waiting: the capture happened before Exchange returned.
		require.True(t, endpoint.PreferredAddress(nil, routed))
		require.True(t, endpoint.PreferredAddress(nil, routedV6))

		// keepRoute false: the next answer replaces the name's addresses.
		resolver.setAnswers("10.99.0.6")
		_, err = transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		require.False(t, endpoint.PreferredAddress(nil, routed))
		require.True(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("10.99.0.6")))

		// An answer without addresses changes nothing (as in NetBird).
		resolver.setAnswers()
		_, err = transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeAAAA))
		require.NoError(t, err)
		require.True(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("10.99.0.6")))

		// The placeholder is never added, even when an answer carries it.
		resolver.setAnswers("192.0.2.0", "10.99.0.7")
		_, err = transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		require.False(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("192.0.2.0")))
		require.True(t, endpoint.PreferredAddress(nil, netip.MustParseAddr("10.99.0.7")))
	})

	t.Run("keepRoute accumulates", func(t *testing.T) {
		resolver := startFakeResolver(t)
		endpoint := &Endpoint{}
		transport := newTestDNSTransport(t, endpoint, resolver)
		endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{networkMap: testNetworkMap(t, domainRouteOf("keep", true, "app.routed.example"))}))
		_, err := transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		resolver.setAnswers("10.99.0.6")
		_, err = transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		for _, address := range []netip.Addr{routed, routedV6, netip.MustParseAddr("10.99.0.6")} {
			require.True(t, endpoint.PreferredAddress(nil, address), address)
		}
	})

	t.Run("other names and failed answers are not captured", func(t *testing.T) {
		resolver := startFakeResolver(t)
		endpoint := &Endpoint{}
		transport := newTestDNSTransport(t, endpoint, resolver)
		endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{networkMap: testNetworkMap(t, domainRouteOf("dr", false, "app.routed.example"))}))
		// other.example answers with the same addresses but is no route domain.
		_, err := transport.Exchange(context.Background(), query("other.example.", mDNS.TypeA))
		require.NoError(t, err)
		require.False(t, endpoint.PreferredAddress(nil, routed))
		// A route that is not selected is not in the snapshot.
		endpoint.routes.snapshot.Store(buildSnapshot(snapshotInput{
			networkMap: testNetworkMap(t, domainRouteOf("dr", false, "app.routed.example")),
			selected:   selection(),
		}))
		_, err = transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		require.False(t, endpoint.PreferredAddress(nil, routed))
		// No network map at all.
		endpoint.routes.snapshot.Store(nil)
		_, err = transport.Exchange(context.Background(), query("app.routed.example.", mDNS.TypeA))
		require.NoError(t, err)
		require.False(t, endpoint.PreferredAddress(nil, routed))
	})
}

func TestMatchDomainRoutes(t *testing.T) {
	t.Parallel()
	snapshot := buildSnapshot(snapshotInput{networkMap: testNetworkMap(t,
		domainRouteOf("wild", false, "*.cdn.example.com"),
		domainRouteOf("exact", true, "api.example.com", "*.cdn.example.com"),
	)})
	netIDs := func(name string) map[string]bool {
		result := make(map[string]bool)
		for _, match := range snapshot.matchDomainRoutes(name) {
			result[match.netID] = match.keepRoute
		}
		return result
	}
	require.Equal(t, map[string]bool{"wild": false, "exact": true}, netIDs("img.cdn.example.com."))
	require.Equal(t, map[string]bool{"exact": true}, netIDs("API.example.com"))
	require.Empty(t, netIDs("cdn.example.com."))
	require.Empty(t, netIDs("www.api.example.com."))
	require.Empty(t, netIDs(""))
	require.Nil(t, (*routeSnapshot)(nil).matchDomainRoutes("api.example.com"))
}

func TestDNSTransportBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, err := NewDNSTransport(ctx, testLogger(), "nb-dns", optionNetBirdDNS(""))
	require.ErrorContains(t, err, "missing endpoint tag")

	endpoint := &Endpoint{}
	manager := &bindingEndpointManager{endpoints: map[string]adapter.Endpoint{"nb": endpoint, "other": &otherEndpoint{}}}
	newTransport := func(tag string, endpointTag string) *DNSTransport {
		rawTransport, err := NewDNSTransport(ctx, testLogger(), tag, optionNetBirdDNS(endpointTag))
		require.NoError(t, err)
		transport := rawTransport.(*DNSTransport)
		transport.endpointManager = manager
		return transport
	}
	scope := adapter.NewScope(ctx, testLogger())
	first := newTransport("nb-dns", "nb")
	require.NoError(t, first.Start(adapter.StartStateInitialize, scope))
	require.Same(t, endpoint, first.endpoint)
	references, _ := first.References()
	require.Equal(t, []string{"nb"}, references)

	second := newTransport("nb-dns-2", "nb")
	require.ErrorContains(t, second.Start(adapter.StartStateInitialize, adapter.NewScope(ctx, testLogger())), "only one DNS server")
	require.ErrorContains(t, newTransport("x", "missing").Start(adapter.StartStateInitialize, adapter.NewScope(ctx, testLogger())), "endpoint not found")
	require.ErrorContains(t, newTransport("y", "other").Start(adapter.StartStateInitialize, adapter.NewScope(ctx, testLogger())), "is not NetBird")

	// Closing releases the slot.
	require.NoError(t, scope.Close())
	require.NoError(t, second.Start(adapter.StartStateInitialize, adapter.NewScope(ctx, testLogger())))
}

func optionNetBirdDNS(endpointTag string) option.NetBirdDNSServerOptions {
	return option.NetBirdDNSServerOptions{Endpoint: endpointTag}
}

type bindingEndpointManager struct {
	adapter.EndpointManager
	endpoints map[string]adapter.Endpoint
}

func (m *bindingEndpointManager) Get(tag string) (adapter.Endpoint, bool) {
	endpoint, loaded := m.endpoints[tag]
	return endpoint, loaded
}

// debugLogger formats every debug message (a NOP logger would not).
func debugLogger(t *testing.T) log.ContextLogger {
	t.Helper()
	factory, err := log.New(log.Options{Context: context.Background(), Options: option.LogOptions{Level: "trace"}, DefaultWriter: io.Discard, BaseTime: time.Now()})
	require.NoError(t, err)
	return factory.NewLogger("dns/netbird[nb-dns]")
}
