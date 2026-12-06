//go:build with_netbird

package netbird

import (
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sagernet/sing/common/domain"

	nbdomain "github.com/netbirdio/netbird/shared/management/domain"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"
	"go4.org/netipx"
)

// Route network types in mgmProto.Route.NetworkType (route.NetworkType).
const (
	routeNetworkIPv4   = 1
	routeNetworkIPv6   = 2
	routeNetworkDomain = 3
)

// domainRoutePlaceholder is the Network management puts on domain routes.
// It is not a real destination and must never enter PreferredAddress.
var domainRoutePlaceholder = netip.MustParsePrefix("192.0.2.0/32")

// snapshotInput is everything a routeSnapshot is built from. It holds no
// client, so building is pure and unit-testable.
type snapshotInput struct {
	networkMap *mgmProto.NetworkMap
	// ownPublicKey is this peer's WireGuard public key. Routes this peer
	// serves are excluded, with every route of the same HA group.
	ownPublicKey string
	// selected holds the NetIDs the route manager has selected (the v6
	// partner of an exit node is listed as "<NetID>-v6"). nil means the
	// selection is unknown: every non-exit route counts as selected and no
	// exit node does.
	selected map[string]struct{}
	// exitNode is the configured exit node NetID (D5). An exit node route
	// enters PreferredAddress only when it is this one and it is selected.
	exitNode string
	// disableClientRoutes drops every route: only the overlay peers and the
	// resolver remain.
	disableClientRoutes bool
	// dnsAddress is NetBird's own resolver (embed.Client.DNSAddress, the
	// overlay network's last usable IP), which PreferredAddress matches so
	// that DNS sent to it goes through the endpoint. Invalid when unknown.
	dnsAddress netip.Addr
}

// domainRoute is a selected domain route, keyed by NetID in the snapshot. The
// netbird DNS server (orchestra#15) feeds its resolved addresses into the
// dynamic set.
type domainRoute struct {
	domains   []string
	keepRoute bool
}

// routeSnapshot is the immutable "belongs to NetBird" view of one network
// map and route selection (research/05 §2.7). It is swapped atomically.
type routeSnapshot struct {
	revision uint64
	serial   uint64
	// overlay holds the v4 overlay prefix and the v6 one when assigned. It
	// only tells peer addresses from routed prefixes in AllowedIps: it is
	// never matched as a whole (D10).
	overlay []netip.Prefix
	// peerAddresses holds the overlay host addresses (/32, /128) of the
	// NetBird peers in the map, online and offline.
	peerAddresses []netip.Addr
	// routes holds the selected static routes, an exit node's default
	// route included when it is configured and selected.
	routes []netip.Prefix
	// addresses is peerAddresses, the resolver address and routes.
	addresses *netipx.IPSet
	// domains matches the peer zone, custom zones, match-domain nameserver
	// groups and selected domain routes. nil when there are none.
	domains *domain.Matcher
	// domainRoutes holds the selected domain routes by NetID.
	domainRoutes map[string]domainRoute
	// primaryNameserver reports a primary nameserver group with at least
	// one nameserver: NetBird's resolver then answers every name (D6).
	primaryNameserver bool
	// hostAddresses holds this peer's overlay addresses (selfAddresses) and
	// peerAddresses, for collision detection (D10).
	hostAddresses []netip.Addr
	selfAddresses []netip.Addr
	// exitNodes holds the NetIDs of every exit node route in the map.
	exitNodes map[string]struct{}
}

func (s *routeSnapshot) containsAddress(address netip.Addr) bool {
	return s != nil && s.addresses != nil && s.addresses.Contains(address.Unmap())
}

func (s *routeSnapshot) matchDomain(name string) bool {
	if s == nil || s.domains == nil {
		return false
	}
	name = canonicalDomain(name)
	return name != "" && s.domains.Match(name)
}

// domainRouteMatch is a selected domain route a name belongs to.
type domainRouteMatch struct {
	netID     string
	keepRoute bool
}

// matchDomainRoutes returns the selected domain routes whose domains match
// name the way NetBird's DNS interceptor matches them: an entry matches the
// name exactly, "*.example.com" matches strict subdomains.
func (s *routeSnapshot) matchDomainRoutes(name string) []domainRouteMatch {
	if s == nil || len(s.domainRoutes) == 0 {
		return nil
	}
	name = canonicalDomain(name)
	if name == "" {
		return nil
	}
	var matches []domainRouteMatch
	for netID, route := range s.domainRoutes {
		for _, entry := range route.domains {
			exact, suffix, ok := routeDomainPattern(entry)
			if !ok {
				continue
			}
			if exact != "" && name == exact || suffix != "" && strings.HasSuffix(name, suffix) {
				matches = append(matches, domainRouteMatch{netID: netID, keepRoute: route.keepRoute})
				break
			}
		}
	}
	return matches
}

// buildSnapshot builds the PreferredAddress and PreferredDomain sets from a
// network map, following research/05 §2.7 and decision D10: the exact overlay
// addresses of the NetBird peers and NetBird's resolver, the selected static
// routes (minus routes this peer serves, minus exit nodes that are not the
// configured and selected one, nothing with DisableClientRoutes), and the
// domain suffixes the NetBird resolver answers for. The domain route
// placeholder 192.0.2.0/32 is never inserted.
//
// The overlay prefix itself is not preferred: preferred_by rules are
// evaluated in rule order, not by longest prefix, so a NetBird /16 inside
// 100.64.0.0/10 would capture every Tailscale peer that happens to fall into
// it. Offline peers are included: their addresses are still NetBird's, and a
// dial to them should fail in NetBird rather than leak to another outbound.
// This peer's own address is not: nothing is dialed to it through the
// endpoint (it is only used for collision detection).
func buildSnapshot(input snapshotInput) *routeSnapshot {
	networkMap := input.networkMap
	snapshot := &routeSnapshot{
		serial:       networkMap.GetSerial(),
		domainRoutes: make(map[string]domainRoute),
		exitNodes:    make(map[string]struct{}),
	}
	peerConfig := networkMap.GetPeerConfig()
	if prefix, err := netip.ParsePrefix(peerConfig.GetAddress()); err == nil {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits())
		snapshot.overlay = append(snapshot.overlay, prefix.Masked())
		snapshot.selfAddresses = append(snapshot.selfAddresses, prefix.Addr())
	}
	hasOverlayV6 := false
	if raw := peerConfig.GetAddressV6(); len(raw) > 0 {
		if prefix, err := netiputil.DecodePrefix(raw); err == nil && prefix.Addr().Is6() {
			hasOverlayV6 = true
			snapshot.overlay = append(snapshot.overlay, prefix.Masked())
			snapshot.selfAddresses = append(snapshot.selfAddresses, prefix.Addr())
		}
	}
	snapshot.hostAddresses = append(snapshot.hostAddresses, snapshot.selfAddresses...)
	for _, peers := range [][]*mgmProto.RemotePeerConfig{networkMap.GetRemotePeers(), networkMap.GetOfflinePeers()} {
		for _, remotePeer := range peers {
			for _, allowedIP := range remotePeer.GetAllowedIps() {
				prefix, err := netip.ParsePrefix(allowedIP)
				if err != nil {
					continue
				}
				address := prefix.Addr().Unmap()
				if prefix.Bits() != address.BitLen() || !prefixesContain(snapshot.overlay, address) {
					continue
				}
				if containsAddr(snapshot.selfAddresses, address) {
					continue
				}
				snapshot.peerAddresses = append(snapshot.peerAddresses, address)
			}
		}
	}
	slices.SortFunc(snapshot.peerAddresses, netip.Addr.Compare)
	snapshot.peerAddresses = slices.Compact(snapshot.peerAddresses)
	snapshot.hostAddresses = append(snapshot.hostAddresses, snapshot.peerAddresses...)
	slices.SortFunc(snapshot.hostAddresses, netip.Addr.Compare)
	snapshot.hostAddresses = slices.Compact(snapshot.hostAddresses)

	var domainNames, domainSuffixes []string
	if zone := peerZone(peerConfig.GetFqdn()); zone != "" {
		domainSuffixes = append(domainSuffixes, zone)
	}
	dnsConfig := networkMap.GetDNSConfig()
	for _, zone := range dnsConfig.GetCustomZones() {
		if name := canonicalDomain(zone.GetDomain()); name != "" {
			domainSuffixes = append(domainSuffixes, name)
		}
	}
	for _, group := range dnsConfig.GetNameServerGroups() {
		if group.GetPrimary() {
			// The primary group answers "." (D6): that is the DNS server's
			// concern (accept_default_resolvers), never a routing match.
			if len(group.GetNameServers()) > 0 {
				snapshot.primaryNameserver = true
			}
			continue
		}
		for _, name := range group.GetDomains() {
			if name = canonicalDomain(name); name != "" {
				domainSuffixes = append(domainSuffixes, name)
			}
		}
	}

	ownGroups := make(map[string]struct{})
	for _, route := range networkMap.GetRoutes() {
		if input.ownPublicKey != "" && route.GetPeer() == input.ownPublicKey {
			ownGroups[haGroupKey(route)] = struct{}{}
		}
	}
	var builder netipx.IPSetBuilder
	for _, address := range snapshot.peerAddresses {
		builder.Add(address)
	}
	if input.dnsAddress.IsValid() {
		builder.Add(input.dnsAddress.Unmap())
	}
	seenRoutes := make(map[netip.Prefix]struct{})
	for _, route := range networkMap.GetRoutes() {
		netID := route.GetNetID()
		isDomainRoute := route.GetNetworkType() == routeNetworkDomain || len(route.GetDomains()) > 0
		var prefix netip.Prefix
		if !isDomainRoute {
			var err error
			prefix, err = netip.ParsePrefix(route.GetNetwork())
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()
			if prefix.Bits() == 0 {
				snapshot.exitNodes[netID] = struct{}{}
			}
		}
		if input.disableClientRoutes {
			continue
		}
		if _, own := ownGroups[haGroupKey(route)]; own {
			continue
		}
		if isDomainRoute {
			if input.selected != nil {
				if _, selected := input.selected[netID]; !selected {
					continue
				}
			}
			existing := snapshot.domainRoutes[netID]
			for _, name := range route.GetDomains() {
				exact, suffix, ok := routeDomainPattern(name)
				if !ok {
					continue
				}
				if exact != "" {
					domainNames = append(domainNames, exact)
				} else {
					domainSuffixes = append(domainSuffixes, suffix)
				}
				if !slices.Contains(existing.domains, name) {
					existing.domains = append(existing.domains, name)
				}
			}
			existing.keepRoute = existing.keepRoute || route.GetKeepRoute()
			snapshot.domainRoutes[netID] = existing
			continue
		}
		if prefix == domainRoutePlaceholder {
			continue
		}
		if prefix.Addr().Is6() && !hasOverlayV6 {
			// NetBird programs no v6 AllowedIPs without a v6 overlay
			// address, so the tunnel could not carry this route.
			continue
		}
		if prefix.Bits() == 0 {
			if !input.isConfiguredExitNode(netID) {
				continue
			}
		} else if input.selected != nil {
			if _, selected := input.selected[netID]; !selected {
				continue
			}
		}
		if _, seen := seenRoutes[prefix]; seen {
			continue
		}
		seenRoutes[prefix] = struct{}{}
		snapshot.routes = append(snapshot.routes, prefix)
		builder.AddPrefix(prefix)
	}
	builder.RemovePrefix(domainRoutePlaceholder)
	snapshot.addresses, _ = builder.IPSet()
	slices.SortFunc(snapshot.routes, comparePrefix)
	if len(domainNames) > 0 || len(domainSuffixes) > 0 {
		snapshot.domains = domain.NewMatcher(compactStrings(domainNames), compactStrings(domainSuffixes), false)
	}
	return snapshot
}

// isConfiguredExitNode reports whether an exit node route (0.0.0.0/0, or ::/0
// paired as "<NetID>-v6") belongs to the configured exit node and the route
// manager has it selected.
func (input snapshotInput) isConfiguredExitNode(netID string) bool {
	if input.exitNode == "" || input.selected == nil {
		return false
	}
	if netID != input.exitNode && netID != input.exitNode+exitNodeV6Suffix {
		return false
	}
	_, selected := input.selected[netID]
	return selected
}

// exitNodeV6Suffix is route.V6ExitSuffix: the NetID suffix of the ::/0 route
// paired with a v4 exit node.
const exitNodeV6Suffix = "-v6"

// haGroupKey mirrors route.Route.GetHAUniqueID closely enough to group the
// routes of one network: NetID plus network or domains.
func haGroupKey(route *mgmProto.Route) string {
	if len(route.GetDomains()) > 0 {
		return route.GetNetID() + "|" + strings.Join(route.GetDomains(), ",")
	}
	return route.GetNetID() + "|" + route.GetNetwork()
}

// peerZone returns the DNS zone of this peer's FQDN ("peer.netbird.cloud" →
// "netbird.cloud").
func peerZone(fqdn string) string {
	fqdn = canonicalDomain(fqdn)
	_, zone, found := strings.Cut(fqdn, ".")
	if !found || zone == "" {
		return ""
	}
	return zone
}

// routeDomainPattern converts a domain route entry into a matcher entry the
// way NetBird's DNS interceptor matches it: "*.example.com" matches strict
// subdomains only (returned as suffix ".example.com"), any other entry
// matches exactly (returned as exact).
func routeDomainPattern(name string) (exact string, suffix string, ok bool) {
	name = canonicalDomain(name)
	if name == "" {
		return "", "", false
	}
	if base, wildcard := strings.CutPrefix(name, "*."); wildcard {
		if base == "" {
			return "", "", false
		}
		return "", "." + base, true
	}
	return name, "", true
}

// canonicalDomain lowercases a domain, drops the trailing dot and converts it
// to punycode as NetBird does. It returns "" for names it cannot convert.
func canonicalDomain(name string) string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return ""
	}
	wildcard := strings.HasPrefix(name, "*.")
	if wildcard {
		name = name[2:]
	}
	if isASCII(name) {
		name = strings.ToLower(name)
	} else {
		converted, err := nbdomain.FromString(name)
		if err != nil {
			return ""
		}
		name = converted.PunycodeString()
	}
	if wildcard {
		name = "*." + name
	}
	return name
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func prefixesContain(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func compactStrings(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}
