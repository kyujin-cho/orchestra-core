//go:build with_netbird

package netbird

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/netbirdio/netbird/client/embed"
)

var _ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)

// collisionRecheckInterval throttles the collision check between network map
// changes: a tailscale endpoint that starts or changes after NetBird's last
// map is noticed on the next status tick after this long.
var collisionRecheckInterval = 30 * time.Second

// routeState is the network map sync state (orchestra#11): the published
// snapshot, the dynamic domain-route addresses and the collision warning.
type routeState struct {
	snapshot  atomic.Pointer[routeSnapshot]
	dynamic   dynamicAddresses
	collision atomic.Pointer[string]
	// forceSync makes the next sync apply the exit node policy and rebuild
	// the snapshot, after SetExitNode.
	forceSync atomic.Bool
	// The fields below are owned by the serve goroutine.
	revision         uint64
	selectionKey     string
	exitNodeWarning  string
	lastCollision    time.Time
	lastCollisionLog string
}

// PreferredAddress reports whether address belongs to NetBird: the exact
// overlay address of a NetBird peer in the network map (not the whole overlay
// prefix, see decision D10), NetBird's resolver address, the selected static
// routes (an exit node's default route only when it is the
// configured exit_node and selected, D5), and the addresses NetBird's resolver
// returned for selected domain routes. It never matches 192.0.2.0/32.
func (e *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	address = address.Unmap()
	return e.routes.snapshot.Load().containsAddress(address) || e.routes.dynamic.contains(address)
}

// PreferredDomain reports whether name is answered by NetBird's resolver: the
// peer zone, custom zones, the domains of match-domain nameserver groups and
// of selected domain routes ("*.example.com" matching strict subdomains).
func (e *Endpoint) PreferredDomain(metadata *adapter.InboundContext, name string) bool {
	return e.routes.snapshot.Load().matchDomain(name)
}

// AddDynamicAddresses records the addresses NetBird's resolver returned for
// name, a domain of the domain route netID, so that PreferredAddress matches
// them (for the netbird DNS server, orchestra#15). With keepRoute false the
// addresses replace the ones recorded earlier for name; with keepRoute true
// they accumulate. There is no TTL expiry, as in NetBird: the addresses of a
// route are dropped when the route leaves the network map or the selection.
// It returns false and records nothing when netID is not a selected domain
// route of the current network map.
func (e *Endpoint) AddDynamicAddresses(netID string, name string, addresses []netip.Addr, keepRoute bool) bool {
	snapshot := e.routes.snapshot.Load()
	if snapshot == nil {
		return false
	}
	if _, loaded := snapshot.domainRoutes[netID]; !loaded {
		return false
	}
	e.routes.dynamic.update(netID, canonicalDomain(name), addresses, keepRoute)
	return true
}

// CollisionWarning describes the overlay addresses NetBird shares exactly
// with a tailscale endpoint of the same box (decision D10), or is empty.
// NetBird wins for such an address as long as the route rule with
// preferred_by NetBird comes before the tailscale one, which is the user's
// configuration; the warning tells them.
func (e *Endpoint) CollisionWarning() string {
	warning := e.routes.collision.Load()
	if warning == nil {
		return ""
	}
	return *warning
}

// Routes lists the routes management offers to this peer and their
// selection, for status display.
func (e *Endpoint) Routes() ([]embed.RouteInfo, error) {
	client, err := e.connectedClient()
	if err != nil {
		return nil, err
	}
	return client.Routes()
}

// LocalAddress returns this peer's overlay address with its prefix length
// (for example "100.92.17.5/16"), or "" when the endpoint is not connected.
func (e *Endpoint) LocalAddress() string {
	client, err := e.connectedClient()
	if err != nil {
		return ""
	}
	return client.CachedStatus().LocalPeerState.IP
}

// syncRoutes runs on every status tick while the client is up. On a new
// network map revision it applies the exit node policy and rebuilds the
// snapshot; it also rebuilds when the route selection changed. It is cheap
// when neither changed: one atomic load and one copy of the selection.
func (e *Endpoint) syncRoutes(client *embed.Client) {
	state := &e.routes
	revision := client.NetworkMapRevision()
	forced := state.forceSync.Swap(false)
	revisionChanged := forced || revision != 0 && revision != state.revision
	if revisionChanged {
		e.applyExitNodePolicy(client)
	}
	selected, selectionKnown := e.selectedRoutes(client)
	current := state.snapshot.Load()
	if selectionKnown && current != nil && e.hasStrayExitNode(current, selected) {
		// An exit node was auto-applied after our last pass (a new exit
		// node, or management changed its auto-apply flag).
		e.applyExitNodePolicy(client)
		selected, selectionKnown = e.selectedRoutes(client)
	}
	selectionKey := selectionKeyOf(selected, selectionKnown)
	if !revisionChanged && selectionKey == state.selectionKey && current != nil {
		if time.Since(state.lastCollision) >= collisionRecheckInterval {
			e.checkCollisions(current)
		}
		return
	}
	networkMap, _, err := client.LatestNetworkMap()
	if err != nil {
		if !errors.Is(err, embed.ErrNoNetworkMap) {
			e.logger.Debug("read netbird network map: ", err)
		}
		return
	}
	input := snapshotInput{
		networkMap:          networkMap,
		ownPublicKey:        client.CachedStatus().LocalPeerState.PubKey,
		exitNode:            e.configuredExitNode(),
		disableClientRoutes: e.disableClientRoutes,
	}
	if dnsAddress, loaded := client.DNSAddress(); loaded {
		input.dnsAddress = dnsAddress.Addr()
	}
	if selectionKnown {
		input.selected = selected
	}
	snapshot := buildSnapshot(input)
	snapshot.revision = revision
	state.snapshot.Store(snapshot)
	state.dynamic.prune(snapshot.domainRoutes)
	state.revision = revision
	state.selectionKey = selectionKey
	e.logger.Debug("netbird routes updated: ", len(snapshot.peerAddresses), " peer addresses in [", joinPrefixes(snapshot.overlay), "], resolver ", input.dnsAddress.String(), ", routes [", joinPrefixes(snapshot.routes), "], domain routes ", len(snapshot.domainRoutes))
	e.checkCollisions(snapshot)
}

// applyExitNodePolicy enforces decision D5: no exit node unless exit_node is
// configured, in which case that one is selected. NetBird auto-applies exit
// nodes management marks for it, so this runs after connecting and on every
// new network map.
func (e *Endpoint) applyExitNodePolicy(client *embed.Client) {
	var warning string
	if exitNode := e.configuredExitNode(); exitNode != "" {
		err := client.SelectExitNode(exitNode)
		if err == nil {
			e.setExitNodeWarning("")
			return
		}
		if errors.Is(err, embed.ErrNotExitNode) {
			warning = "exit node " + exitNode + " is not an exit node offered to this peer, using no exit node"
		} else {
			warning = "select exit node " + exitNode + ": " + err.Error()
		}
	}
	e.setExitNodeWarning(warning)
	err := client.DeselectAllExitNodes()
	if err != nil && !errors.Is(err, embed.ErrRoutesUnavailable) {
		e.logger.Warn("deselect netbird exit nodes: ", err)
	}
}

// setExitNodeWarning logs warning once per change, so a missing exit node is
// reported clearly without repeating on every network map.
func (e *Endpoint) setExitNodeWarning(warning string) {
	if warning == e.routes.exitNodeWarning {
		return
	}
	e.routes.exitNodeWarning = warning
	if warning != "" {
		e.logger.Warn(warning)
	}
}

// hasStrayExitNode reports whether the route manager has an exit node selected
// that is not the configured one.
func (e *Endpoint) hasStrayExitNode(snapshot *routeSnapshot, selected map[string]struct{}) bool {
	exitNode := e.configuredExitNode()
	for netID := range snapshot.exitNodes {
		if _, isSelected := selected[netID]; !isSelected {
			continue
		}
		if exitNode == "" || netID != exitNode && netID != exitNode+exitNodeV6Suffix {
			return true
		}
	}
	return false
}

func (e *Endpoint) selectedRoutes(client *embed.Client) (map[string]struct{}, bool) {
	ids, err := client.SelectedRoutes()
	if err != nil {
		return nil, false
	}
	selected := make(map[string]struct{}, len(ids))
	for id := range ids {
		selected[string(id.NetID())] = struct{}{}
	}
	return selected, true
}

func selectionKeyOf(selected map[string]struct{}, known bool) string {
	if !known {
		return "\x00unknown"
	}
	keys := make([]string, 0, len(selected))
	for netID := range selected {
		keys = append(keys, netID)
	}
	slices.Sort(keys)
	return strings.Join(keys, "\x00")
}

// checkCollisions compares the snapshot's overlay host addresses with the
// box's tailscale endpoints (decision D10) and publishes the warning.
func (e *Endpoint) checkCollisions(snapshot *routeSnapshot) {
	state := &e.routes
	state.lastCollision = time.Now()
	warning := collisionWarning(findCollisions(snapshot, tailscaleEndpoints(e.endpointManager)))
	if warning == "" {
		state.collision.Store(nil)
	} else {
		state.collision.Store(&warning)
	}
	if warning == state.lastCollisionLog {
		return
	}
	state.lastCollisionLog = warning
	if warning != "" {
		e.logger.Warn(warning)
	} else {
		e.logger.Info("netbird and tailscale overlay addresses no longer collide")
	}
}

// resetRoutes clears the published sets when the endpoint closes.
func (e *Endpoint) resetRoutes() {
	e.routes.snapshot.Store(nil)
	e.routes.dynamic.reset()
	e.routes.collision.Store(nil)
}

func joinPrefixes(prefixes []netip.Prefix) string {
	values := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		values = append(values, prefix.String())
	}
	return strings.Join(values, ", ")
}
