//go:build with_netbird

package netbird

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

// tailnetAddressLookup is implemented by the tailscale endpoint. found reports
// whether address is the exact tailnet address of a node (this one included)
// or an exact host route; self reports whether it is this node's own address.
type tailnetAddressLookup interface {
	LookupNodeAddress(address netip.Addr) (found bool, self bool)
}

// overlayCollision is an address that NetBird and a tailscale endpoint both
// claim exactly (decision D10).
type overlayCollision struct {
	tailscaleTag string
	address      netip.Addr
	// netbirdSelf and tailscaleSelf report whether the address is this
	// device's own address on that overlay.
	netbirdSelf   bool
	tailscaleSelf bool
}

// tailscaleEndpoint is one tailscale endpoint of the box, as seen by the
// collision check.
type tailscaleEndpoint struct {
	tag    string
	lookup func(address netip.Addr) (found bool, self bool)
}

// tailscaleEndpoints returns the tailscale endpoints of the box. It prefers
// the endpoint's exact node-address lookup; an endpoint without it is checked
// through PreferredAddress, which also matches its subnet routes.
func tailscaleEndpoints(manager adapter.EndpointManager) []tailscaleEndpoint {
	if manager == nil {
		return nil
	}
	var endpoints []tailscaleEndpoint
	for _, endpoint := range manager.Endpoints() {
		if endpoint.Type() != C.TypeTailscale {
			continue
		}
		switch typed := endpoint.(type) {
		case tailnetAddressLookup:
			endpoints = append(endpoints, tailscaleEndpoint{endpoint.Tag(), typed.LookupNodeAddress})
		case adapter.OutboundWithPreferredRoutes:
			endpoints = append(endpoints, tailscaleEndpoint{endpoint.Tag(), func(address netip.Addr) (bool, bool) {
				return typed.PreferredAddress(nil, address), false
			}})
		}
	}
	return endpoints
}

// findCollisions checks every NetBird overlay host address (this peer's and
// every peer's) against the tailscale endpoints. Different hosts inside the
// same CGNAT range do not collide: tailscale's exact per-node match and the
// NetBird prefix are told apart by the user's rule order and prefix length.
// Only an identical address is unresolvable at L3.
func findCollisions(snapshot *routeSnapshot, endpoints []tailscaleEndpoint) []overlayCollision {
	if snapshot == nil || len(endpoints) == 0 {
		return nil
	}
	var collisions []overlayCollision
	for _, endpoint := range endpoints {
		for _, address := range snapshot.hostAddresses {
			found, self := endpoint.lookup(address)
			if !found {
				continue
			}
			collisions = append(collisions, overlayCollision{
				tailscaleTag:  endpoint.tag,
				address:       address,
				netbirdSelf:   containsAddr(snapshot.selfAddresses, address),
				tailscaleSelf: self,
			})
		}
	}
	return collisions
}

// collisionWarning formats collisions for CollisionWarning and the log. It is
// empty when there are none.
func collisionWarning(collisions []overlayCollision) string {
	if len(collisions) == 0 {
		return ""
	}
	byTag := make(map[string][]string)
	var tags []string
	var selfCollision bool
	for _, collision := range collisions {
		if _, loaded := byTag[collision.tailscaleTag]; !loaded {
			tags = append(tags, collision.tailscaleTag)
		}
		name := collision.address.String()
		if collision.netbirdSelf && collision.tailscaleSelf {
			name += " (this device on both)"
			selfCollision = true
		}
		byTag[collision.tailscaleTag] = append(byTag[collision.tailscaleTag], name)
	}
	var parts []string
	for _, tag := range tags {
		parts = append(parts, "tailscale ["+tag+"]: "+strings.Join(byTag[tag], ", "))
	}
	message := "netbird and tailscale both use the same overlay addresses (" + strings.Join(parts, "; ") + "); traffic to them goes to netbird when its preferred_by rule comes first. Exclude the NetBird range from the tailnet's IP pool to resolve it"
	if selfCollision {
		message += "; this device has the same address on both overlays, re-address one of them"
	}
	return message
}

func containsAddr(addresses []netip.Addr, address netip.Addr) bool {
	for _, existing := range addresses {
		if existing == address {
			return true
		}
	}
	return false
}
