//go:build with_netbird

package netbird

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"go4.org/netipx"
)

// dynamicAddresses is the domain-route IP set (research/05 §2.4): addresses
// NetBird's resolver returned for the domains of a domain route. The netbird
// DNS server (orchestra#15) fills it through Endpoint.AddDynamicAddresses;
// lookups read an IPSet that is rebuilt on every change and swapped
// atomically.
//
// Expiry follows NetBird, not DNS TTLs, which NetBird ignores:
//   - keepRoute false: each answer for a name replaces that name's earlier
//     addresses (an address the new answer omits is dropped);
//   - keepRoute true: addresses accumulate for as long as the route exists;
//   - a route that leaves the network map (or is deselected, or served by
//     this peer, or all routes with disable_client_routes) loses all of its
//     addresses on the next snapshot (prune).
type dynamicAddresses struct {
	access sync.Mutex
	// routes maps a domain route NetID to its names and their addresses.
	routes map[string]map[string][]netip.Addr
	set    atomic.Pointer[netipx.IPSet]
}

func (d *dynamicAddresses) contains(address netip.Addr) bool {
	set := d.set.Load()
	return set != nil && set.Contains(address)
}

// update records addresses resolved for name under the domain route netID.
func (d *dynamicAddresses) update(netID string, name string, addresses []netip.Addr, keepRoute bool) {
	d.access.Lock()
	defer d.access.Unlock()
	if d.routes == nil {
		d.routes = make(map[string]map[string][]netip.Addr)
	}
	names := d.routes[netID]
	if names == nil {
		names = make(map[string][]netip.Addr)
		d.routes[netID] = names
	}
	var current []netip.Addr
	if keepRoute {
		current = names[name]
	}
	for _, address := range addresses {
		address = address.Unmap()
		if !address.IsValid() || domainRoutePlaceholder.Contains(address) {
			continue
		}
		current = appendUnique(current, address)
	}
	if len(current) == 0 {
		delete(names, name)
	} else {
		names[name] = current
	}
	d.rebuildLocked()
}

// prune drops the routes that are not in keep.
func (d *dynamicAddresses) prune(keep map[string]domainRoute) {
	d.access.Lock()
	defer d.access.Unlock()
	var changed bool
	for netID := range d.routes {
		if _, loaded := keep[netID]; !loaded {
			delete(d.routes, netID)
			changed = true
		}
	}
	if changed {
		d.rebuildLocked()
	}
}

func (d *dynamicAddresses) reset() {
	d.access.Lock()
	defer d.access.Unlock()
	d.routes = nil
	d.set.Store(nil)
}

func (d *dynamicAddresses) rebuildLocked() {
	var builder netipx.IPSetBuilder
	var count int
	for _, names := range d.routes {
		for _, addresses := range names {
			for _, address := range addresses {
				builder.Add(address)
				count++
			}
		}
	}
	if count == 0 {
		d.set.Store(nil)
		return
	}
	set, _ := builder.IPSet()
	d.set.Store(set)
}

func appendUnique(addresses []netip.Addr, address netip.Addr) []netip.Addr {
	for _, existing := range addresses {
		if existing == address {
			return addresses
		}
	}
	return append(addresses, address)
}
