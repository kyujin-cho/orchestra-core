//go:build with_netbird

package netbird

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
)

var _ adapter.EndpointConnectionReporter = (*Endpoint)(nil)

// ConnectionState reports the endpoint state for the app's diagnostics
// sampler (orchestra#22). It reads the client's cached status only. The
// overlay counts as connected when the engine is up and both the management
// and the signal streams are connected, which is what a network handoff
// interrupts.
func (e *Endpoint) ConnectionState() adapter.EndpointConnectionState {
	state, _ := e.State()
	result := adapter.EndpointConnectionState{State: string(state)}
	client := e.client.Load()
	if client == nil || state != StateConnected {
		return result
	}
	fullStatus := client.CachedStatus()
	management := fullStatus.ManagementState.Connected
	signal := fullStatus.SignalState.Connected
	var connectedPeers, relayedPeers int
	for _, peerState := range fullStatus.Peers {
		if peerState.ConnStatus.String() == "Connected" {
			connectedPeers++
			if peerState.Relayed {
				relayedPeers++
			}
		}
	}
	var relaysUp int
	for _, relayState := range fullStatus.Relays {
		if relayState.Err == nil {
			relaysUp++
		}
	}
	result.Connected = management && signal
	result.Detail = "mgmt=" + upDown(management) +
		" signal=" + upDown(signal) +
		" relays=" + strconv.Itoa(relaysUp) + "/" + strconv.Itoa(len(fullStatus.Relays)) +
		" peers=" + strconv.Itoa(connectedPeers) + "/" + strconv.Itoa(len(fullStatus.Peers)) +
		" relayed=" + strconv.Itoa(relayedPeers)
	return result
}

func upDown(value bool) string {
	if value {
		return "up"
	}
	return "down"
}

// iceFilteredPrefixes copies NetBird's DefaultInterfaceBlacklist
// (client/internal/profilemanager/config.go, internal so not importable):
// the interface name prefixes excluded from ICE host candidates on every OS
// except iOS (client/internal/stdnet/filter.go skips the list when GOOS is
// ios; it still drops lo*).
var iceFilteredPrefixes = []string{"wt", "utun", "tun0", "zt", "ZeroTier", "wg", "ts", "Tailscale", "tailscale", "docker", "veth", "br-", "lo"}

// logLocalInterfaces logs, at debug level, every up interface with its
// addresses. NetBird's ICE agent gathers host candidates from these, and
// logs each one ("discovered local candidate ...") with its address but not
// its interface. This line maps candidate addresses back to interfaces, so
// the device ICE audit (orchestra#22) can tell whether the sing-box utun
// address is advertised. Interfaces whose names NetBird blacklists on other
// OSes are marked "(blacklisted)"; on iOS they are still gathered.
func (e *Endpoint) logLocalInterfaces(reason string) {
	line, err := describeLocalInterfaces()
	if err != nil {
		e.logger.Debug("ice audit: list interfaces (", reason, "): ", err)
		return
	}
	e.logger.Debug("ice audit: local interfaces (", reason, "): ", line)
}

func describeLocalInterfaces() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	sort.Slice(interfaces, func(i, j int) bool {
		return interfaces[i].Name < interfaces[j].Name
	})
	var entries []string
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := networkInterface.Addrs()
		if err != nil || len(addresses) == 0 {
			continue
		}
		values := make([]string, 0, len(addresses))
		for _, address := range addresses {
			values = append(values, address.String())
		}
		entry := networkInterface.Name + "=[" + strings.Join(values, " ") + "]"
		if iceFiltered(networkInterface.Name) {
			entry += "(blacklisted)"
		}
		entries = append(entries, entry)
	}
	return strings.Join(entries, " "), nil
}

func iceFiltered(name string) bool {
	for _, prefix := range iceFilteredPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
