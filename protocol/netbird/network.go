//go:build with_netbird

package netbird

import (
	"context"
	"strconv"

	"github.com/netbirdio/netbird/client/embed"
)

// InterfaceUpdated is called by the network manager after a network reset. It
// cuts a pending start retry short and reports the network to the embedded
// client, whose network monitor does not run in netstack mode: no default
// interface makes it suspend reconnects; a new default interface makes it
// redial management, signal and relay at once. NotifyNetworkChange is only
// sent when the default interface really changed, because each call cuts the
// control-plane connections.
func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	select {
	case e.wake <- struct{}{}:
	default:
	}
	client := e.client.Load()
	if client != nil {
		e.reportNetwork(client, false)
	}
}

// reportNetwork reports the current default interface to client. The initial
// call only records the interface: the monitor may not know it yet, and an
// unavailable report would hold the first start until the next network reset.
func (e *Endpoint) reportNetwork(client *embed.Client, initial bool) {
	if e.network == nil || e.network.InterfaceMonitor() == nil {
		return
	}
	defaultInterface := e.network.InterfaceMonitor().DefaultInterface()
	e.networkAccess.Lock()
	defer e.networkAccess.Unlock()
	if defaultInterface == nil {
		if initial {
			return
		}
		if e.defaultInterface != "" {
			e.logger.Debug("no default interface, pausing netbird reconnects")
		}
		e.defaultInterface = ""
		client.SetNetworkAvailable(false)
		return
	}
	key := defaultInterface.Name + "#" + strconv.Itoa(defaultInterface.Index)
	previous := e.defaultInterface
	e.defaultInterface = key
	client.SetNetworkAvailable(true)
	if previous != "" && previous != key {
		e.logger.Debug("default interface changed to ", defaultInterface.Name, ", reconnecting netbird control connections")
		client.NotifyNetworkChange()
		e.logLocalInterfaces("default interface changed")
	}
}
