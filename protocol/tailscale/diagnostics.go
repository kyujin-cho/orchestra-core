//go:build with_tailscale

package tailscale

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/tailscale/ipn"
)

var _ adapter.EndpointConnectionReporter = (*Endpoint)(nil)

// ConnectionState reports the IPN backend state for the app's diagnostics
// sampler (orchestra#22). LocalBackend.State only takes the backend lock; it
// does not build the full status.
func (t *Endpoint) ConnectionState() adapter.EndpointConnectionState {
	if t.server == nil {
		return adapter.EndpointConnectionState{State: "Idle"}
	}
	localBackend := t.server.ExportLocalBackend()
	if localBackend == nil {
		return adapter.EndpointConnectionState{State: "Idle"}
	}
	state := localBackend.State()
	return adapter.EndpointConnectionState{
		State:     state.String(),
		Connected: state == ipn.Running,
	}
}
