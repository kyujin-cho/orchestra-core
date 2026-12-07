package wireguard

import (
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/wireguard"
)

var _ adapter.EndpointConnectionReporter = (*Endpoint)(nil)

// handshakeFreshness is WireGuard's Reject-After-Time: a session older than
// this cannot carry data until the next handshake.
const handshakeFreshness = 180 * time.Second

// ConnectionState reports the device state for the app's diagnostics sampler
// (orchestra#22). WireGuard has no connection: the endpoint counts as
// connected while some peer's last handshake is younger than 180 s, which
// holds under traffic or a persistent keepalive.
func (w *Endpoint) ConnectionState() adapter.EndpointConnectionState {
	if w.endpoint == nil {
		return adapter.EndpointConnectionState{State: "Down"}
	}
	return handshakeConnectionState(w.endpoint.HandshakeState(), time.Now())
}

func handshakeConnectionState(state wireguard.HandshakeState, now time.Time) adapter.EndpointConnectionState {
	result := adapter.EndpointConnectionState{State: "Down"}
	if !state.Up {
		return result
	}
	result.State = "Up"
	if state.Suspended {
		result.State = "Idle"
	}
	result.Detail = "peers=" + strconv.Itoa(state.Peers)
	if state.LastHandshake.IsZero() {
		result.Detail += " handshake=never"
		return result
	}
	age := now.Sub(state.LastHandshake)
	if age < 0 {
		age = 0
	}
	result.Detail += " handshake=" + strconv.FormatInt(int64(age/time.Second), 10) + "s"
	result.Connected = age < handshakeFreshness
	return result
}
