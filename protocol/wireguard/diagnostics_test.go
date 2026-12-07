package wireguard

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/wireguard"

	"github.com/stretchr/testify/require"
)

func TestHandshakeConnectionState(t *testing.T) {
	t.Parallel()
	now := time.Unix(1700000200, 0)
	require.Equal(t, adapter.EndpointConnectionState{State: "Down"}, handshakeConnectionState(wireguard.HandshakeState{}, now))
	require.Equal(t, adapter.EndpointConnectionState{State: "Up", Detail: "peers=1 handshake=never"},
		handshakeConnectionState(wireguard.HandshakeState{Up: true, Peers: 1}, now))
	require.Equal(t, adapter.EndpointConnectionState{State: "Up", Connected: true, Detail: "peers=2 handshake=100s"},
		handshakeConnectionState(wireguard.HandshakeState{Up: true, Peers: 2, LastHandshake: now.Add(-100 * time.Second)}, now))
	require.Equal(t, adapter.EndpointConnectionState{State: "Idle", Detail: "peers=1 handshake=200s"},
		handshakeConnectionState(wireguard.HandshakeState{Up: true, Suspended: true, Peers: 1, LastHandshake: now.Add(-200 * time.Second)}, now))
}
