package wireguard

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseHandshakes(t *testing.T) {
	t.Parallel()
	peers, latest := parseHandshakes("private_key=aa\nlisten_port=0\n")
	require.Zero(t, peers)
	require.True(t, latest.IsZero())

	peers, latest = parseHandshakes("private_key=aa\n" +
		"public_key=01\nendpoint=1.2.3.4:51820\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n" +
		"public_key=02\nlast_handshake_time_sec=1700000100\nlast_handshake_time_nsec=5\n" +
		"public_key=03\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=0\n")
	require.Equal(t, 3, peers)
	require.Equal(t, time.Unix(1700000100, 5), latest)
}
