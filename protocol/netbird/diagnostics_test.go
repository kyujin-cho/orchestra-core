//go:build with_netbird

package netbird

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

func TestConnectionStateNotStarted(t *testing.T) {
	t.Parallel()
	endpoint := newStatusTestEndpoint(t, nil)
	require.Equal(t, adapter.EndpointConnectionState{State: string(StateIdle)}, endpoint.ConnectionState())
	endpoint.setState(StateConnecting, E.New("management unreachable"))
	require.Equal(t, adapter.EndpointConnectionState{State: string(StateConnecting)}, endpoint.ConnectionState())
}

func TestDescribeLocalInterfaces(t *testing.T) {
	t.Parallel()
	line, err := describeLocalInterfaces()
	require.NoError(t, err)
	// Every host has an up loopback with an address; NetBird drops lo* from
	// ICE on every OS, so it is marked.
	require.Regexp(t, `lo[0-9]*=\[[^]]+\]\(blacklisted\)`, line)
	require.True(t, iceFiltered("utun4"))
	require.True(t, iceFiltered("wt0"))
	require.False(t, iceFiltered("en0"))
	require.False(t, iceFiltered("pdp_ip0"))
}
