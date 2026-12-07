//go:build !with_netbird

package libbox

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNetBirdLoginNotIncluded(t *testing.T) {
	t.Parallel()
	_, err := NewNetBirdLogin("https://api.netbird.io:443", false, false, "", "")
	require.ErrorContains(t, err, "rebuild with -tags with_netbird")
}
