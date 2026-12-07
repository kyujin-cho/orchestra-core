//go:build !with_netbird

package libbox

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
)

const netBirdIncluded = false

func newNetBirdLoginFlow(context.Context, netBirdLoginOptions) (netBirdLoginFlow, error) {
	return nil, E.New("NetBird is not included in this build, rebuild with -tags with_netbird")
}
