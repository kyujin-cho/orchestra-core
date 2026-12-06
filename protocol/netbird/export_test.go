//go:build with_netbird

package netbird

import "github.com/sagernet/sing-box/adapter"

// SetPlatformForTest replaces the platform that receives the login
// notification. Call it before the box starts.
func SetPlatformForTest(e *Endpoint, platform adapter.PlatformInterface) {
	e.platform = platform
}
