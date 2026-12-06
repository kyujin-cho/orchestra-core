//go:build with_netbird

package include

// The NetBird endpoint (orchestra#10) is not implemented yet. Until it lands,
// this blank import only pins the NetBird fork's embeddable client into the
// build graph so that dependency resolution, the Apple libbox build and the
// AGPL/dependency audits exercise the real package set.
import _ "github.com/netbirdio/netbird/client/embed"
