//go:build !with_netbird

package include

// NetBird is not included in this build. orchestra#10 adds the netbird endpoint
// and DNS transport registrations here, mirroring tailscale_stub.go: the option
// types stay registered so configs still parse, and the constructors return
// "NetBird is not included in this build, rebuild with -tags with_netbird".
