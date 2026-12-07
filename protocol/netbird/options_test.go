//go:build with_netbird

package netbird

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestEmbedOptionsDefaults(t *testing.T) {
	t.Parallel()
	options := option.NetBirdEndpointOptions{SetupKey: "key"}
	require.NoError(t, validateOptions(options))
	embedOptions := embedOptions(options, "device", "/tmp/netbird/config.json")
	require.True(t, embedOptions.BlockInbound, "block_inbound defaults to true")
	require.Empty(t, embedOptions.StatePath, "state is kept in memory")
	require.False(t, embedOptions.NoUserspace)
	require.Nil(t, embedOptions.LazyConnectionEnabled, "lazy_connection follows management by default")
	require.Nil(t, embedOptions.WireguardPort)
	require.Nil(t, embedOptions.MTU)
	require.Equal(t, defaultLogLevel, embedOptions.LogLevel)
	require.Equal(t, "device", embedOptions.DeviceName)
	require.Equal(t, "/tmp/netbird/config.json", embedOptions.ConfigPath)
}

func TestEmbedOptionsMapping(t *testing.T) {
	t.Parallel()
	blockInbound := false
	lazyConnection := true
	wireguardPort := uint16(0)
	options := option.NetBirdEndpointOptions{
		ManagementURL:       "https://netbird.example.com:443",
		JWTToken:            "jwt",
		BlockInbound:        &blockInbound,
		DisableIPv6:         true,
		LazyConnection:      &lazyConnection,
		DisableClientRoutes: true,
		MTU:                 1400,
		WireguardPort:       &wireguardPort,
		LogLevel:            "debug",
		OSName:              "iOS",
		OSVersion:           "26.1",
	}
	require.NoError(t, validateOptions(options))
	embedOptions := embedOptions(options, "device", "config.json")
	require.False(t, embedOptions.BlockInbound)
	require.True(t, embedOptions.DisableIPv6)
	require.True(t, embedOptions.DisableClientRoutes)
	require.Equal(t, &lazyConnection, embedOptions.LazyConnectionEnabled)
	require.NotNil(t, embedOptions.WireguardPort)
	require.Equal(t, 0, *embedOptions.WireguardPort)
	require.NotNil(t, embedOptions.MTU)
	require.Equal(t, uint16(1400), *embedOptions.MTU)
	require.Equal(t, "debug", embedOptions.LogLevel)
	require.Equal(t, "iOS", embedOptions.OSName)
	require.Equal(t, "26.1", embedOptions.OSVersion)
	require.Equal(t, "jwt", embedOptions.JWTToken)
	require.Equal(t, "https://netbird.example.com:443", embedOptions.ManagementURL)
}

func TestValidateOptionsJWTFromPlatform(t *testing.T) {
	t.Parallel()
	require.NoError(t, validateOptions(option.NetBirdEndpointOptions{JWTFromPlatform: true}))
	require.NoError(t, validateOptions(option.NetBirdEndpointOptions{JWTFromPlatform: true, SetupKey: "a"}))
	require.ErrorContains(t, validateOptions(option.NetBirdEndpointOptions{JWTFromPlatform: true, SetupKey: "a", JWTToken: "b"}), "only one of")
}

func TestValidateOptions(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		name    string
		options option.NetBirdEndpointOptions
		message string
	}{
		{"no credential", option.NetBirdEndpointOptions{}, "missing credential"},
		{"two credentials", option.NetBirdEndpointOptions{SetupKey: "a", JWTToken: "b"}, "only one of"},
		{"mtu too small", option.NetBirdEndpointOptions{SetupKey: "a", MTU: 500}, "invalid mtu"},
		{"mtu too large", option.NetBirdEndpointOptions{SetupKey: "a", MTU: 9000}, "invalid mtu"},
		{"log level", option.NetBirdEndpointOptions{SetupKey: "a", LogLevel: "loud"}, "invalid log_level"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			err := validateOptions(testCase.options)
			require.ErrorContains(t, err, testCase.message)
		})
	}
}

type osInfoPlatform struct {
	adapter.PlatformInterface
	osName    string
	osVersion string
}

func (p osInfoPlatform) OSName() string    { return p.osName }
func (p osInfoPlatform) OSVersion() string { return p.osVersion }

func TestPlatformOSInfo(t *testing.T) {
	t.Parallel()
	platform := osInfoPlatform{osName: "iOS", osVersion: "26.1"}
	osName, osVersion := platformOSInfo("", "", platform)
	require.Equal(t, "iOS", osName)
	require.Equal(t, "26.1", osVersion)

	osName, osVersion = platformOSInfo("iPadOS", "", platform)
	require.Equal(t, "iPadOS", osName, "an explicit os_name wins")
	require.Equal(t, "26.1", osVersion)

	osName, osVersion = platformOSInfo("", "", nil)
	require.Empty(t, osName, "no platform leaves detection to the embedded client")
	require.Empty(t, osVersion)

	var withoutOSInfo struct{ adapter.PlatformInterface }
	osName, osVersion = platformOSInfo("", "", withoutOSInfo)
	require.Empty(t, osName)
	require.Empty(t, osVersion)
}

type networkExtensionPlatform struct {
	adapter.PlatformInterface
	underNetworkExtension bool
	includeAllNetworks    bool
}

func (p networkExtensionPlatform) UnderNetworkExtension() bool { return p.underNetworkExtension }
func (p networkExtensionPlatform) NetworkExtensionIncludeAllNetworks() bool {
	return p.includeAllNetworks
}

func TestCheckPlatformIncludeAllNetworks(t *testing.T) {
	t.Parallel()
	require.NoError(t, checkPlatform(nil))
	require.NoError(t, checkPlatform(networkExtensionPlatform{underNetworkExtension: true}))
	require.NoError(t, checkPlatform(networkExtensionPlatform{includeAllNetworks: true}), "only a Network Extension is affected")
	require.ErrorContains(t, checkPlatform(networkExtensionPlatform{underNetworkExtension: true, includeAllNetworks: true}), "includeAllNetworks")
}
