//go:build with_netbird

package netbird

import (
	"reflect"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/sirupsen/logrus"
)

const (
	defaultConfigPath = "netbird/config.json"
	defaultLogLevel   = "info"
	minMTU            = 576
	maxMTU            = 8192
)

// validateDialerOptions rejects every dialer field that is set. The embedded
// client opens its management, signal, relay and WireGuard sockets itself and
// has no dialer hook, so none of them could be honoured.
func validateDialerOptions(options option.DialerOptions) error {
	var fields []string
	if options.Detour != "" {
		fields = append(fields, "detour")
	}
	value := reflect.ValueOf(options.AbstractDialerOptions)
	valueType := value.Type()
	for i := 0; i < valueType.NumField(); i++ {
		field := valueType.Field(i)
		fieldValue := value.Field(i)
		if fieldValue.IsZero() || fieldValue.Kind() == reflect.Slice && fieldValue.Len() == 0 {
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			name = field.Name
		}
		fields = append(fields, name)
	}
	if len(fields) > 0 {
		return E.New("netbird endpoint does not support dialer options (the embedded NetBird client opens its own sockets): ", strings.Join(fields, ", "))
	}
	return nil
}

func validateOptions(options option.NetBirdEndpointOptions) error {
	err := validateDialerOptions(options.DialerOptions)
	if err != nil {
		return err
	}
	var credentials int
	for _, credential := range []string{options.SetupKey, options.JWTToken, options.PrivateKey} {
		if credential != "" {
			credentials++
		}
	}
	switch {
	case credentials == 0 && !options.JWTFromPlatform:
		return E.New("missing credential: one of setup_key, jwt_token or private_key is required, or jwt_from_platform")
	case credentials > 1:
		return E.New("only one of setup_key, jwt_token or private_key can be set")
	}
	if options.MTU != 0 && (options.MTU < minMTU || options.MTU > maxMTU) {
		return E.New("invalid mtu ", options.MTU, ": must be between ", minMTU, " and ", maxMTU)
	}
	if options.LogLevel != "" {
		_, err = logrus.ParseLevel(options.LogLevel)
		if err != nil {
			return E.Cause(err, "invalid log_level")
		}
	}
	return nil
}

// checkPlatform refuses an Apple Network Extension started with
// includeAllNetworks. The embedded client opens its management, signal, relay
// and WireGuard sockets itself and relies on the system exempting the
// provider's own sockets from the tunnel, which includeAllNetworks breaks
// (FB16748087): the endpoint would never connect.
func checkPlatform(platform adapter.PlatformInterface) error {
	if platform != nil && platform.UnderNetworkExtension() && platform.NetworkExtensionIncludeAllNetworks() {
		return E.New("netbird endpoint does not work with includeAllNetworks enabled: turn it off in the app's packet tunnel settings")
	}
	return nil
}

// platformOSInfo fills empty os_name and os_version from the platform, which
// is the only source of them inside an iOS Network Extension. Values set in
// the options win.
func platformOSInfo(osName string, osVersion string, platform adapter.PlatformInterface) (string, string) {
	info, loaded := platform.(adapter.PlatformOSInfo)
	if !loaded {
		return osName, osVersion
	}
	if osName == "" {
		osName = info.OSName()
	}
	if osVersion == "" {
		osVersion = info.OSVersion()
	}
	return osName, osVersion
}

// embedOptions maps the endpoint options onto embed.Options. StatePath is
// never set, so the embedded client keeps its state in memory, and NoUserspace
// is never set: the endpoint only works with the userspace netstack.
func embedOptions(options option.NetBirdEndpointOptions, deviceName string, configPath string) embed.Options {
	logLevel := options.LogLevel
	if logLevel == "" {
		logLevel = defaultLogLevel
	}
	embedOptions := embed.Options{
		DeviceName:            deviceName,
		OSName:                options.OSName,
		OSVersion:             options.OSVersion,
		SetupKey:              options.SetupKey,
		JWTToken:              options.JWTToken,
		PrivateKey:            options.PrivateKey,
		ManagementURL:         options.ManagementURL,
		LogLevel:              logLevel,
		ConfigPath:            configPath,
		DisableIPv6:           options.DisableIPv6,
		DisableClientRoutes:   options.DisableClientRoutes,
		BlockInbound:          options.BlockInboundEnabled(),
		LazyConnectionEnabled: options.LazyConnection,
	}
	if options.WireguardPort != nil {
		port := int(*options.WireguardPort)
		embedOptions.WireguardPort = &port
	}
	if options.MTU != 0 {
		mtu := options.MTU
		embedOptions.MTU = &mtu
	}
	return embedOptions
}
