package option

// NetBirdEndpointOptions configures the netbird endpoint, which joins a NetBird
// network through the NetBird fork's embeddable client (client/embed) running
// in userspace netstack mode.
//
// DialerOptions is embedded so the JSON shape matches the other endpoints, but
// the embedded client opens its management, signal, relay and WireGuard
// sockets itself and cannot honour any dialer field: the endpoint rejects every
// non-empty dialer field at construction.
//
// There is deliberately no state_path: the embedded client keeps its state in
// memory in netstack mode, which is what the endpoint wants on every platform.
type NetBirdEndpointOptions struct {
	DialerOptions
	// ManagementURL is the NetBird management server. Empty uses NetBird's
	// default (https://api.netbird.io:443).
	ManagementURL string `json:"management_url,omitempty"`
	// SetupKey, JWTToken and PrivateKey are the credentials. Exactly one of
	// them is required, unless JWTFromPlatform is set.
	SetupKey   string `json:"setup_key,omitempty"`
	JWTToken   string `json:"jwt_token,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	// JWTFromPlatform declares that the containing app hands in the
	// credential (decision D8): the endpoint may start without one, with the
	// WireGuard key persisted in config_path alone. When management requires
	// a login (the peer is not registered yet, or its SSO session expired),
	// the endpoint enters NeedsLogin, sends the platform notification
	// "netbird-authentication" that opens orchestra://netbird/login?tag=<tag>,
	// and waits for the app to submit a JWT from its SSO login (the daemon's
	// NetBirdSubmitJWT RPC) or a setup key (NetBirdSubmitSetupKey). Either
	// registers the persisted key once; neither is stored. At most one
	// credential may still be set.
	JWTFromPlatform bool `json:"jwt_from_platform,omitempty"`
	// DeviceName is the peer name reported to management. Empty uses the
	// platform device name, then the host name.
	DeviceName string `json:"device_name,omitempty"`
	// ConfigPath is the NetBird config file (WireGuard key, peer config),
	// resolved against the working directory. Empty uses netbird/config.json.
	ConfigPath string `json:"config_path,omitempty"`
	// BlockInbound blocks inbound connections from NetBird peers. Omitted
	// means true; see BlockInboundEnabled.
	BlockInbound *bool `json:"block_inbound,omitempty"`
	DisableIPv6  bool  `json:"disable_ipv6,omitempty"`
	// LazyConnection overrides management's lazy connection feature flag.
	// Omitted follows management.
	LazyConnection *bool `json:"lazy_connection,omitempty"`
	// MTU of the tunnel interface, 576..8192. Zero keeps the config file's
	// value, else NetBird's default of 1280.
	MTU uint16 `json:"mtu,omitempty"`
	// WireguardPort is the WireGuard listen port. Omitted uses NetBird's
	// default (51820, falling back to a random port); 0 picks a random port.
	WireguardPort *uint16 `json:"wireguard_port,omitempty"`
	// LogLevel is the NetBird log level (panic, fatal, error, warn, info,
	// debug, trace). NetBird logs are forwarded to the sing-box logger. Empty
	// uses info.
	LogLevel string `json:"log_level,omitempty"`
	// OSName and OSVersion are reported to management for posture checks.
	// The embedded client cannot detect them on iOS, where the platform
	// supplies them (libbox SetupOptions OSName / OSVersion); these fields
	// override that. Empty fields use the platform's values when it has
	// them, else the embedded client's own detection.
	OSName    string `json:"os_name,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	// AcceptDefaultResolvers lets the netbird DNS server answer every domain
	// when management configures a primary nameserver group (decision D6).
	// It lives here, not on the DNS server, because it is a policy of the
	// NetBird connection: off by default, so only NetBird-scoped names go to
	// NetBird's resolver.
	AcceptDefaultResolvers bool `json:"accept_default_resolvers,omitempty"`
	// ExitNode is the network ID of the NetBird exit node to use. Empty uses
	// none (decision D5): exit nodes management auto-applies are deselected,
	// and an exit node's default route only matches preferred_by when it is
	// this one.
	ExitNode string `json:"exit_node,omitempty"`
	// DisableClientRoutes ignores the network routes management offers: only
	// NetBird peers and the NetBird resolver match preferred_by.
	DisableClientRoutes bool `json:"disable_client_routes,omitempty"`
}

// BlockInboundEnabled reports whether inbound connections from NetBird peers
// are blocked, which is the default.
func (o NetBirdEndpointOptions) BlockInboundEnabled() bool {
	return o.BlockInbound == nil || *o.BlockInbound
}

// NetBirdDNSServerOptions configures the netbird DNS server, which forwards
// queries to the in-memory resolver of the netbird endpoint named by Endpoint.
// At most one netbird DNS server may use an endpoint. The route-all policy
// for a primary nameserver group (decision D6) is the endpoint's
// accept_default_resolvers, not a field of this server.
type NetBirdDNSServerOptions struct {
	Endpoint string `json:"endpoint,omitempty"`
}
