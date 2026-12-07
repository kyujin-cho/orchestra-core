package adapter

import (
	"context"
	"net/url"
	"time"
)

// NetBirdEndpoint is implemented by the netbird endpoint (protocol/netbird,
// built with with_netbird). The daemon's NetBird RPCs find it by tag and
// C.TypeNetBird and use it to show status, choose the exit node and hand in a
// login from the containing app.
type NetBirdEndpoint interface {
	Endpoint
	// StatusSnapshot returns the endpoint's current status.
	StatusSnapshot() *NetBirdEndpointStatus
	// SubscribeStatus calls fn with the current status, then again every
	// time it changes, until ctx is done. It blocks and returns nil when ctx
	// is done.
	SubscribeStatus(ctx context.Context, fn func(*NetBirdEndpointStatus)) error
	// SetExitNode selects the exit node with the NetBird route network ID
	// netID, or no exit node when netID is empty. The choice replaces the
	// configured exit_node until the endpoint is recreated; it is applied at
	// once when connected and on the next connect otherwise.
	SetExitNode(netID string) error
	// TriggerReauth hands in a fresh JWT from the identity provider. When
	// the endpoint is connected it extends the SSO session in place; when it
	// needs a login it restarts the client with the JWT. The outcome of a
	// restart is reported through the status.
	TriggerReauth(ctx context.Context, jwtToken string) error
	// SubmitSetupKey registers the peer with a setup key from the app. Only
	// an endpoint that needs a login takes one: it restarts the client with
	// the setup key, which registers the WireGuard key persisted in the
	// config file, so the setup key is not needed again. The outcome is
	// reported through the status.
	SubmitSetupKey(ctx context.Context, setupKey string) error
	// Logout stops the client, deregisters the peer from management and
	// leaves the endpoint waiting for a new login.
	Logout(ctx context.Context) error
}

// NetBirdEndpointStatus is a snapshot of a netbird endpoint.
type NetBirdEndpointStatus struct {
	Tag string
	// State is Idle, Connecting, Connected or NeedsLogin.
	State         string
	ManagementURL string
	// LocalIPv4 and LocalIPv6 are this peer's overlay addresses, without
	// prefix length. They, FQDN, the peer counts and the exit nodes are only
	// reported while Connected.
	LocalIPv4      string
	LocalIPv6      string
	FQDN           string
	ConnectedPeers int
	TotalPeers     int
	// SelectedExitNode is the network ID of the exit node in use, or empty.
	SelectedExitNode string
	// AvailableExitNodes lists the network IDs of the exit nodes management
	// offers to this peer.
	AvailableExitNodes []string
	// SessionExpiresAt is the SSO session deadline, nil when management
	// reported none (login expiration disabled, or a setup-key peer).
	SessionExpiresAt *time.Time
	CollisionWarning string
	LastError        string
}

const (
	// NetBirdAuthenticationNotificationIdentifier identifies the platform
	// notification the netbird endpoint sends when it needs a login.
	NetBirdAuthenticationNotificationIdentifier = "netbird-authentication"
	// NetBirdAuthenticationNotificationTypeID is its type ID (tailscale uses
	// 10 and 11).
	NetBirdAuthenticationNotificationTypeID = 12
	// NetBirdLoginURLBase is the deep link into the containing app's NetBird
	// login view that the notification opens; NetBirdLoginURL adds the
	// endpoint tag as the "tag" query parameter. The app registers the
	// "orchestra" URL scheme for it.
	NetBirdLoginURLBase = "orchestra://netbird/login"
)

// NetBirdLoginURL returns the notification deep link for the netbird endpoint
// tag: orchestra://netbird/login?tag=<tag>.
func NetBirdLoginURL(tag string) string {
	return NetBirdLoginURLBase + "?" + url.Values{"tag": {tag}}.Encode()
}
