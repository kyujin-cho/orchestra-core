package libbox

import "github.com/sagernet/sing-box/daemon"

const (
	NetBirdStateIdle       = "Idle"
	NetBirdStateConnecting = "Connecting"
	NetBirdStateConnected  = "Connected"
	NetBirdStateNeedsLogin = "NeedsLogin"

	// NetBirdAuthenticationNotificationIdentifier is the identifier of the
	// notification a netbird endpoint sends when it needs a login. It opens
	// NetBirdLoginURLBase + "?tag=<endpoint tag>".
	NetBirdAuthenticationNotificationIdentifier = "netbird-authentication"
	NetBirdLoginURLBase                         = "orchestra://netbird/login"
)

type NetBirdStatusUpdate struct {
	endpoints []*NetBirdEndpointStatus
}

func (u *NetBirdStatusUpdate) Endpoints() NetBirdEndpointStatusIterator {
	return newIterator(u.endpoints)
}

type NetBirdEndpointStatusIterator interface {
	Next() *NetBirdEndpointStatus
	HasNext() bool
}

type NetBirdEndpointStatus struct {
	EndpointTag string
	// State is one of the NetBirdState constants.
	State         string
	ManagementURL string
	// LocalIPv4, LocalIPv6, FQDN, the peer counts and the exit nodes are
	// only set while Connected.
	LocalIPv4        string
	LocalIPv6        string
	FQDN             string
	ConnectedPeers   int32
	TotalPeers       int32
	SelectedExitNode string
	// SessionExpiresAt is the SSO session deadline in Unix milliseconds, 0
	// when management reported none.
	SessionExpiresAt   int64
	CollisionWarning   string
	LastError          string
	availableExitNodes []string
}

// AvailableExitNodes lists the network IDs of the exit nodes management
// offers, for SetNetBirdExitNode.
func (s *NetBirdEndpointStatus) AvailableExitNodes() StringIterator {
	return newIterator(s.availableExitNodes)
}

type NetBirdStatusHandler interface {
	OnStatusUpdate(status *NetBirdStatusUpdate)
	OnError(message string)
}

type NetBirdStatusSubscription struct {
	streamSession
}

func netBirdStatusUpdateFromGRPC(update *daemon.NetBirdStatusUpdate) *NetBirdStatusUpdate {
	endpoints := make([]*NetBirdEndpointStatus, len(update.Endpoints))
	for i, endpoint := range update.Endpoints {
		endpoints[i] = netBirdEndpointStatusFromGRPC(endpoint)
	}
	return &NetBirdStatusUpdate{endpoints: endpoints}
}

func netBirdEndpointStatusFromGRPC(status *daemon.NetBirdEndpointStatus) *NetBirdEndpointStatus {
	return &NetBirdEndpointStatus{
		EndpointTag:        status.EndpointTag,
		State:              status.State,
		ManagementURL:      status.ManagementURL,
		LocalIPv4:          status.LocalIPv4,
		LocalIPv6:          status.LocalIPv6,
		FQDN:               status.Fqdn,
		ConnectedPeers:     status.ConnectedPeers,
		TotalPeers:         status.TotalPeers,
		SelectedExitNode:   status.SelectedExitNode,
		SessionExpiresAt:   status.SessionExpiresAt,
		CollisionWarning:   status.CollisionWarning,
		LastError:          status.LastError,
		availableExitNodes: status.AvailableExitNodes,
	}
}
