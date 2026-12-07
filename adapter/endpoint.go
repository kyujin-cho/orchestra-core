package adapter

import (
	"context"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type Endpoint interface {
	Lifecycle
	Type() string
	Tag() string
	Outbound
	IsEndpoint()
}

type OnDemandEndpoint interface {
	Endpoint
	OnDemand() bool
	SetKeepIdleConnections(keep bool)
}

type EndpointRegistry interface {
	option.EndpointOptionsRegistry
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) (Endpoint, error)
}

type EndpointManager interface {
	Lifecycle
	StartEndpoint(endpoint Endpoint) error
	Endpoints() []Endpoint
	Get(tag string) (Endpoint, bool)
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) error
}

// EndpointConnectionReporter is implemented by endpoints that can cheaply
// report their overlay's connection state for diagnostics (the iOS memory
// and handoff instrumentation samples it every few seconds). It must not
// block or probe the network.
type EndpointConnectionReporter interface {
	Endpoint
	ConnectionState() EndpointConnectionState
}

type EndpointConnectionState struct {
	// State is the endpoint's own state name, such as "Connected" or
	// "Running".
	State string
	// Connected reports whether the overlay's control plane is up.
	Connected bool
	// Detail is a short human-readable summary, such as peer counts.
	Detail string
}
