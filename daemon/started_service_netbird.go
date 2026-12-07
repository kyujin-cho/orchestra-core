package daemon

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *StartedService) SubscribeNetBirdStatus(
	_ *emptypb.Empty,
	server grpc.ServerStreamingServer[NetBirdStatusUpdate],
) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	return s.followInstance(server.Context(), func(ctx context.Context, instance *Instance) error {
		var endpoints []adapter.NetBirdEndpoint
		if instance != nil {
			for _, endpoint := range instance.endpointManager.Endpoints() {
				if endpoint.Type() != C.TypeNetBird {
					continue
				}
				provider, loaded := endpoint.(adapter.NetBirdEndpoint)
				if !loaded {
					continue
				}
				endpoints = append(endpoints, provider)
			}
		}
		sources := common.Map(endpoints, func(endpoint adapter.NetBirdEndpoint) taggedStatusSource[*adapter.NetBirdEndpointStatus] {
			return taggedStatusSource[*adapter.NetBirdEndpointStatus]{
				tag: endpoint.Tag(),
				subscribe: func(subscribeCtx context.Context, listener func(*adapter.NetBirdEndpointStatus)) {
					_ = endpoint.SubscribeStatus(subscribeCtx, listener)
				},
			}
		})
		return streamTaggedStatus(ctx, sources, func(statuses map[string]*adapter.NetBirdEndpointStatus) error {
			protoEndpoints := make([]*NetBirdEndpointStatus, 0, len(endpoints))
			for _, endpoint := range endpoints {
				endpointStatus, found := statuses[endpoint.Tag()]
				if !found {
					continue
				}
				protoEndpoints = append(protoEndpoints, netBirdEndpointStatusToProto(endpointStatus))
			}
			return server.Send(&NetBirdStatusUpdate{
				Endpoints: protoEndpoints,
			})
		})
	})
}

func netBirdEndpointStatusToProto(s *adapter.NetBirdEndpointStatus) *NetBirdEndpointStatus {
	result := &NetBirdEndpointStatus{
		EndpointTag:        s.Tag,
		State:              s.State,
		ManagementURL:      s.ManagementURL,
		LocalIPv4:          s.LocalIPv4,
		LocalIPv6:          s.LocalIPv6,
		Fqdn:               s.FQDN,
		ConnectedPeers:     int32(s.ConnectedPeers),
		TotalPeers:         int32(s.TotalPeers),
		SelectedExitNode:   s.SelectedExitNode,
		AvailableExitNodes: s.AvailableExitNodes,
		CollisionWarning:   s.CollisionWarning,
		LastError:          s.LastError,
	}
	if s.SessionExpiresAt != nil {
		result.SessionExpiresAt = s.SessionExpiresAt.UnixMilli()
	}
	return result
}

func (s *StartedService) resolveNetBirdEndpoint(ctx context.Context, tag string) (adapter.NetBirdEndpoint, error) {
	err := s.waitForStarted(ctx)
	if err != nil {
		return nil, err
	}
	s.serviceAccess.RLock()
	boxService := s.instance
	s.serviceAccess.RUnlock()
	return resolveEndpoint[adapter.NetBirdEndpoint](boxService, tag, C.TypeNetBird, "NetBird")
}

func (s *StartedService) SetNetBirdExitNode(ctx context.Context, request *SetNetBirdExitNodeRequest) (*emptypb.Empty, error) {
	endpoint, err := s.resolveNetBirdEndpoint(ctx, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	err = endpoint.SetExitNode(request.NetID)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) NetBirdSubmitJWT(ctx context.Context, request *NetBirdSubmitJWTRequest) (*emptypb.Empty, error) {
	endpoint, err := s.resolveNetBirdEndpoint(ctx, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	err = endpoint.TriggerReauth(ctx, request.JwtToken)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// NetBirdSubmitSetupKey registers an endpoint that needs a login with a setup
// key from the app. It is rejected once the endpoint is connected.
func (s *StartedService) NetBirdSubmitSetupKey(ctx context.Context, request *NetBirdSubmitSetupKeyRequest) (*emptypb.Empty, error) {
	endpoint, err := s.resolveNetBirdEndpoint(ctx, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	err = endpoint.SubmitSetupKey(ctx, request.SetupKey)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) NetBirdLogout(ctx context.Context, request *NetBirdLogoutRequest) (*emptypb.Empty, error) {
	endpoint, err := s.resolveNetBirdEndpoint(ctx, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	err = endpoint.Logout(ctx)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}
