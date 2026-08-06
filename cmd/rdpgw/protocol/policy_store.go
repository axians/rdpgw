package protocol

import (
	"context"
	"sync/atomic"
)

type gatewayPolicyContextKey struct{}

// GatewayPolicy is an immutable snapshot of destination authorization and
// routing settings used by new requests.
type GatewayPolicy struct {
	Hosts                    []string
	HostSelection            string
	DestinationMappings      map[string]string
	AllowedDestinationPorts  []int
	AllowPrivateDestinations bool
}

func NewGatewayPolicy(hosts []string, hostSelection string, mappings map[string]string, allowedPorts []int, allowPrivate bool) *GatewayPolicy {
	hostCopy := append([]string(nil), hosts...)
	portCopy := append([]int(nil), allowedPorts...)
	mappingCopy := make(map[string]string, len(mappings))
	for requested, destination := range mappings {
		mappingCopy[requested] = destination
	}
	return &GatewayPolicy{
		Hosts:                    hostCopy,
		HostSelection:            hostSelection,
		DestinationMappings:      mappingCopy,
		AllowedDestinationPorts:  portCopy,
		AllowPrivateDestinations: allowPrivate,
	}
}

type PolicyStore struct {
	current atomic.Pointer[GatewayPolicy]
}

func NewPolicyStore(initial *GatewayPolicy) *PolicyStore {
	store := &PolicyStore{}
	store.Store(initial)
	return store
}

func (s *PolicyStore) Load() *GatewayPolicy {
	if s == nil {
		return nil
	}
	return s.current.Load()
}

func (s *PolicyStore) Store(policy *GatewayPolicy) {
	if s == nil || policy == nil {
		return
	}
	s.current.Store(policy)
}

func WithGatewayPolicy(ctx context.Context, policy *GatewayPolicy) context.Context {
	return context.WithValue(ctx, gatewayPolicyContextKey{}, policy)
}

func GatewayPolicyFromContext(ctx context.Context) *GatewayPolicy {
	policy, _ := ctx.Value(gatewayPolicyContextKey{}).(*GatewayPolicy)
	return policy
}
