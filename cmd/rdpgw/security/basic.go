package security

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/protocol"
)

var (
	Hosts         []string
	HostSelection string
	PolicyStore   *protocol.PolicyStore
)

func CheckHost(ctx context.Context, host string) (bool, error) {
	hosts := Hosts
	hostSelection := HostSelection
	policy := protocol.GatewayPolicyFromContext(ctx)
	if policy == nil && PolicyStore != nil {
		policy = PolicyStore.Load()
	}
	if policy != nil {
		hosts = policy.Hosts
		hostSelection = policy.HostSelection
	}

	switch hostSelection {
	case "any":
		return true, nil
	case "signed":
		// todo get from context?
		return false, errors.New("cannot verify host in 'signed' mode as token data is missing")
	case "roundrobin", "unsigned":
		s := getTunnel(ctx)
		if s.User.UserName() == "" {
			return false, errors.New("no valid session info or username found in context")
		}

		log.Printf("Checking host for user %s", s.User.UserName())
		for _, h := range hosts {
			h = strings.Replace(h, "{{ preferred_username }}", s.User.UserName(), 1)
			if h == host {
				return true, nil
			}
		}
		return false, fmt.Errorf("invalid host %s", host)
	}

	return false, errors.New("unrecognized host selection criteria")
}
