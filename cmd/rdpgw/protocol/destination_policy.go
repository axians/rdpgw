package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

var errDestinationDenied = errors.New("destination denied")

func destinationDenied(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", errDestinationDenied, fmt.Sprintf(format, args...))
}

var specialUsePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// DestinationPolicy validates dynamic destinations and resolves hostnames to
// the exact IP address that the gateway should dial.
type DestinationPolicy struct {
	allowedPorts             map[int]struct{}
	allowPrivateDestinations bool
	lookupIP                 func(context.Context, string) ([]net.IP, error)
}

func NewDestinationPolicy(allowedPorts []int, allowPrivate bool) *DestinationPolicy {
	if len(allowedPorts) == 0 {
		allowedPorts = []int{3389}
	}
	ports := make(map[int]struct{}, len(allowedPorts))
	for _, port := range allowedPorts {
		ports[port] = struct{}{}
	}
	return &DestinationPolicy{
		allowedPorts:             ports,
		allowPrivateDestinations: allowPrivate,
		lookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		},
	}
}

func (p *DestinationPolicy) Resolve(ctx context.Context, hostport string) ([]string, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = "3389"
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, destinationDenied("invalid port %q in %q", port, hostport)
	}
	if _, ok := p.allowedPorts[portNum]; !ok {
		return nil, destinationDenied("port %d not in allow-list", portNum)
	}

	if ip := net.ParseIP(host); ip != nil {
		if !p.allowPrivateDestinations {
			if err := checkPublicIP(host, ip); err != nil {
				return nil, err
			}
		}
		return []string{net.JoinHostPort(ip.String(), port)}, nil
	}

	lookup := p.lookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	addrs, err := lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("cannot resolve %q: no addresses returned", host)
	}
	endpoints := make([]string, 0, len(addrs))
	if !p.allowPrivateDestinations {
		for _, ip := range addrs {
			if err := checkPublicIP(host, ip); err != nil {
				return nil, err
			}
		}
	}
	for _, ip := range addrs {
		endpoints = append(endpoints, net.JoinHostPort(ip.String(), port))
	}
	return endpoints, nil
}

func checkPublicIP(host string, ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return destinationDenied("destination %q has invalid IP address %q", host, ip)
	}
	addr = addr.Unmap()
	for _, prefix := range specialUsePrefixes {
		if prefix.Contains(addr) {
			return destinationDenied("destination %q (%s) is in special-use range %s", host, ip, prefix)
		}
	}
	return nil
}
