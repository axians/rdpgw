package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/config"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/protocol"
)

func buildGatewayPolicy(server config.ServerConfig) (*protocol.GatewayPolicy, error) {
	switch server.HostSelection {
	case config.HostSelectionAny,
		config.HostSelectionRoundRobin,
		config.HostSelectionSigned,
		config.HostSelectionUnsigned:
	default:
		return nil, fmt.Errorf("unsupported host selection %q", server.HostSelection)
	}
	hosts, err := server.EffectiveHosts()
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("destination policy must contain at least one host")
	}
	mappings, err := server.DestinationMappings()
	if err != nil {
		return nil, err
	}
	return protocol.NewGatewayPolicy(
		hosts,
		server.HostSelection,
		mappings,
		server.AllowedDestinationPorts,
		server.AllowPrivateDestinations,
	), nil
}

func reloadGatewayPolicy(configFile string, store *protocol.PolicyStore) error {
	server, err := config.LoadServerConfig(configFile)
	if err != nil {
		return err
	}
	policy, err := buildGatewayPolicy(server)
	if err != nil {
		return fmt.Errorf("build destination policy: %w", err)
	}
	store.Store(policy)
	return nil
}

func installPolicyReload(configFile string, store *protocol.PolicyStore) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	go func() {
		for range signals {
			if err := reloadGatewayPolicy(configFile, store); err != nil {
				log.Printf("Destination policy reload failed; keeping current policy: %s", err)
				continue
			}
			log.Printf("Destination policy reloaded from %s", configFile)
		}
	}()
}
