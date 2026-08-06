package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/protocol"
)

func TestReloadGatewayPolicySwapsOnlyValidConfiguration(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "rdpgw.yaml")
	store := protocol.NewPolicyStore(protocol.NewGatewayPolicy(
		[]string{"old.example.com:3389"},
		"unsigned",
		map[string]string{"old.example.com:3389": "192.0.2.1:3389"},
		nil,
		false,
	))

	valid := []byte(`Server:
  HostSelection: unsigned
  Destinations:
    - Hostname: new.example.com
      Address: 192.0.2.2
`)
	if err := os.WriteFile(configFile, valid, 0600); err != nil {
		t.Fatalf("write valid config: %v", err)
	}
	if err := reloadGatewayPolicy(configFile, store); err != nil {
		t.Fatalf("reload valid config: %v", err)
	}
	current := store.Load()
	if len(current.Hosts) != 1 || current.Hosts[0] != "new.example.com:3389" {
		t.Fatalf("reloaded hosts = %v", current.Hosts)
	}
	if got := current.DestinationMappings["new.example.com:3389"]; got != "192.0.2.2:3389" {
		t.Fatalf("reloaded mapping = %q", got)
	}

	invalid := []byte(`Server:
  Destinations:
    - Hostname: broken.example.com
      Address: not-an-ip
`)
	if err := os.WriteFile(configFile, invalid, 0600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	if err := reloadGatewayPolicy(configFile, store); err == nil {
		t.Fatal("invalid config reload unexpectedly succeeded")
	}
	if store.Load() != current {
		t.Fatal("invalid reload replaced the current policy")
	}

	if err := os.WriteFile(configFile, []byte("Server: {}\n"), 0600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	if err := reloadGatewayPolicy(configFile, store); err == nil {
		t.Fatal("empty policy reload unexpectedly succeeded")
	}
	if store.Load() != current {
		t.Fatal("empty reload replaced the current policy")
	}

	unknownMode := []byte(`Server:
  HostSelection: typo
  Hosts:
    - typo.example.com:3389
`)
	if err := os.WriteFile(configFile, unknownMode, 0600); err != nil {
		t.Fatalf("write unknown-mode config: %v", err)
	}
	if err := reloadGatewayPolicy(configFile, store); err == nil {
		t.Fatal("unknown host-selection reload unexpectedly succeeded")
	}
	if store.Load() != current {
		t.Fatal("unknown host-selection reload replaced the current policy")
	}
}
