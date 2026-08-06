package protocol

import "testing"

func TestPolicyStoreSwapsImmutableSnapshots(t *testing.T) {
	hosts := []string{"old.example.com:3389"}
	mappings := map[string]string{"old.example.com:3389": "192.0.2.1:3389"}
	store := NewPolicyStore(NewGatewayPolicy(hosts, "unsigned", mappings, nil, false))

	hosts[0] = "mutated.example.com:3389"
	mappings["old.example.com:3389"] = "192.0.2.99:3389"
	old := store.Load()
	if old.Hosts[0] != "old.example.com:3389" || old.DestinationMappings["old.example.com:3389"] != "192.0.2.1:3389" {
		t.Fatalf("initial snapshot changed through caller-owned data: %+v", old)
	}

	store.Store(NewGatewayPolicy(
		[]string{"new.example.com:3389"},
		"unsigned",
		map[string]string{"new.example.com:3389": "192.0.2.2:3389"},
		nil,
		false,
	))
	if current := store.Load(); current.Hosts[0] != "new.example.com:3389" {
		t.Fatalf("current snapshot = %+v", current)
	}
	if old.Hosts[0] != "old.example.com:3389" {
		t.Fatalf("old snapshot changed after swap: %+v", old)
	}
}
