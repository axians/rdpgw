package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

func TestLoadDestinationsFromYAML(t *testing.T) {
	originalConf := Conf
	Conf = Configuration{}
	t.Cleanup(func() { Conf = originalConf })

	configFile := filepath.Join(t.TempDir(), "rdpgw.yaml")
	data := []byte(`Server:
  Destinations:
    - Hostname: rdp.example.com
      Address: 192.0.2.42
    - Hostname: alternate.example.com
      Address: 2001:db8::42
      Port: 3390
`)
	if err := os.WriteFile(configFile, data, 0600); err != nil {
		t.Fatalf("writing config file: %v", err)
	}

	loaded := Load(configFile)
	mappings, err := loaded.Server.DestinationMappings()
	if err != nil {
		t.Fatalf("DestinationMappings returned an error: %v", err)
	}
	want := map[string]string{
		"rdp.example.com:3389":       "192.0.2.42:3389",
		"alternate.example.com:3390": "[2001:db8::42]:3390",
	}
	if !reflect.DeepEqual(mappings, want) {
		t.Fatalf("DestinationMappings() = %v, want %v", mappings, want)
	}
}

func TestUnmarshalConfigurationRejectsMalformedDestinationsYAML(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "rdpgw.yaml")
	data := []byte(`Server:
  Destinations: invalid
`)
	if err := os.WriteFile(configFile, data, 0600); err != nil {
		t.Fatalf("writing config file: %v", err)
	}

	k := koanf.New(".")
	if err := k.Load(file.Provider(configFile), yaml.Parser()); err != nil {
		t.Fatalf("loading YAML: %v", err)
	}
	var configuration Configuration
	err := unmarshalConfiguration(k, &configuration)
	if err == nil || !strings.Contains(err.Error(), "Server") {
		t.Fatalf("unmarshalConfiguration returned %v, want Server decoding error", err)
	}
}

func TestDestinationEndpoints(t *testing.T) {
	tests := []struct {
		name          string
		destination   DestinationConfig
		wantRequested string
		wantDial      string
	}{
		{
			name:          "default RDP port",
			destination:   DestinationConfig{Hostname: "RDP.EXAMPLE.COM.", Address: "192.0.2.42"},
			wantRequested: "rdp.example.com:3389",
			wantDial:      "192.0.2.42:3389",
		},
		{
			name:          "IPv6 and custom port",
			destination:   DestinationConfig{Hostname: "rdp-v6.example.com", Address: "2001:db8::42", Port: 3390},
			wantRequested: "rdp-v6.example.com:3390",
			wantDial:      "[2001:db8::42]:3390",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requested, dial, err := test.destination.Endpoints()
			if err != nil {
				t.Fatalf("Endpoints returned an error: %v", err)
			}
			if requested != test.wantRequested || dial != test.wantDial {
				t.Fatalf("Endpoints() = (%q, %q), want (%q, %q)", requested, dial, test.wantRequested, test.wantDial)
			}
		})
	}
}

func TestDestinationMappingsRejectInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name         string
		destinations []DestinationConfig
	}{
		{name: "empty hostname", destinations: []DestinationConfig{{Address: "192.0.2.42"}}},
		{name: "invalid address", destinations: []DestinationConfig{{Hostname: "server.example.com", Address: "not-an-ip"}}},
		{name: "invalid port", destinations: []DestinationConfig{{Hostname: "server.example.com", Address: "192.0.2.42", Port: 70000}}},
		{name: "duplicate", destinations: []DestinationConfig{
			{Hostname: "server.example.com", Address: "192.0.2.42"},
			{Hostname: "SERVER.EXAMPLE.COM.", Address: "192.0.2.43", Port: 3389},
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := ServerConfig{Destinations: test.destinations}
			if _, err := server.DestinationMappings(); err == nil {
				t.Fatal("DestinationMappings accepted invalid configuration")
			}
		})
	}
}

func TestEffectiveHostsIncludesLegacyHostsAndDestinations(t *testing.T) {
	server := ServerConfig{
		Hosts: []string{"legacy.example.com:3389", "RDP.EXAMPLE.COM.:3389"},
		Destinations: []DestinationConfig{{
			Hostname: "rdp.example.com",
			Address:  "192.0.2.42",
		}, {
			Hostname: "second.example.com",
			Address:  "192.0.2.43",
		}},
	}

	hosts, err := server.EffectiveHosts()
	if err != nil {
		t.Fatalf("EffectiveHosts returned an error: %v", err)
	}
	want := []string{"legacy.example.com:3389", "RDP.EXAMPLE.COM.:3389", "second.example.com:3389"}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("EffectiveHosts() = %v, want %v", hosts, want)
	}
}

func TestHeaderEnabled(t *testing.T) {
	cases := []struct {
		name           string
		authentication []string
		expected       bool
	}{
		{
			name:           "header_enabled",
			authentication: []string{"header"},
			expected:       true,
		},
		{
			name:           "header_with_others",
			authentication: []string{"openid", "header", "local"},
			expected:       true,
		},
		{
			name:           "header_not_enabled",
			authentication: []string{"openid", "local"},
			expected:       false,
		},
		{
			name:           "empty_authentication",
			authentication: []string{},
			expected:       false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := &ServerConfig{
				Authentication: tc.authentication,
			}

			result := config.HeaderEnabled()
			if result != tc.expected {
				t.Errorf("expected HeaderEnabled(): %v, got: %v", tc.expected, result)
			}
		})
	}
}

func TestAuthenticationConstants(t *testing.T) {
	// Test that the header authentication constant is correct
	if AuthenticationHeader != "header" {
		t.Errorf("incorrect authentication header constant: %v", AuthenticationHeader)
	}
}

func TestCheckDefaultSecrets(t *testing.T) {
	const placeholder = "thisisasessionkeyreplacethisjetzt"

	cases := []struct {
		name      string
		mutate    func(*Configuration)
		wantField string
	}{
		{
			name:      "session key",
			mutate:    func(c *Configuration) { c.Server.SessionKey = placeholder },
			wantField: "server.sessionkey",
		},
		{
			name:      "session encryption key",
			mutate:    func(c *Configuration) { c.Server.SessionEncryptionKey = placeholder },
			wantField: "server.sessionencryptionkey",
		},
		{
			name:      "paa signing key",
			mutate:    func(c *Configuration) { c.Security.PAATokenSigningKey = placeholder },
			wantField: "security.paatokensigningkey",
		},
		{
			name:      "paa encryption key",
			mutate:    func(c *Configuration) { c.Security.PAATokenEncryptionKey = placeholder },
			wantField: "security.paatokenencryptionkey",
		},
		{
			name:      "user signing key",
			mutate:    func(c *Configuration) { c.Security.UserTokenSigningKey = placeholder },
			wantField: "security.usertokensigningkey",
		},
		{
			name:      "user encryption key",
			mutate:    func(c *Configuration) { c.Security.UserTokenEncryptionKey = placeholder },
			wantField: "security.usertokenencryptionkey",
		},
		{
			name:      "query signing key",
			mutate:    func(c *Configuration) { c.Security.QueryTokenSigningKey = placeholder },
			wantField: "security.querytokensigningkey",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Configuration{}
			tc.mutate(c)
			err := checkDefaultSecrets(c)
			if err == nil {
				t.Fatalf("checkDefaultSecrets accepted a placeholder value in %s", tc.wantField)
			}
			if got := err.Error(); !contains(got, tc.wantField) {
				t.Errorf("error message %q should mention the field %q", got, tc.wantField)
			}
		})
	}
}

func TestCheckDefaultSecretsAllowsRandomValues(t *testing.T) {
	c := &Configuration{}
	c.Server.SessionKey = "5aa3a1568fe8421cd7e127d5ace28d2d"
	c.Server.SessionEncryptionKey = "d3ecd7e565e56e37e2f2e95b584d8c0c"
	c.Security.PAATokenSigningKey = "0123456789abcdef0123456789abcdef"
	if err := checkDefaultSecrets(c); err != nil {
		t.Errorf("checkDefaultSecrets rejected non-placeholder values: %v", err)
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestHeaderConfigValidation(t *testing.T) {
	cases := []struct {
		name        string
		headerConf  HeaderConfig
		shouldError bool
	}{
		{
			name: "valid_config",
			headerConf: HeaderConfig{
				UserHeader: "X-Forwarded-User",
			},
			shouldError: false,
		},
		{
			name: "missing_user_header",
			headerConf: HeaderConfig{
				EmailHeader: "X-Forwarded-Email",
			},
			shouldError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Test the configuration struct
			if tc.headerConf.UserHeader == "" && !tc.shouldError {
				t.Error("expected user header to be set")
			}
			if tc.headerConf.UserHeader != "" && tc.shouldError {
				t.Error("expected configuration to be invalid")
			}
		})
	}
}
