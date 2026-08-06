package config

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/protocol"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/security"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// knownDefaultSecrets is the list of placeholder session/token-key values
// that appear in README.md and the dev compose files. Operators that
// copy-paste the examples into a real deployment would be running with
// widely-published keys, so the gateway refuses to start when one of these
// is set for any of the session-/token-binding fields.
var knownDefaultSecrets = []string{
	"thisisasessionkeyreplacethisjetzt",
	"thisisasessionkeyreplacethisjetz",
	"thisisasessionkeyreplacethisnunu!",
	"thisisasessionkeyreplacethisnunu",
	"thisisasessionencryptionkey12345",
}

func checkDefaultSecrets(c *Configuration) error {
	fields := []struct {
		name  string
		value string
	}{
		{"server.sessionkey", c.Server.SessionKey},
		{"server.sessionencryptionkey", c.Server.SessionEncryptionKey},
		{"security.paatokensigningkey", c.Security.PAATokenSigningKey},
		{"security.paatokenencryptionkey", c.Security.PAATokenEncryptionKey},
		{"security.usertokensigningkey", c.Security.UserTokenSigningKey},
		{"security.usertokenencryptionkey", c.Security.UserTokenEncryptionKey},
		{"security.querytokensigningkey", c.Security.QueryTokenSigningKey},
	}
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		for _, def := range knownDefaultSecrets {
			if f.value == def {
				return fmt.Errorf("%s is set to a known placeholder value (%q); replace it with a unique secret before starting", f.name, def)
			}
		}
	}
	return nil
}

const (
	TlsDisable = "disable"
	TlsAuto    = "auto"

	HostSelectionSigned     = "signed"
	HostSelectionRoundRobin = "roundrobin"
	HostSelectionAny        = "any"
	HostSelectionUnsigned   = "unsigned"

	SessionStoreCookie = "cookie"
	SessionStoreFile   = "file"

	AuthenticationOpenId   = "openid"
	AuthenticationBasic    = "local"
	AuthenticationKerberos = "kerberos"
	AuthenticationHeader   = "header"
)

type Configuration struct {
	Server   ServerConfig   `koanf:"server"`
	OpenId   OpenIDConfig   `koanf:"openid"`
	Kerberos KerberosConfig `koanf:"kerberos"`
	Header   HeaderConfig   `koanf:"header"`
	Caps     RDGCapsConfig  `koanf:"caps"`
	Security SecurityConfig `koanf:"security"`
	Client   ClientConfig   `koanf:"client"`
}

type ServerConfig struct {
	GatewayAddress       string              `koanf:"gatewayaddress"`
	Port                 int                 `koanf:"port"`
	CertFile             string              `koanf:"certfile"`
	KeyFile              string              `koanf:"keyfile"`
	Hosts                []string            `koanf:"hosts"`
	Destinations         []DestinationConfig `koanf:"destinations"`
	HostSelection        string              `koanf:"hostselection"`
	SessionKey           string              `koanf:"sessionkey"`
	SessionEncryptionKey string              `koanf:"sessionencryptionkey"`
	SessionStore         string              `koanf:"sessionstore"`
	MaxSessionLength     int                 `koanf:"maxsessionlength"`
	SendBuf              int                 `koanf:"sendbuf"`
	ReceiveBuf           int                 `koanf:"receivebuf"`
	Tls                  string              `koanf:"tls"`
	Authentication       []string            `koanf:"authentication"`
	AuthSocket           string              `koanf:"authsocket"`
	BasicAuthTimeout     int                 `koanf:"basicauthtimeout"`
	// AllowedDestinationPorts gates the TCP ports `hostselection: any` may
	// forward to. Empty defaults to {3389}. Ignored for the curated host
	// modes (roundrobin, signed, unsigned).
	AllowedDestinationPorts []int `koanf:"alloweddestinationports"`
	// AllowPrivateDestinations, when true, lets `hostselection: any`
	// forward to loopback, RFC1918, link-local, and IPv6 ULA targets.
	// Default false.
	AllowPrivateDestinations bool `koanf:"allowprivatedestinations"`
	// TrustedProxies is the CIDR allow-list of upstream proxies whose
	// X-Forwarded-For header is honored when deriving the client IP.
	// Empty (the default) makes the gateway ignore X-Forwarded-For
	// entirely and use r.RemoteAddr.
	TrustedProxies []string `koanf:"trustedproxies"`
}

type DestinationConfig struct {
	Hostname string `koanf:"hostname"`
	Address  string `koanf:"address"`
	Port     int    `koanf:"port"`
}

func (d DestinationConfig) Endpoints() (requested string, dial string, err error) {
	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Hostname), "."))
	if hostname == "" || strings.ContainsAny(hostname, " :/[]") {
		return "", "", fmt.Errorf("invalid destination hostname %q", d.Hostname)
	}
	ip := net.ParseIP(strings.TrimSpace(d.Address))
	if ip == nil {
		return "", "", fmt.Errorf("destination %q has invalid IP address %q", hostname, d.Address)
	}
	port := d.Port
	if port == 0 {
		port = 3389
	}
	if port < 1 || port > 65535 {
		return "", "", fmt.Errorf("destination %q has invalid port %d", hostname, d.Port)
	}
	requested, err = protocol.CanonicalHostPort(net.JoinHostPort(hostname, strconv.Itoa(port)))
	if err != nil {
		return "", "", err
	}
	return requested, net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func (s *ServerConfig) DestinationMappings() (map[string]string, error) {
	mappings := make(map[string]string, len(s.Destinations))
	for _, destination := range s.Destinations {
		requested, dial, err := destination.Endpoints()
		if err != nil {
			return nil, err
		}
		if _, exists := mappings[requested]; exists {
			return nil, fmt.Errorf("duplicate destination %q", requested)
		}
		mappings[requested] = dial
	}
	return mappings, nil
}

func (s *ServerConfig) EffectiveHosts() ([]string, error) {
	if _, err := s.DestinationMappings(); err != nil {
		return nil, err
	}
	hosts := append([]string(nil), s.Hosts...)
	seen := make(map[string]struct{}, len(hosts)+len(s.Destinations))
	for _, host := range hosts {
		key := strings.ToLower(host)
		if canonical, err := protocol.CanonicalHostPort(host); err == nil {
			key = canonical
		}
		seen[key] = struct{}{}
	}
	for _, destination := range s.Destinations {
		requested, _, _ := destination.Endpoints()
		if _, exists := seen[requested]; !exists {
			hosts = append(hosts, requested)
			seen[requested] = struct{}{}
		}
	}
	return hosts, nil
}

type KerberosConfig struct {
	Keytab   string `koanf:"keytab"`
	Krb5Conf string `koanf:"krb5conf"`
}

type OpenIDConfig struct {
	ProviderUrl  string `koanf:"providerurl"`
	ClientId     string `koanf:"clientid"`
	ClientSecret string `koanf:"clientsecret"`
}

type HeaderConfig struct {
	UserHeader      string `koanf:"userheader"`
	UserIdHeader    string `koanf:"useridheader"`
	EmailHeader     string `koanf:"emailheader"`
	DisplayNameHeader string `koanf:"displaynameheader"`
	// TrustedProxies is the CIDR allow-list of upstream proxies allowed to
	// stamp UserHeader (and friends). Empty disables header auth at runtime.
	TrustedProxies  []string `koanf:"trustedproxies"`
}

type RDGCapsConfig struct {
	SmartCardAuth   bool `koanf:"smartcardauth"`
	TokenAuth       bool `koanf:"tokenauth"`
	IdleTimeout     int  `koanf:"idletimeout"`
	RedirectAll     bool `koanf:"redirectall"`
	DisableRedirect bool `koanf:"disableredirect"`
	EnableClipboard bool `koanf:"enableclipboard"`
	EnablePrinter   bool `koanf:"enableprinter"`
	EnablePort      bool `koanf:"enableport"`
	EnablePnp       bool `koanf:"enablepnp"`
	EnableDrive     bool `koanf:"enabledrive"`
}

type SecurityConfig struct {
	PAATokenEncryptionKey  string `koanf:"paatokenencryptionkey"`
	PAATokenSigningKey     string `koanf:"paatokensigningkey"`
	UserTokenEncryptionKey string `koanf:"usertokenencryptionkey"`
	UserTokenSigningKey    string `koanf:"usertokensigningkey"`
	QueryTokenSigningKey   string `koanf:"querytokensigningkey"`
	QueryTokenIssuer       string `koanf:"querytokenissuer"`
	VerifyClientIp         bool   `koanf:"verifyclientip"`
	EnableUserToken        bool   `koanf:"enableusertoken"`
}

type ClientConfig struct {
	Defaults string `koanf:"defaults"`
	// kept for backwards compatibility
	UsernameTemplate string `koanf:"usernametemplate"`
	SplitUserDomain  bool   `koanf:"splituserdomain"`
	NoUsername       bool   `koanf:"nousername"`
	SigningCert      string `koanf:"signingcert"`
	SigningKey       string `koanf:"signingkey"`
	// RdpOverridableKeys is the operator allow-list of RDP setting keys that
	// the /connect endpoint may override from URL query parameters. Empty
	// disables URL-based overrides. Entries are normalized (lowercase, no
	// whitespace), so "use multimon" and "usemultimon" are equivalent.
	RdpOverridableKeys []string `koanf:"rdpoverridablekeys"`
}

func ToCamel(s string) string {
	s = strings.TrimSpace(s)
	n := strings.Builder{}
	n.Grow(len(s))
	var capNext bool = true
	for i, v := range []byte(s) {
		vIsCap := v >= 'A' && v <= 'Z'
		vIsLow := v >= 'a' && v <= 'z'
		if capNext {
			if vIsLow {
				v += 'A'
				v -= 'a'
			}
		} else if i == 0 {
			if vIsCap {
				v += 'a'
				v -= 'A'
			}
		}
		if vIsCap || vIsLow {
			n.WriteByte(v)
			capNext = false
		} else if vIsNum := v >= '0' && v <= '9'; vIsNum {
			n.WriteByte(v)
			capNext = true
		} else {
			capNext = v == '_' || v == ' ' || v == '-' || v == '.'
			if v == '.' {
				n.WriteByte(v)
			}
		}
	}
	return n.String()
}

var Conf Configuration

func unmarshalConfiguration(k *koanf.Koanf, conf *Configuration) error {
	koanfTag := koanf.UnmarshalConf{Tag: "koanf"}
	sections := []struct {
		name   string
		target interface{}
	}{
		{name: "Server", target: &conf.Server},
		{name: "OpenId", target: &conf.OpenId},
		{name: "Header", target: &conf.Header},
		{name: "Caps", target: &conf.Caps},
		{name: "Security", target: &conf.Security},
		{name: "Client", target: &conf.Client},
		{name: "Kerberos", target: &conf.Kerberos},
	}
	for _, section := range sections {
		if err := k.UnmarshalWithConf(section.name, section.target, koanfTag); err != nil {
			return fmt.Errorf("decode %s configuration: %w", section.name, err)
		}
	}
	return nil
}

func loadConfigurationData(configFile string) (*koanf.Koanf, error) {
	k := koanf.New(".")
	if err := k.Load(confmap.Provider(map[string]interface{}{
		"Server.Tls":                 "auto",
		"Server.Port":                443,
		"Server.SessionStore":        "cookie",
		"Server.HostSelection":       "roundrobin",
		"Server.Authentication":      "openid",
		"Server.AuthSocket":          "/tmp/rdpgw-auth.sock",
		"Server.BasicAuthTimeout":    5,
		"Client.NetworkAutoDetect":   1,
		"Client.BandwidthAutoDetect": 1,
		"Security.VerifyClientIp":    true,
		"Caps.TokenAuth":             true,
	}, "."), nil); err != nil {
		return nil, fmt.Errorf("load configuration defaults: %w", err)
	}

	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		log.Printf("Config file %s not found, using defaults and environment", configFile)
	} else {
		if err := k.Load(file.Provider(configFile), yaml.Parser()); err != nil {
			return nil, fmt.Errorf("load config from file: %w", err)
		}
	}

	if err := k.Load(env.ProviderWithValue("RDPGW_", ".", func(s string, v string) (string, interface{}) {
		key := strings.Replace(strings.ToLower(strings.TrimPrefix(s, "RDPGW_")), "__", ".", -1)
		key = ToCamel(key)

		v = strings.Trim(v, " ")

		// handle lists
		if strings.Contains(v, " ") {
			return key, strings.Split(v, " ")
		}
		return key, v

	}), nil); err != nil {
		return nil, fmt.Errorf("load config from environment: %w", err)
	}
	return k, nil
}

func LoadServerConfig(configFile string) (ServerConfig, error) {
	k, err := loadConfigurationData(configFile)
	if err != nil {
		return ServerConfig{}, err
	}
	var server ServerConfig
	koanfTag := koanf.UnmarshalConf{Tag: "koanf"}
	if err := k.UnmarshalWithConf("Server", &server, koanfTag); err != nil {
		return ServerConfig{}, fmt.Errorf("decode Server configuration: %w", err)
	}
	if _, err := server.DestinationMappings(); err != nil {
		return ServerConfig{}, fmt.Errorf("invalid server destinations: %w", err)
	}
	return server, nil
}

func Load(configFile string) Configuration {
	k, err := loadConfigurationData(configFile)
	if err != nil {
		log.Fatalf("Error loading configuration: %v", err)
	}

	if err := unmarshalConfiguration(k, &Conf); err != nil {
		log.Fatalf("Error decoding configuration: %v", err)
	}
	if _, err := Conf.Server.DestinationMappings(); err != nil {
		log.Fatalf("invalid server destinations: %s", err)
	}

	if err := checkDefaultSecrets(&Conf); err != nil {
		log.Fatalf("refusing to start: %s", err)
	}

	if len(Conf.Security.PAATokenEncryptionKey) != 32 {
		Conf.Security.PAATokenEncryptionKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `security.paatokenencryptionkey` specified (empty or not 32 characters). Setting to random")
	}

	if len(Conf.Security.PAATokenSigningKey) != 32 {
		Conf.Security.PAATokenSigningKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `security.paatokensigningkey` specified (empty or not 32 characters). Setting to random")
	}

	if Conf.Security.EnableUserToken {
		if len(Conf.Security.UserTokenEncryptionKey) != 32 {
			Conf.Security.UserTokenEncryptionKey, _ = security.GenerateRandomString(32)
			log.Printf("No valid `security.usertokenencryptionkey` specified (empty or not 32 characters). Setting to random")
		}
	}

	if len(Conf.Server.SessionKey) != 32 {
		Conf.Server.SessionKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `server.sessionkey` specified (empty or not 32 characters). Setting to random")
	}

	if len(Conf.Server.SessionEncryptionKey) != 32 {
		Conf.Server.SessionEncryptionKey, _ = security.GenerateRandomString(32)
		log.Printf("No valid `server.sessionencryptionkey` specified (empty or not 32 characters). Setting to random")
	}

	if Conf.Server.HostSelection == "signed" && len(Conf.Security.QueryTokenSigningKey) == 0 {
		log.Fatalf("host selection is set to `signed` but `querytokensigningkey` is not set")
	}

	if Conf.Server.BasicAuthEnabled() && Conf.Server.Tls == "disable" {
		log.Fatalf("basicauth=local and tls=disable are mutually exclusive")
	}

	if Conf.Server.NtlmEnabled() && Conf.Server.KerberosEnabled() {
		log.Fatalf("ntlm and kerberos authentication are not stackable")
	}

	if !Conf.Caps.TokenAuth && Conf.Server.OpenIDEnabled() {
		log.Fatalf("openid is configured but tokenauth disabled")
	}

	if Conf.Server.KerberosEnabled() && Conf.Kerberos.Keytab == "" {
		log.Fatalf("kerberos is configured but no keytab was specified")
	}

	if Conf.Server.HeaderEnabled() && Conf.Header.UserHeader == "" {
		log.Fatalf("header authentication is configured but no user header was specified")
	}

	// prepend '//' if required for URL parsing
	if !strings.Contains(Conf.Server.GatewayAddress, "//") {
		Conf.Server.GatewayAddress = "//" + Conf.Server.GatewayAddress
	}

	return Conf
}

func (s *ServerConfig) OpenIDEnabled() bool {
	return s.matchAuth("openid")
}

func (s *ServerConfig) KerberosEnabled() bool {
	return s.matchAuth("kerberos")
}

func (s *ServerConfig) BasicAuthEnabled() bool {
	return s.matchAuth("local") || s.matchAuth("basic")
}

func (s *ServerConfig) NtlmEnabled() bool {
	return s.matchAuth("ntlm")
}

func (s *ServerConfig) HeaderEnabled() bool {
	return s.matchAuth("header")
}

func (s *ServerConfig) matchAuth(needle string) bool {
	for _, q := range s.Authentication {
		if q == needle {
			return true
		}
	}
	return false
}
