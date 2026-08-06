package protocol

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/patrickmn/go-cache"
)

func TestOpenHostUsesDestinationMapping(t *testing.T) {
	var dialed string
	gw := Gateway{
		DestinationMappings: map[string]string{
			"rdp.example.com:3389": "192.0.2.42:3389",
		},
		dialTimeout: func(network, address string, timeout time.Duration) (net.Conn, error) {
			dialed = address
			return nil, errors.New("stop after recording destination")
		},
	}

	_, destination, err := gw.openHost(context.Background(), "RDP.EXAMPLE.COM.:3389")
	if err == nil {
		t.Fatal("openHost unexpectedly succeeded")
	}
	if destination != "192.0.2.42:3389" || dialed != destination {
		t.Fatalf("openHost dialed %q and returned %q", dialed, destination)
	}
}

func TestAuthorizeAndOpenHostChecksFQDNBeforeDialingMappedIP(t *testing.T) {
	events := make([]string, 0, 2)
	gw := Gateway{
		CheckHost: func(ctx context.Context, host string) (bool, error) {
			events = append(events, "authorize "+host)
			return host == "rdp.example.com:3389", nil
		},
		DestinationMappings: map[string]string{
			"rdp.example.com:3389": "192.0.2.42:3389",
		},
		dialTimeout: func(network, address string, timeout time.Duration) (net.Conn, error) {
			events = append(events, "dial "+address)
			return nil, errors.New("stop after recording destination")
		},
	}

	_, _, _ = gw.authorizeAndOpenHost(context.Background(), "rdp.example.com:3389")
	want := []string{"authorize rdp.example.com:3389", "dial 192.0.2.42:3389"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
}

func TestAuthorizeAndOpenHostDoesNotDialDeniedHost(t *testing.T) {
	dialed := false
	gw := Gateway{
		CheckHost: func(ctx context.Context, host string) (bool, error) {
			return false, nil
		},
		dialTimeout: func(network, address string, timeout time.Duration) (net.Conn, error) {
			dialed = true
			return nil, nil
		},
	}

	_, _, err := gw.authorizeAndOpenHost(context.Background(), "denied.example.com:3389")
	if !errors.Is(err, ErrHostNotAllowed) || dialed {
		t.Fatalf("authorizeAndOpenHost returned %v with dialed=%v", err, dialed)
	}
}

func TestAuthorizeAndOpenHostUsesOnePolicySnapshot(t *testing.T) {
	oldPolicy := NewGatewayPolicy(
		[]string{"rdp.example.com:3389"},
		"unsigned",
		map[string]string{"rdp.example.com:3389": "192.0.2.1:3389"},
		nil,
		false,
	)
	store := NewPolicyStore(oldPolicy)
	var authorizedPolicy *GatewayPolicy
	var dialed string
	gw := Gateway{
		PolicyStore: store,
		CheckHost: func(ctx context.Context, host string) (bool, error) {
			authorizedPolicy = GatewayPolicyFromContext(ctx)
			store.Store(NewGatewayPolicy(
				[]string{"rdp.example.com:3389"},
				"unsigned",
				map[string]string{"rdp.example.com:3389": "192.0.2.2:3389"},
				nil,
				false,
			))
			return true, nil
		},
		dialTimeout: func(network, address string, timeout time.Duration) (net.Conn, error) {
			dialed = address
			return nil, errors.New("stop after recording destination")
		},
	}

	_, _, _ = gw.authorizeAndOpenHost(context.Background(), "rdp.example.com:3389")
	if authorizedPolicy != oldPolicy || dialed != "192.0.2.1:3389" {
		t.Fatalf("authorized policy %p and dialed %q, want old policy %p and old mapping", authorizedPolicy, dialed, oldPolicy)
	}
}

func TestOpenHostLeavesUnmappedDestinationUnchanged(t *testing.T) {
	var dialed string
	gw := Gateway{
		dialTimeout: func(network, address string, timeout time.Duration) (net.Conn, error) {
			dialed = address
			return nil, errors.New("stop after recording destination")
		},
	}

	const host = "legacy.example.com:3389"
	_, destination, _ := gw.openHost(context.Background(), host)
	if destination != host || dialed != host {
		t.Fatalf("openHost dialed %q and returned %q, want %q", dialed, destination, host)
	}
}

func TestHeaderHasToken(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		token  string
		want   bool
	}{
		{"exact match", []string{"upgrade"}, "upgrade", true},
		{"case insensitive value", []string{"Upgrade"}, "upgrade", true},
		{"case insensitive token", []string{"upgrade"}, "UPGRADE", true},
		{"token inside comma list", []string{"keep-alive, Upgrade"}, "upgrade", true},
		{"token with surrounding whitespace", []string{" keep-alive ,\tupgrade\t"}, "upgrade", true},
		{"not present", []string{"keep-alive"}, "upgrade", false},
		{"empty header", nil, "upgrade", false},
		{"substring must not match", []string{"upgrader"}, "upgrade", false},
		{"multiple header values", []string{"keep-alive", "Upgrade"}, "upgrade", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add("X-Test", v)
			}
			if got := headerHasToken(h, "X-Test", tc.token); got != tc.want {
				t.Errorf("headerHasToken(%v, %q) = %v, want %v", tc.values, tc.token, got, tc.want)
			}
		})
	}
}

// newGatewayTestServer starts an httptest server that injects a minimal
// identity into the request context so HandleGatewayProtocol's downstream
// code can run without panicking.
func newGatewayTestServer(t *testing.T, gw *Gateway) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := identity.NewUser()
		id.SetAttribute(identity.AttrRemoteAddr, "127.0.0.1:0")
		id.SetAttribute(identity.AttrClientIp, "127.0.0.1")
		r = identity.AddToRequestCtx(id, r)
		gw.HandleGatewayProtocol(w, r)
	})
	return httptest.NewServer(handler)
}

// TestHandleGatewayProtocolRouting drives HandleGatewayProtocol over a real
// TCP connection to verify the Connection/Upgrade header detection picks
// the right sub-handler. Using raw TCP is necessary because the legacy
// branch hijacks the connection and the websocket branch speaks 101
// Switching Protocols, neither of which plays nicely with net/http's
// standard client.
func TestHandleGatewayProtocolRouting(t *testing.T) {
	srv := newGatewayTestServer(t, &Gateway{})
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")

	cases := []struct {
		name           string
		request        string
		wantStatusLine string
	}{
		{
			name: "RDG_OUT_DATA without upgrade headers routes to legacy",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-legacy\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 200 OK",
		},
		{
			name: "RDG_OUT_DATA with upgrade headers routes to websocket",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-ws\r\n" +
				"Connection: Upgrade\r\n" +
				"Upgrade: websocket\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 101 Switching Protocols",
		},
		{
			name: "RDG_OUT_DATA with Connection token list still routes to websocket",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-ws-list\r\n" +
				"Connection: keep-alive, Upgrade\r\n" +
				"Upgrade: websocket\r\n" +
				"Sec-WebSocket-Version: 13\r\n" +
				"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 101 Switching Protocols",
		},
		{
			name: "RDG_OUT_DATA with partially matching headers routes to legacy",
			request: "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
				"Host: " + addr + "\r\n" +
				"Rdg-Connection-Id: test-partial\r\n" +
				"Connection: Upgrade\r\n" +
				"\r\n",
			wantStatusLine: "HTTP/1.1 200 OK",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()

			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			if _, err := conn.Write([]byte(tc.request)); err != nil {
				t.Fatalf("write: %v", err)
			}

			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Fatalf("read status line: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if line != tc.wantStatusLine {
				t.Errorf("status line = %q, want %q", line, tc.wantStatusLine)
			}
		})
	}
}

// TestTunnelOwnershipEnforced asserts that an Rdg-Connection-Id which already
// has a cached tunnel cannot be reused by a different identity. The connection
// id travels in plain HTTP headers, so a client that learns or guesses one
// must not be able to attach to the original tunnel — the cache is for
// matching the two halves of the same client's session, not for authorizing
// access.
func TestTunnelOwnershipEnforced(t *testing.T) {
	connId := "shared-connid-ownership"

	aliceID := identity.NewUser()
	aliceID.SetUserName("alice")
	aliceID.SetAttribute(identity.AttrRemoteAddr, "10.1.1.1:1234")
	aliceID.SetAttribute(identity.AttrClientIp, "10.1.1.1")
	c.Set(connId, &Tunnel{
		RDGId:      connId,
		RemoteAddr: "10.1.1.1:1234",
		User:       aliceID,
	}, cache.DefaultExpiration)
	defer c.Delete(connId)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bob := identity.NewUser()
		bob.SetUserName("bob")
		bob.SetAttribute(identity.AttrRemoteAddr, "10.2.2.2:5678")
		bob.SetAttribute(identity.AttrClientIp, "10.2.2.2")
		r = identity.AddToRequestCtx(bob, r)
		(&Gateway{}).HandleGatewayProtocol(w, r)
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	req := "RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Rdg-Connection-Id: " + connId + "\r\n" +
		"\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}

	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	line = strings.TrimRight(line, "\r\n")

	if strings.HasPrefix(line, "HTTP/1.1 2") {
		t.Fatalf("a different identity attached to a cached tunnel via Rdg-Connection-Id (status %q); the header was treated as authorization", line)
	}
}
