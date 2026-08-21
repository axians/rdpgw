package protocol

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

type contextDialerFunc func(context.Context, string, string) (net.Conn, error)

type dialerFunc func(string, string) (net.Conn, error)

func (dial dialerFunc) Dial(network, address string) (net.Conn, error) {
	return dial(network, address)
}

func (dial contextDialerFunc) Dial(network, address string) (net.Conn, error) {
	return dial(context.Background(), network, address)
}

func (dial contextDialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address)
}

func TestHTTPConnectDialer(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	t.Cleanup(func() {
		proxyClient.Close()
		proxyServer.Close()
	})

	requestChannel := make(chan *http.Request, 1)
	errorChannel := make(chan error, 1)
	go func() {
		request, err := http.ReadRequest(bufio.NewReader(proxyServer))
		if err != nil {
			errorChannel <- err
			return
		}
		requestChannel <- request
		_, err = fmt.Fprint(proxyServer, "HTTP/1.1 200 Connection Established\r\n\r\nRDP")
		errorChannel <- err
	}()

	proxyURL, err := url.Parse("http://gateway:secret@proxy.example:3128")
	require.NoError(t, err)
	dialer, err := newHTTPConnectDialer(proxyURL, contextDialerFunc(
		func(ctx context.Context, network, address string) (net.Conn, error) {
			assert.Equal(t, "tcp", network)
			assert.Equal(t, "proxy.example:3128", address)
			return proxyClient, nil
		},
	))
	require.NoError(t, err)

	conn, err := dialer.(proxy.ContextDialer).DialContext(context.Background(), "tcp", "rdp.example:3389")
	require.NoError(t, err)

	request := <-requestChannel
	assert.Equal(t, http.MethodConnect, request.Method)
	assert.Equal(t, "rdp.example:3389", request.Host)
	assert.Equal(t, "Basic Z2F0ZXdheTpzZWNyZXQ=", request.Header.Get("Proxy-Authorization"))

	payload, err := io.ReadAll(io.LimitReader(conn, 3))
	require.NoError(t, err)
	assert.Equal(t, "RDP", string(payload))
	require.NoError(t, <-errorChannel)
}

func TestHTTPSConnectDialer(t *testing.T) {
	requestChannel := make(chan *http.Request, 1)
	errorChannel := make(chan error, 1)
	proxyServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requestChannel <- request
		conn, writer, err := response.(http.Hijacker).Hijack()
		if err != nil {
			errorChannel <- err
			return
		}
		defer conn.Close()
		_, err = fmt.Fprint(writer, "HTTP/1.1 200 Connection Established\r\n\r\nRDP")
		if err == nil {
			err = writer.Flush()
		}
		errorChannel <- err
	}))
	t.Cleanup(proxyServer.Close)

	proxyURL, err := url.Parse(proxyServer.URL)
	require.NoError(t, err)
	dialer, err := newHTTPConnectDialer(proxyURL, proxy.Direct)
	require.NoError(t, err)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(proxyServer.Certificate())
	dialer.(*httpConnectDialer).tlsConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootCAs,
		ServerName: proxyURL.Hostname(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", "rdp.example:3389")
	require.NoError(t, err)
	defer conn.Close()

	assert.Equal(t, "rdp.example:3389", (<-requestChannel).Host)
	payload, err := io.ReadAll(io.LimitReader(conn, 3))
	require.NoError(t, err)
	assert.Equal(t, "RDP", string(payload))
	require.NoError(t, <-errorChannel)
}

func TestHTTPConnectDialerRejectsNonOKResponse(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	t.Cleanup(func() {
		proxyClient.Close()
		proxyServer.Close()
	})

	go func() {
		_, _ = http.ReadRequest(bufio.NewReader(proxyServer))
		_, _ = fmt.Fprint(proxyServer, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	}()
	dialer := &httpConnectDialer{
		forward: contextDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			return proxyClient, nil
		}),
		proxyAddress: "proxy.example:3128",
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", "rdp.example:3389")
	require.ErrorContains(t, err, "407 Proxy Authentication Required")
	assert.Nil(t, conn)
}

func TestDialFromEnvironmentRejectsInvalidProxy(t *testing.T) {
	t.Setenv("ALL_PROXY", "://invalid")
	t.Setenv("all_proxy", "")

	conn, err := dialFromEnvironment(context.Background(), "tcp", "rdp.example:3389")
	require.ErrorContains(t, err, "parse ALL_PROXY")
	assert.Nil(t, conn)
}

func TestBypassProxy(t *testing.T) {
	tests := []struct {
		name     string
		noProxy  string
		address  string
		expected bool
	}{
		{name: "wildcard", noProxy: "*", address: "rdp.example:3389", expected: true},
		{name: "domain", noProxy: "example.com", address: "rdp.example.com:3389", expected: true},
		{name: "subdomains only", noProxy: ".example.com", address: "example.com:3389", expected: false},
		{name: "case insensitive", noProxy: "EXAMPLE.COM", address: "rdp.example.com:3389", expected: true},
		{name: "matching port", noProxy: "rdp.example:3389", address: "rdp.example:3389", expected: true},
		{name: "different port", noProxy: "rdp.example:443", address: "rdp.example:3389", expected: false},
		{name: "CIDR", noProxy: "192.0.2.0/24", address: "192.0.2.10:3389", expected: true},
		{name: "IPv6", noProxy: "2001:db8::1", address: "[2001:db8::1]:3389", expected: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, err := bypassProxy(test.noProxy, test.address)
			require.NoError(t, err)
			assert.Equal(t, test.expected, actual)
		})
	}
}

func TestDialContextClosesLateConnection(t *testing.T) {
	proxyClient, proxyServer := net.Pipe()
	t.Cleanup(func() {
		proxyClient.Close()
		proxyServer.Close()
	})
	releaseDial := make(chan struct{})
	dialer := dialerFunc(func(network, address string) (net.Conn, error) {
		<-releaseDial
		return proxyClient, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := dialContext(ctx, dialer, "tcp", "proxy.example:3128")
	assert.Nil(t, conn)
	require.ErrorIs(t, err, context.Canceled)
	close(releaseDial)

	require.NoError(t, proxyServer.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = proxyServer.Read(make([]byte, 1))
	require.True(t, errors.Is(err, io.EOF), "late connection was not closed: %v", err)
}
