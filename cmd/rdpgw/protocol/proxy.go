package protocol

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/proxy"
)

func init() {
	proxy.RegisterDialerType("http", newHTTPConnectDialer)
	proxy.RegisterDialerType("https", newHTTPConnectDialer)
}

type httpConnectDialer struct {
	forward       proxy.Dialer
	proxyAddress  string
	tlsConfig     *tls.Config
	authorization string
}

func newHTTPConnectDialer(proxyURL *url.URL, forward proxy.Dialer) (proxy.Dialer, error) {
	host := proxyURL.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid proxy URL: missing host")
	}

	port := proxyURL.Port()
	switch proxyURL.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return nil, fmt.Errorf("invalid proxy URL: unsupported scheme %q", proxyURL.Scheme)
	}

	dialer := &httpConnectDialer{
		forward:      forward,
		proxyAddress: net.JoinHostPort(host, port),
	}
	if proxyURL.Scheme == "https" {
		dialer.tlsConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
		}
	}
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		credentials := proxyURL.User.Username() + ":" + password
		dialer.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	}

	return dialer, nil
}

func dialFromEnvironment(ctx context.Context, network, address string) (net.Conn, error) {
	forward := proxy.Direct
	proxyAddress := firstEnvironmentValue("ALL_PROXY", "all_proxy")
	if proxyAddress == "" {
		return forward.DialContext(ctx, network, address)
	}

	proxyURL, err := url.Parse(proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("parse ALL_PROXY: %w", err)
	}
	dialer, err := proxy.FromURL(proxyURL, forward)
	if err != nil {
		return nil, fmt.Errorf("configure ALL_PROXY: %w", err)
	}

	if noProxy := firstEnvironmentValue("NO_PROXY", "no_proxy"); noProxy != "" {
		bypass, err := bypassProxy(noProxy, address)
		if err != nil {
			return nil, fmt.Errorf("evaluate NO_PROXY: %w", err)
		}
		if bypass {
			dialer = forward
		}
	}
	return dialContext(ctx, dialer, network, address)
}

func bypassProxy(noProxy, address string) (bool, error) {
	proxyForURL := (&httpproxy.Config{
		HTTPProxy: "http://proxy.invalid",
		NoProxy:   noProxy,
	}).ProxyFunc()
	proxyURL, err := proxyForURL(&url.URL{Scheme: "http", Host: address})
	return proxyURL == nil, err
}

func firstEnvironmentValue(names ...string) string {
	for _, name := range names {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}
	return ""
}

func (d *httpConnectDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *httpConnectDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("HTTP CONNECT proxy does not support network %q", network)
	}

	conn, err := dialContext(ctx, d.forward, "tcp", d.proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy: %w", err)
	}
	closeConn := true
	defer func() {
		if closeConn {
			conn.Close()
		}
	}()

	if d.tlsConfig != nil {
		tlsConn := tls.Client(conn, d.tlsConfig.Clone())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("establish TLS connection to proxy: %w", err)
		}
		conn = tlsConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set proxy handshake deadline: %w", err)
		}
	}
	stopCancellation := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Now())
	})

	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if d.authorization != "" {
		request.Header.Set("Proxy-Authorization", d.authorization)
	}
	if err := request.Write(conn); err != nil {
		stopCancellation()
		return nil, fmt.Errorf("write proxy CONNECT request: %w", err)
	}

	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, request)
	stopCancellation()
	if err != nil {
		return nil, fmt.Errorf("read proxy CONNECT response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy CONNECT failed: %s", response.Status)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear proxy handshake deadline: %w", err)
	}

	closeConn = false
	if reader.Buffered() == 0 {
		return conn, nil
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(buffer []byte) (int, error) {
	return c.reader.Read(buffer)
}

func dialContext(ctx context.Context, dialer proxy.Dialer, network, address string) (net.Conn, error) {
	if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
		return contextDialer.DialContext(ctx, network, address)
	}

	type result struct {
		conn net.Conn
		err  error
	}
	resultChannel := make(chan result)
	go func() {
		conn, err := dialer.Dial(network, address)
		select {
		case resultChannel <- result{conn: conn, err: err}:
		case <-ctx.Done():
			if conn != nil {
				conn.Close()
			}
		}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-resultChannel:
		if err := ctx.Err(); err != nil {
			if result.conn != nil {
				result.conn.Close()
			}
			return nil, err
		}
		return result.conn, result.err
	}
}
