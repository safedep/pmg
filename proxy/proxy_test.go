package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/safedep/pmg/internal/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewProxyServerSecuresUpstreamTLSConfig(t *testing.T) {
	server, err := NewProxyServer(&ProxyConfig{
		ListenAddr:     "127.0.0.1:0",
		EnableMITM:     false,
		ConnectTimeout: 30 * time.Second,
		RequestTimeout: 5 * time.Minute,
	})
	assert.NoError(t, err)

	internalProxy, ok := server.(*proxyServer)
	assert.True(t, ok)
	assert.NotNil(t, internalProxy.proxy.Tr)
	assert.NotNil(t, internalProxy.proxy.Tr.TLSClientConfig)
	assert.False(t, internalProxy.proxy.Tr.TLSClientConfig.InsecureSkipVerify, "upstream TLS verification must stay enabled")
	assert.GreaterOrEqual(t, internalProxy.proxy.Tr.TLSClientConfig.MinVersion, uint16(tls.VersionTLS12), "minimum TLS version should be 1.2+")
}

func TestUpstreamTLSHandshakeTimeoutFromConfig(t *testing.T) {
	tests := []struct {
		name string
		set  time.Duration
		want time.Duration
	}{
		{"configured value", 7 * time.Second, 7 * time.Second},
		{"zero uses default", 0, defaultUpstreamTLSHandshakeTimeout},
		{"negative uses default", -time.Second, defaultUpstreamTLSHandshakeTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultProxyConfig()
			cfg.EnableMITM = false
			cfg.TLSHandshakeTimeout = tt.set
			server, err := NewProxyServer(cfg)
			require.NoError(t, err)
			ps, ok := server.(*proxyServer)
			require.True(t, ok)
			assert.Equal(t, tt.want, ps.proxy.Tr.TLSHandshakeTimeout)
		})
	}
}

func TestUpstreamHandshakeTimeoutIsReportedOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, ln.Close()) }()

	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()

	cfg := DefaultProxyConfig()
	cfg.EnableMITM = false
	cfg.UpstreamDialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
	var reported []string
	cfg.OnUpstreamFailure = func(line string) { reported = append(reported, line) }
	server, err := NewProxyServer(cfg)
	require.NoError(t, err)
	ps, ok := server.(*proxyServer)
	require.True(t, ok)
	ps.proxy.Tr.TLSHandshakeTimeout = 100 * time.Millisecond
	ps.proxy.Tr.Proxy = nil

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://pypi.org/simple/six/", nil)
	require.NoError(t, err)

	_, err = ps.upstreamRoundTrip(req)
	require.Error(t, err)
	assert.True(t, isTimeout(err), "error %v must be a timeout", err)
	select {
	case conn := <-accepted:
		require.NoError(t, conn.Close())
	case <-time.After(time.Second):
		require.Fail(t, "the proxy did not connect upstream")
	}
	select {
	case conn := <-accepted:
		require.NoError(t, conn.Close())
		assert.Fail(t, "a handshake timeout must not be retried")
	case <-time.After(200 * time.Millisecond):
	}
	require.Len(t, reported, 1)
	assert.Contains(t, reported[0], "upstream GET pypi.org failed after")
	assert.Contains(t, reported[0], "TLS handshake timeout")
}

func TestNewProxyServerUpstreamTransportEnablesHTTP2(t *testing.T) {
	server, err := NewProxyServer(&ProxyConfig{
		ListenAddr:     "127.0.0.1:0",
		EnableMITM:     false,
		ConnectTimeout: 30 * time.Second,
		RequestTimeout: 5 * time.Minute,
	})
	assert.NoError(t, err)

	internalProxy, ok := server.(*proxyServer)
	assert.True(t, ok)

	tr := internalProxy.proxy.Tr
	assert.True(t, tr.ForceAttemptHTTP2, "HTTP/2 must be enabled to allow upstream connection multiplexing")
	assert.Equal(t, 100, tr.MaxConnsPerHost, "MaxConnsPerHost should cap concurrent connections per upstream host")
	assert.Equal(t, 50, tr.MaxIdleConnsPerHost, "MaxIdleConnsPerHost should be raised from default of 2 for connection reuse")
	assert.Equal(t, 200, tr.MaxIdleConns, "MaxIdleConns should accommodate multiple upstream registries")
}

func TestServerTimeoutSeparateFromRequestTimeout(t *testing.T) {
	server, err := NewProxyServer(&ProxyConfig{
		ListenAddr:             "127.0.0.1:0",
		EnableMITM:             false,
		ConnectTimeout:         30 * time.Second,
		RequestTimeout:         5 * time.Minute,
		ServerReadWriteTimeout: defaultServerReadWriteTimeout,
	})
	require.NoError(t, err)

	ps, ok := server.(*proxyServer)
	require.True(t, ok)
	require.NoError(t, ps.Start())
	defer func() { _ = ps.Stop(t.Context()) }()

	// http.Server timeouts should use ServerReadWriteTimeout, not RequestTimeout
	assert.Equal(t, defaultServerReadWriteTimeout, ps.server.ReadTimeout,
		"server ReadTimeout should use ServerReadWriteTimeout to avoid deadline leaking into hijacked CONNECT tunnels")
	assert.Equal(t, defaultServerReadWriteTimeout, ps.server.WriteTimeout,
		"server WriteTimeout should use ServerReadWriteTimeout to avoid deadline leaking into hijacked CONNECT tunnels")
}

func TestServerTimeoutDefaultsWhenZero(t *testing.T) {
	server, err := NewProxyServer(&ProxyConfig{
		ListenAddr:     "127.0.0.1:0",
		EnableMITM:     false,
		ConnectTimeout: 30 * time.Second,
		RequestTimeout: 5 * time.Minute,
		// ServerReadWriteTimeout omitted (zero value)
	})
	require.NoError(t, err)

	ps, ok := server.(*proxyServer)
	require.True(t, ok)
	require.NoError(t, ps.Start())
	defer func() { _ = ps.Stop(t.Context()) }()

	assert.Equal(t, defaultServerReadWriteTimeout, ps.server.ReadTimeout,
		"server ReadTimeout should default to 30 minutes when ServerReadWriteTimeout is zero")
	assert.Equal(t, defaultServerReadWriteTimeout, ps.server.WriteTimeout,
		"server WriteTimeout should default to 30 minutes when ServerReadWriteTimeout is zero")
}

func TestProxyWithLoopbackBypass(t *testing.T) {
	tests := []struct {
		name         string
		url          string
		shouldBypass bool
	}{
		{"localhost bypassed", "http://localhost:9876/", true},
		{"127.0.0.1 bypassed", "http://127.0.0.1:9876/", true},
		{"ipv6 loopback bypassed", "http://[::1]:9876/", true},
		{"registry not bypassed", "https://registry.npmjs.org/lodash", false},
		{"external host not bypassed", "http://example.com/", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := url.Parse(tt.url)
			require.NoError(t, err)

			req := &http.Request{URL: parsed}
			proxyURL, err := proxyWithLoopbackBypass(req)
			assert.NoError(t, err)

			if tt.shouldBypass {
				assert.Nil(t, proxyURL, "loopback address should bypass proxy")
			}
		})
	}
}

func TestNewProxyServerRejectsUntrustedUpstreamCertByDefault(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	server, err := NewProxyServer(&ProxyConfig{
		ListenAddr:     "127.0.0.1:0",
		EnableMITM:     false,
		ConnectTimeout: 30 * time.Second,
		RequestTimeout: 5 * time.Minute,
	})
	assert.NoError(t, err)

	internalProxy, ok := server.(*proxyServer)
	assert.True(t, ok)

	req, err := http.NewRequest(http.MethodGet, target.URL, nil)
	assert.NoError(t, err)

	resp, err := internalProxy.proxy.Tr.RoundTrip(req)
	assert.Error(t, err, "untrusted upstream certificate should fail verification")
	assert.Nil(t, resp)
}

func TestResponseProtoNormalisedToHTTP11(t *testing.T) {
	// When the upstream transport negotiates HTTP/2, responses arrive with
	// Proto "HTTP/2.0". goproxy writes MITM responses via resp.Write() which
	// serialises the status line verbatim. An HTTP/1.1 client rejects the
	// "HTTP/2.0 200 OK" status line and resets the connection.
	// The OnResponse handler must normalise the proto back to HTTP/1.1.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	server, err := NewProxyServer(&ProxyConfig{
		ListenAddr:     "127.0.0.1:0",
		EnableMITM:     false,
		ConnectTimeout: 5 * time.Second,
		RequestTimeout: 5 * time.Second,
	})
	assert.NoError(t, err)

	ps, ok := server.(*proxyServer)
	assert.True(t, ok)

	// Simulate an HTTP/2 response going through the OnResponse handler by
	// sending a request through the proxy to the upstream test server.
	assert.NoError(t, ps.Start())
	defer func() {
		_ = ps.Stop(t.Context())
	}()

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{
				Scheme: "http",
				Host:   ps.Address(),
			}),
		},
	}

	resp, err := client.Get(upstream.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, 1, resp.ProtoMajor, "response ProtoMajor should be 1 (HTTP/1.1)")
	assert.Equal(t, 1, resp.ProtoMinor, "response ProtoMinor should be 1 (HTTP/1.1)")
}

type failingInterceptor struct{}

func (failingInterceptor) Name() string                         { return "failing" }
func (failingInterceptor) ShouldIntercept(*RequestContext) bool { return true }
func (failingInterceptor) HandleRequest(*RequestContext) (*InterceptorResponse, error) {
	return nil, errors.New("parse failed")
}

func TestInterceptorErrorInFailClosedMode(t *testing.T) {
	for _, tc := range []struct {
		failClosed bool
		wantStatus int
		wantReason BlockReason
	}{
		{failClosed: false, wantStatus: http.StatusOK},
		{failClosed: true, wantStatus: http.StatusServiceUnavailable, wantReason: BlockReasonNoVerdict},
	} {
		t.Run(fmt.Sprintf("failClosed=%t", tc.failClosed), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}))
			defer upstream.Close()

			events := &auditRecorder{}
			t.Cleanup(audit.UseSinksForTest(events))

			reasons := make(chan BlockReason, 1)
			cfg := DefaultProxyConfig()
			cfg.EnableMITM = false
			cfg.Interceptors = []Interceptor{failingInterceptor{}}
			cfg.FailClosed = tc.failClosed
			cfg.OnBlock = func(reason BlockReason, _ *BlockContext) { reasons <- reason }
			server, err := NewProxyServer(cfg)
			require.NoError(t, err)
			require.NoError(t, server.Start())
			t.Cleanup(func() { _ = server.Stop(t.Context()) })

			proxyURL, err := url.Parse("http://" + server.Address())
			require.NoError(t, err)
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			resp, err := client.Get(upstream.URL + "/pkg")
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.wantStatus, resp.StatusCode)
			if tc.failClosed {
				assert.Equal(t, tc.wantReason, <-reasons)
				recorded := events.all()
				require.Len(t, recorded, 1)
				assert.Equal(t, audit.EventTypeNoVerdictBlocked, recorded[0].Type)
				assert.ErrorContains(t, recorded[0].Error, "failing")
			} else {
				assert.Empty(t, reasons)
				assert.Empty(t, events.all())
			}
		})
	}
}

type orderInterceptor struct {
	name  string
	calls *[]string
}

func (i orderInterceptor) Name() string                         { return i.name }
func (i orderInterceptor) ShouldIntercept(*RequestContext) bool { return true }
func (i orderInterceptor) ShouldMITM(*RequestContext) bool      { return false }
func (i orderInterceptor) HandleRequest(*RequestContext) (*InterceptorResponse, error) {
	*i.calls = append(*i.calls, i.name)
	return &InterceptorResponse{Action: ActionAllow}, nil
}

func TestInterceptorsRunInRegistrationOrder(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()

	var calls []string
	cfg := DefaultProxyConfig()
	cfg.EnableMITM = false
	for _, name := range []string{"e", "b", "d", "a", "c"} {
		cfg.Interceptors = append(cfg.Interceptors, orderInterceptor{name: name, calls: &calls})
	}
	server, err := NewProxyServer(cfg)
	require.NoError(t, err)
	require.NoError(t, server.Start())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, server.Stop(ctx))
	})

	proxyURL, err := url.Parse("http://" + server.Address())
	require.NoError(t, err)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	assertOrder := func(t *testing.T, want []string) {
		t.Helper()
		for range 20 {
			calls = nil
			resp, err := client.Get(upstream.URL)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, want, calls, "request loop")

			calls = nil
			server.(*proxyServer).shouldMITM("example.com:443", "CONNECT", Origin{})
			require.Equal(t, want, calls, "MITM decision loop")
		}
	}

	assertOrder(t, []string{"e", "b", "d", "a", "c"})

	server.RemoveInterceptor("d")
	require.NoError(t, server.AddInterceptor(orderInterceptor{name: "d", calls: &calls}))
	assert.Error(t, server.AddInterceptor(orderInterceptor{name: "a", calls: &calls}))
	assertOrder(t, []string{"e", "b", "a", "c", "d"})
}

func TestRemoveInterceptorUsesRegistrationName(t *testing.T) {
	cfg := DefaultProxyConfig()
	cfg.EnableMITM = false
	server, err := NewProxyServer(cfg)
	require.NoError(t, err)

	var calls []string
	original := &orderInterceptor{name: "original", calls: &calls}
	require.NoError(t, server.AddInterceptor(original))
	original.name = "renamed"
	server.RemoveInterceptor("original")
	require.NoError(t, server.AddInterceptor(orderInterceptor{name: "original", calls: &calls}))

	server.(*proxyServer).shouldMITM("example.com:443", "CONNECT", Origin{})
	assert.Equal(t, []string{"original"}, calls)
}

type auditRecorder struct {
	mu     sync.Mutex
	events []audit.AuditEvent
}

func (r *auditRecorder) Handle(_ context.Context, event audit.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
	return nil
}

func (r *auditRecorder) Close() error { return nil }

func (r *auditRecorder) all() []audit.AuditEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}
