package proxye2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/pmg/analyzer"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/models"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/proxy"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/proxy/interceptors"
	"github.com/safedep/pmg/proxy/netpolicy"
	"github.com/stretchr/testify/require"
)

// Harness wires the real proxy, interceptors and analyzer against an in-process
// mock registry and a stub malysis client. It is the single entry point a test
// case uses to register fixtures, drive traffic and assert outcomes.
type Harness struct {
	t *testing.T

	Registry *Registry
	Analyzer *AnalyzerRecorder
	Confirm  *ConfirmController
	Audit    *AuditRecorder

	stats    *interceptors.AnalysisStatsCollector
	proxy    proxy.ProxyServer
	client   *http.Client
	confChan chan *interceptors.ConfirmationRequest

	dialMu      sync.Mutex
	dialedAddrs []string

	decisionMu sync.Mutex
	decisions  []proxy.NetworkDecision

	blockMu sync.Mutex
	blocks  []Block

	caPool *x509.CertPool
}

type options struct {
	bundle         *malysisbundle.Store
	pinnedVersions map[string]string
	goProxyURLs    []string
	transparent    bool
	trustECHOuter  bool
	origDst        proxy.OriginalDestinationResolver
	redirectOnlyIP string
	network        *netpolicy.Policy
	networkEnforce bool
	noInterceptors bool
	policy         cloudpolicy.Source
	breakerOpen    time.Duration
	upstreamConn   func(net.Conn) net.Conn
	interceptors   []proxy.Interceptor
}

// WithUpstreamConn wraps every upstream connection, to model a network path.
func WithUpstreamConn(wrap func(net.Conn) net.Conn) Option {
	return func(o *options) { o.upstreamConn = wrap }
}

type Option func(*options)

// WithPinnedVersions seeds the interceptor's pinned-version context, which
// cooldown uses to report when an explicitly requested version is blocked.
func WithPinnedVersions(pinned map[string]string) Option {
	return func(o *options) { o.pinnedVersions = pinned }
}

// WithGoProxyURLs replaces the GOPROXY entries of the modeled `pmg go` run.
func WithGoProxyURLs(urls ...string) Option {
	return func(o *options) { o.goProxyURLs = urls }
}

// WithTransparent turns on the transparent listener, as the enforcing daemon
// does, and installs resolver as the original destination source. A nil
// resolver models a kernel lookup miss for every connection.
func WithTransparent(resolver proxy.OriginalDestinationResolver) Option {
	return func(o *options) {
		o.transparent = true
		o.origDst = resolver
	}
}

// WithTrustECHOuterName models proxy.server.enforce.trust_ech_outer_name.
func WithTrustECHOuterName() Option {
	return func(o *options) { o.trustECHOuter = true }
}

// WithRedirectOnlyListener adds a second listener on ip, on the proxy's
// port, that serves redirected clients only, the way the enforcing daemon
// listens for containers.
func WithRedirectOnlyListener(ip string) Option {
	return func(o *options) { o.redirectOnlyIP = ip }
}

// WithPolicy gives the interceptors a policy source, as the proxy flow gives
// them the policy of the process.
func WithPolicy(src cloudpolicy.Source) Option {
	return func(o *options) { o.policy = src }
}

// WithBreakerOpenPeriod shortens the open period of the analyzer circuit
// breaker, so a case can reach the half-open state fast.
func WithBreakerOpenPeriod(d time.Duration) Option {
	return func(o *options) { o.breakerOpen = d }
}

// WithInterceptor adds i to the registry interceptors, so a case can model an
// interceptor that fails. The proxy runs interceptors in registration order,
// so i runs before the registry interceptors.
func WithInterceptor(i proxy.Interceptor) Option {
	return func(o *options) { o.interceptors = append(o.interceptors, i) }
}

// WithoutInterceptors builds the exec proxy. See flows.NetworkProxy.
func WithoutInterceptors() Option {
	return func(o *options) { o.noInterceptors = true }
}

// WithNetworkPolicy makes the proxy decide every destination by p, as the
// proxy flow does for the network block of a sandbox profile. enforce false
// is audit.
func WithNetworkPolicy(p *netpolicy.Policy, enforce bool) Option {
	return func(o *options) {
		o.network = p
		o.networkEnforce = enforce
	}
}

func New(t *testing.T, opts ...Option) *Harness {
	t.Helper()

	// The proxy's upstream transport honors HTTP(S)_PROXY from the environment
	// (corporate proxy chaining). Inherited proxy env — a corporate proxy, or
	// an outer `pmg go test` injecting HTTPS_PROXY into its child — would
	// route the in-process proxy's upstream traffic out of the harness, so it
	// is cleared for hermeticity. This must run before the first upstream
	// request: net/http caches proxy env process-wide on first use.
	for _, name := range []string{
		"HTTP_PROXY", "http_proxy",
		"HTTPS_PROXY", "https_proxy",
		"ALL_PROXY", "all_proxy",
		"NO_PROXY", "no_proxy",
	} {
		t.Setenv(name, "")
	}

	// proxy.golang.org is a built-in registry. corp.example.com is a GOPROXY
	// entry of a `pmg go` run, served under a base path to exercise
	// path-prefix stripping. Out-of-band .info fetches go to the plain-HTTP
	// mock, which serves both layouts.
	o := options{goProxyURLs: []string{"https://corp.example.com/goproxy"}}
	for _, opt := range opts {
		opt(&o)
	}

	caCert, err := certmanager.GenerateCA(certmanager.DefaultCertManagerConfig())
	require.NoError(t, err)

	certMgr, err := certmanager.NewCertificateManagerWithCA(caCert, certmanager.DefaultCertManagerConfig())
	require.NoError(t, err)

	registry := newRegistry()
	rec := newAnalyzerRecorder()
	confirm := newConfirmController()
	stats := interceptors.NewAnalysisStatsCollector()

	// The retry runs with 1 ms waits, so a case with a transient failure stays fast.
	malysisAnalyzer, err := analyzer.NewMalysisQueryAnalyzerWithClient(
		&stubAnalyzerClient{rec: rec}, analyzer.MalysisQueryAnalyzerConfig{
			RetryWait: func(time.Duration) time.Duration { return time.Millisecond },
		}, true)
	require.NoError(t, err)

	confChan := make(chan *interceptors.ConfirmationRequest, 10)
	go interceptors.HandleConfirmationRequests(confChan, confirm.interaction(), nil)

	factory, err := interceptors.NewInterceptorFactory(
		malysisAnalyzer,
		interceptors.NewInMemoryAnalysisCache(),
		stats,
		confChan,
		interceptors.InterceptorContext{
			Bundle:                o.bundle,
			PinnedVersions:        o.pinnedVersions,
			GoProxyURLs:           o.goProxyURLs,
			GoProxyUpstreamOrigin: registry.goBaseURL(),
			// The cargo interceptor's out-of-band publish-time fetches go to
			// the plain-HTTP mock index instead of the real registries.
			CargoUpstreamOrigin: registry.cargoBaseURL(),
			Policy:              o.policy,
			BreakerOpenPeriod:   o.breakerOpen,
		},
		config.Get().Config.Proxy.Registries,
	)
	require.NoError(t, err)

	interceptorList, err := factory.CreateInterceptors(
		packagev1.Ecosystem_ECOSYSTEM_NPM,
		packagev1.Ecosystem_ECOSYSTEM_PYPI,
		packagev1.Ecosystem_ECOSYSTEM_GO,
		packagev1.Ecosystem_ECOSYSTEM_CARGO,
	)
	require.NoError(t, err)

	auditRec := &AuditRecorder{}
	t.Cleanup(audit.UseSinksForTest(auditRec))

	h := &Harness{
		t:        t,
		Registry: registry,
		Analyzer: rec,
		Confirm:  confirm,
		Audit:    auditRec,
		stats:    stats,
		confChan: confChan,
	}

	h.proxy = buildProxy(t, certMgr, registry, interceptorList, h.recordDial, h.recordDecision, h.recordBlock, o)

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert.X509Cert)

	proxyURL, err := url.Parse("http://" + h.proxy.Address())
	require.NoError(t, err)

	h.client = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
	}
	h.caPool = caPool

	return h
}

func buildProxy(t *testing.T, certMgr certmanager.CertificateManager, registry *Registry, interceptorList []proxy.Interceptor,
	recordDial func(string), recordDecision func(proxy.NetworkDecision), recordBlock func(proxy.BlockReason, *proxy.BlockContext),
	o options) proxy.ProxyServer {
	t.Helper()

	cfg := proxy.DefaultProxyConfig()
	cfg.CertManager = certMgr
	cfg.Interceptors = slices.Concat(o.interceptors, interceptorList)
	if o.noInterceptors {
		cfg.CertManager = nil
		cfg.Interceptors = nil
		cfg.EnableMITM = false
	}
	cfg.Transparent = o.transparent
	cfg.TrustECHOuterName = o.trustECHOuter
	cfg.OriginalDestination = o.origDst
	cfg.NetworkPolicy = o.network
	cfg.NetworkEnforce = o.networkEnforce
	cfg.OnNetworkDecision = recordDecision
	cfg.OnBlock = recordBlock
	cfg.FailClosed = config.Get().FailClosed()
	if o.redirectOnlyIP != "" {
		cfg.AdditionalListenAddrs = []string{net.JoinHostPort(o.redirectOnlyIP, "0")}
		cfg.RedirectOnlyAddrs = []string{o.redirectOnlyIP}
	}
	presenter := ui.ProxyPresenter{Advisory: config.AdvisoryMessage}
	cfg.BlockMessageRenderer = presenter.BlockMessage

	// All upstream connections — MITM'd round-trips and CONNECT tunnels for
	// non-MITM hosts alike — terminate at the mock registry, so no test reaches
	// the network regardless of the hostname being proxied. Port 80 goes to
	// the plain-HTTP twin, because the proxy forwards a redirected plain HTTP
	// request as plain HTTP.
	cfg.UpstreamDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		recordDial(addr)
		target := registry.addr()
		if _, port, err := net.SplitHostPort(addr); err == nil && port == "80" || addr == registry.plainAddr() {
			target = registry.plainAddr()
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, target)
		if err != nil || o.upstreamConn == nil {
			return conn, err
		}
		return o.upstreamConn(conn), nil
	}
	// Test-only: the mock's self-signed cert cannot match the real registry SNIs
	// the proxy presents upstream, so verification is skipped for this in-process
	// hop (the same approach proxy/scale_test.go uses).
	cfg.UpstreamTLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402

	server, err := proxy.NewProxyServer(cfg)
	require.NoError(t, err)
	require.NoError(t, server.Start())
	return server
}

// Close stops the proxy first so no interceptor can send on the confirmation
// channel after it is closed.
func (h *Harness) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.proxy.Stop(ctx)
	close(h.confChan)
	h.Registry.close()
}

func (h *Harness) Npm() NpmDriver     { return NpmDriver{h: h} }
func (h *Harness) Pypi() PypiDriver   { return PypiDriver{h: h} }
func (h *Harness) Go() GoDriver       { return GoDriver{h: h} }
func (h *Harness) Cargo() CargoDriver { return CargoDriver{h: h} }

func (h *Harness) Stats() interceptors.AnalysisStats { return h.stats.GetStats() }

func (h *Harness) BlockedPackages() []*analyzer.PackageVersionAnalysisResult {
	return h.stats.GetBlockedPackages()
}

func (h *Harness) CooldownBlocks() []models.CooldownBlock { return h.stats.GetCooldownBlocks() }

func (h *Harness) RuleBlocks() []*proxy.BlockContext { return h.stats.GetRuleBlocks() }

func (h *Harness) Unanalyzed() []*packagev1.PackageVersion {
	packages, _ := h.stats.GetUnanalyzedPackages()
	return packages
}

func (h *Harness) CooldownWithheld() []models.CooldownWithheld {
	return h.stats.GetCooldownWithheld()
}

func (h *Harness) recordDecision(d proxy.NetworkDecision) {
	h.decisionMu.Lock()
	defer h.decisionMu.Unlock()
	h.decisions = append(h.decisions, d)
}

// NetworkDecisions returns every match on a deny rule, in order.
func (h *Harness) NetworkDecisions() []proxy.NetworkDecision {
	var denied []proxy.NetworkDecision
	for _, d := range h.Destinations() {
		if !d.Allowed {
			denied = append(denied, d)
		}
	}
	return denied
}

// Destinations returns every destination the proxy decided, allowed or
// denied, in order.
func (h *Harness) Destinations() []proxy.NetworkDecision {
	h.decisionMu.Lock()
	defer h.decisionMu.Unlock()
	return append([]proxy.NetworkDecision(nil), h.decisions...)
}

// Block is one block that the proxy sent, with its reason.
type Block struct {
	Reason  proxy.BlockReason
	Context *proxy.BlockContext
}

func (h *Harness) recordBlock(reason proxy.BlockReason, blockCtx *proxy.BlockContext) {
	h.blockMu.Lock()
	defer h.blockMu.Unlock()
	h.blocks = append(h.blocks, Block{Reason: reason, Context: blockCtx})
}

// Blocks returns every block that the proxy sent, in order.
func (h *Harness) Blocks() []Block {
	h.blockMu.Lock()
	defer h.blockMu.Unlock()
	return append([]Block(nil), h.blocks...)
}

func (h *Harness) recordDial(addr string) {
	h.dialMu.Lock()
	defer h.dialMu.Unlock()
	h.dialedAddrs = append(h.dialedAddrs, addr)
}

// DialedAddrs returns the upstream addresses the proxy was asked to connect to,
// before redirection to the mock. A non-MITM host appearing here proves its
// CONNECT tunnel went through the override rather than the real network.
func (h *Harness) DialedAddrs() []string {
	h.dialMu.Lock()
	defer h.dialMu.Unlock()
	out := make([]string, len(h.dialedAddrs))
	copy(out, h.dialedAddrs)
	return out
}

// RawClient returns an HTTP client wired through the proxy and trusting the MITM
// CA, for edge cases the install drivers do not model.
func (h *Harness) RawClient() *http.Client { return h.client }

func (h *Harness) get(rawURL string, headers map[string]string) RequestOutcome {
	h.t.Helper()
	return h.do(http.MethodGet, rawURL, nil, headers)
}

// do sends one request through the proxy.
func (h *Harness) do(method, rawURL string, body io.Reader, headers map[string]string) RequestOutcome {
	h.t.Helper()

	out := RequestOutcome{URL: rawURL}

	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		out.Err = err
		return out
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := h.client.Do(req)
	if err != nil {
		out.Err = err
		return out
	}
	return readOutcome(resp, out)
}

// getAbsoluteForm sends one GET inside a CONNECT tunnel to host:443 with the
// request target in absolute form and the http scheme, for example
// "GET http://registry.npmjs.org:443/left-pad HTTP/1.1". npm sends this form
// through a proxy. goproxy before v1.8.6 joined the tunnel host and the
// target into one invalid URL and the client got EOF (elazarl/goproxy#792).
func (h *Harness) getAbsoluteForm(host, path string) RequestOutcome {
	h.t.Helper()

	target := "http://" + host + ":443" + path
	out := RequestOutcome{URL: target}

	conn, err := net.DialTimeout("tcp", h.proxy.Address(), 10*time.Second)
	if err != nil {
		out.Err = err
		return out
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		out.Err = err
		return out
	}

	connect := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: host + ":443"},
		Host:   host + ":443",
		Header: http.Header{},
	}
	if err := connect.Write(conn); err != nil {
		out.Err = err
		return out
	}
	// A 2xx reply to CONNECT has no body. Do not read or close it, the same
	// as net/http.Transport does.
	connectResp, err := http.ReadResponse(bufio.NewReader(conn), connect)
	if err != nil {
		out.Err = err
		return out
	}
	if connectResp.StatusCode != http.StatusOK {
		out.Err = fmt.Errorf("CONNECT %s: %s", host, connectResp.Status)
		return out
	}

	tlsConf := h.client.Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConf.ServerName = host
	tlsConn := tls.Client(conn, tlsConf)
	if _, err := fmt.Fprintf(tlsConn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, host); err != nil {
		out.Err = err
		return out
	}

	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		out.Err = err
		return out
	}
	return readOutcome(resp, out)
}

func readOutcome(resp *http.Response, out RequestOutcome) RequestOutcome {
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		out.Err = err
		return out
	}

	out.StatusCode = resp.StatusCode
	out.Body = string(body)
	// An upstream 503 is not a block, so a 503 counts only with the PMG message.
	out.Blocked = resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(out.Body, ui.NoVerdictRetry)
	out.Headers = resp.Header.Clone()
	return out
}
