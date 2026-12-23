package proxye2e

import (
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/proxy/netpolicy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client the kernel redirected to the proxy does not speak the proxy
// protocol. It sends a TLS ClientHello or an origin-form request straight to
// the listener. These cases prove the transparent listener gives such a
// client the same verdicts as a proxy-aware one.
func TestProxyFlow_TransparentRedirect(t *testing.T) {
	// The mock address is only known once the harness exists, so Setup fills
	// the resolver in.
	plainResolver := &StaticOriginalDestination{}

	RunCases(t, []TestCase{
		{
			Name:    "redirected TLS to a registry host is terminated and malware is blocked",
			Options: []Option{WithTransparent(nil)},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.RedirectedTLS("registry.npmjs.org", "/evil/-/evil-1.0.0.tgz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked())
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("evil", "1.0.0"))
				assert.False(t, h.Registry.DownloadedTarball("evil", "1.0.0"))
				assert.Equal(t, 1, h.Stats().BlockedCount)
			},
		},
		{
			Name:    "redirected TLS to a registry host serves a clean tarball",
			Options: []Option{WithTransparent(nil)},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "left-pad", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("left-pad", "1.0.0", Clean())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.RedirectedTLS("registry.npmjs.org", "/left-pad/-/left-pad-1.0.0.tgz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.Equal(t, http.StatusOK, res.Requests[0].StatusCode)
				assert.Equal(t, 1, h.Analyzer.AnalyzedCount("left-pad", "1.0.0"))
				assert.True(t, h.Registry.DownloadedTarball("left-pad", "1.0.0"))
			},
		},
		{
			Name:    "a ClientHello split across two records is still terminated and blocked",
			Options: []Option{WithTransparent(nil)},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.RedirectedTLSFragmented("registry.npmjs.org", "/evil/-/evil-1.0.0.tgz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked(), "fragmentation must not splice the connection past the interceptors")
				assert.False(t, h.Registry.DownloadedTarball("evil", "1.0.0"))
				assert.NotContains(t, h.DialedAddrs(), "registry.npmjs.org:443", "no splice to the registry")
			},
		},
		{
			Name:    "redirected plain HTTP is analyzed and forwarded as plain HTTP",
			Options: []Option{WithTransparent(nil)},
			Setup: func(h *Harness) {
				h.Registry.AddNpm(NpmPackage{Name: "evil", DistTagLatest: "1.0.0",
					Versions: []NpmVersion{{Version: "1.0.0", PublishedAt: old()}}})
				h.Analyzer.SetNpm("evil", "1.0.0", VerifiedMalware())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.RedirectedHTTP("registry.npmjs.org", "/evil/-/evil-1.0.0.tgz"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.True(t, res.Blocked())
				assert.False(t, h.Registry.DownloadedTarball("evil", "1.0.0"))
			},
		},
		{
			Name:    "redirected plain HTTP without Host is refused",
			Options: []Option{WithTransparent(plainResolver)},
			Setup: func(h *Harness) {
				plainResolver.Set(h.MockPlainRegistryAddrPort())
			},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.RedirectedHTTP("", "/left-pad"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				// The interceptors match names. An IP would pass a registry
				// without analysis, so the kernel entry never stands in for
				// the Host header.
				assert.Equal(t, http.StatusBadRequest, res.Requests[0].StatusCode)
				assert.Empty(t, h.DialedAddrs(), "nothing is forwarded")
			},
		},
		{
			Name:    "a redirected request that names the proxy itself is refused",
			Options: []Option{WithTransparent(nil)},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				res.add(h.RedirectedHTTP(h.proxy.Address(), "/"))
				res.add(h.RedirectedHTTP("localhost:80", "/"))
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				for _, r := range res.Requests {
					require.NoError(t, r.Err)
					assert.Equal(t, http.StatusBadRequest, r.StatusCode, r.URL)
				}
				assert.Empty(t, h.DialedAddrs(), "the proxy never forwards to itself")
			},
		},
		{
			Name:    "redirected TLS to a non-registry host is spliced with its real certificate",
			Options: []Option{WithTransparent(nil)},
			Exec: func(h *Harness) ExecResult {
				cert, err := h.RedirectedTLSPeerCert("github.com")
				return issuerResult("github.com", cert, err)
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.NotEqual(t, certmanager.CACommonName, res.Requests[0].Body,
					"a non-registry host must keep the upstream certificate")
				assert.Contains(t, h.DialedAddrs(), "github.com:443")
			},
		},
	})
}

// echProvider is the name that a real ECH connection through Cloudflare
// shows in place of the name of the site.
const echProvider = "cloudflare-ech.com"

// The proxy cannot tell the GREASE ECH of a browser from real ECH. It drops
// both, unless trust_ech_outer_name makes it decide on the outer name.
func TestProxyFlow_TransparentECH(t *testing.T) {
	deny := func(rule string) Option {
		p, err := netpolicy.New(nil, []string{rule})
		require.NoError(t, err)
		return WithNetworkPolicy(p, true)
	}
	hello := func(outer, inner string) func(*Harness) ExecResult {
		return func(h *Harness) ExecResult {
			cert, err := h.RedirectedTLSWithECH(outer, inner)
			return issuerResult(outer, cert, err)
		}
	}

	RunCases(t, []TestCase{
		{
			Name:    "ECH is dropped by default",
			Options: []Option{WithTransparent(nil)},
			Exec: func(h *Harness) ExecResult {
				var res ExecResult
				for _, name := range []string{"registry.npmjs.org", "github.com", echProvider} {
					res.add(hello(name, name)(h).Requests[0])
				}
				return res
			},
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				for _, r := range res.Requests {
					assert.Error(t, r.Err, r.URL)
				}
				assert.Empty(t, h.DialedAddrs(), "the proxy splices nothing")
			},
		},
		{
			Name:    "trusted outer name of a non-registry host is spliced, as with GREASE",
			Options: []Option{WithTransparent(nil), WithTrustECHOuterName()},
			Exec:    hello("github.com", "github.com"),
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err, "the proxy must not drop the connection")
				assert.NotEqual(t, certmanager.CACommonName, res.Requests[0].Body,
					"a non-registry host must keep the upstream certificate")
				assert.Contains(t, h.DialedAddrs(), "github.com:443")
			},
		},
		{
			Name:    "trusted outer name of a registry is terminated with the MITM certificate",
			Options: []Option{WithTransparent(nil), WithTrustECHOuterName()},
			Exec:    hello("registry.npmjs.org", "registry.npmjs.org"),
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err, "the proxy must not drop the connection")
				assert.Equal(t, certmanager.CACommonName, res.Requests[0].Body)
				assert.NotContains(t, h.DialedAddrs(), "registry.npmjs.org:443", "no splice to the registry")
			},
		},
		{
			// The gap that the setting accepts. The proxy sees the provider
			// only, so the registry gets no analysis and its deny rule no match.
			Name:    "trusted outer name of a provider hides a registry from analysis and its deny rule",
			Options: []Option{WithTransparent(nil), WithTrustECHOuterName(), deny("registry.npmjs.org:443")},
			Exec:    hello(echProvider, "registry.npmjs.org"),
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				require.NoError(t, res.Requests[0].Err)
				assert.NotEqual(t, certmanager.CACommonName, res.Requests[0].Body, "the proxy does not terminate TLS")
				assert.Equal(t, []string{echProvider + ":443"}, h.DialedAddrs())
				assert.Empty(t, h.NetworkDecisions())
			},
		},
		{
			Name:    "a deny rule for the provider drops real ECH under a trusted outer name",
			Options: []Option{WithTransparent(nil), WithTrustECHOuterName(), deny(echProvider + ":443")},
			Exec:    hello(echProvider, "registry.npmjs.org"),
			Assert: func(t *testing.T, h *Harness, res ExecResult) {
				assert.Error(t, res.Requests[0].Err)
				assert.Empty(t, h.DialedAddrs(), "the proxy splices nothing")
				assertOneDecision(t, h, echProvider, echProvider+":443", false, true)
			},
		},
	})
}

// issuerResult records the issuer of the certificate that answered a TLS
// client for name, in the Body of the outcome.
func issuerResult(name string, cert *x509.Certificate, err error) ExecResult {
	out := RequestOutcome{URL: "https://" + name, Err: err}
	if err == nil {
		out.Body = cert.Issuer.CommonName
	}
	var res ExecResult
	res.add(out)
	return res
}

// A redirected TLS client without SNI gives the proxy no name to decide on.
// The original destination is only an IP, and an IP never matches a
// registry, so the connection is dropped instead of spliced.
func TestProxyFlow_TransparentNoSNIIsDropped(t *testing.T) {
	applyConfig(t, nil)

	resolver := &StaticOriginalDestination{}
	h := New(t, WithTransparent(resolver))
	defer h.Close()
	resolver.Set(h.MockRegistryAddrPort())

	_, err := h.RedirectedTLSPeerCert("")
	require.Error(t, err)
	assert.Empty(t, h.DialedAddrs(), "a nameless connection is never spliced to the registry IP")
}

// The same holds without a kernel entry.
func TestProxyFlow_TransparentNoSNINoDestinationIsDropped(t *testing.T) {
	applyConfig(t, nil)

	h := New(t, WithTransparent(nil))
	defer h.Close()

	_, err := h.RedirectedTLSPeerCert("")
	require.Error(t, err)
	assert.Empty(t, h.DialedAddrs())
}
