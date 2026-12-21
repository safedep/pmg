package packagemanager

import (
	"fmt"
	"os"
	"strings"
)

// proxyNoProxyList is the NO_PROXY value for proxied package-manager runs.
//
// The IPv6 loopback uses the bare ::1: the bracketed [::1] is URL syntax that
// crashes Python's urllib/httpx (#339). Trade-off: Node's NODE_USE_ENV_PROXY
// (undici) only bypasses the bracketed form, so a literal http://[::1] from
// Node still gets proxied. localhost/127.0.0.1 cover the common cases; the
// IPv6 literal is a rare edge we accept since NO_PROXY can't be set per-client.
const proxyNoProxyList = "localhost,127.0.0.1,::1"

// EnvVarForProxy returns the environment variables (KEY=VALUE lines) that route
// the supported package managers through the proxy at proxyAddr and make them
// trust its MITM CA at certPath. It encodes per-package-manager quirks: yarn
// Berry ignores HTTP_PROXY and needs YARN_* (#319); pip/requests and Node each
// read their own CA-bundle var; cargo's libcurl reads only CARGO_HTTP_CAINFO;
// npm and aube let npm_config_* and ~/.npmrc override HTTPS_PROXY.
//
// The cert-path variables are always emitted, never skipped based on OS
// trust-store status. Whether a tool trusts the OS store varies by tool,
// version and config: modern pip (>=24.2) and recent Node (--use-system-ca) can
// read it, but older versions, requests/certifi, and default configs still rely
// on bundled CA lists. Emitting these vars is the conservative choice that works
// across that matrix, and is harmless for tools that do read the OS store (they
// ignore the vars). Skipping them when a system CA exists would silently break
// any tool still on a bundled store.
func EnvVarForProxy(proxyAddr, certPath string) []string {
	proxyURL := fmt.Sprintf("http://%s", proxyAddr)

	return append(ProxyEnv(proxyAddr),
		"PIP_RETRIES=0",
		fmt.Sprintf("PIP_PROXY=%s", proxyURL),
		// npm-family clients (npm, aube) read npm config before the standard
		// proxy vars: npm_config_* in the environment beats HTTPS_PROXY and
		// the user ~/.npmrc, and a noproxy entry sends registry traffic
		// around the proxy. Both letter cases are read, so both are set.
		fmt.Sprintf("npm_config_proxy=%s", proxyURL),
		fmt.Sprintf("npm_config_https_proxy=%s", proxyURL),
		fmt.Sprintf("npm_config_noproxy=%s", proxyNoProxyList),
		fmt.Sprintf("NPM_CONFIG_PROXY=%s", proxyURL),
		fmt.Sprintf("NPM_CONFIG_HTTPS_PROXY=%s", proxyURL),
		fmt.Sprintf("NPM_CONFIG_NOPROXY=%s", proxyNoProxyList),
		fmt.Sprintf("YARN_HTTP_PROXY=%s", proxyURL),
		fmt.Sprintf("YARN_HTTPS_PROXY=%s", proxyURL),
		fmt.Sprintf("NODE_EXTRA_CA_CERTS=%s", certPath),
		fmt.Sprintf("SSL_CERT_FILE=%s", certPath),
		// Go 1.27 and later on macOS and Windows use SSL_CERT_FILE instead of
		// the OS trust store. The PMG bundle lacks roots that only the OS
		// store holds, such as a corporate CA, so go would reject those
		// hosts. This setting keeps go on the OS store on every version.
		// Linux and older go ignore it.
		fmt.Sprintf("GODEBUG=%s", goDebugWithOSTrust(os.Getenv("GODEBUG"))),
		fmt.Sprintf("REQUESTS_CA_BUNDLE=%s", certPath),
		fmt.Sprintf("PIP_CERT=%s", certPath),
		fmt.Sprintf("YARN_HTTPS_CA_FILE_PATH=%s", certPath),
		// The CARGO_* vars are deliberately emitted for every package manager,
		// not just `pmg cargo`: cargo's libcurl honors the injected
		// HTTPS_PROXY, so a cargo invocation nested under another guarded run
		// (e.g. an npm postinstall building a Rust addon) already routes
		// through the proxy and needs the CA and an interceptable protocol to
		// keep working.
		fmt.Sprintf("CARGO_HTTP_CAINFO=%s", certPath),
		// Force the sparse (HTTP) crates.io protocol so registry traffic is
		// interceptable; a git-protocol index would bypass the proxy's analysis.
		"CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse",
		// Windows-only effect: schannel revocation checks fail on PMG's
		// ephemeral MITM leaf certs (no CRL/OCSP endpoints). Elsewhere this
		// matches cargo's default.
		"CARGO_HTTP_CHECK_REVOKE=false",
	)
}

// ProxyEnv returns the environment variables that route a program through
// the proxy at proxyAddr: the proxy variables HTTP clients read, in both
// letter cases, with loopback excluded. Node reads them only with
// NODE_USE_ENV_PROXY set. The list carries no CA. A proxy that does not
// terminate TLS needs none.
func ProxyEnv(proxyAddr string) []string {
	proxyURL := fmt.Sprintf("http://%s", proxyAddr)

	return []string{
		"NODE_USE_ENV_PROXY=1",
		fmt.Sprintf("HTTP_PROXY=%s", proxyURL),
		fmt.Sprintf("HTTPS_PROXY=%s", proxyURL),
		fmt.Sprintf("http_proxy=%s", proxyURL),
		fmt.Sprintf("https_proxy=%s", proxyURL),
		fmt.Sprintf("NO_PROXY=%s", proxyNoProxyList),
		fmt.Sprintf("no_proxy=%s", proxyNoProxyList),
	}
}

// EnvVarForSystemTrust returns the variables that point a tool at the
// system trust store. An enforcing proxy routes traffic in the kernel and
// delivers trust through the store, so these are the only variables it
// emits. Node ignores the store unless NODE_USE_SYSTEM_CA is set. uv
// validates against its bundled roots unless UV_TLS_CA_STORE is system.
// uv 0.13.17 added UV_TLS_CA_STORE, and uv 0.14 ignores UV_NATIVE_TLS, so
// both variables stay until older uv releases are out of use. Tools
// built on Python requests validate against certifi, so REQUESTS_CA_BUNDLE
// names the system bundle when the host has one. poetry needs it. pip does
// not.
func EnvVarForSystemTrust(systemBundlePath string) []string {
	vars := []string{
		"NODE_USE_SYSTEM_CA=1",
		"UV_NATIVE_TLS=1",
		"UV_TLS_CA_STORE=system",
	}
	if systemBundlePath != "" {
		vars = append(vars,
			fmt.Sprintf("REQUESTS_CA_BUNDLE=%s", systemBundlePath),
			// PMG_CA_BUNDLE names the file a workflow passes into a
			// container, as a build secret or a mount. Distributions keep
			// the bundle at different paths, so no step hardcodes one.
			fmt.Sprintf("PMG_CA_BUNDLE=%s", systemBundlePath),
		)
	}
	return vars
}

// goDebugOSTrust is the GODEBUG setting that makes go use the OS trust store
// on macOS and Windows even when SSL_CERT_FILE is set.
const (
	goDebugOSTrustKey = "x509sslcertoverrideplatform"
	goDebugOSTrust    = goDebugOSTrustKey + "=0"
)

// goDebugWithOSTrust adds goDebugOSTrust to a GODEBUG value and keeps the other
// settings. A value that the user set for the key stays.
func goDebugWithOSTrust(current string) string {
	for _, setting := range strings.Split(current, ",") {
		if key, _, ok := strings.Cut(setting, "="); ok && key == goDebugOSTrustKey {
			return current
		}
	}
	if current == "" {
		return goDebugOSTrust
	}
	return current + "," + goDebugOSTrust
}
