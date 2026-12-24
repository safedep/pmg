package proxyserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os/user"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/container"
	"github.com/safedep/pmg/internal/netenforce"
	"github.com/safedep/pmg/internal/platform"
	pmgproxy "github.com/safedep/pmg/proxy"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/truststore"
)

// EnforceState is the Enforce block of the state file: the policy as the
// kernel sees it, plus the warnings printed at start, so `pmg proxy status`
// can repeat them.
type EnforceState struct {
	netenforce.Status
	Addr6      string          `json:"addr6,omitempty"`
	Namespaces *NamespaceState `json:"namespaces,omitempty"`
	Warnings   []string        `json:"warnings,omitempty"`
}

// enforcePolicy turns the config section and the command line overrides
// into the kernel policy. The ports of every proxy.registries endpoint are
// added, so a private registry on a non-standard port is routed too.
func enforcePolicy(cfg *config.RuntimeConfig, o EnforceOverrides) (netenforce.Policy, error) {
	p, err := buildEnforcePolicy(cfg, o)
	if err != nil {
		return netenforce.Policy{}, usefulerror.NewUsefulError().
			WithCode(errcodes.InvalidArgument).
			WithHumanError(fmt.Sprintf("the enforce policy is not valid: %v", err)).
			WithMsg(err.Error()).
			WithHelp("Fix the value in proxy.server.enforce or in the --enforce-* flag").
			Wrap(err)
	}
	return p, nil
}

func buildEnforcePolicy(cfg *config.RuntimeConfig, o EnforceOverrides) (netenforce.Policy, error) {
	ec := cfg.Config.Proxy.Server.Enforce
	p := netenforce.DefaultPolicy()
	p.DenyUDP = ec.DenyUDP
	p.CgroupPath = ec.Cgroup
	p.EligibleUsers = append(slices.Clone(ec.EligibleUsers), o.EligibleUsers...)
	p.ExemptUsers = append(slices.Clone(ec.ExemptUsers), o.ExemptUsers...)
	p.ExemptExecutables = append(slices.Clone(ec.ExemptExecutables), o.ExemptExecutables...)

	ports := make([]uint16, 0, len(ec.Ports)+len(o.Ports)+len(cfg.Config.Proxy.Registries))
	for _, port := range append(slices.Clone(ec.Ports), o.Ports...) {
		if port < 1 || port > 65535 {
			return netenforce.Policy{}, fmt.Errorf("proxy.server.enforce.ports: %d is not a valid port", port)
		}
		ports = append(ports, uint16(port))
	}
	for _, reg := range cfg.Config.Proxy.Registries {
		for _, ep := range reg.Endpoints {
			port, err := endpointPort(ep.URL)
			if err != nil {
				return netenforce.Policy{}, err
			}
			ports = append(ports, port)
		}
	}
	slices.Sort(ports)
	p.Ports = slices.Compact(ports)

	for _, raw := range append(slices.Clone(ec.SkipDestinations), o.SkipDestinations...) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return netenforce.Policy{}, fmt.Errorf("proxy.server.enforce.skip_destinations: %q is not a CIDR prefix: %w", raw, err)
		}
		p.SkipDestinations = append(p.SkipDestinations, prefix)
	}

	if err := p.Validate(); err != nil {
		return netenforce.Policy{}, err
	}
	return p, nil
}

func endpointPort(raw string) (uint16, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("proxy.registries endpoint %q: %w", raw, err)
	}
	if u.Port() == "" {
		if u.Scheme == "http" {
			return 80, nil
		}
		return 443, nil
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		return 0, fmt.Errorf("proxy.registries endpoint %q: %w", raw, err)
	}
	return uint16(port), nil
}

// PreflightEnforce runs the enforce checks without starting anything. The
// parent of a daemon calls it before it detaches, so a missing capability or
// an untrusted CA is reported at once with its help text, instead of as a
// readiness timeout that points at the log.
func PreflightEnforce(cfg *config.RuntimeConfig, o EnforceOverrides) error {
	policy, err := enforcePolicy(cfg, o)
	if err != nil {
		return err
	}
	ns, err := newNamespaceRedirect(cfg.Config.Proxy.Server.Enforce.Namespaces, policy)
	if err != nil {
		return err
	}
	_, _, _, err = enforcePreflight(cfg, policy, ns.active())
	return err
}

// enforcePreflight fails before the proxy binds a port when the host cannot
// enforce or no client could trust the proxy. Each failure names what to
// do. The returned warnings are printed and recorded in the state file.
func enforcePreflight(cfg *config.RuntimeConfig, p netenforce.Policy, redirecting bool) (netenforce.Enforcer, *certmanager.Certificate, []string, error) {
	enforcer, err := netenforce.New()
	if err != nil {
		return nil, nil, nil, usefulerror.NewUsefulError().
			WithCode(errcodes.UnsupportedPlatform).
			WithHumanError(fmt.Sprintf("kernel enforcement is not available on %s", platform.OSName())).
			WithMsg(err.Error()).
			WithHelp("Run `pmg proxy start --enforce` on a Linux host, or start the proxy without --enforce").
			Wrap(err)
	}

	if probe := enforcer.Probe(); !probe.Supported {
		perr := probe.Err()
		return nil, nil, nil, usefulerror.NewUsefulError().
			WithCode(errcodes.EnforceRequirements).
			WithHumanError("this host cannot enforce proxy routing").
			WithMsg(perr.Error()).
			WithHelp(enforceRequirementsHelp(probe)).
			Wrap(perr)
	}

	if err := refuseSecondDaemon(enforcer, p); err != nil {
		return nil, nil, nil, err
	}

	caCert, err := loadEnforceCA()
	if err != nil {
		return nil, nil, nil, err
	}

	return enforcer, caCert, enforceWarnings(cfg, p, redirecting), nil
}

// refuseSecondDaemon fails when a pmg daemon already enforces the cgroup.
// The kernel would attach a second set of programs, and this daemon would
// then report active and route nothing.
func refuseSecondDaemon(enforcer netenforce.Enforcer, p netenforce.Policy) error {
	on, err := enforcer.Attached(p.CgroupPath)
	if err != nil {
		return err
	}
	if !on {
		return nil
	}
	cgroup := p.CgroupPath
	if cgroup == "" {
		cgroup = "the cgroup root"
	}
	return usefulerror.NewUsefulError().
		WithCode(errcodes.EnforceAlreadyActive).
		WithHumanError(fmt.Sprintf("another pmg daemon already enforces %s", cgroup)).
		WithMsg(netenforce.ErrAlreadyEnforced.Error()).
		WithHelp("Stop it with `sudo pmg proxy stop --state <its state file>`, or give this daemon its own cgroup with proxy.server.enforce.cgroup").
		Wrap(netenforce.ErrAlreadyEnforced)
}

func enforceRequirementsHelp(probe netenforce.ProbeResult) string {
	help := "Enforcement needs Linux 5.15 or later with kernel BTF and cgroup v2, and CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON. Run it as root: `sudo pmg proxy start --enforce`."
	for _, m := range probe.Missing {
		help += "\n  - " + m
	}
	return help
}

// loadEnforceCA reads the root-owned keypair that `sudo pmg setup cert
// install --system` wrote and confirms the certificate is in the system
// trust store. An enforcing proxy never generates an ephemeral CA: every
// redirected client would fail on it.
func loadEnforceCA() (*certmanager.Certificate, error) {
	dir := config.SystemConfigDir()
	fail := func(msg string, cause error) error {
		return usefulerror.NewUsefulError().
			WithCode(errcodes.EnforceRequiresTrustedCA).
			WithHumanError(msg).
			WithMsg(fmt.Sprintf("%s: %v", msg, cause)).
			WithHelp("Run `sudo pmg setup cert install --system` first. It writes the keypair to " + dir + " and trusts the certificate machine-wide.").
			Wrap(cause)
	}

	caCert, err := certmanager.LoadCA(dir)
	if err != nil {
		return nil, fail("enforcement needs the PMG CA keypair in "+dir, err)
	}

	_, system, err := truststore.Status(dir)
	if err != nil {
		return nil, fail("could not read the system trust store", err)
	}
	if !system {
		return nil, fail("the PMG CA is not in the system trust store", errors.New("certificate not trusted"))
	}
	return caCert, nil
}

// enforceWarnings names the gaps an operator must know about: a container
// engine on the host, whose containers live outside the enforced network
// namespace unless they are redirected, an eligible user who can become
// root through sudo, a daemon that reads root's personal config instead of
// the system one, and Encrypted ClientHello that passes on its outer name.
func enforceWarnings(cfg *config.RuntimeConfig, p netenforce.Policy, redirecting bool) []string {
	var warnings []string
	if cfg.ConfigSource() == config.ConfigSourceRootPerUser {
		warnings = append(warnings, rootPerUserConfigWarning(cfg.ConfigFilePath()))
	}
	if cfg.Config.Proxy.Server.Enforce.AllowECH {
		warnings = append(warnings, allowECHWarning)
	}
	if !redirecting && processRunning("dockerd") {
		warnings = append(warnings, "Docker is running. Containers have their own network namespace and are not enforced. See docs/persistent-proxy.md for the workaround.")
	}
	for _, name := range p.EligibleUsers {
		if userCanSudo(name) {
			warnings = append(warnings, fmt.Sprintf("eligible user %q is in the sudo or wheel group. `sudo` runs commands as root, which is not eligible. Leave eligible_users empty and exempt host daemons by executable instead.", name))
		}
	}
	return warnings
}

const allowECHWarning = "proxy.server.enforce.allow_ech is on. The proxy decides TLS with Encrypted ClientHello on the visible server name. A client with real ECH can reach a registry without malware analysis, or a site that a deny rule blocks. See docs/persistent-proxy.md."

// rootPerUserConfigWarning tells the operator which file the daemon read.
// Under sudo that is root's own per-user file, which `pmg config edit`
// without sudo never touches. The system config is the one for a daemon.
func rootPerUserConfigWarning(path string) string {
	system := config.SystemConfigFilePath()
	if system == "" {
		return fmt.Sprintf("Reading root's per-user config at %s.", path)
	}
	return fmt.Sprintf("Reading root's per-user config at %s. A system daemon normally reads %s. Run `sudo pmg config edit --system` to create it.", path, system)
}

func userCanSudo(name string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, groupName := range []string{"sudo", "wheel"} {
		g, err := user.LookupGroup(groupName)
		if err != nil {
			continue
		}
		if slices.Contains(gids, g.Gid) {
			return true
		}
	}
	return false
}

// ipv6LoopbackAddr returns the IPv6 loopback listen address when the host
// has one, so native IPv6 connections can be routed instead of denied.
func ipv6LoopbackAddr() string {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return ""
	}
	if err := l.Close(); err != nil {
		log.Debugf("close IPv6 probe listener: %v", err)
	}
	return "[::1]:0"
}

// destinationResolver hands the proxy a resolver before the kernel handle
// exists. The proxy must listen before Attach knows the target address, so
// the handle arrives a moment later. With the namespace redirect on, a
// miss in the kernel map is asked of conntrack, which holds the record for
// a client the bridge rule translated.
type destinationResolver struct {
	handle     atomic.Pointer[netenforce.Handle]
	conntrack  atomic.Bool
	containers atomic.Pointer[container.Introspector]
}

func (r *destinationResolver) set(h netenforce.Handle) { r.handle.Store(&h) }

func (r *destinationResolver) useConntrack(on bool) { r.conntrack.Store(on) }

// useContainers names the container behind a connection that the bridge
// redirect brought. nil leaves such a connection with its address only.
func (r *destinationResolver) useContainers(ins container.Introspector) {
	if ins == nil {
		r.containers.Store(nil)
		return
	}
	r.containers.Store(&ins)
}

// containerLookupTimeout bounds the wait for the container runtime. The
// lookup runs before the proxy serves the connection.
const containerLookupTimeout = time.Second

func (r *destinationResolver) OriginalDestinationOf(c net.Conn) (pmgproxy.Origin, bool) {
	if !r.conntrack.Load() {
		return pmgproxy.Origin{}, false
	}
	dst, ok := netenforce.ConntrackOriginalDestination(c)
	if !ok {
		return pmgproxy.Origin{}, false
	}
	return pmgproxy.Origin{Dst: dst, Container: r.containerOf(c)}, true
}

// containerOf names the container that owns the peer address of c. A miss
// or a runtime that does not answer leaves the origin with the address.
func (r *destinationResolver) containerOf(c net.Conn) container.Container {
	ins := r.containers.Load()
	if ins == nil {
		return container.Container{}
	}
	peer, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return container.Container{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), containerLookupTimeout)
	defer cancel()
	named, _, err := (*ins).ContainerByAddress(ctx, peer.Addr())
	if err != nil {
		log.Warnf("enforce: name the container of %s: %v", peer.Addr(), err)
		return container.Container{}
	}
	return named
}

func (r *destinationResolver) OriginalDestination(client, local netip.AddrPort) (pmgproxy.Origin, bool) {
	h := r.handle.Load()
	if h == nil {
		return pmgproxy.Origin{}, false
	}
	o, ok := (*h).OriginalDestination(client)
	if !ok || !recordIsOfThisConnection(o, local) {
		return pmgproxy.Origin{}, false
	}
	return originFromKernel(o), true
}

// recordIsOfThisConnection rejects a stale record of a client of the proxy.
// The kernel writes the record when the client sends its SYN. A connect to
// a loopback address nobody listens on is refused, and its record stays
// until the map evicts it. A later client that reuses the source port must
// not take that identity. A record of the proxy itself names the listener
// the client reached, so the listener address is the check.
func recordIsOfThisConnection(o netenforce.Origin, local netip.AddrPort) bool {
	if !o.ToProxy {
		return true
	}
	return o.Dst.Addr().Unmap() == local.Addr().Unmap() && o.Dst.Port() == local.Port()
}

// originFromKernel turns the kernel's record into the proxy's view. A
// client of the proxy itself keeps its process and loses the destination,
// so the proxy treats it as an explicit client.
func originFromKernel(o netenforce.Origin) pmgproxy.Origin {
	out := pmgproxy.Origin{PID: o.PID, Comm: o.Comm, Exe: o.Exe}
	if !o.ToProxy {
		out.Dst = o.Dst
	}
	return out
}
