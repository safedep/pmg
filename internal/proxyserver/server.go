package proxyserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	recordv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/policy/record/v1"
	"github.com/safedep/dry/cloud/malysisbundle"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/analyzer"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/cloudsync"
	"github.com/safedep/pmg/internal/container"
	"github.com/safedep/pmg/internal/eventlog"
	"github.com/safedep/pmg/internal/flows"
	"github.com/safedep/pmg/internal/localstore"
	"github.com/safedep/pmg/internal/netenforce"
	"github.com/safedep/pmg/internal/platform"
	pmgproxy "github.com/safedep/pmg/proxy"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/proxy/interceptors"
	"github.com/safedep/pmg/proxy/netpolicy"
	"github.com/safedep/pmg/sandbox"
	"github.com/safedep/pmg/truststore"
)

const (
	serverStopTimeout = 5 * time.Second

	// Periodic cloud sync runs while the daemon is alive so most audit events are
	// delivered during the run and the shutdown flush stays small. A tick that
	// cannot get the sync lock quickly is skipped (the next tick retries).
	cloudSyncInterval     = 15 * time.Second
	cloudSyncTickLockWait = 5 * time.Second
	cloudSyncTickTimeout  = 30 * time.Second

	// Final flush at shutdown, when the daemon drains whatever the ticker left.
	cloudFlushLockWait = 30 * time.Second
	cloudFlushTimeout  = 2 * time.Minute

	// daemonShutdownBudget is the worst-case time the daemon needs to shut down:
	// drain in-flight requests, wait for an in-flight periodic tick to finish,
	// then the final flush. `pmg proxy stop` waits at least this long for the
	// daemon to exit; see stopWaitTimeout.
	daemonShutdownBudget = serverStopTimeout +
		cloudSyncTickLockWait + cloudSyncTickTimeout +
		cloudFlushLockWait + cloudFlushTimeout
)

// DefaultDaemonReadyTimeout is how long the parent waits for the daemon to
// become ready before giving up, when ProxyDaemonConfig.ReadyTimeout is unset.
const DefaultDaemonReadyTimeout = 10 * time.Second

// ProxyDaemonConfig carries the daemon-launch parameters the caller decides, so
// daemonization stays free of config and path-policy concerns.
type ProxyDaemonConfig struct {
	// LogPath is the file the detached daemon's stdout/stderr is redirected to.
	// The caller owns this path (its parent directory must exist).
	LogPath string
	// ReadyTimeout bounds how long to wait for the daemon to write its state
	// file and become live.
	ReadyTimeout time.Duration
}

// RunOptions are the parameters of one proxy run that the command line
// decides. The rest comes from the config.
type RunOptions struct {
	StatePath string
	Host      string
	Port      int

	// Enforce turns on kernel enforcement. Linux and root only.
	Enforce bool

	// Overrides are the policy values from the command line.
	Overrides EnforceOverrides

	// Network are the network policy values from the command line.
	Network NetworkOverrides

	// BlockMessage composes the response body of a blocked request. nil
	// leaves the proxy's one-line default.
	BlockMessage func(pmgproxy.BlockReason, *pmgproxy.BlockContext) string

	// Started receives the state once the daemon serves. The command
	// renders it, so the daemon holds no user-facing text.
	Started func(State)

	// CertificateRejected receives the server's log line for a handshake
	// a client refused under kernel enforcement.
	CertificateRejected func(line string)

	// UpstreamFailed receives a line for each failed upstream request.
	UpstreamFailed func(line string)
}

// EnforceOverrides are policy lists from the command line. Each list adds to
// the config's list and never replaces it, so a flag cannot drop a skip
// destination or an exempt user an administrator set. The scalars, cgroup
// and deny_udp, bind to the config fields directly.
type EnforceOverrides struct {
	Ports             []int
	EligibleUsers     []string
	ExemptUsers       []string
	ExemptExecutables []string
	SkipDestinations  []string
}

// Run starts the persistent proxy server in the foreground and blocks until it
// receives SIGINT/SIGTERM. It writes the state file on startup, auto-blocks
// suspicious packages, and records the final blocked count on shutdown.
// With Enforce, it attaches the kernel programs before it reports ready,
// so there is no window in which the proxy runs and a connection is not
// enforced.
func Run(ctx context.Context, cfg *config.RuntimeConfig, opts RunOptions) error {
	// The daemon runs intercepted traffic for every ecosystem, so an
	// unloadable proxy.registries entry must abort here rather than fall
	// back to defaults. Non-install commands (pmg config, proxy stop, ...)
	// are deliberately not gated, so the file stays fixable with pmg.
	if err := config.LoadError(); err != nil {
		return err
	}

	statePath := opts.StatePath
	if existing, err := readState(statePath); err == nil && existing.IsRunning() {
		return fmt.Errorf("proxy already running (pid %d, addr %s). Run 'pmg proxy stop' first", existing.PID, existing.Addr)
	}

	startTime := time.Now()

	network, err := resolveNetworkPolicy(cfg, opts.Network)
	if err != nil {
		return err
	}

	var (
		caCert     *certmanager.Certificate
		caDir      string
		caCertPath string
		enforcer   netenforce.Enforcer
		policy     netenforce.Policy
		namespaces *namespaceRedirect
		warnings   []string
	)
	if opts.Enforce {
		policy, err = enforcePolicy(cfg, opts.Overrides)
		if err != nil {
			return err
		}
		policy.TraceDecisions = strings.EqualFold(os.Getenv("APP_LOG_LEVEL"), "debug")
		namespaces, err = newNamespaceRedirect(cfg.Config.Proxy.Server.Enforce.Namespaces, policy)
		if err != nil {
			return err
		}
		enforcer, caCert, warnings, err = enforcePreflight(cfg, policy, namespaces.active())
		if err != nil {
			return err
		}
		if err := namespaces.prepare(); err != nil {
			return err
		}
		caDir = config.SystemConfigDir()
		caCertPath = certmanager.CACertPath(caDir)
	} else {
		caDir = cfg.ConfigDir()
		caCertPath = certmanager.ProxyCABundlePath(caDir)
		caCert, _, err = flows.SetupCACertificate(caDir, caCertPath)
		if err != nil {
			return fmt.Errorf("setup CA certificate: %w", err)
		}
	}

	// prepare put the listener address on lo. Until the proxy serves, a
	// failed start must take it off again. stopServer owns that afterwards.
	serving := false
	defer func() {
		if serving {
			return
		}
		if nerr := namespaces.detachAll(); nerr != nil {
			log.Warnf("failed to remove the namespace redirect: %v", nerr)
		}
	}()

	certMgr, err := certmanager.NewCertificateManagerWithCA(caCert, certmanager.DefaultCertManagerConfig())
	if err != nil {
		return fmt.Errorf("create certificate manager: %w", err)
	}

	bundle := openDaemonBundle(cfg)
	defer cloudsync.CloseLocalBundle(bundle)

	localDB := localstore.NewManager(cfg)
	defer func() {
		if cerr := localDB.Close(); cerr != nil {
			log.Warnf("failed to close localdb: %v", cerr)
		}
	}()

	malysisAnalyzer, err := flows.BuildMalysisAnalyzer(ctx, cfg, localDB)
	if err != nil {
		return fmt.Errorf("create analyzer: %w", err)
	}

	cache := interceptors.NewInMemoryAnalysisCache()
	statsCollector := interceptors.NewAnalysisStatsCollector()
	confirmationChan := make(chan *interceptors.ConfirmationRequest, 100)
	go autoBlockConfirmations(confirmationChan)

	ecosystems, notices := proxiedEcosystems(caDir, truststore.GoTrustsCA)
	failureLog := newAnalysisFailureLog(os.Stderr)
	interceptorList, err := buildInterceptors(
		malysisAnalyzer, cache, statsCollector, confirmationChan, cfg.Config.Proxy.Registries, ecosystems,
		interceptors.InterceptorContext{Policy: cloudpolicy.Global(), Bundle: bundle, OnNoVerdictBlocked: failureLog.Record},
	)
	if err != nil {
		return err
	}

	proxyConfig := pmgproxy.DefaultProxyConfig()
	proxyConfig.ListenAddr = listenAddr(opts.Host, opts.Port)
	proxyConfig.CertManager = certMgr
	proxyConfig.Interceptors = interceptorList
	proxyConfig.BlockMessageRenderer = opts.BlockMessage
	proxyConfig.FailClosed = cfg.FailClosed()
	proxyConfig.OnUpstreamFailure = opts.UpstreamFailed

	blocks := &blockLog{seen: map[string]bool{}}
	proxyConfig.OnBlock = blocks.Record

	networkDecisions := flows.NewNetworkDecisionLog(true)
	proxyConfig.OnNetworkDecision = networkDecisions.Record
	if network.policy != nil {
		proxyConfig.NetworkPolicy = network.policy
		proxyConfig.NetworkEnforce = network.state.Enforced()
	}

	resolver := &destinationResolver{}
	if opts.Enforce {
		proxyConfig.Transparent = true
		proxyConfig.OriginalDestination = resolver
		proxyConfig.OnCertificateRejected = opts.CertificateRejected
		if addr6 := ipv6LoopbackAddr(); addr6 != "" {
			proxyConfig.AdditionalListenAddrs = []string{addr6}
		}
		if addr := namespaces.listenAddr(); addr != "" {
			proxyConfig.AdditionalListenAddrs = append(proxyConfig.AdditionalListenAddrs, addr)
			proxyConfig.RedirectOnlyAddrs = []string{namespaces.policy.Address.String()}
		}
	}

	server, err := pmgproxy.NewProxyServer(proxyConfig)
	if err != nil {
		return fmt.Errorf("create proxy server: %w", err)
	}

	if err := server.Start(); err != nil {
		return fmt.Errorf("start proxy server: %w", err)
	}
	serving = true
	stopServer := func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), serverStopTimeout)
		defer cancel()
		if serr := server.Stop(stopCtx); serr != nil {
			log.Warnf("failed to stop proxy: %v", serr)
		}
		if nerr := namespaces.detachAll(); nerr != nil {
			log.Warnf("failed to remove the namespace redirect: %v", nerr)
		}
	}

	state := State{
		PID:          os.Getpid(),
		Addr:         server.Address(),
		CACertPath:   caCertPath,
		ConfigPath:   cfg.ConfigFilePath(),
		ConfigSource: string(cfg.ConfigSource()),
		Network:      network.state,
		Warnings:     append(notices, network.warnings...),
		RunID:        runID(),
	}
	repoRoot := sandbox.RepoRootOfCwd()

	var enforceHandle netenforce.Handle
	unrouted := newUnroutedLog(os.Stderr)
	// The close of the handle reads the last unrouted records, so the count
	// of the events that the log left out is complete only after it.
	closeEnforcement := func() error {
		err := enforceHandle.Close()
		unrouted.logLeftOut()
		unrouted.logDelayed(enforceHandle.UnroutedDelayed())
		return err
	}
	if opts.Enforce {
		policy.OnUnrouted = unrouted.record
		enforceHandle, state.Enforce, err = attachEnforcement(ctx, enforcer, policy, server, warnings)
		if err != nil {
			stopServer()
			return err
		}
		resolver.set(enforceHandle)
		if err := namespaces.attach(ctx, server.AdditionalAddresses()); err != nil {
			if cerr := closeEnforcement(); cerr != nil {
				log.Warnf("failed to detach enforcement after the namespace redirect failed: %v", cerr)
			}
			stopServer()
			return err
		}
		// Under auto the attach can turn the mode into ignore, so the
		// namespace warnings and the resolver follow the mode in effect.
		resolver.useConntrack(namespaces.active())
		if namespaces.active() {
			watchCtx, stopWatch := context.WithCancel(ctx)
			defer stopWatch()
			watchContainerRuntime(watchCtx, container.Detect, redetectInterval, resolver.useContainers)
		}
		state.Enforce.Namespaces = namespaces.state()
		state.Enforce.Warnings = append(state.Enforce.Warnings, namespaces.warnings()...)
	}

	stopReqCh, closeStopReq, err := platform.ListenStopRequest()
	if err != nil {
		if enforceHandle != nil {
			if cerr := closeEnforcement(); cerr != nil {
				log.Warnf("failed to detach enforcement after stop listener failure: %v", cerr)
			}
		}
		stopServer()
		return fmt.Errorf("create proxy stop listener: %w", err)
	}
	defer closeStopReq()

	if err := writeState(statePath, state); err != nil {
		if enforceHandle != nil {
			if cerr := closeEnforcement(); cerr != nil {
				log.Warnf("failed to detach enforcement after state write failure: %v", cerr)
			}
		}
		stopServer()
		return fmt.Errorf("write proxy state: %w", err)
	}

	log.Infof("PMG persistent proxy running on %s (pid %d)", state.Addr, state.PID)
	if opts.Started != nil {
		opts.Started(state)
	}

	// Periodically flush events to the cloud while serving so the shutdown flush
	// stays small. See startCloudSyncLoop for the stop-function contract.
	stopSyncLoop := startCloudSyncLoop(cfg, cloudpolicy.Global(), bundle, cloudSyncInterval, cloudsync.Run)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	select {
	case <-sigCh:
	case <-stopReqCh:
	}

	// Drain in-flight requests before closing the confirmation channel, so no
	// request handler can send on a closed channel (panic) during shutdown.
	// Enforcement stays on while the server drains, so a client that connects
	// now is refused instead of going direct. The kernel detaches at exit in
	// any case.
	// The redirect table goes first, so no container is sent to a listener
	// that is closing. The address stays until the server drained, because
	// a connection whose local address is gone cannot answer.
	if nerr := namespaces.detach(); nerr != nil {
		log.Warnf("failed to remove the namespace redirect table: %v", nerr)
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), serverStopTimeout)
	defer cancel()
	stopErr := server.Stop(stopCtx)

	if enforceHandle != nil {
		if cerr := closeEnforcement(); cerr != nil {
			log.Warnf("failed to detach enforcement: %v", cerr)
		}
	}
	if nerr := namespaces.releaseAddress(); nerr != nil {
		log.Warnf("%v", nerr)
	}

	close(confirmationChan)
	failureLog.Flush()

	// Stats are read after drain so a package analyzed at shutdown is not missed.
	// Persist the blocked count BEFORE the (possibly slow) cloud flush so it
	// survives even if the flush hangs or the daemon is killed mid-flush, which
	// keeps `stop --fail-on-violation` correct in those cases.
	stats := statsCollector.GetStats()
	state.BlockedCount = stats.BlockedCount
	state.Blocked = blocks.List(statsCollector.HasNoVerdictBlock)
	if report := networkDecisions.Report(); report != nil {
		state.Network.Denials = report.Denials
	}
	profile, mode := "", ""
	if network.state != nil {
		profile, mode = network.state.Profile(), network.state.Mode
	}
	observation := networkDecisions.Observation(state.RunID, repoRoot, "", profile, mode)
	if state.RunID != "" {
		state.ObservedDestinations = len(observation.Destinations)
	}
	if werr := writeState(statePath, state); werr != nil {
		log.Warnf("failed to write final proxy state: %v", werr)
	}
	audit.LogNetworkObservation(observation)

	// Emit the daemon-lifetime session summary before the final flush so it is
	// delivered alongside the run's other events. Unlike the per-invocation flow,
	// the daemon serves every package manager, so the summary carries no single
	// package manager.
	logSessionSummary(cfg, stats, time.Since(startTime))

	// Halt the periodic sync (waits for any in-flight drain) before the final
	// flush, so the two never hold the sync lock at once.
	periodicSynced := stopSyncLoop()

	if cs := cloudFlush(cfg, periodicSynced); cs != nil {
		state.CloudSync = cs
		if werr := writeState(statePath, state); werr != nil {
			log.Warnf("failed to write final proxy state: %v", werr)
		}
	}

	return stopErr
}

// attachEnforcement routes eligible connections to the running listeners.
// It returns the handle and the state block, with the policy as the kernel
// resolved it.
func attachEnforcement(ctx context.Context, enforcer netenforce.Enforcer, policy netenforce.Policy, server pmgproxy.ProxyServer, warnings []string) (netenforce.Handle, *EnforceState, error) {
	target := netenforce.Target{}
	addr, err := netip.ParseAddrPort(server.Address())
	if err != nil {
		return nil, nil, fmt.Errorf("parse proxy address %q: %w", server.Address(), err)
	}
	target.Addr = addr

	for _, extra := range server.AdditionalAddresses() {
		if addr6, err := netip.ParseAddrPort(extra); err == nil && addr6.Addr().Is6() {
			target.Addr6 = addr6
		}
	}

	handle, err := enforcer.Attach(ctx, target, policy)
	if err != nil {
		return nil, nil, fmt.Errorf("attach enforcement: %w", err)
	}

	status := handle.Status()
	es := &EnforceState{Status: status, Warnings: append(warnings, unroutedWarnings(status)...)}
	if target.Addr6.IsValid() {
		es.Addr6 = target.Addr6.String()
	}
	return handle, es, nil
}

func buildInterceptors(
	malysisAnalyzer analyzer.PackageVersionAnalyzer,
	cache interceptors.AnalysisCache,
	statsCollector *interceptors.AnalysisStatsCollector,
	confirmationChan chan *interceptors.ConfirmationRequest,
	registries []config.ProxyRegistryConfig,
	ecosystems []packagev1.Ecosystem,
	execContext interceptors.InterceptorContext,
) ([]pmgproxy.Interceptor, error) {
	factory, err := interceptors.NewInterceptorFactory(
		malysisAnalyzer,
		cache,
		statsCollector,
		confirmationChan,
		execContext,
		registries,
	)
	if err != nil {
		return nil, err
	}
	return factory.CreateInterceptors(ecosystems...)
}

// proxiedEcosystems returns the ecosystems the daemon analyzes and a notice for
// each one it leaves out. Go is left out when it cannot trust the CA in caDir,
// because then every decrypted module download fails the TLS check. The
// daemon logs only with --debug, so the notice goes in the state.
func proxiedEcosystems(caDir string, goTrustsCA func(caDir string) error) ([]packagev1.Ecosystem, []string) {
	ecosystems := interceptors.SupportedEcosystems()
	err := goTrustsCA(caDir)
	if err == nil {
		return ecosystems, nil
	}
	notice := fmt.Sprintf("Go module downloads are not analyzed (%v). Run `pmg setup cert install`, then restart the proxy.", err)
	log.Warnf("%s", notice)
	ecosystems = slices.DeleteFunc(ecosystems, func(ecosystem packagev1.Ecosystem) bool {
		return ecosystem == packagev1.Ecosystem_ECOSYSTEM_GO
	})
	return ecosystems, []string{notice}
}

// logSessionSummary emits an aggregate session-complete audit event for the
// daemon's lifetime.
func logSessionSummary(cfg *config.RuntimeConfig, stats interceptors.AnalysisStats, duration time.Duration) {
	audit.LogSessionSummary(daemonSessionData(cfg, stats, duration))
}

// daemonSessionData leaves the no-verdict blocks out of the blocked count, as
// the one-shot flow does, because the cloud gets no event for them.
func daemonSessionData(cfg *config.RuntimeConfig, stats interceptors.AnalysisStats, duration time.Duration) audit.SessionData {
	outcome := audit.OutcomeSuccess
	if stats.BlockedCount > 0 {
		outcome = audit.OutcomeBlocked
	}

	return audit.SessionData{
		FlowType:             audit.FlowTypeProxy,
		Outcome:              outcome,
		TotalAnalyzed:        uint32(stats.TotalAnalyzed),
		AllowedCount:         uint32(stats.AllowedCount),
		BlockedCount:         uint32(stats.BlockedCount - stats.NoVerdictBlockedCount),
		ConfirmedCount:       uint32(stats.ConfirmedCount),
		CooldownBlockedCount: uint32(stats.CooldownBlockedCount),
		Duration:             duration,
		SandboxEnabled:       cfg.Config.Sandbox.Enabled,
		ParanoidMode:         cfg.Config.Paranoid,
	}
}

// cloudFlush drains whatever the periodic sync left and returns the outcome
// (total delivered, including periodicSynced). Returns nil when automatic cloud
// delivery is off (cloud or auto-sync disabled) — same gate as the periodic
// ticker, so auto_sync consistently controls all daemon-driven event delivery.
// The daemon does this itself rather than `pmg proxy stop` because, unlike stop,
// it has no proxy env vars and so dials SafeDep directly instead of routing
// through the proxy that is now shutting down. Uses a fresh context since the
// caller's may already be cancelled at shutdown.
func cloudFlush(cfg *config.RuntimeConfig, periodicSynced int) *CloudSyncResult {
	if !cfg.Config.Cloud.Enabled || !cfg.Config.Cloud.AutoSync.Enabled {
		return nil
	}

	res, err := cloudsync.Run(context.Background(), cfg, cloudsync.Plan{
		Events:      cloudsync.StepForce,
		LockTimeout: cloudFlushLockWait,
		Timeout:     cloudFlushTimeout,
	})
	if err == nil {
		err = res.EventsErr
	}
	out := &CloudSyncResult{Synced: periodicSynced}
	if res != nil {
		out.Synced += res.Synced
	}
	if err != nil {
		out.Error = err.Error()
		log.Warnf("cloud event flush failed: %v", err)
	} else {
		log.Infof("Flushed %d events to SafeDep Cloud (%d during the run)", out.Synced, periodicSynced)
	}
	return out
}

func openDaemonBundle(cfg *config.RuntimeConfig) *malysisbundle.Store {
	return cloudsync.OpenLocalBundle(cfg, malysisbundle.WithReaderRefreshInterval(5*time.Second))
}

// The bundle worker can spend minutes downloading an object. Policy checks
// and event delivery continue on their own ticker during that time.
func startCloudSyncLoop(cfg *config.RuntimeConfig, policy *cloudpolicy.Runtime, bundle *malysisbundle.Store,
	interval time.Duration, syncCloud func(context.Context, *config.RuntimeConfig, cloudsync.Plan) (*cloudsync.Result, error),
) func() int {
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	var total int // Only the policy/event worker writes this, and stop waits for it.
	start := func(plan cloudsync.Plan) {
		workers.Go(func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				res, err := syncCloud(ctx, cfg, plan)
				if plan.AfterPolicy != nil {
					plan.AfterPolicy()
				}
				if errors.Is(err, audit.ErrSyncInProgress) {
					log.Debugf("periodic cloud sync skipped: another sync in progress")
					continue
				}
				if err != nil {
					log.Warnf("periodic cloud sync failed: %v", err)
					continue
				}
				if plan.Bundle != cloudsync.StepOff {
					if res.BundleErr != nil {
						log.Warnf("Periodic SafeDep Threat Intel bundle sync failed: %v", res.BundleErr)
					}
					continue
				}
				if res.EventsErr != nil {
					log.Warnf("periodic cloud sync failed: %v", res.EventsErr)
					continue
				}
				total += res.Synced
				if res.Synced > 0 {
					log.Infof("Periodic cloud sync: flushed %d events", res.Synced)
				}
			}
		})
	}

	if cfg.Config.Cloud.Enabled && (cfg.Config.Cloud.AutoSync.Enabled || cfg.CloudPolicyEnabled()) {
		events := cloudsync.StepOff
		if cfg.Config.Cloud.AutoSync.Enabled {
			events = cloudsync.StepForce
		}
		start(cloudsync.Plan{
			Policy: cloudsync.StepDue, Events: events,
			LockTimeout: cloudSyncTickLockWait, Timeout: cloudSyncTickTimeout,
			AfterPolicy: func() { reloadIfCacheMoved(cfg, policy, os.Stderr) },
		})
	}
	if cfg.MalysisBundleSyncEnabled() {
		start(cloudsync.Plan{
			Bundle: cloudsync.StepDue, BundleStore: bundle,
			LockTimeout: cloudSyncTickLockWait, Timeout: cloudsync.DefaultBundleTimeout,
		})
	}
	return func() int {
		cancel()
		workers.Wait()
		return total
	}
}

// blockLog keeps each package that the daemon blocked, once for each reason,
// for the stop report. A package manager that installs the same lockfile
// again does not add lines.
type blockLog struct {
	mu      sync.Mutex
	seen    map[string]bool
	blocked []BlockedPackage
}

func (l *blockLog) Record(reason pmgproxy.BlockReason, blockCtx *pmgproxy.BlockContext) {
	if blockCtx == nil {
		return
	}
	key := fmt.Sprintf("%d/%d/%s@%s", reason, blockCtx.Ecosystem, blockCtx.PackageName, blockCtx.PackageVersion)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[key] {
		return
	}
	l.seen[key] = true
	l.blocked = append(l.blocked, BlockedPackage{Reason: reason, Context: blockCtx})
}

// List leaves out a no-verdict block that a later download of the package healed.
func (l *blockLog) List(blockedWithoutVerdict func(*pmgproxy.BlockContext) bool) []BlockedPackage {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(l.blocked), func(p BlockedPackage) bool {
		return p.Reason == pmgproxy.BlockReasonNoVerdict && !blockedWithoutVerdict(p.Context)
	})
}

// reloadIfCacheMoved reloads the policy when the cache holds another policy
// than the one that the last load read. Another pmg process, such as pmg
// cloud sync or a background child, can commit a new policy and report it on
// check-in. The daemon checks at each tick, not only after its own fetch, so
// it applies that policy within one tick. It reports whether it reloaded.
//
// It writes one line for each reload to out. The daemon passes stderr, which
// is the proxy log of a detached daemon, because the logger is off without
// --debug.
func reloadIfCacheMoved(cfg *config.RuntimeConfig, policy *cloudpolicy.Runtime, out io.Writer) bool {
	if !policy.Status().CacheMoved() {
		return false
	}

	st := policy.Reload(cfg)
	var revision uint64
	if st.Applied != nil {
		revision = st.Applied.Revision
	}
	log.Infof("Periodic cloud sync: cloud policy state %s, revision %d", st.State, revision)

	if _, err := fmt.Fprintln(out, reloadLine(st)); err != nil {
		log.Warnf("failed to write the cloud policy reload line: %v", err)
	}
	return true
}

// reloadLine tells the operator which policy the daemon applies after a
// reload. A rejected policy keeps the last applied revision, so the line
// names both revisions and does not claim that a new policy applies.
func reloadLine(st *cloudpolicy.Status) string {
	if st.State == recordv1.ApplyState_APPLY_STATE_REJECTED {
		rejected := "the cloud policy cache"
		if revision := st.RejectedRevision(); revision > 0 {
			rejected = fmt.Sprintf("cloud policy revision %d", revision)
		}
		if st.Applied != nil {
			return fmt.Sprintf("Rejected %s. Revision %d still applies", rejected, st.Applied.Revision)
		}
		return fmt.Sprintf("Rejected %s. pmg applies the tool baseline", rejected)
	}
	if st.Applied != nil {
		return fmt.Sprintf("Applied cloud policy revision %d", st.Applied.Revision)
	}
	return "No cloud policy applies. pmg applies the tool baseline"
}

// listenAddr resolves the proxy's bind address from config (host) and the
// --port flag. Host defaults to loopback.
func listenAddr(host string, port int) string {
	if host == "" {
		host = "127.0.0.1"
	}

	return net.JoinHostPort(host, strconv.Itoa(port))
}

// autoBlockConfirmations drains the confirmation channel and always denies,
// appropriate for non-interactive CI/CD environments.
func autoBlockConfirmations(ch chan *interceptors.ConfirmationRequest) {
	for req := range ch {
		log.Warnf("Persistent proxy: auto-blocking suspicious package %s", req.PackageVersion.GetPackage().GetName())
		req.ResponseChan <- false
		close(req.ResponseChan)
	}
}

// runID names the run in the event log. With event logging off no run is
// stored, so the state carries no id, `pmg proxy env` exports none, and
// the stop report names no proposal command.
func runID() string {
	if eventlog.Dir() == "" {
		return ""
	}
	return netpolicy.NewRunID()
}
