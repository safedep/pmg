package flows

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/analyzer"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/cloudsync"
	"github.com/safedep/pmg/internal/localstore"
	"github.com/safedep/pmg/internal/runerror"
	"github.com/safedep/pmg/internal/runner"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/packagemanager"
	"github.com/safedep/pmg/proxy"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/proxy/interceptors"
	"github.com/safedep/pmg/sandbox/executor"
)

type proxyFlow struct {
	pm packagemanager.PackageManager
}

// ProxyFlow creates a new proxy-based flow for package manager protection
func ProxyFlow(pm packagemanager.PackageManager) *proxyFlow {
	return &proxyFlow{
		pm: pm,
	}
}

// RunProxy parses args with pm and runs the proxy flow on the parsed command.
// It is the shared entry point for package manager commands.
func RunProxy(ctx context.Context, pm packagemanager.PackageManager, args []string) error {
	parsedCommand, err := pm.ParseCommand(args)
	if err != nil {
		err = runerror.Wrap(fmt.Errorf("failed to parse command: %w", err),
			runerror.ReasonCommandParseFailed)
		audit.LogInstallStarted(pm.Name(), args)
		audit.LogSessionComplete(audit.OutcomeError, audit.FlowTypeProxy, runerror.From(err))
		return err
	}

	return ProxyFlow(pm).Run(ctx, args, parsedCommand)
}

// Run executes the proxy-based flow
func (f *proxyFlow) Run(ctx context.Context, args []string, parsedCmd *packagemanager.ParsedCommand) (runErr error) {
	sessionOutcome := audit.OutcomeSuccess

	audit.LogInstallStarted(f.pm.Name(), args)
	defer func() {
		if runErr != nil && sessionOutcome == audit.OutcomeSuccess {
			sessionOutcome = audit.OutcomeError
		}
		audit.LogSessionComplete(sessionOutcome, audit.FlowTypeProxy, runerror.From(runErr))
	}()

	// A proxy.registries entry PMG could not load must abort any flow that
	// runs intercepted traffic, never fall back to defaults. Checked here
	// rather than at CLI startup, like the opt-out rejection below, so
	// non-install commands (pmg config, doctor, ...) stay usable to fix
	// the file.
	if err := config.LoadError(); err != nil {
		return runerror.Wrap(err, runerror.ReasonConfigurationInvalid)
	}

	// Guard mode is removed: a config or environment that still disables proxy
	// interception must fail loudly instead of being silently switched to proxy
	// mode. Checked here rather than at CLI startup so non-install commands
	// (pmg config, setup remove, doctor, ...) stay usable to fix the config.
	if err := config.RejectRemovedProxyOptOut(); err != nil {
		return runerror.Wrap(err, runerror.ReasonConfigurationInvalid)
	}

	// Check if we have a supported ecosystem else fail fast
	ecosystem := f.pm.Ecosystem()
	if !interceptors.IsSupported(ecosystem) {
		return runerror.Wrap(
			fmt.Errorf("proxy mode is not supported for %s", ecosystem.String()),
			runerror.ReasonEcosystemUnsupported)
	}

	// Configure sandbox based on command type and enforcement policy
	config.ConfigureSandbox(parsedCmd.IsInstallationCommand() || parsedCmd.MayDownloadPackages())

	cfg := config.Get()
	if cfg.DryRun {
		sessionOutcome = audit.OutcomeDryRun
	}

	// When install_only is enabled, skip proxy for known non-download commands
	// and user-defined skip commands
	if cfg.Config.Proxy.InstallOnly {
		if !parsedCmd.MayDownloadPackages() {
			log.Debugf("Skipping proxy for non-download command (install_only=true)")
			return runner.Execute(ctx, parsedCmd, f.pm.Name(), cfg.DryRun)
		}

		if cmds, ok := cfg.Config.Proxy.SkipCommands[f.pm.Name()]; ok && len(cmds) > 0 {
			if packagemanager.IsFirstNonFlagArgInList(parsedCmd.Command.Args, cmds) {
				log.Debugf("Skipping proxy for user-defined skip command (install_only=true)")
				return runner.Execute(ctx, parsedCmd, f.pm.Name(), cfg.DryRun)
			}
		}
	}

	// Initialize report data at the start
	reportData := ui.NewReportData()
	reportData.PackageManagerName = f.pm.Name()
	reportData.FlowType = ui.FlowTypeProxy
	reportData.DryRun = cfg.DryRun
	reportData.InsecureMode = cfg.InsecureInstallation
	reportData.ParanoidMode = cfg.Config.Paranoid
	reportData.SandboxEnabled = cfg.Config.Sandbox.Enabled

	if cfg.Config.Sandbox.Enabled {
		if policyRef, exists := cfg.Config.Sandbox.PolicyFor(f.pm.Name()); exists {
			reportData.SandboxProfile = policyRef.Profile
		}
	}

	if cfg.SandboxProfileOverride != "" {
		reportData.SandboxProfile = cfg.SandboxProfileOverride
	}

	startTime := time.Now()

	// Check if dry-run mode is enabled
	if cfg.DryRun {
		log.Infof("Dry-run mode: Would execute %s with proxy protection", f.pm.Name())
		log.Infof("Dry-run mode: Command would be: %s %v", parsedCmd.Command.Exe, parsedCmd.Command.Args)

		reportData.Outcome = ui.OutcomeDryRun
		ui.Report(reportData)

		return nil
	}

	// Setup CA certificate for MITM
	caCert, caCertPath, err := f.setupCACertificate()
	if err != nil {
		return runerror.Wrap(fmt.Errorf("failed to setup CA certificate for proxy mode: %w", err),
			runerror.ReasonCertificateSetupFailed)
	}

	defer func() {
		// Clean up temporary CA certificate file
		if caCertPath != "" {
			if err := os.Remove(caCertPath); err != nil {
				log.Errorf("Failed to remove CA certificate file: %v", err)
			}
		}
	}()

	// Create certificate manager
	certMgr, err := f.createCertificateManager(caCert)
	if err != nil {
		return runerror.Wrap(fmt.Errorf("failed to create certificate manager: %w", err),
			runerror.ReasonCertificateSetupFailed)
	}

	localDB := localstore.NewManager(cfg)
	defer func() {
		if cerr := localDB.Close(); cerr != nil {
			log.Warnf("failed to close localdb: %v", cerr)
		}
	}()

	// Analyzer with an optional persistent cache. Cache failures degrade to
	// running uncached and never block the install.
	malysisAnalyzer, err := BuildMalysisAnalyzer(ctx, cfg, localDB)
	if err != nil {
		return runerror.Wrap(fmt.Errorf("failed to create analyzer: %w", err),
			runerror.ReasonAnalyzerInitializationFailed)
	}

	// Create analysis cache and stats collector
	cache := interceptors.NewInMemoryAnalysisCache()
	statsCollector := interceptors.NewAnalysisStatsCollector()

	// Create confirmation channel and start confirmation handler
	confirmationChan := make(chan *interceptors.ConfirmationRequest, 10)
	defer close(confirmationChan)

	// Create interaction callbacks for user prompts
	// Note: We use a pointer so we can later inject the input reader via SetInput
	interaction := &packagemanager.PackageManagerInteraction{}

	// Extract pinned versions from install targets so cooldown handlers can
	// report when a user's explicitly requested version was blocked.
	pinnedVersions := make(map[string]string)
	for _, target := range parsedCmd.InstallTargets {
		if target.IsExplicitVersion {
			pinnedVersions[target.PackageVersion.GetPackage().GetName()] = target.PackageVersion.GetVersion()
		}
	}

	// Package managers with run-specific proxy routing (Go's user-configurable
	// GOPROXY) contribute extra child env vars and the module proxies to analyze.
	routing := &packagemanager.ProxyRouting{}
	if provider, ok := f.pm.(packagemanager.ProxyRoutingProvider); ok {
		routing, err = provider.ProxyRouting(ctx)
		if err != nil {
			return runerror.Wrap(fmt.Errorf("failed to resolve proxy routing for %s: %w", f.pm.Name(), err),
				runerror.ReasonProxySetupFailed)
		}
	}

	bundle := cloudsync.OpenLocalBundle(cfg)
	defer cloudsync.CloseLocalBundle(bundle)
	interceptorList, err := buildProxyFlowInterceptors(
		malysisAnalyzer,
		cache,
		statsCollector,
		confirmationChan,
		ecosystem,
		cfg,
		interceptors.InterceptorContext{
			Bundle:         bundle,
			PinnedVersions: pinnedVersions,
			GoProxyURLs:    routing.GoProxyURLs,
			Policy:         cloudpolicy.Global(),
		},
	)
	if err != nil {
		return runerror.Wrap(fmt.Errorf("failed to create interceptor for %s: %w", ecosystem.String(), err),
			runerror.ReasonProxySetupFailed)
	}
	// The policy resolves once. The proxy gets its network rules and the
	// runner gets the same resolution.
	sandboxRes, err := executor.ResolvePolicy(f.pm.Name(), false)
	if err != nil {
		return runerror.Wrap(fmt.Errorf("failed to apply sandbox: %w", err),
			runerror.ReasonExecutionSetupFailed)
	}

	network := newNetworkRun(sandboxRes)

	// Create and start proxy server
	proxyServer, proxyAddr, err := f.createAndStartProxyServer(certMgr, interceptorList, sandboxRes, network.record)
	if err != nil {
		return runerror.Wrap(fmt.Errorf("failed to start proxy server: %w", err),
			runerror.ReasonProxySetupFailed)
	}

	stopProxy := sync.OnceFunc(func() { stopProxyServer(proxyServer) })
	defer stopProxy()

	ui.ClearStatus()

	log.Infof("Proxy server started on %s", proxyAddr)
	log.Infof("Running %s with proxy protection enabled", f.pm.Name())

	executionError := runner.ExecuteWithOptions(ctx, parsedCmd, runner.ExecuteOptions{
		PackageManagerName: f.pm.Name(),
		DryRun:             cfg.DryRun,
		SandboxProxyAddr:   proxyAddr,
		Sandbox:            sandboxRes,
		Mode:               runner.ExecutionModeAuto,
		EnvOverrides:       append(packagemanager.EnvVarForProxy(proxyAddr, caCertPath), routing.ExtraEnv...),
		DirectEnvOverrides: ciEnvOverride(),
		BeforeDirectRun:    RejectSuspicious(confirmationChan, interaction),
		PreparePTYSession: func(runtime *runner.PTYRuntime) error {
			log.Debugf("Executing proxy for interactive TTY")

			interaction.GetConfirmationOnMalware = func(malwarePackages []*analyzer.PackageVersionAnalysisResult) (bool, error) {
				return ui.GetConfirmationOnMalwareWithReader(malwarePackages, interaction.Reader())
			}

			go interceptors.HandleConfirmationRequests(
				confirmationChan,
				interaction,
				&interceptors.ConfirmationHook{
					BeforeInteraction: func(_ []*analyzer.PackageVersionAnalysisResult) error {
						runtime.OutputRouter.Pause()

						if err := runtime.Session.SetCookedMode(); err != nil {
							return fmt.Errorf("failed to set cooked mode: %w", err)
						}

						if _, err := fmt.Fprint(os.Stdout, "\033[?25h"); err != nil {
							log.Warnf("failed to force cursor visible: %v", err)
						}

						runtime.InputRouter.RouteToPrompt(runtime.PromptWriter)
						interaction.SetInput(runtime.PromptReader)

						return nil
					},
					AfterInteraction: func(_ []*analyzer.PackageVersionAnalysisResult, _ bool) error {
						runtime.InputRouter.RouteToPTY()

						if err := runtime.Session.SetRawMode(); err != nil {
							return fmt.Errorf("failed to set raw mode: %w", err)
						}

						interaction.SetInput(nil)
						runtime.OutputRouter.Resume()

						return nil
					},
				},
			)

			return nil
		},
	})

	// Drain the proxy before the counts are read, so a decision made while
	// the child exits is in the report and in the observation.
	stopProxy()

	stats := statsCollector.GetStats()
	reportData.StartTime = startTime
	reportData.TotalAnalyzed = stats.TotalAnalyzed
	reportData.AllowedCount = stats.AllowedCount
	reportData.ConfirmedCount = stats.ConfirmedCount
	reportData.BlockedCount = stats.BlockedCount
	reportData.BlockedPackages = statsCollector.GetBlockedPackages()
	reportData.ConfirmedPackages = statsCollector.GetConfirmedPackages()
	reportData.RuleBlockedPackages = statsCollector.GetRuleBlocks()
	reportData.CooldownBlockedPackages = statsCollector.GetCooldownBlocks()
	reportData.CooldownWithheldPackages = statsCollector.GetCooldownWithheld()
	reportData.NoVerdictBlockedPackages, reportData.NoVerdictMore = statsCollector.GetNoVerdictBlocks()
	outcome := network.finish()
	reportData.NetworkPolicy = outcome.Report
	reportData.NetworkRunID = outcome.RunID
	reportData.ObservedDestinations = outcome.Observed
	reportData.AdvisoryMessage = cfg.Config.AdvisoryMessage

	// Set outcome based on execution result using shared inference logic
	reportData.Outcome = inferOutcome(cfg.InsecureInstallation, cfg.DryRun, reportData.BlockedCount, stats.UserCancelledCount, executionError)
	sessionOutcome = auditOutcome(reportData.Outcome)

	// Show the report
	ui.Report(reportData)

	// Run should always end with handleExecutionResultError to ensure the process exits with the correct exit code
	// from the execution result.
	return handleExecutionResultError(executionError)
}

// RejectSuspicious returns the setup of a run that has no prompt. It answers
// each confirmation request with a rejection.
func RejectSuspicious(confirmationChan chan *interceptors.ConfirmationRequest, interaction *packagemanager.PackageManagerInteraction) func() error {
	return func() error {
		log.Debugf("Executing proxy for non interactive TTY")

		interaction.GetConfirmationOnMalware = func([]*analyzer.PackageVersionAnalysisResult) (bool, error) {
			return false, nil
		}

		go interceptors.HandleConfirmationRequests(confirmationChan, interaction, nil)
		return nil
	}
}

func buildProxyFlowInterceptors(
	malysisAnalyzer analyzer.PackageVersionAnalyzer,
	cache interceptors.AnalysisCache,
	statsCollector *interceptors.AnalysisStatsCollector,
	confirmationChan chan *interceptors.ConfirmationRequest,
	ecosystem packagev1.Ecosystem,
	cfg *config.RuntimeConfig,
	execContext interceptors.InterceptorContext,
) ([]proxy.Interceptor, error) {
	factory, err := interceptors.NewInterceptorFactory(
		malysisAnalyzer,
		cache,
		statsCollector,
		confirmationChan,
		execContext,
		cfg.Config.Proxy.Registries,
	)
	if err != nil {
		return nil, err
	}
	for _, notice := range factory.GoProxyNotices() {
		ui.ShowWarning(notice)
	}
	return factory.CreateInterceptors(ecosystem)
}

// handleExecutionResultError returns the execution error so RunE can route it
// through ui.ExitFromCommandError, the single exit point. A transparent
// *runner.ChildExitError survives the %w wrap (errors.As unwraps it) and is
// passed through with the child's exit code; everything else keeps the visible
// PMG error framing.
func handleExecutionResultError(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("failed to execute command: %w", err)
}

func (f *proxyFlow) setupCACertificate() (*certmanager.Certificate, string, error) {
	dir := config.Get().ConfigDir()
	outputPath := certmanager.EphemeralProxyCABundlePath()
	cert, _, err := SetupCACertificate(dir, outputPath)
	return cert, outputPath, err
}

// createCertificateManager creates a certificate manager with the given CA certificate
func (f *proxyFlow) createCertificateManager(caCert *certmanager.Certificate) (certmanager.CertificateManager, error) {
	caConfig := certmanager.DefaultCertManagerConfig()
	certMgr, err := certmanager.NewCertificateManagerWithCA(caCert, caConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate manager: %w", err)
	}

	return certMgr, nil
}

// createAndStartProxyServer creates and starts the proxy server with the given interceptor
func (f *proxyFlow) createAndStartProxyServer(
	certMgr certmanager.CertificateManager,
	interceptorsList []proxy.Interceptor,
	sandboxRes *executor.Resolution,
	onNetworkDecision func(proxy.NetworkDecision),
) (proxy.ProxyServer, string, error) {
	proxyConfig := proxy.DefaultProxyConfig()
	proxyConfig.FailClosed = config.Get().FailClosed()
	proxyConfig.CertManager = certMgr
	proxyConfig.Interceptors = interceptorsList
	presenter := ui.ProxyPresenter{Advisory: config.AdvisoryMessage}
	proxyConfig.BlockMessageRenderer = presenter.BlockMessage
	proxyConfig.OnNetworkDecision = onNetworkDecision
	applyNetworkPolicy(proxyConfig, sandboxRes)

	proxyServer, err := proxy.NewProxyServer(proxyConfig)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create proxy server: %w", err)
	}

	if err := proxyServer.Start(); err != nil {
		return nil, "", fmt.Errorf("failed to start proxy server: %w", err)
	}

	proxyAddr := proxyServer.Address()
	if proxyAddr == "" {
		return nil, "", fmt.Errorf("proxy server started but address is empty")
	}

	return proxyServer, proxyAddr, nil
}

// ciEnvOverride forces CI=true for non-interactive runs so package managers
// behave non-interactively. It respects an explicitly set CI value (including
// CI=false) so we don't clobber the user's intent. See issue #335.
func ciEnvOverride() []string {
	if _, ok := os.LookupEnv("CI"); ok {
		return nil
	}
	return []string{"CI=true"}
}
