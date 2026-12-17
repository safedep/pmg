package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	cargoCmd "github.com/safedep/pmg/cmd/cargo"
	"github.com/safedep/pmg/cmd/cloud"
	configCmd "github.com/safedep/pmg/cmd/config"
	"github.com/safedep/pmg/cmd/executors"
	golangCmd "github.com/safedep/pmg/cmd/golang"
	landlockCmd "github.com/safedep/pmg/cmd/landlock"
	"github.com/safedep/pmg/cmd/npm"
	proxyCmd "github.com/safedep/pmg/cmd/proxy"
	"github.com/safedep/pmg/cmd/pypi"
	sandboxCmd "github.com/safedep/pmg/cmd/sandbox"
	"github.com/safedep/pmg/cmd/setup"
	"github.com/safedep/pmg/cmd/version"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/errcodes"
	"github.com/safedep/pmg/internal/analytics"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudpolicy"
	"github.com/safedep/pmg/internal/contract"
	"github.com/safedep/pmg/internal/eventlog"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/internal/updatecheck"
	appVersion "github.com/safedep/pmg/internal/version"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	debug   bool
	silent  bool
	verbose bool
	logFile string
)

func setLogEnv(key, value string) {
	if err := os.Setenv(key, value); err != nil {
		log.Warnf("failed to set %s: %v", key, err)
	}
}

func main() {
	cmd := &cobra.Command{
		Use:              "pmg",
		TraverseChildren: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			// Each exit path below runs the exit hook, and the hook starts the
			// background sync. A local-only status run must start none. A
			// caller of -o json waits for the end of the process, so a
			// detached sync child must not outlive it.
			jsonOutput := contract.JSONRequested(cmd)
			if setup.LocalOnly(cmd) || jsonOutput {
				audit.SuppressBackgroundSync()
			} else {
				// A local-only run and a JSON document promise no network call,
				// so they queue no telemetry. Analytics are best-effort. Do not
				// flush on exit because the PostHog client can block the CLI
				// while it drains its queue.
				analytics.TrackCommandRun()
				analytics.TrackCI()
			}

			// Always set this first because we will override the log
			// level if debug or verbose is set
			if logFile != "" {
				setLogEnv("APP_LOG_FILE", logFile)
				setLogEnv("APP_LOG_LEVEL", "info")
			}

			// Set the log level when debug is enabled
			if debug {
				setLogEnv("APP_LOG_LEVEL", "debug")
			}

			// Skip stdout logging when debugging is not enabled. Under -o json,
			// stdout holds only the document, so debug logs go to --log only.
			if !debug || jsonOutput {
				setLogEnv("APP_LOG_SKIP_STDOUT_LOGGER", "true")
			}

			// Apply config-based verbosity first
			switch config.Get().Config.Verbosity {
			case config.VerbositySilent:
				ui.SetVerbosityLevel(ui.VerbosityLevelSilent)
			case config.VerbosityVerbose:
				ui.SetVerbosityLevel(ui.VerbosityLevelVerbose)
			default:
				ui.SetVerbosityLevel(ui.VerbosityLevelNormal)
			}

			// CLI flags override config
			if silent && verbose {
				ui.Fatalf("pmg: --silent and --verbose cannot be used together")
			}

			if silent {
				ui.SetVerbosityLevel(ui.VerbosityLevelSilent)
			} else if verbose {
				ui.SetVerbosityLevel(ui.VerbosityLevelVerbose)
			}

			log.InitZapLogger("pmg", "cli")

			// A fleet must see that the managed policy, and global_lockdown with
			// it, does not apply. Package init cannot print this.
			if warning := config.Get().ConfigWarning(); warning != "" {
				ui.ShowWarning(warning)
			}

			// Refuse flags that would override a globally managed config before any
			// config-dependent initialization (event logging, audit) runs, so a
			// managed flag like --skip-event-log cannot take effect first.
			if err := config.RejectManagedFlagOverrides(cmd); err != nil {
				setup.ExitBeforeRun(cmd, err)
			}

			if err := config.InitError(); err != nil {
				setup.ExitBeforeRun(cmd, err)
			}

			// A read-only command logs no event, so it writes no event log
			// and opens no sync database. Under -o json only a setup report
			// changes the machine. The other documents only read, so an event
			// log that pmg cannot open must not stop them.
			if !setup.ReadOnly(cmd) && (!jsonOutput || setup.WritesReport(cmd)) {
				initAudit(cmd)
			}

			// The proxy daemon delivers events itself (periodic sync + shutdown
			// flush), so suppress the detached background auto-sync for proxy
			// commands. It would otherwise spawn a redundant child that contends
			// for the sync lock and, from `pmg proxy stop`, routes through the
			// now-stopped proxy. We suppress the spawn directly rather than
			// flipping AutoSync.Enabled, because the daemon's periodic sync
			// honors that flag.
			if isProxyCommand(cmd) {
				audit.SuppressBackgroundSync()
			}

			// The cloud layer applies after the config loads and before the
			// flags are final, so a flag on a key that the cloud policy sets
			// fails. An internal command loads no policy: it does not touch
			// the keychain for each run of a sandbox helper. A local-only
			// status run reads no keychain, so it loads the cache without the
			// tenant of the login.
			switch {
			case isInternalCommand(cmd):
			case setup.LocalOnly(cmd):
				cloudpolicy.Global().LoadAtStartForTenant(config.Get(), "")
			default:
				cloudpolicy.Global().LoadAtStart(config.Get())
			}
			if err := config.RejectCloudPolicyFlagOverrides(cmd); err != nil {
				setup.ExitBeforeRun(cmd, err)
			}

			config.FinalizeDependencyCooldownOverride()
			cloudpolicy.Global().Publish(config.Get())

			// Parse and validate --sandbox-allow flags after all flags are resolved
			if err := config.FinalizeSandboxAllowOverrides(); err != nil {
				ui.Fatalf("pmg: %v", err)
			}

			if debug {
				logDebugContext()
			}

			startUpdateCheck(cmd)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}

			return fmt.Errorf("pmg: %s is not a valid command", args[0])
		},
	}

	cmd.PersistentFlags().StringVar(&logFile, "log", "", "Log file to write to")
	cmd.PersistentFlags().BoolVar(&silent, "silent", false, "Silent mode for invisible experience")
	cmd.PersistentFlags().BoolVar(&verbose, "verbose", false, "Verbose mode for more information")
	cmd.PersistentFlags().BoolVar(&debug, "debug", false, "Enable debug logging (defaults to stdout)")

	// Apply config flags to the command. This allows for overriding the configuration at runtime
	// using the command line.
	config.ApplyCobraFlags(cmd)

	for _, pm := range []*cobra.Command{
		npm.NewNpmCommand(),
		npm.NewPnpmCommand(),
		npm.NewBunCommand(),
		npm.NewYarnCommand(),
		npm.NewAubeCommand(),
		npm.NewAubrCommand(),
		executors.NewNpxCommand(),
		executors.NewPnpxCommand(),
		executors.NewAubxCommand(),
		pypi.NewPipCommand(),
		pypi.NewPip3Command(),
		pypi.NewUvCommand(),
		pypi.NewPoetryCommand(),
		executors.NewPipxCommand(),
		executors.NewUvxCommand(),
		golangCmd.NewGoCommand(),
		cargoCmd.NewCargoCommand(),
	} {
		packageManagerCommands[pm] = true
		cmd.AddCommand(pm)
	}
	cmd.AddCommand(proxyCmd.NewProxyCommand())
	cmd.AddCommand(version.NewVersionCommand())
	cmd.AddCommand(setup.NewSetupCommand())
	cmd.AddCommand(setup.NewRemoveCommand())
	cmd.AddCommand(setup.NewStatusCommand())
	cmd.AddCommand(sandboxCmd.NewCommand())
	cmd.AddCommand(cloud.NewCloudCommand())
	cmd.AddCommand(configCmd.NewConfigCommand())

	if subcmd := landlockCmd.NewLandlockSandboxExecCommand(); subcmd != nil {
		cmd.AddCommand(subcmd)
	}
	if subcmd := landlockCmd.NewLandlockShimCommand(); subcmd != nil {
		cmd.AddCommand(subcmd)
	}
	if subcmd := landlockCmd.NewSeccompShimCommand(); subcmd != nil {
		cmd.AddCommand(subcmd)
	}

	// Print Banner on --help / -h
	cmd.SetHelpFunc(func(command *cobra.Command, args []string) {
		fmt.Print(ui.GeneratePMGBanner(appVersion.Version, appVersion.Commit))
		fmt.Println(command.UsageString())
	})

	// The exit path of a blocked install goes through ui, which calls
	// os.Exit and skips the defers. The exit hook runs the same cleanup, so
	// the background sync child starts on every exit path. The next policy
	// fetch matters most after a block.
	cleanup := sync.OnceFunc(func() {
		writeUpdateNotice()
		if err := audit.Close(); err != nil {
			log.Warnf("failed to close audit system: %v", err)
		}
		// The spawn must observe the released SQLite handle of the parent,
		// so it runs after audit.Close.
		audit.MaybeSpawnBackgroundSync(config.Get())
		if err := eventlog.Close(); err != nil {
			log.Warnf("failed to close eventlog: %v", err)
		}
	})
	ui.SetExitHook(cleanup)
	defer cleanup()

	if err := cmd.Execute(); err != nil {
		cleanup()
		type exitCoder interface{ ExitCode() int }
		if ec, ok := err.(exitCoder); ok {
			os.Exit(ec.ExitCode())
		}
		os.Exit(1)
	}
}

// initAudit starts the event log and the audit sinks. Event logging is
// mandatory, so a failure ends the command.
func initAudit(cmd *cobra.Command) {
	var eventlogErr error
	if logFile != "" {
		// If a custom log file is specified, use it for event logging too
		eventlogErr = eventlog.InitializeWithFile(logFile)
	} else {
		// Otherwise use the default log directory
		eventlogErr = eventlog.Initialize()
	}

	if eventlogErr != nil {
		setup.ExitBeforeRun(cmd, eventlogInitError(eventlogErr))
	}

	if endpointIDCheckWanted(cmd) {
		if err := audit.CheckEndpointID(config.Get()); err != nil {
			setup.ExitBeforeRun(cmd, err)
		}
	}

	if err := audit.Initialize(config.Get()); err != nil {
		setup.ExitBeforeRun(cmd, err)
	}
}

// eventlogInitError classifies event-log init failures. Event logging is
// mandatory, so init failure stays fatal; the permission case gets an
// actionable remedy because the common cause is a root or sudo run having
// created the per-user directory as root (some environments preserve HOME
// under sudo).
func eventlogInitError(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		help, _ := config.UnwritableConfigDirRemedy(config.Get().StateDir())
		return usefulerror.NewUsefulError().
			WithCode(errcodes.PermissionDenied).
			WithHumanError("event logging is required but its directory is not writable").
			WithHelp(help).
			Wrap(err)
	}
	return usefulerror.NewUsefulError().
		WithCode(errcodes.Lifecycle).
		WithHumanError(fmt.Sprintf("failed to initialize event logging: %v", err)).
		Wrap(err)
}

func logDebugContext() {
	cfg := config.Get()

	log.Debugf("Command: pmg %s", strings.Join(os.Args[1:], " "))
	log.Debugf("PMG %s (commit: %s) running on %s/%s with %s",
		appVersion.Version, appVersion.Commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
	log.Debugf("Using config file: %s", cfg.ConfigFilePath())
	log.Debugf("Proxy install only: %t", cfg.Config.Proxy.InstallOnly)
	log.Debugf("Sandbox enabled: %t, enforce always: %t", cfg.Config.Sandbox.Enabled, cfg.Config.Sandbox.EnforceAlways)
	log.Debugf("Paranoid mode enabled: %t", cfg.Config.Paranoid)
	log.Debugf("Dependency cooldown enabled: %t (days: %d)", cfg.Config.DependencyCooldown.Enabled, cfg.Config.DependencyCooldown.Days)
	log.Debugf("Cloud sync enabled: %t, telemetry disabled: %t", cfg.Config.Cloud.Enabled, cfg.Config.DisableTelemetry)
	log.Debugf("Dry run: %t, insecure installation: %t, trusted packages: %d",
		cfg.DryRun, cfg.InsecureInstallation, len(cfg.Config.TrustedPackages))
}

// isInternalCommand reports whether cmd or a parent is a hidden command, such
// as a sandbox helper or the background sync child.
func isInternalCommand(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Hidden {
			return true
		}
	}
	return false
}

// isSetupCommand reports whether cmd is `pmg setup` or one of its subcommands.
func isSetupCommand(cmd *cobra.Command) bool {
	return isUnder(cmd, "setup")
}

func isUnder(cmd *cobra.Command, name string) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() == name {
			return true
		}
	}
	return false
}

// endpointIDCheckWanted reports whether cmd stops on an endpoint id that is
// not valid, before it checks in. pmg setup reports the id as a check result.
// pmg config must set an id that repairs it. The commands in noCheckInCommands
// and pmg completion do not send the id, so a bad id must not stop them.
func endpointIDCheckWanted(cmd *cobra.Command) bool {
	return !isInternalCommand(cmd) && !isSetupCommand(cmd) && !isUnder(cmd, "config") &&
		!isUnder(cmd, "completion") && !noCheckInCommands[subcommandPath(cmd)]
}

var noCheckInCommands = map[string]bool{
	"version":      true,
	"cloud login":  true,
	"cloud logout": true,
	"proxy stop":   true,
	"proxy status": true,
}

func subcommandPath(cmd *cobra.Command) string {
	return strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")
}

// isProxyCommand reports whether cmd is `pmg proxy` or one of its subcommands.
func isProxyCommand(cmd *cobra.Command) bool {
	return isUnder(cmd, "proxy")
}

// packageManagerCommands get the update notice. Other commands print their own
// output, and the proxy daemon has no reader.
var packageManagerCommands = map[*cobra.Command]bool{}

var updateChecker *updatecheck.Checker

func isPackageManagerCommand(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if packageManagerCommands[c] {
			return true
		}
	}
	return false
}

// updateCheckWanted is false for --silent too. A user who asks PMG to print
// nothing does not expect it to call GitHub.
func updateCheckWanted(cmd *cobra.Command) bool {
	return isPackageManagerCommand(cmd) && !ui.Silent()
}

// startUpdateCheck refreshes the saved release answer in the background. The
// command never waits for it.
func startUpdateCheck(cmd *cobra.Command) {
	if !updateCheckWanted(cmd) || updatecheck.Gate(config.Get(), updatecheck.OSEnv()) != "" {
		return
	}
	checker, err := updatecheck.New(config.Get(), appVersion.Version)
	if err != nil {
		log.Warnf("update check: %v", err)
		return
	}
	checker.RefreshInBackground()
	updateChecker = checker
}

func writeUpdateNotice() {
	if updateChecker == nil || ui.Silent() {
		return
	}
	if err := updateChecker.WriteNotice(os.Stderr, term.IsTerminal(int(os.Stderr.Fd()))); err != nil {
		log.Warnf("update check: failed to write the notice: %v", err)
	}
}
