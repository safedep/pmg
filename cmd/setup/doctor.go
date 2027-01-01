package setup

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/usefulerror"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/cloudauth"
	"github.com/safedep/pmg/internal/doctor"
	"github.com/safedep/pmg/internal/fsutil"
	"github.com/safedep/pmg/internal/netenforce"
	pmgplatform "github.com/safedep/pmg/internal/platform"
	"github.com/safedep/pmg/internal/shim"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/internal/version"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/proxy/interceptors"
	"github.com/safedep/pmg/sandbox"
	"github.com/safedep/pmg/sandbox/platform"
	"github.com/safedep/pmg/truststore"
	"github.com/spf13/cobra"
)

const (
	checkConfigFile         = "config-file"
	checkEventLogDir        = "event-log-dir"
	checkShellAliases       = "shell-aliases"
	checkShimDirectory      = "shim-directory"
	checkShimInPath         = "shim-in-path"
	checkDependencyCooldown = "dependency-cooldown"
	checkEventLogging       = "event-logging"
	checkProxyRegistries    = "proxy-registries"
	checkSandbox            = "sandbox"
	checkProtectionNpm      = "protection-npm"
	checkProtectionPip      = "protection-pip"
	checkCA                 = "ca-cert"
	checkSystemBinary       = "system-binary"
	checkProxyEnforce       = "proxy-enforce"
	checkManagedConfig      = "managed-config"
	checkMalysisBundle      = "malysis-bundle"

	aliasesInstalledMessage = "Shell aliases installed"

	categoryProtection = "Protection"
)

func NewDoctorCommand() *cobra.Command {
	var jsonOut bool

	cmd := &cobra.Command{
		Use:          "doctor",
		Short:        "Validate PMG installation and protection",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			err := executeDoctorChecks(cmd.OutOrStdout(), jsonOut)
			if _, ok := err.(*doctorFailError); ok {
				cmd.SilenceErrors = true
			}
			return err
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit diagnostics as JSON")
	return cmd
}

type doctorFailError struct{}

func (e *doctorFailError) Error() string { return "" }
func (e *doctorFailError) ExitCode() int { return 1 }

func executeDoctorChecks(out io.Writer, jsonOut bool) error {
	cfg := config.Get()

	bundle := readMalysisBundleInfo(cfg)
	coreResults := runCoreChecks(cfg, bundle, false)
	protectionResults := runProtectionChecks(coreResults)
	allResults := append(coreResults, protectionResults...)

	if jsonOut {
		if err := writeStatusJSON(out, buildDoctorReport(cfg, allResults, bundle)); err != nil {
			return err
		}
	} else {
		fmt.Print(ui.GeneratePMGBanner(version.Version, version.Commit))
		printResults(allResults)
	}

	if doctor.HasFailures(allResults) {
		return &doctorFailError{}
	}
	return nil
}

// runCoreChecks runs the checks that do not install a package. With local,
// a check that reads a keychain does not run. Its result is StatusOff, so it
// is not a failure and the health ignores it.
func runCoreChecks(cfg *config.RuntimeConfig, bundle *malysisBundleInfo, local bool) []doctor.CheckResult {
	checks := []doctor.Check{
		{
			Name:     checkConfigFile,
			Category: "Configuration",
			Run: func() doctor.CheckResult {
				return checkConfigFileResult(cfg.ConfigFilePath(), cmp.Or(config.LoadError(), cfg.IgnoredConfigError()))
			},
		},
		{
			Name:     checkEventLogDir,
			Category: "Configuration",
			Run: func() doctor.CheckResult {
				return checkEventLogDirResult(cfg.Config.SkipEventLogging, cfg.EventLogDir(), cfg.StateDir(), !local)
			},
		},
		{
			Name:     checkShellAliases,
			Category: "Shell Integration",
			Run: func() doctor.CheckResult {
				aliasCfg := alias.DefaultConfig()
				rcFileManager, err := alias.NewDefaultRcFileManager(cfg.ConfigDir(), aliasCfg.RcFileName)
				if err != nil {
					return doctor.CheckResult{
						Status:  doctor.StatusWarn,
						Message: fmt.Sprintf("Could not check aliases: %v", err),
					}
				}
				aliasManager := alias.New(aliasCfg, rcFileManager)
				installed, err := aliasManager.IsInstalled()
				if err != nil {
					return doctor.CheckResult{
						Status:  doctor.StatusWarn,
						Message: fmt.Sprintf("Could not determine alias status: %v", err),
					}
				}
				if installed {
					return doctor.CheckResult{
						Status:              doctor.StatusPass,
						Message:             aliasesInstalledMessage,
						ImpliesInterception: true,
					}
				}
				if shim.SystemShimsInstalled() {
					return doctor.CheckResult{
						Status:  doctor.StatusPass,
						Message: "No aliases (system install)",
					}
				}
				return doctor.CheckResult{
					Status:  doctor.StatusFail,
					Message: "Aliases not installed",
				}
			},
		},
		{
			Name:     checkShimDirectory,
			Category: "Shell Integration",
			Run: func() doctor.CheckResult {
				if shim.SystemShimsInstalled() {
					return doctor.CheckResult{
						Status:  doctor.StatusPass,
						Message: fmt.Sprintf("System shim directory found (%s)", shim.SystemBinDir()),
					}
				}
				sm, err := shim.NewDefaultShimManager()
				if err != nil {
					return doctor.CheckResult{
						Status:  doctor.StatusWarn,
						Message: fmt.Sprintf("Could not check shims: %v", err),
					}
				}
				return checkShimDirectoryResult(sm.GetBinDir(), alias.DefaultConfig().PackageManagers)
			},
		},
		{
			Name:     checkShimInPath,
			Category: "Shell Integration",
			Run:      checkShimInPathResult,
		},
		{
			Name:     checkDependencyCooldown,
			Category: "Security",
			Run: func() doctor.CheckResult {
				if cfg.Config.DependencyCooldown.Enabled {
					return doctor.CheckResult{
						Status:  doctor.StatusPass,
						Message: "Dependency cooldown is enabled",
					}
				}
				return doctor.CheckResult{
					Status:  doctor.StatusWarn,
					Message: "Dependency cooldown is disabled",
				}
			},
		},
		{
			Name:     checkProxyRegistries,
			Category: "Security",
			Run: func() doctor.CheckResult {
				return checkProxyRegistriesResult(config.LoadError(), cfg.Config.Proxy.Registries)
			},
		},
		{
			Name:     checkEventLogging,
			Category: "Security",
			Run: func() doctor.CheckResult {
				if !cfg.Config.SkipEventLogging {
					return doctor.CheckResult{
						Status:  doctor.StatusPass,
						Message: "Event logging is enabled",
					}
				}
				return doctor.CheckResult{
					Status:  doctor.StatusWarn,
					Message: "Event logging is disabled",
				}
			},
		},
		{
			Name:     checkSandbox,
			Category: "Security",
			Run: func() doctor.CheckResult {
				if !platform.Supported() {
					return evaluateSandboxCheck(nil, false, cfg.Config.Sandbox.Enabled)
				}
				sb, err := platform.NewSandbox()
				return evaluateSandboxCheck(sb, err == nil, cfg.Config.Sandbox.Enabled)
			},
		},
		{
			Name:     checkCA,
			Category: "Security",
			Run: func() doctor.CheckResult {
				if skipsTrustStore(local) {
					return skippedByLocal("The check reads the trust store in the keychain")
				}
				return caCheck(newKeypairLayout(cfg))
			},
		},
		{
			Name:     checkProxyEnforce,
			Category: "Security",
			Run: func() doctor.CheckResult {
				enforcer, err := netenforce.New()
				if err != nil {
					return evaluateEnforceCheck(err, netenforce.ProbeResult{})
				}
				return evaluateEnforceCheck(nil, enforcer.Probe())
			},
		},
	}

	// A check for a shell alias layer that this platform does not install would
	// report a false problem.
	if !pmgplatform.Supports(pmgplatform.ShellAliases) {
		checks = slices.DeleteFunc(checks, func(c doctor.Check) bool { return c.Name == checkShellAliases })
	}

	if cfg.Config.Cloud.Enabled {
		checks = append(checks, doctor.Check{
			Name:     checkCloudCredentials,
			Category: categoryCloud,
			Run: func() doctor.CheckResult {
				if local {
					return skippedByLocal("The check reads the credentials in the keychain")
				}
				status, err := cloudauth.ResolveStatus(time.Now())
				return cloudCredentialsResult(status, err)
			},
		}, doctor.Check{
			Name:     checkEndpointID,
			Category: categoryCloud,
			Run:      func() doctor.CheckResult { return endpointIDCheck(cfg) },
		})
	}

	if bundle != nil {
		checks = append(checks, doctor.Check{Name: checkMalysisBundle, Category: categoryCloud, Run: func() doctor.CheckResult {
			if bundle.problem == "" {
				return doctor.CheckResult{Status: doctor.StatusPass, Message: bundle.summary()}
			}
			fix := "Run pmg cloud sync"
			if !cfg.Config.Cloud.Enabled {
				fix = "Enable cloud.enabled, then run pmg cloud sync"
			}
			return doctor.CheckResult{Status: doctor.StatusWarn, Message: bundle.problem, Fix: fix}
		}})
	}

	if cfg.IsManaged() || cfg.ManagedConfigError() != nil {
		checks = append(checks, doctor.Check{
			Name:     checkManagedConfig,
			Category: "Configuration",
			Run:      func() doctor.CheckResult { return checkManagedConfigResult(cfg) },
		})
	}

	// System-only: the binary every user's shim execs must stay root-owned and
	// non-writable. Validation runs at install; re-check it here to catch later
	// permission/ownership drift (redeploy, chmod, image rebuild). The gate is
	// the install's footprint, not the shims' contents, which are what the
	// check inspects.
	if shim.SystemInstallPresent() {
		checks = append(checks, doctor.Check{
			Name:     checkSystemBinary,
			Category: "Security",
			Run:      checkSystemBinaryResult,
		})
	}

	results := doctor.RunChecks(checks)
	for _, r := range cloudPolicyResults(cloudPolicyStatus(cfg), time.Now()) {
		r.Name = checkCloudPolicy
		r.Category = categoryCloud
		results = append(results, r)
	}
	return results
}

func skippedByLocal(reason string) doctor.CheckResult {
	return doctor.CheckResult{
		Status:  doctor.StatusOff,
		Message: "Not checked with --local. " + reason,
		Fix:     "Run pmg setup info without --local",
	}
}

func checkSystemBinaryResult() doctor.CheckResult {
	path, err := shim.ValidateSystemInstall()
	if errors.Is(err, shim.ErrNoSystemBinary) {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: "Could not determine system shim binary",
		}
	}
	if err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: fmt.Sprintf("System install unsafe: %v", err),
			Fix:     "Reinstall with pmg setup install --system, which restores the expected ownership and permissions",
		}
	}
	return doctor.CheckResult{
		Status:  doctor.StatusPass,
		Message: fmt.Sprintf("System binary and shims are protected from other users (%s)", path),
	}
}

// checkManagedConfigResult fails when PMG ignores the managed config,
// because the policy of that file, global_lockdown included, then does not
// apply on this machine.
func checkManagedConfigResult(cfg *config.RuntimeConfig) doctor.CheckResult {
	err := cfg.ManagedConfigError()
	if err == nil {
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: fmt.Sprintf("Only the system account can change the managed config (%s)", cfg.ConfigFilePath()),
		}
	}
	result := doctor.CheckResult{
		Status:  doctor.StatusFail,
		Message: fmt.Sprintf("Managed config ignored: %v", err),
	}
	if usefulErr, ok := usefulerror.AsUsefulError(err); ok {
		result.Fix = usefulErr.Help()
	}
	return result
}

// checkEventLogDirResult is the testable core of the event-log dir check.
// Event logging is mandatory (init failure is fatal), so an unwritable dir
// fail-closes every pmg command for this user. The remedy is triaged: chown
// when another account created files in this user's home, an environment fix
// when a leaked HOME/XDG_CONFIG_HOME points at another user's home.
// checkEventLogDirResult checks the event log directory. With probe, it
// writes a file there to prove that the directory takes writes. A run that
// reads only local state does not probe, because the probe changes the
// directory.
func checkEventLogDirResult(skipEventLogging bool, logDir, configDir string, probe bool) doctor.CheckResult {
	if skipEventLogging {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: "Event logging is disabled",
		}
	}
	info, err := os.Stat(logDir)
	if err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "Event log directory not found",
		}
	}
	if !info.IsDir() {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "Event log path is not a directory",
		}
	}
	if !probe {
		if !dirWritable(logDir) {
			_, fix := config.UnwritableConfigDirRemedy(configDir)
			return doctor.CheckResult{
				Status:  doctor.StatusFail,
				Message: "Event log directory not writable",
				Fix:     fix,
			}
		}
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: "Event log directory found",
		}
	}

	probeFile, err := os.CreateTemp(logDir, ".pmg-doctor-*")
	if err != nil {
		_, fix := config.UnwritableConfigDirRemedy(configDir)
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "Event log directory not writable",
			Fix:     fix,
		}
	}
	if err := probeFile.Close(); err != nil {
		log.Warnf("failed to close doctor probe file: %v", err)
	}
	if err := os.Remove(probeFile.Name()); err != nil {
		log.Warnf("failed to remove doctor probe file: %v", err)
	}

	return doctor.CheckResult{
		Status:  doctor.StatusPass,
		Message: "Event log directory found",
	}
}

func pathContainsDir(pathEntries []string, dir string) bool {
	if dir == "" {
		return false
	}
	for _, entry := range pathEntries {
		if fsutil.SamePath(entry, dir) {
			return true
		}
	}
	return false
}

// checkShimDirectoryResult maps the shim inspection to a status. A shim from
// an older install can name a pmg binary that moved or is gone, so a stale
// shim gets a status of its own.
func checkShimDirectoryResult(shimDir string, managers []string) doctor.CheckResult {
	inspection, err := shim.InspectShimFiles(shimDir, managers)
	if err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: fmt.Sprintf("Could not check shims: %v", err),
		}
	}

	if len(inspection.Missing) == len(managers) {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "No shims found",
		}
	}

	// A shim with no file and a shim that names a pmg binary which is gone
	// both break the command, one with nothing on PATH and one with exit 127.
	// `pmg setup install` is the fix for each, so they report together.
	if broken := append(inspection.Missing, inspection.BinaryMissing...); len(broken) > 0 {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: fmt.Sprintf("Shims missing or broken for %s", strings.Join(broken, ", ")),
		}
	}

	// A shim that names another pmg binary still intercepts, through that
	// binary. That happens with two installs, or when doctor runs from a
	// local build. It is worth reporting and it is not a failure.
	if len(inspection.BinaryDiffers) > 0 {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: fmt.Sprintf("Shims for %s name another pmg binary", strings.Join(inspection.BinaryDiffers, ", ")),
			Fix:     "Run `pmg setup install` to point the shims at this pmg binary",
		}
	}

	return doctor.CheckResult{
		Status:  doctor.StatusPass,
		Message: "Shims found, each names this pmg binary",
	}
}

func managerNames(resolutions []shim.ManagerResolution) []string {
	names := make([]string, 0, len(resolutions))
	for _, r := range resolutions {
		names = append(names, r.Name)
	}
	return names
}

// shimDirs lists every directory a package manager may legitimately resolve
// into. System and per-user installs are supported side by side, so resolution
// into either shim directory counts as intercepted rather than shadowed.
func shimDirs() []string {
	dirs := []string{shim.SystemBinDir()}
	if userDir, err := shim.UserBinDir(); err == nil {
		dirs = append(dirs, userDir)
	}
	return dirs
}

// checkShimDirResolution classifies interception against all shim dirs via
// shimDirs(); shimDir/pathLabel only select the PATH-membership fallback and
// the display label, not which directories count as intercepting.
func checkShimDirResolution(shimDir, pathLabel string, inspection shim.InterceptionInspection) doctor.CheckResult {
	pathEntries := inspection.PathEntries
	underShim, shadowed := inspection.Partition()

	if len(shadowed) > 0 {
		if pathContainsDir(pathEntries, shimDir) || len(underShim) > 0 {
			// Some managers resolve under a shim, or the shim directory is
			// registered, so interception is installed and the protection
			// checks are worth running. Without this the checks report
			// "Aliases and shims not active" as a failure, and doctor exits
			// non-zero on any machine with one shadowed manager. Windows
			// puts the machine PATH ahead of the user PATH, so a stock Node
			// install shadows npm and every doctor run failed.
			return doctor.CheckResult{
				Status:              doctor.StatusWarn,
				Message:             fmt.Sprintf("%s resolved outside %s", strings.Join(managerNames(shadowed), ", "), pathLabel),
				Fix:                 shadowedFix(shadowed),
				ImpliesInterception: true,
			}
		}
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: fmt.Sprintf("%s not in PATH", pathLabel),
		}
	}
	if len(underShim) > 0 {
		return doctor.CheckResult{
			Status:              doctor.StatusPass,
			Message:             fmt.Sprintf("Package managers resolve to %s", pathLabel),
			ImpliesInterception: true,
		}
	}
	if pathContainsDir(pathEntries, shimDir) {
		return doctor.CheckResult{
			Status:              doctor.StatusPass,
			Message:             fmt.Sprintf("%s is in PATH", pathLabel),
			ImpliesInterception: true,
		}
	}
	return doctor.CheckResult{
		Status:  doctor.StatusFail,
		Message: fmt.Sprintf("%s not in PATH", pathLabel),
	}
}

func checkShimInPathResult() doctor.CheckResult {
	inspection, err := shim.InspectInterception(alias.DefaultConfig().PackageManagers, shimDirs())
	if err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: fmt.Sprintf("Could not resolve package managers on PATH: %v", err),
		}
	}

	// The primary directory only picks the label and PATH-membership target;
	// classification accepts resolution into either shim dir regardless.
	shimDir, pathLabel := shim.SystemBinDir(), "System shim directory"
	if !shim.SystemShimsInstalled() {
		userDir, err := shim.UserBinDir()
		if err != nil {
			return doctor.CheckResult{
				Status:  doctor.StatusWarn,
				Message: fmt.Sprintf("Could not resolve shim directory: %v", err),
			}
		}
		shimDir, pathLabel = userDir, "Shim directory"
	}

	return checkShimDirResolution(shimDir, pathLabel, inspection)
}

func runProtectionChecks(coreResults []doctor.CheckResult) []doctor.CheckResult {
	if !isInterceptionActive(coreResults) {
		var results []doctor.CheckResult
		for _, tc := range doctor.ProtectionTestCases() {
			results = append(results, doctor.CheckResult{
				Name:     fmt.Sprintf("protection-%s", tc.PackageManager),
				Category: categoryProtection,
				Status:   doctor.StatusFail,
				Message:  "Aliases and shims not active",
			})
		}
		return results
	}

	pmgBinary, err := os.Executable()
	if err != nil {
		pmgBinary = "pmg"
	}

	var results []doctor.CheckResult
	for _, tc := range doctor.ProtectionTestCases() {
		result := doctor.RunProtectionCheck(tc, pmgBinary)
		result.Category = categoryProtection
		result.Name = fmt.Sprintf("protection-%s", tc.PackageManager)
		results = append(results, result)
	}
	return results
}

func isInterceptionActive(coreResults []doctor.CheckResult) bool {
	for _, r := range coreResults {
		if r.ImpliesInterception {
			return true
		}
	}
	return false
}

var checkDisplayNames = map[string]string{
	checkConfigFile:         "Config file",
	checkEventLogDir:        "Event log directory",
	checkShellAliases:       "Shell aliases",
	checkShimDirectory:      "Shim directory",
	checkShimInPath:         "Shim in PATH",
	checkDependencyCooldown: "Dependency cooldown",
	checkEventLogging:       "Event logging",
	checkProxyRegistries:    "Custom registries",
	checkSandbox:            "Sandbox",
	checkProtectionNpm:      "npm protection",
	checkProtectionPip:      "pip protection",
	checkCA:                 "MITM CA",
	checkSystemBinary:       "System binary",
	checkManagedConfig:      "Managed config",
	checkProxyEnforce:       "Proxy enforcement",
	checkCloudPolicy:        "Cloud policy",
	checkMalysisBundle:      "Threat Intel bundle",
	checkCloudCredentials:   "Cloud credentials",
	checkEndpointID:         "Endpoint id",
}

var checkFixes = map[string]string{
	checkConfigFile:         "pmg setup install",
	checkEventLogDir:        "pmg setup install",
	checkShellAliases:       "pmg setup install",
	checkShimDirectory:      "pmg setup install",
	checkShimInPath:         "Restart shell or source profile",
	checkSandbox:            "Set sandbox.enabled: true in config",
	checkDependencyCooldown: "Set dependency_cooldown.enabled: true in config",
	checkProxyRegistries:    "Fix the proxy.registries entries in the PMG configuration file",
	checkEventLogging:       "Set skip_event_logging: false in config",
	checkProtectionNpm:      "pmg setup install",
	checkProtectionPip:      "pmg setup install",
	checkCA:                 "pmg setup cert install",
	checkProxyEnforce:       "Run as root on Linux 5.15+ with kernel BTF and cgroup v2",
	checkCloudPolicy:        "pmg cloud sync",
}

// evaluateSandboxCheck is the testable core of the sandbox doctor check. An
// OS with no sandbox passes, because there is nothing to enable, unless the
// config asks for one. sb is nil when the driver did not construct.
func evaluateSandboxCheck(sb sandbox.Sandbox, supported bool, enabled bool) doctor.CheckResult {
	if !supported {
		if enabled {
			return doctor.CheckResult{
				Status:  doctor.StatusFail,
				Message: fmt.Sprintf("Sandbox is enabled, but PMG has no sandbox on %s", pmgplatform.OSName()),
				Fix:     "Set sandbox.enabled: false in config",
			}
		}
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: fmt.Sprintf("PMG has no sandbox on %s", pmgplatform.OSName()),
		}
	}
	if !enabled {
		return doctor.CheckResult{
			Status:  doctor.StatusOff,
			Message: "Limits what install scripts can access",
		}
	}
	if sb == nil || !sb.IsAvailable() {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "Sandbox enabled but no driver available on this platform",
		}
	}
	return doctor.CheckResult{
		Status:  doctor.StatusPass,
		Message: fmt.Sprintf("Sandbox enabled (%s)", sb.Name()),
	}
}

// evaluateEnforceCheck reports whether `pmg proxy start --enforce` can run
// here. Enforcement is opt-in and Linux-only, so a host that cannot enforce
// is optional, not a problem. newErr is the error from netenforce.New.
func evaluateEnforceCheck(newErr error, probe netenforce.ProbeResult) doctor.CheckResult {
	if newErr != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: fmt.Sprintf("Kernel enforcement is not available on %s (Linux only)", pmgplatform.OSName()),
		}
	}
	if probe.Supported {
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: fmt.Sprintf("Kernel enforcement available (kernel %s, cgroup %s)", probe.KernelVersion, probe.CgroupPath),
		}
	}
	message := "Kernel enforcement unavailable"
	if len(probe.Missing) > 0 {
		message += ": " + probe.Missing[0]
	}
	return doctor.CheckResult{Status: doctor.StatusOff, Message: message}
}

// evaluateCACheck is the testable core of the CA doctor check. Trust booleans
// and userScopeSupported are injected so the check is hermetic; the live check
// fills them from truststore.
func caCheck(l keypairLayout) doctor.CheckResult {
	dir, isSystem := l.inspectDir()
	user, system, _ := truststore.Status(dir)
	result := evaluateCACheck(dir, user, system, truststore.UserScopeSupported())
	if isSystem {
		result.Message += fmt.Sprintf(" (system keypair in %s, used by the enforcing daemon)", dir)
	}
	if legacy := l.legacyKeypair(); legacy != "" {
		if result.Status == doctor.StatusPass || result.Status == doctor.StatusOff {
			result.Status = doctor.StatusWarn
		}
		result.Message += fmt.Sprintf(". PMG no longer reads the CA keypair in %s, and its certificate can still be trusted. "+
			"As administrator (sudo on macOS), run pmg setup cert uninstall --system --purge, then pmg setup cert install --system", legacy)
	}
	return result
}

func evaluateCACheck(dir string, userTrusted, systemTrusted, userScopeSupported bool) doctor.CheckResult {
	st, err := certmanager.InspectCA(dir)
	if err != nil {
		return doctor.CheckResult{Status: doctor.StatusFail, Message: "CA files present but unreadable"}
	}

	if !st.KeyPresent && !st.CertPresent {
		return doctor.CheckResult{Status: doctor.StatusOff, Message: "Only for tools that ignore CA env vars"}
	}

	st.UserTrusted, st.SystemTrusted = userTrusted, systemTrusted

	if drift, reason := st.Drift(); drift {
		return doctor.CheckResult{Status: doctor.StatusFail, Message: reason}
	}

	if st.Trusted() {
		if st.ExpiringSoon {
			return doctor.CheckResult{Status: doctor.StatusWarn, Message: "CA trusted but expiring within 30 days"}
		}
		return doctor.CheckResult{Status: doctor.StatusPass, Message: "MITM CA installed and trusted"}
	}

	// On disk but not trusted in any store.
	if !userScopeSupported {
		// Linux: env-var injection (SSL_CERT_FILE) already covers Go; store trust optional.
		return doctor.CheckResult{Status: doctor.StatusWarn, Message: "CA on disk; not in OS store (Linux uses SSL_CERT_FILE; --system for store trust)"}
	}
	return doctor.CheckResult{Status: doctor.StatusFail, Message: "CA on disk but not trusted; run pmg setup cert install"}
}

// hardeningChecks are optional layers on top of the default protection. Doctor
// shows them in a section of their own, so that a feature the user did not
// turn on does not look like a setup problem.
var hardeningChecks = []string{checkSandbox, checkCA, checkProxyEnforce}

func splitHardening(results []doctor.CheckResult) (core, hardening []doctor.CheckResult) {
	for _, r := range results {
		if slices.Contains(hardeningChecks, r.Name) {
			hardening = append(hardening, r)
		} else {
			core = append(core, r)
		}
	}
	return core, hardening
}

func printResults(results []doctor.CheckResult) {
	core, hardening := splitHardening(results)

	fmt.Println()
	fmt.Println(ui.Colors.Cyan("Setup Diagnostics"))
	fmt.Println(ui.Colors.Normal("--------------------"))

	rows := [][]string{{
		ui.Colors.Bold("STATUS"),
		ui.Colors.Bold("CHECK"),
		ui.Colors.Bold("SUMMARY"),
		ui.Colors.Bold("FIX"),
	}}
	rows = append(rows, resultRows(core)...)
	rows = append(rows, resultRows(hardening)...)

	// One table keeps the columns of both sections aligned. The hardening
	// heading prints after the last core row.
	printHardeningHeading := func(dataIdx int) error {
		if len(hardening) == 0 || dataIdx != len(core)-1 {
			return nil
		}
		_, err := fmt.Printf("\n%s\n%s\n", ui.Colors.Cyan("Optional Hardening"),
			ui.Colors.Dim("Off by default. PMG protects installs without these."))
		return err
	}
	if err := ui.RenderTable(os.Stdout, rows, printHardeningHeading); err != nil {
		fmt.Fprintf(os.Stderr, "render error: %v\n", err)
	}

	if details := cutSummaryDetails(results); len(details) > 0 {
		fmt.Println()
		fmt.Println(ui.Colors.Bold("Details"))
		for _, line := range details {
			fmt.Println(line)
		}
	}

	fmt.Println()
	printSummaryLine(results)
}

func resultRows(results []doctor.CheckResult) [][]string {
	rows := make([][]string, 0, len(results))
	for _, r := range results {
		fix := ui.Colors.Dim("—")
		if r.Status != doctor.StatusPass {
			fix = fixHint(r.Name)
			if r.Fix != "" {
				fix = r.Fix
			}
		}
		rows = append(rows, []string{
			statusBadge(r.Status),
			displayName(r.Name),
			ui.Truncate(r.Message, doctorSummaryWidth),
			fix,
		})
	}
	return rows
}

const doctorSummaryWidth = 60

// cutSummaryDetails returns the full message of each check that did not pass
// and whose summary the table cuts. The fix of such a check often names a
// field that only the full message shows.
func cutSummaryDetails(results []doctor.CheckResult) []string {
	var details []string
	for _, r := range results {
		if r.Status == doctor.StatusPass || utf8.RuneCountInString(r.Message) <= doctorSummaryWidth {
			continue
		}
		details = append(details, fmt.Sprintf("%s: %s", displayName(r.Name), r.Message))
	}
	return details
}

func statusBadge(s doctor.CheckStatus) string {
	switch s {
	case doctor.StatusPass:
		return ui.Colors.Green("OK")
	case doctor.StatusOff:
		return ui.Colors.Dim("OFF")
	case doctor.StatusWarn:
		return ui.Colors.Yellow("WARN")
	case doctor.StatusFail:
		return ui.Colors.Red("FAIL")
	default:
		return "?"
	}
}

func displayName(name string) string {
	if dn, ok := checkDisplayNames[name]; ok {
		return dn
	}
	return name
}

// checkConfigFileResult reports whether the config file exists and loads.
// A load error that proxy.registries did not cause fails this check, with
// the text and the help of that error. The proxy.registries check reports
// a registries error, so this check does not report it again.
func checkConfigFileResult(path string, loadErr error) doctor.CheckResult {
	if _, err := os.Stat(path); err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "Config file not found",
		}
	}
	if loadErr == nil || isProxyRegistriesError(loadErr) {
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: "Config file found",
		}
	}

	result := doctor.CheckResult{
		Status:  doctor.StatusFail,
		Message: loadErr.Error(),
	}
	if usefulErr, ok := usefulerror.AsUsefulError(loadErr); ok {
		result.Message = usefulErr.HumanError()
		result.Fix = usefulErr.Help()
	}
	return result
}

func isProxyRegistriesError(err error) bool {
	var registriesErr *config.ProxyRegistriesError
	return errors.As(err, &registriesErr)
}

// checkProxyRegistriesResult reports the state of proxy.registries. A load
// error of proxy.registries fails the check. Installs and proxy start fail
// closed until the user repairs the config file. Other load errors belong to
// the config file check. The loader then stops before it reads the
// registries, so the check cannot run. A plain-HTTP endpoint gets a warning.
// Anyone on the network path can read and change that traffic.
func checkProxyRegistriesResult(loadErr error, registries []config.ProxyRegistryConfig) doctor.CheckResult {
	if isProxyRegistriesError(loadErr) {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: "proxy.registries is invalid. Installs and proxy start fail closed",
		}
	}
	if loadErr != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: "Not checked. The config file did not load",
			Fix:     "Repair the config file or the PMG_* environment variables. The Config file check shows the error",
		}
	}
	if len(registries) == 0 {
		return doctor.CheckResult{
			Status:  doctor.StatusPass,
			Message: "No custom registries configured",
		}
	}

	// Build the same catalog that proxy startup builds. The check then
	// fails on everything startup rejects, such as an endpoint on a built-in
	// registry host, not only on load-time validation errors.
	if _, err := interceptors.NewRegistryCatalog(registries, nil); err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: fmt.Sprintf("%v. Installs and proxy start fail closed", err),
		}
	}

	normalized, err := config.NormalizeProxyRegistries(registries)
	if err != nil {
		return doctor.CheckResult{
			Status:  doctor.StatusFail,
			Message: fmt.Sprintf("proxy.registries is invalid: %v", err),
		}
	}

	var insecure []string
	for _, endpoint := range normalized {
		if endpoint.Scheme == "http" {
			insecure = append(insecure, endpoint.URL)
		}
	}
	if len(insecure) > 0 {
		return doctor.CheckResult{
			Status:  doctor.StatusWarn,
			Message: fmt.Sprintf("%d custom registry endpoint(s) use plain HTTP: %s", len(insecure), strings.Join(insecure, ", ")),
			Fix:     "Use https:// endpoint URLs where the registry supports TLS",
		}
	}
	return doctor.CheckResult{
		Status:  doctor.StatusPass,
		Message: fmt.Sprintf("%d custom registry endpoint(s) configured", len(normalized)),
	}
}

func fixHint(name string) string {
	if fix, ok := checkFixes[name]; ok {
		return fix
	}
	return ui.Colors.Dim("—")
}

func printSummaryLine(results []doctor.CheckResult) {
	passCount, offCount, warnCount, failCount := countStatuses(results)

	summary := fmt.Sprintf("%d passed", passCount)
	if offCount > 0 {
		summary += fmt.Sprintf(", %d optional off", offCount)
	}
	if warnCount > 0 {
		summary += fmt.Sprintf(", %d warnings", warnCount)
	}
	if failCount > 0 {
		summary += fmt.Sprintf(", %d failed", failCount)
		fmt.Printf("%s  %s\n", ui.Colors.Red("FAIL"), ui.Colors.Red(summary))
	} else if warnCount > 0 {
		fmt.Printf("%s  %s\n", ui.Colors.Yellow("WARN"), ui.Colors.Yellow(summary))
	} else {
		fmt.Printf("%s  %s\n", ui.Colors.Green("OK"), ui.Colors.Green(summary))
	}
}
