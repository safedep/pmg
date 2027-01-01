package setup

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/safedep/dry/cloud"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/analytics"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudauth"
	pmgplatform "github.com/safedep/pmg/internal/platform"
	"github.com/safedep/pmg/internal/shim"
	"github.com/safedep/pmg/internal/ui"
	"github.com/safedep/pmg/internal/version"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/sandbox/platform"
	"github.com/safedep/pmg/truststore"
	"github.com/spf13/cobra"
)

const (
	localFlag = "local"

	notCheckedLocal = "not checked with --local"
)

func NewInfoCommand() *cobra.Command {
	var jsonOut, local bool

	cmd := &cobra.Command{
		Use:   "info",
		Short: "Show information about PMG setup and configuration.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if jsonOut {
				return writeStatusJSON(cmd.OutOrStdout(), collectInfoReport(config.Get(), local))
			}

			err := executeSetupInfo(local)
			if err != nil {
				ui.ErrorExit(fmt.Errorf("failed to execute setup info: %w", err))
			}

			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit setup and protection status as JSON")
	cmd.Flags().BoolVar(&local, localFlag, false, "Read only local state. The report reads no keychain and makes no network call")
	return cmd
}

// readOnlyAnnotation marks a command that writes nothing outside the state
// and cache folders of pmg.
const readOnlyAnnotation = "pmg.read-only"

// LocalOnly reports whether cmd reads only local state: pmg status, or pmg
// setup info with the --local flag. The root command then loads the cloud
// policy cache without a keychain read.
func LocalOnly(cmd *cobra.Command) bool {
	if ReadOnly(cmd) {
		return true
	}
	f := cmd.Flags().Lookup(localFlag)
	return f != nil && f.Value.String() == "true"
}

// ReadOnly reports whether cmd must write nothing outside the state and
// cache folders of pmg. The root command then starts no event log and no
// audit sink for it.
func ReadOnly(cmd *cobra.Command) bool {
	return cmd.Annotations[readOnlyAnnotation] == "true"
}

// skipsTrustStore reports whether a --local run must not read the OS trust
// store. On some platforms the trust store is a keychain.
func skipsTrustStore(local bool) bool {
	return local && pmgplatform.Supports(pmgplatform.KeychainTrustStore)
}

func trustScope(user, system bool) string {
	switch {
	case system:
		return "system"
	case user:
		return "user"
	default:
		return "none"
	}
}

func executeSetupInfo(local bool) error {
	fmt.Print(ui.GeneratePMGBanner(version.Version, version.Commit))

	// Configuration section
	cfg := config.Get()
	configEntries := make(map[string]string)
	configEntries["Config File"] = cfg.ConfigFilePath()
	configSource := "user"
	if cfg.IsManaged() {
		configSource = "global"
		if cfg.IsLocked() {
			configSource = "global (locked)"
		}
	}
	configEntries["Config Source"] = configSource
	if warning := cfg.ConfigWarning(); warning != "" {
		configEntries["Config Warning"] = warning
	}
	configEntries["Proxy Install Only"] = strconv.FormatBool(cfg.Config.Proxy.InstallOnly)
	ui.PrintInfoSection("Configuration", configEntries)

	// Shell Integration section
	shellEntries := make(map[string]string)
	shell, err := alias.DetectShell()
	if err != nil {
		shell = "unknown"
	}
	shellEntries["Detected Shell"] = shell

	// PMG installs no shell alias on Windows, so there is no row to report.
	if pmgplatform.Supports(pmgplatform.ShellAliases) {
		aliasCfg := alias.DefaultConfig()
		rcFileManager, err := alias.NewDefaultRcFileManager(cfg.ConfigDir(), aliasCfg.RcFileName)
		if err != nil {
			return fmt.Errorf("failed to create alias manager: %w", err)
		}

		aliasManager := alias.New(aliasCfg, rcFileManager)
		isInstalled, err := aliasManager.IsInstalled()
		if err != nil {
			isInstalled = false
		}
		shellEntries["Aliases"] = installedState(isInstalled, aliasManager.GetRcPath())
	}

	userBinDir, err := shim.UserBinDir()
	if err != nil {
		userBinDir = ""
	}
	shellEntries["User Shims"] = installedState(shim.UserShimsInstalled(), userBinDir)
	shellEntries["System Shims"] = installedState(shim.SystemShimsInstalled(), shim.SystemBinDir())
	ui.PrintInfoSection("Shell Integration", shellEntries)

	// Security section
	securityEntries := make(map[string]string)
	trustedPackages := cfg.Config.TrustedPackages
	trustedPackagesCount := len(trustedPackages)

	if trustedPackagesCount > 3 {
		purls := []string{}
		for _, p := range trustedPackages[0:3] {
			purls = append(purls, p.Purl)
		}

		trustedPackagesValue := fmt.Sprintf("%v ...and %d more", purls, trustedPackagesCount-3)
		securityEntries["Trusted Packages"] = trustedPackagesValue
	} else if trustedPackagesCount > 0 {
		purls := []string{}
		for _, p := range trustedPackages {
			purls = append(purls, p.Purl)
		}

		securityEntries["Trusted Packages"] = fmt.Sprintf("%v", purls)
	} else {
		securityEntries["Trusted Packages"] = "None"
	}

	securityEntries["Dependency Cooldown"] = strconv.FormatBool(cfg.Config.DependencyCooldown.Enabled)
	securityEntries["Dependency Cooldown Days"] = strconv.Itoa(cfg.Config.DependencyCooldown.Days)
	securityEntries["Custom Registries"] = describeCustomRegistries(cfg.Config.Proxy.Registries)
	securityEntries["Telemetry"] = strconv.FormatBool(!analytics.IsDisabled())
	securityEntries["Event Logging"] = strconv.FormatBool(!cfg.Config.SkipEventLogging)
	securityEntries["Event Log Directory"] = cfg.EventLogDir()

	if bundle := readMalysisBundleInfo(cfg); bundle != nil {
		securityEntries[displayName(checkMalysisBundle)] = bundle.summary()
	}
	ui.PrintInfoSection("Security", securityEntries)

	// Sandbox section
	sandboxCfg := cfg.Config.Sandbox
	sandboxEntries := make(map[string]string)
	sandboxEntries["Enabled"] = strconv.FormatBool(sandboxCfg.Enabled)
	sandboxEntries["Enforce Always"] = strconv.FormatBool(sandboxCfg.EnforceAlways)
	sandboxEntries["Driver"] = resolveSandboxDriverName()

	if len(sandboxCfg.Policies) > 0 {
		pmNames := make([]string, 0, len(sandboxCfg.Policies))
		for name := range sandboxCfg.Policies {
			pmNames = append(pmNames, name)
		}

		sort.Strings(pmNames)

		policyParts := make([]string, 0, len(pmNames))
		for _, name := range pmNames {
			ref, _ := sandboxCfg.PolicyFor(name)
			status := "disabled"
			if ref.Enabled {
				status = ref.Profile
			}

			policyParts = append(policyParts, fmt.Sprintf("%s(%s)", name, status))
		}

		sandboxEntries["Policies"] = strings.Join(policyParts, ", ")
	} else {
		sandboxEntries["Policies"] = "None"
	}

	ui.PrintInfoSection("Sandbox", sandboxEntries)

	// Certificate Authority section
	caDir, caIsSystem := newKeypairLayout(cfg).inspectDir()
	caStatus, _ := certmanager.InspectCA(caDir)

	caEntries := make(map[string]string)
	caEntries["Installed"] = strconv.FormatBool(caStatus.KeyPresent && caStatus.CertPresent)
	if caStatus.CertPresent {
		caEntries["Keypair"] = caDir
		if caIsSystem {
			caEntries["Keypair"] = caDir + " (system, used by the enforcing daemon)"
		}
	}
	caEntries["Trust Scope"] = notCheckedLocal
	if !skipsTrustStore(local) {
		caUser, caSystem, _ := truststore.Status(caDir)
		caEntries["Trust Scope"] = trustScope(caUser, caSystem)
	}
	if caStatus.CertPresent {
		caEntries["Expires"] = caStatus.NotAfter.Format("2006-01-02")
		caEntries["Fingerprint"] = caStatus.Fingerprint
	}
	ui.PrintInfoSection("Certificate Authority", caEntries)

	if cfg.Config.Cloud.Enabled {
		cloudEntries := make(map[string]string)
		cloudEntries["Enabled"] = "true"
		cloudEntries["Sync DB"] = cfg.CloudSyncDBPath()
		if cfg.Config.Cloud.EndpointID != "" {
			cloudEntries["Endpoint ID"] = cfg.Config.Cloud.EndpointID
		}
		cloudEntries["Credentials"] = describeCloudCredentials(local)
		cloudEntries["Auto Sync"] = describeAutoSync(cfg.Config.Cloud.AutoSync)
		cloudEntries["Last Sync"] = describeLastSync(cfg.CloudSyncLastRunPath())
		ui.PrintInfoSection("Cloud Sync", cloudEntries)

		ui.PrintInfoSection("Cloud Policy", describeCloudPolicy(cloudPolicyStatus(cfg), time.Now()))
	}

	return nil
}

// describeCustomRegistries renders the configured custom registry endpoints
// (name and ecosystem per registry) so users can confirm their protection
// scope. "None" when unconfigured.
func describeCustomRegistries(registries []config.ProxyRegistryConfig) string {
	if len(registries) == 0 {
		return "None"
	}
	parts := make([]string, 0, len(registries))
	for _, r := range registries {
		parts = append(parts, fmt.Sprintf("%s(%s)", r.Name, r.Ecosystem))
	}
	return strings.Join(parts, ", ")
}

// installedState renders installation-state rows consistently: the location
// when installed, "not installed" otherwise.
func installedState(installed bool, location string) string {
	if !installed {
		return "not installed"
	}
	if location == "" {
		return "installed"
	}
	return fmt.Sprintf("installed (%s)", location)
}

func resolveSandboxDriverName() string {
	if driver, ok := platform.ActiveDriver(); ok {
		return string(driver)
	}

	return "unavailable"
}

// describeCloudCredentials reports whether SafeDep Cloud credentials can be
// resolved, and from where. It resolves them as the sync does, so it names
// the credentials that the sync uses. No network calls are made. A --local
// run does not read the keychain, so it does not resolve the credentials.
func describeCloudCredentials(local bool) string {
	if local {
		return notCheckedLocal
	}
	status, err := cloudauth.ResolveStatus(time.Now())
	return credentialsLabel(status, err)
}

// credentialsLabel names the source of the credentials, with the expiry of
// the API key when the keychain records one.
func credentialsLabel(status cloudauth.KeyStatus, resolveErr error) string {
	if resolveErr != nil {
		log.Debugf("no cloud credentials: %v", resolveErr)
		if status.Origin == cloudauth.KeyOriginCredentialFile {
			return "credential file (" + cloudauth.CredentialFileEnv + "), not usable. Run 'pmg setup doctor' for the error"
		}
		if errors.Is(resolveErr, cloud.ErrInvalidUserCloudFile) {
			return "unknown, the SafeDep user cloud file is not valid. Run 'pmg setup doctor' for the error"
		}
		if errors.Is(resolveErr, cloud.ErrIncompleteCredentials) {
			return "environment (SAFEDEP_API_KEY, SAFEDEP_TENANT_ID), not usable. Set both or unset both"
		}
		return "not configured (run 'pmg cloud login' or set SAFEDEP_API_KEY and SAFEDEP_TENANT_ID)"
	}

	switch status.Origin {
	case cloudauth.KeyOriginKeychain, cloudauth.KeyOriginKeyFile:
		storage := originName(status.Origin)
		switch status.State {
		case cloudauth.KeyStateExpired:
			return storage + " (API key expired on " + status.ExpiryText() + ")"
		case cloudauth.KeyStateExpiring, cloudauth.KeyStateValid:
			return storage + " (API key expires on " + status.ExpiryText() + ")"
		default:
			return storage
		}
	case cloudauth.KeyOriginEnvironment:
		return "environment (SAFEDEP_API_KEY, SAFEDEP_TENANT_ID)"
	case cloudauth.KeyOriginCredentialFile:
		return "credential file (" + cloudauth.CredentialFileEnv + ")"
	default:
		return "configured"
	}
}

func describeAutoSync(c config.CloudAutoSyncConfig) string {
	if !c.Enabled {
		return "disabled"
	}
	return fmt.Sprintf("enabled (every %s, timeout %s)", c.MinInterval, c.Timeout)
}

// describeLastSync renders a missing or unparseable timestamp as "never" so a
// fresh install does not look broken.
func describeLastSync(path string) string {
	last := audit.ReadLastSyncAttempt(path)
	if last.IsZero() {
		return "never"
	}

	delta := time.Since(last)
	switch {
	case delta < time.Minute:
		return "just now"
	case delta < time.Hour:
		return fmt.Sprintf("%d minutes ago", int(delta.Minutes()))
	case delta < 24*time.Hour:
		return fmt.Sprintf("%d hours ago", int(delta.Hours()))
	default:
		return fmt.Sprintf("%d days ago", int(delta.Hours()/24))
	}
}
