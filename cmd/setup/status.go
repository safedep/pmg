package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/dry/toolcontract"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/alias"
	"github.com/safedep/pmg/internal/analytics"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/cloudsync"
	"github.com/safedep/pmg/internal/doctor"
	"github.com/safedep/pmg/internal/proxyserver"
	"github.com/safedep/pmg/internal/shim"
	"github.com/safedep/pmg/internal/version"
	"github.com/safedep/pmg/proxy/certmanager"
	"github.com/safedep/pmg/truststore"
)

// Bump when the JSON contract changes so consumers (plugins, CI gates) can pin it.
const statusSchemaVersion = 1

type health string

const (
	healthProtected   health = "protected"
	healthDegraded    health = "degraded"
	healthUnprotected health = "unprotected"
)

type statusCheck struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Status   string `json:"status"` // pass | warn | fail
	Message  string `json:"message,omitempty"`
	Fix      string `json:"fix,omitempty"`
}

type shimStatus struct {
	Installed bool   `json:"installed"`
	Dir       string `json:"dir,omitempty"`
}

type shellIntegration struct {
	Shell       string     `json:"shell"`
	Aliases     bool       `json:"aliases"`
	ShimsInPath bool       `json:"shims_in_path"`
	AliasRcFile string     `json:"alias_rc_file,omitempty"`
	UserShims   shimStatus `json:"user_shims"`
	SystemShims shimStatus `json:"system_shims"`
}

type cooldownInfo struct {
	Enabled bool `json:"enabled"`
	Days    int  `json:"days"`
}

type sandboxInfo struct {
	Enabled       bool              `json:"enabled"`
	Driver        string            `json:"driver"`
	Ready         bool              `json:"ready"`
	EnforceAlways bool              `json:"enforce_always"`
	Policies      map[string]string `json:"policies,omitempty"`
}

type caInfo struct {
	Trusted     bool   `json:"trusted"`
	Scope       string `json:"scope"` // none | user | system | unknown (--local did not read the trust store)
	Expires     string `json:"expires,omitempty"`
	Installed   bool   `json:"installed"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type proxyInfo struct {
	Running    bool           `json:"running"`
	Addr       string         `json:"addr,omitempty"`
	PID        int            `json:"pid,omitempty"`
	Registries []registryInfo `json:"registries,omitempty"`
}

type registryInfo struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type protectionLayers struct {
	ThreatIntel bool         `json:"threat_intel"`
	Cooldown    cooldownInfo `json:"cooldown"`
	Sandbox     sandboxInfo  `json:"sandbox"`
	CA          caInfo       `json:"ca"`
	Proxy       proxyInfo    `json:"proxy"`
}

type configInfo struct {
	Path             string `json:"path"`
	Source           string `json:"source"` // user | global | global_locked
	ProxyInstallOnly bool   `json:"proxy_install_only"`
	// ManagedConfigError says why PMG ignores a managed config file that is
	// present. It is empty when PMG obeys the file or no file is present.
	ManagedConfigError string `json:"managed_config_error,omitempty"`
}

type securityInfo struct {
	TrustedPackages []string `json:"trusted_packages"`
	Telemetry       bool     `json:"telemetry"`
	EventLogging    bool     `json:"event_logging"`
	EventLogDir     string   `json:"event_log_dir,omitempty"`
}

type cloudInfo struct {
	Enabled     bool   `json:"enabled"`
	SyncDB      string `json:"sync_db,omitempty"`
	EndpointID  string `json:"endpoint_id,omitempty"`
	Credentials string `json:"credentials,omitempty"`
	AutoSync    string `json:"auto_sync,omitempty"`
	LastSync    string `json:"last_sync,omitempty"`

	// Tenant, Fetcher, ApplyState and Revision are the keys of the cloud
	// link in the SafeDep tool contract. They repeat parts of Policy for a
	// reader that knows only the contract.
	Tenant     string                  `json:"tenant,omitempty"`
	Fetcher    toolcontract.Fetcher    `json:"fetcher,omitempty"`
	ApplyState toolcontract.ApplyState `json:"apply_state,omitempty"`
	Revision   uint64                  `json:"revision,omitempty"`

	// Policy is the cloud policy that pmg applies. The object is optional, so
	// the schema version stays.
	Policy        *cloudPolicyInfo   `json:"policy,omitempty"`
	MalysisBundle *malysisBundleInfo `json:"malysis_bundle,omitempty"`
}

type malysisBundleInfo struct {
	Readable    bool      `json:"readable"`
	Revision    uint64    `json:"revision,omitempty"`
	GeneratedAt time.Time `json:"generated_at,omitzero"`
	problem     string
}

func readMalysisBundleInfo(cfg *config.RuntimeConfig) *malysisBundleInfo {
	if !cfg.Config.Cloud.MalysisBundle {
		return nil
	}
	state, err := cloudsync.BundleState(cfg)
	if err != nil {
		return &malysisBundleInfo{problem: err.Error()}
	}
	if !state.Readable {
		return &malysisBundleInfo{problem: cloudsync.DescribeBundle(state)}
	}
	info := &malysisBundleInfo{Readable: true, Revision: state.Revision, GeneratedAt: state.GeneratedAt.UTC()}
	if problem := bundleRefreshProblem(cfg.MalysisBundleLastRunPath(), state.GeneratedAt, time.Now()); problem != "" {
		info.problem = info.summary() + ". " + problem
	}
	return info
}

// bundleRefreshProblem tells why a readable bundle can be out of date, or
// returns "". lastRunPath holds the result of the last sync attempt.
func bundleRefreshProblem(lastRunPath string, generatedAt, now time.Time) string {
	var problems []string
	status, at, err := audit.ReadBundleAttempt(lastRunPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, fmt.Sprintf("Cannot read the result of the last refresh: %v", err))
	}
	if err == nil {
		switch status {
		case audit.BundleAttemptFailed:
			problems = append(problems, fmt.Sprintf("The last refresh failed %s ago", formatAge(max(now.Sub(at), 0))))
		case audit.BundleAttemptUnavailable:
			problems = append(problems, "SafeDep Cloud did not serve a bundle at the last refresh")
		}
	}
	if age := now.Sub(generatedAt); age > cloudsync.BundleStaleAfter {
		problems = append(problems, fmt.Sprintf("The bundle is %s old", formatAge(age)))
	}
	return strings.Join(problems, ". ")
}

func (b *malysisBundleInfo) summary() string {
	if !b.Readable {
		return "No readable local bundle"
	}
	return fmt.Sprintf("Rev %d, generated %s", b.Revision, b.GeneratedAt.Format(time.RFC3339))
}

type statusReport struct {
	SchemaVersion int              `json:"schema_version"`
	Version       string           `json:"version"`
	Commit        string           `json:"commit"`
	Health        health           `json:"health"`
	Protected     bool             `json:"protected"`
	Config        configInfo       `json:"config"`
	Security      securityInfo     `json:"security"`
	Shell         shellIntegration `json:"shell_integration"`
	Layers        protectionLayers `json:"layers"`
	Cloud         *cloudInfo       `json:"cloud,omitempty"`
	Checks        []statusCheck    `json:"checks"`
}

type doctorSummary struct {
	Passed   int `json:"passed"`
	Off      int `json:"off"`
	Warnings int `json:"warnings"`
	Failed   int `json:"failed"`
}

type doctorReport struct {
	statusReport
	Summary doctorSummary `json:"summary"`
}

func buildStatusReport(cfg *config.RuntimeConfig, checks []doctor.CheckResult, bundle *malysisBundleInfo, local bool) statusReport {
	h, protected := deriveStatus(checks, cfg.InsecureInstallation)

	return statusReport{
		SchemaVersion: statusSchemaVersion,
		Version:       version.Version,
		Commit:        version.Commit,
		Health:        h,
		Protected:     protected,
		Config:        collectConfigInfo(cfg),
		Security:      collectSecurityInfo(cfg),
		Shell:         collectShellIntegration(checks),
		Layers:        collectLayers(cfg, local),
		Cloud:         collectCloudInfo(cfg, bundle, local),
		Checks:        toStatusChecks(checks),
	}
}

func collectInfoReport(cfg *config.RuntimeConfig, local bool) statusReport {
	bundle := readMalysisBundleInfo(cfg)
	return buildStatusReport(cfg, runCoreChecks(cfg, bundle, local), bundle, local)
}

func buildDoctorReport(cfg *config.RuntimeConfig, results []doctor.CheckResult, bundle *malysisBundleInfo) doctorReport {
	passed, off, warnings, failed := countStatuses(results)

	return doctorReport{
		statusReport: buildStatusReport(cfg, results, bundle, false),
		Summary:      doctorSummary{Passed: passed, Off: off, Warnings: warnings, Failed: failed},
	}
}

// Insecure installation allows every package without analysis, and a failing
// protection probe proves interception is bypassed: either forces "unprotected"
// even when aliases or shims are active. Otherwise a non-passing check is only
// "degraded", never "unprotected".
func deriveStatus(results []doctor.CheckResult, insecure bool) (health, bool) {
	if insecure || hasFailingProtectionCheck(results) || !isInterceptionActive(results) {
		return healthUnprotected, false
	}
	for _, r := range results {
		if r.Status != doctor.StatusPass && r.Status != doctor.StatusOff {
			return healthDegraded, true
		}
	}
	return healthProtected, true
}

func hasFailingProtectionCheck(results []doctor.CheckResult) bool {
	for _, r := range results {
		if r.Category == categoryProtection && r.Status == doctor.StatusFail {
			return true
		}
	}
	return false
}

func collectShellIntegration(core []doctor.CheckResult) shellIntegration {
	shell, err := alias.DetectShell()
	if err != nil {
		shell = "unknown"
	}

	si := shellIntegration{Shell: shell}
	if c, ok := findCheck(core, checkShellAliases); ok {
		si.Aliases = c.ImpliesInterception
	}
	if c, ok := findCheck(core, checkShimInPath); ok {
		si.ShimsInPath = c.Status == doctor.StatusPass
	}

	aliasCfg := alias.DefaultConfig()
	rcFileManager, err := alias.NewDefaultRcFileManager(config.Get().ConfigDir(), aliasCfg.RcFileName)
	if err != nil {
		log.Debugf("rc file manager unavailable; omitting alias rc file: %v", err)
	} else {
		aliasManager := alias.New(aliasCfg, rcFileManager)
		installed, err := aliasManager.IsInstalled()
		if err != nil {
			log.Debugf("alias inspection failed; omitting alias rc file: %v", err)
		} else if installed {
			si.AliasRcFile = aliasManager.GetRcPath()
		}
	}

	userBinDir, err := shim.UserBinDir()
	if err != nil {
		userBinDir = ""
	}
	si.UserShims = shimStatus{Installed: shim.UserShimsInstalled(), Dir: userBinDir}
	si.SystemShims = shimStatus{Installed: shim.SystemShimsInstalled(), Dir: shim.SystemBinDir()}
	return si
}

func collectLayers(cfg *config.RuntimeConfig, local bool) protectionLayers {
	driver := resolveSandboxDriverName()

	layers := protectionLayers{
		// Insecure installation short-circuits analysis, so threat intel never runs.
		ThreatIntel: !cfg.InsecureInstallation,
		Cooldown: cooldownInfo{
			Enabled: cfg.Config.DependencyCooldown.Enabled,
			Days:    cfg.Config.DependencyCooldown.Days,
		},
		Sandbox: sandboxInfo{
			Enabled:       cfg.Config.Sandbox.Enabled,
			Driver:        driver,
			Ready:         driver != "unavailable",
			EnforceAlways: cfg.Config.Sandbox.EnforceAlways,
			Policies:      collectSandboxPolicies(cfg),
		},
		CA:    collectCAInfo(cfg, local),
		Proxy: collectProxyInfo(cfg),
	}
	return layers
}

func collectSandboxPolicies(cfg *config.RuntimeConfig) map[string]string {
	policies := cfg.Config.Sandbox.Policies
	if len(policies) == 0 {
		return nil
	}

	out := make(map[string]string, len(policies))
	for name := range policies {
		ref, _ := cfg.Config.Sandbox.PolicyFor(name)
		status := "disabled"
		if ref.Enabled {
			status = ref.Profile
		}
		out[name] = status
	}
	return out
}

func collectConfigInfo(cfg *config.RuntimeConfig) configInfo {
	source := "user"
	if cfg.IsManaged() {
		source = "global"
		if cfg.IsLocked() {
			source = "global_locked"
		}
	}

	return configInfo{
		Path:               cfg.ConfigFilePath(),
		Source:             source,
		ProxyInstallOnly:   cfg.Config.Proxy.InstallOnly,
		ManagedConfigError: cfg.ManagedConfigWarning(),
	}
}

func collectSecurityInfo(cfg *config.RuntimeConfig) securityInfo {
	purls := make([]string, 0, len(cfg.Config.TrustedPackages))
	for _, p := range cfg.Config.TrustedPackages {
		purls = append(purls, p.Purl)
	}

	return securityInfo{
		TrustedPackages: purls,
		Telemetry:       !analytics.IsDisabled(),
		EventLogging:    !cfg.Config.SkipEventLogging,
		EventLogDir:     cfg.EventLogDir(),
	}
}

func collectCloudInfo(cfg *config.RuntimeConfig, bundle *malysisBundleInfo, local bool) *cloudInfo {
	if !cfg.Config.Cloud.Enabled {
		if bundle != nil {
			return &cloudInfo{MalysisBundle: bundle}
		}
		return nil
	}

	info := &cloudInfo{
		Enabled:       true,
		SyncDB:        cfg.CloudSyncDBPath(),
		EndpointID:    cfg.Config.Cloud.EndpointID,
		Credentials:   describeCloudCredentials(local),
		AutoSync:      describeAutoSync(cfg.Config.Cloud.AutoSync),
		LastSync:      describeLastSync(cfg.CloudSyncLastRunPath()),
		Fetcher:       toolcontract.FetcherTool,
		Policy:        collectCloudPolicyInfo(cloudPolicyStatus(cfg)),
		MalysisBundle: bundle,
	}
	if p := info.Policy; p != nil {
		info.Tenant = p.Tenant
		info.ApplyState = toolcontract.ApplyState(strings.ToUpper(p.State))
		info.Revision = p.Revision
	}
	return info
}

func collectCAInfo(cfg *config.RuntimeConfig, local bool) caInfo {
	// An unreadable cert makes on-disk expiry/trust untrustworthy; report the
	// layer as untrusted rather than encode contradictory data.
	dir, _ := newKeypairLayout(cfg).inspectDir()
	st, err := certmanager.InspectCA(dir)
	if err != nil {
		log.Debugf("CA inspection failed; reporting CA layer as untrusted: %v", err)
		return caInfo{Scope: "none"}
	}
	scope := "unknown"
	if !skipsTrustStore(local) {
		st.UserTrusted, st.SystemTrusted, _ = truststore.Status(dir)
		scope = trustScope(st.UserTrusted, st.SystemTrusted)
	}

	ca := caInfo{Trusted: st.Trusted(), Scope: scope, Installed: st.KeyPresent && st.CertPresent}
	if st.CertPresent && !st.NotAfter.IsZero() {
		ca.Expires = st.NotAfter.Format(time.RFC3339)
	}
	if st.CertPresent {
		ca.Fingerprint = st.Fingerprint
	}
	return ca
}

func collectProxyInfo(cfg *config.RuntimeConfig) proxyInfo {
	info := proxyInfo{}
	if st := proxyserver.GetStatus(proxyserver.ResolveStatePath("", cfg.ProxyStateDir())); st.Found && st.Running {
		info.Running = true
		info.Addr = st.Addr
		info.PID = st.PID
	}
	// Custom registries are surfaced even when the daemon is not running:
	// interception works per-command too.
	for _, r := range cfg.Config.Proxy.Registries {
		info.Registries = append(info.Registries, registryInfo{Name: r.Name, Ecosystem: string(r.Ecosystem)})
	}
	return info
}

func toStatusChecks(results []doctor.CheckResult) []statusCheck {
	checks := make([]statusCheck, 0, len(results))
	for _, r := range results {
		checks = append(checks, statusCheck{
			Name:     r.Name,
			Category: r.Category,
			Status:   statusString(r.Status),
			Message:  r.Message,
			Fix:      fixFor(r),
		})
	}
	return checks
}

func fixFor(r doctor.CheckResult) string {
	if r.Status == doctor.StatusPass {
		return ""
	}
	if r.Fix != "" {
		return r.Fix
	}
	return checkFixes[r.Name]
}

func statusString(s doctor.CheckStatus) string {
	switch s {
	case doctor.StatusPass:
		return "pass"
	case doctor.StatusOff:
		return "off"
	case doctor.StatusWarn:
		return "warn"
	case doctor.StatusFail:
		return "fail"
	default:
		return "unknown"
	}
}

func countStatuses(results []doctor.CheckResult) (passed, off, warnings, failed int) {
	for _, r := range results {
		switch r.Status {
		case doctor.StatusPass:
			passed++
		case doctor.StatusOff:
			off++
		case doctor.StatusWarn:
			warnings++
		case doctor.StatusFail:
			failed++
		}
	}
	return passed, off, warnings, failed
}

func findCheck(results []doctor.CheckResult, name string) (doctor.CheckResult, bool) {
	for _, r := range results {
		if r.Name == name {
			return r, true
		}
	}
	return doctor.CheckResult{}, false
}

func writeStatusJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
