package audit

import (
	"context"
	"fmt"
	"net"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	recordv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/policy/record/v1"
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/runerror"
	"github.com/safedep/pmg/proxy/netpolicy"
)

var global *auditor

func setGlobal(a *auditor) {
	global = a
}

func resetGlobal() {
	global = nil
}

// Initialize sets up the audit system with an eventlog sink and, when enabled,
// a cloud sync sink.
func Initialize(cfg *config.RuntimeConfig) error {
	var sinks []Sink
	sinks = append(sinks, newEventlogSink())

	if cfg.Config.Cloud.Enabled {
		cs, err := newCloudSink(cfg, detectEnvironment())
		if err != nil {
			log.Warnf("Cloud sync initialization failed: %v", err)
		} else {
			sinks = append(sinks, cs)
		}
	}

	setGlobal(newAuditor(sinks...))
	return nil
}

func Close() error {
	if global == nil {
		return nil
	}
	return global.close()
}

func logEvent(event AuditEvent) {
	if global == nil {
		return
	}
	global.dispatch(context.Background(), event)
}

func pkgName(pv *packagev1.PackageVersion) string {
	if pv != nil {
		if pkg := pv.GetPackage(); pkg != nil {
			return pkg.GetName()
		}
	}
	return ""
}

func pkgVersion(pv *packagev1.PackageVersion) string {
	if pv != nil {
		return pv.GetVersion()
	}
	return ""
}

func pkgEcosystem(pv *packagev1.PackageVersion) string {
	if pv != nil {
		if pkg := pv.GetPackage(); pkg != nil {
			return pkg.GetEcosystem().String()
		}
	}
	return ""
}

// LogMalwareBlocked records that a package was blocked due to malware detection.
func LogMalwareBlocked(pv *packagev1.PackageVersion, reason, analysisID, referenceURL string, isMalware, isVerified bool) {
	logEvent(AuditEvent{
		Type:           EventTypeMalwareBlocked,
		Message:        fmt.Sprintf("Blocked installation of malicious package: %s@%s", pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
		AnalysisID:     analysisID,
		IsMalware:      isMalware,
		IsVerified:     isVerified,
		Details: map[string]any{
			"reason":        reason,
			"analysis_id":   analysisID,
			"reference_url": referenceURL,
		},
	})

	if global != nil {
		global.recordBlocked()
	}
}

// LogNoVerdictBlocked records a block with no malware verdict. pv is nil when
// the request has no package identity.
func LogNoVerdictBlocked(pv *packagev1.PackageVersion, err error) {
	message := "Blocked a request with no malware verdict"
	if pv != nil {
		message = fmt.Sprintf("Blocked installation of %s@%s with no malware verdict", pkgName(pv), pkgVersion(pv))
	}

	event := AuditEvent{
		Type:           EventTypeNoVerdictBlocked,
		Message:        message,
		PackageVersion: pv,
		Error:          err,
	}
	if err != nil {
		event.Details = map[string]any{"error": err.Error()}
	}
	logEvent(event)
}

// LogMalwareConfirmed records that the user confirmed installation of a flagged package.
func LogMalwareConfirmed(pv *packagev1.PackageVersion, analysisID string, isMalware, isVerified bool) {
	logEvent(AuditEvent{
		Type:           EventTypeMalwareConfirmed,
		Message:        fmt.Sprintf("User confirmed installation of flagged package: %s@%s", pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
		AnalysisID:     analysisID,
		IsMalware:      isMalware,
		IsVerified:     isVerified,
	})

	if global != nil {
		global.recordConfirmed()
	}
}

// LogInstallAllowed records that a package passed security checks and installation was permitted.
func LogInstallAllowed(pv *packagev1.PackageVersion, packageCount int) {
	logEvent(AuditEvent{
		Type:           EventTypeInstallAllowed,
		Message:        fmt.Sprintf("Installation allowed for %s@%s (%d packages analyzed)", pkgName(pv), pkgVersion(pv), packageCount),
		PackageVersion: pv,
		Details: map[string]any{
			"packages_analyzed": packageCount,
		},
		PackageCount: packageCount,
	})

	if global != nil {
		global.recordAllowed()
	}
}

// LogInstallTrustedAllowed records that a trusted package skipped security analysis.
func LogInstallTrustedAllowed(pv *packagev1.PackageVersion) {
	logEvent(AuditEvent{
		Type:           EventTypeInstallTrustedAllowed,
		Message:        fmt.Sprintf("Installation allowed for trusted package: %s@%s", pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
	})

	if global != nil {
		global.recordTrustedSkipped()
	}
}

// LogInstallInsecureBypass records that a package bypassed security analysis due to insecure mode.
func LogInstallInsecureBypass(pv *packagev1.PackageVersion) {
	logEvent(AuditEvent{
		Type:           EventTypeInstallInsecureBypass,
		Message:        fmt.Sprintf("Installation bypassed analysis due to insecure installation mode: %s@%s", pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
	})

	if global != nil {
		global.recordInsecureBypassed()
	}
}

// LogInstallStarted records the start of a package installation session.
func LogInstallStarted(packageManager string, args []string) {
	logEvent(AuditEvent{
		Type:    EventTypeInstallStarted,
		Message: fmt.Sprintf("Starting package installation with %s", packageManager),
		Details: map[string]any{
			"package_manager": packageManager,
			"arguments":       args,
		},
		PackageManager: packageManager,
		Args:           args,
	})

	if global != nil {
		global.startSession(packageManager, args)
	}
}

// LogExecStarted records the start of a `pmg sandbox exec` session. The
// session is keyed by the exec workload so LogSessionComplete can close it.
func LogExecStarted(workload, command string, args []string) {
	logEvent(AuditEvent{
		Type:    EventTypeExecStarted,
		Message: fmt.Sprintf("Starting sandboxed command %s", command),
		Details: map[string]any{
			"command":   command,
			"arguments": args,
		},
		PackageManager: workload,
		Args:           append([]string{command}, args...),
	})

	if global != nil {
		global.startSession(workload, args)
	}
}

// LogProxyHostObserved records an outbound connection to a host that is not
// a known registry. The proxy observed it, or kernel enforcement did for the
// unrouted entry point. reason names the code that wrote the event.
func LogProxyHostObserved(obs HostObservation, reason string, details map[string]any) {
	logEvent(AuditEvent{
		Type:            EventTypeProxyHostObserved,
		Message:         obs.message(),
		Details:         mergeDetails(obs.details(reason), details),
		HostObservation: obs,
		Reason:          reason,
	})
}

func (obs HostObservation) message() string {
	if obs.EntryPoint == ProxyEntryPointUnrouted {
		return "Kernel enforcement observed an unrouted connection: " + net.JoinHostPort(obs.Hostname, fmt.Sprint(obs.Port))
	}
	return fmt.Sprintf("Proxy observed outbound host: %s", obs.Hostname)
}

// details writes the known fields for the event log. The cloud sink sets
// the same fields on the protobuf message in newHostObservationEvent, so a
// new field goes to both.
func (obs HostObservation) details(reason string) map[string]any {
	d := map[string]any{
		"hostname": obs.Hostname,
		"reason":   reason,
	}
	if obs.Method != "" {
		d["method"] = obs.Method
	}
	if obs.Port != 0 {
		d["port"] = obs.Port
	}
	if obs.EntryPoint != "" {
		d["entry_point"] = string(obs.EntryPoint)
	}
	if obs.Client.PID != 0 {
		d["client_pid"] = obs.Client.PID
	}
	if obs.Client.Comm != "" {
		d["client_comm"] = obs.Client.Comm
	}
	if obs.Client.Exe != "" {
		d["client_exe"] = obs.Client.Exe
	}
	if obs.Client.Address != "" {
		d["client_address"] = obs.Client.Address
	}
	if c := obs.Client.Container; !c.IsZero() {
		d["client_container_runtime"] = string(c.Runtime)
		d["client_container_id"] = c.ID
		d["client_container_name"] = c.Name
		d["client_container_image"] = c.Image
		d["client_container_image_id"] = c.ImageID
	}
	return d
}

// LogNetworkPolicy records a connection the network policy denied, or
// would deny under audit.
func LogNetworkPolicy(d NetworkDecision) {
	logEvent(AuditEvent{
		Type:            EventTypeNetworkPolicy,
		Message:         fmt.Sprintf("Network policy %s %s:%d", d.action(), d.Hostname, d.Port),
		Details:         d.details(),
		NetworkDecision: d,
	})
}

// LogNetworkObservation records every destination one run reached, as one
// event, so `pmg sandbox profile propose` can read the run back. A run that
// reached nothing writes no event.
func LogNetworkObservation(obs netpolicy.Observation) {
	if len(obs.Destinations) == 0 {
		return
	}
	logEvent(AuditEvent{
		Type:    EventTypeNetworkObservation,
		Message: fmt.Sprintf("Network observation: %d destination(s) in run %s", len(obs.Destinations), obs.RunID),
		Details: map[string]any{
			"run_id":            obs.RunID,
			"repo_root":         obs.RepoRoot,
			"package_manager":   obs.PackageManager,
			"profile":           obs.Profile,
			"mode":              obs.Mode,
			"destination_count": len(obs.Destinations),
			"destinations":      obs.Destinations,
		},
	})
}

func (d NetworkDecision) action() string {
	if d.Enforced {
		return "denied"
	}
	return "observed"
}

func (d NetworkDecision) mode() string {
	if d.Enforced {
		return "enforce"
	}
	return "audit"
}

func (d NetworkDecision) details() map[string]any {
	details := HostObservation{
		Hostname:   d.Hostname,
		Port:       d.Port,
		EntryPoint: d.EntryPoint,
		Client:     d.Client,
	}.details("network_policy")
	details["rule"] = d.Rule
	details["action"] = d.action()
	details["mode"] = d.mode()
	return details
}

// LogDependencyCooldown records that a package was blocked by the dependency
// cooldown policy. citation is set when the cloud policy set the cooldown.
func LogDependencyCooldown(pv *packagev1.PackageVersion, publishDate time.Time, cooldownDays, daysAgo, daysLeft int, citation *recordv1.DecisionCitation) {
	logEvent(AuditEvent{
		Type:           EventTypeDependencyCooldown,
		Message:        fmt.Sprintf("Package blocked by cooldown policy: %s@%s (published %d days ago, %d days remaining)", pkgName(pv), pkgVersion(pv), daysAgo, daysLeft),
		PackageVersion: pv,
		PublishDate:    publishDate,
		CooldownDays:   cooldownDays,
		DaysAgo:        daysAgo,
		DaysLeft:       daysLeft,
		Citation:       citation,
	})

	if global != nil {
		global.recordCooldownBlocked()
	}
}

// LogRuleBlocked records that a block entry of the cloud policy or of
// blocked_packages blocked a package. citation is nil for a local rule.
func LogRuleBlocked(pv *packagev1.PackageVersion, ruleID, reason string, citation *recordv1.DecisionCitation) {
	logEvent(AuditEvent{
		Type:           EventTypeRuleBlocked,
		Message:        fmt.Sprintf("Package blocked by rule %s: %s@%s", ruleID, pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
		RuleID:         ruleID,
		Reason:         reason,
		Citation:       citation,
		Details: map[string]any{
			"rule_id": ruleID,
			"reason":  reason,
		},
	})

	if global != nil {
		global.recordBlocked()
	}
}

// LogRuleTrusted records that a trust entry of the cloud policy waived a
// verdict that is not verified: a malware verdict or the cooldown window.
// scope names the waived control.
func LogRuleTrusted(pv *packagev1.PackageVersion, ruleID, scope string, citation *recordv1.DecisionCitation) {
	logEvent(AuditEvent{
		Type:           EventTypeRuleTrusted,
		Message:        fmt.Sprintf("Package trusted by rule %s for %s: %s@%s", ruleID, scope, pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
		RuleID:         ruleID,
		Reason:         scope,
		Citation:       citation,
		Details: map[string]any{
			"rule_id": ruleID,
			"scope":   scope,
		},
	})
}

// CooldownSkipReason is the only source that produces a dependency_cooldown_skipped
// event; trusted-package exemptions surface as install_trusted_allowed instead.
const CooldownSkipReason = "dependency_cooldown.skip"

// LogCooldownSkipped records that a specific package version was exempted from
// the dependency cooldown window by the dependency_cooldown.skip list.
func LogCooldownSkipped(pv *packagev1.PackageVersion) {
	logEvent(AuditEvent{
		Type:           EventTypeCooldownSkipped,
		Message:        fmt.Sprintf("Cooldown skipped for %s@%s", pkgName(pv), pkgVersion(pv)),
		PackageVersion: pv,
		Reason:         CooldownSkipReason,
		Details: map[string]any{
			"reason": CooldownSkipReason,
		},
	})
}

// LogSandboxOverride records that runtime sandbox policy overrides were applied.
func LogSandboxOverride(sandboxProfile string, overrides []map[string]string) {
	logEvent(AuditEvent{
		Type:    EventTypeSandboxOverride,
		Message: fmt.Sprintf("Sandbox runtime overrides applied (%d rules)", len(overrides)),
		Details: map[string]any{
			"sandbox_profile":           sandboxProfile,
			"sandbox_runtime_overrides": overrides,
		},
		ProfileName: sandboxProfile,
		Overrides:   overrides,
	})
}

// LogSandboxViolations records the denials of one sandboxed run.
func LogSandboxViolations(report SandboxViolationReport) {
	logEvent(AuditEvent{
		Type:    EventTypeSandboxViolation,
		Message: fmt.Sprintf("Sandbox denied operations (%d distinct)", len(report.Violations)),
		Details: map[string]any{
			"sandbox_driver":  string(report.Driver),
			"sandbox_profile": report.Profile,
			"clean_exit":      report.CleanExit,
			"violations":      report.Violations,
		},
		ProfileName:       report.Profile,
		SandboxViolations: report,
	})
}

// LogError records a significant error during PMG operation.
func LogError(message string, err error) {
	event := AuditEvent{
		Type:    EventTypeError,
		Message: message,
		Error:   err,
	}

	if err != nil {
		event.Details = map[string]any{
			"error": err.Error(),
		}
	}

	logEvent(event)
}

// LogSessionComplete records the end of a PMG invocation with aggregate session stats.
func LogSessionComplete(outcome Outcome, flowType FlowType, errorInfo *runerror.Info) {
	if global == nil {
		return
	}

	s := global.getSession()
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cfg := config.Get()

	LogSessionSummary(SessionData{
		PackageManager:       s.packageManager,
		FlowType:             flowType,
		Outcome:              outcome,
		TotalAnalyzed:        s.totalAnalyzed,
		AllowedCount:         s.allowedCount,
		BlockedCount:         s.blockedCount,
		ConfirmedCount:       s.confirmedCount,
		TrustedSkipped:       s.trustedSkipped,
		InsecureBypassed:     s.insecureBypassed,
		CooldownBlockedCount: s.cooldownBlockedCount,
		Duration:             time.Since(s.startTime),
		SandboxEnabled:       cfg.Config.Sandbox.Enabled,
		ParanoidMode:         cfg.Config.Paranoid,
		ErrorInfo:            errorInfo,
	})
}

// LogSessionSummary emits a session-complete audit event from explicit session
// data. The persistent proxy daemon uses this because it aggregates run stats in
// a stats collector rather than the per-invocation audit session that
// LogSessionComplete reads from.
func LogSessionSummary(data SessionData) {
	if global == nil {
		return
	}

	logEvent(AuditEvent{
		Type:        EventTypeSessionComplete,
		Message:     fmt.Sprintf("Session complete: %s", data.Outcome),
		SessionData: &data,
	})
}

func mergeDetails(base, extra map[string]any) map[string]any {
	if base == nil {
		base = make(map[string]any)
	}
	for k, v := range extra {
		base[k] = v
	}
	return base
}
