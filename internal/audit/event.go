package audit

import (
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	recordv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/policy/record/v1"
	"github.com/safedep/pmg/internal/container"
	"github.com/safedep/pmg/internal/runerror"
	"github.com/safedep/pmg/sandbox"
)

// SessionData carries aggregate session statistics for session-complete events.
type SessionData struct {
	PackageManager       string
	FlowType             FlowType
	Outcome              Outcome
	TotalAnalyzed        uint32
	AllowedCount         uint32
	BlockedCount         uint32
	ConfirmedCount       uint32
	TrustedSkipped       uint32
	InsecureBypassed     uint32
	CooldownBlockedCount uint32
	Duration             time.Duration
	SandboxEnabled       bool
	ParanoidMode         bool
	ErrorInfo            *runerror.Info
}

// FlowType identifies how PMG intercepted the package installation.
type FlowType string

const (
	FlowTypeProxy FlowType = "proxy"
	// FlowTypeExec is a `pmg sandbox exec` run. No proxy, no analyzer.
	FlowTypeExec FlowType = "exec"
)

// Outcome describes the final result of a PMG invocation.
type Outcome string

const (
	OutcomeSuccess        Outcome = "success"
	OutcomeBlocked        Outcome = "blocked"
	OutcomeUserCancelled  Outcome = "user_cancelled"
	OutcomeDryRun         Outcome = "dry_run"
	OutcomeError          Outcome = "error"
	OutcomeInsecureBypass Outcome = "insecure_bypass"
)

type EventType string

const (
	EventTypeMalwareBlocked        EventType = "malware_blocked"
	EventTypeMalwareConfirmed      EventType = "malware_confirmed"
	EventTypeNoVerdictBlocked      EventType = "no_verdict_blocked"
	EventTypeInstallAllowed        EventType = "install_allowed"
	EventTypeInstallTrustedAllowed EventType = "install_trusted_allowed"
	EventTypeInstallStarted        EventType = "install_started"
	EventTypeExecStarted           EventType = "exec_started"
	EventTypeDependencyResolved    EventType = "dependency_resolved"
	EventTypeInstallInsecureBypass EventType = "install_insecure_bypass"
	EventTypeProxyHostObserved     EventType = "proxy_host_observed"
	EventTypeNetworkPolicy         EventType = "network_policy"
	EventTypeNetworkObservation    EventType = "network_observation"
	EventTypeDependencyCooldown    EventType = "dependency_cooldown"
	EventTypeCooldownSkipped       EventType = "dependency_cooldown_skipped"
	EventTypeRuleBlocked           EventType = "rule_blocked"
	EventTypeRuleTrusted           EventType = "rule_trusted"
	EventTypeSandboxOverride       EventType = "sandbox_override"
	EventTypeSandboxViolation      EventType = "sandbox_violation"
	EventTypeError                 EventType = "error"
	EventTypeSessionComplete       EventType = "session_complete"
)

// AuditEvent is the canonical audit event for PMG. It carries all data any
// sink might need. Fields are zero-valued when not applicable to the event type.
type AuditEvent struct {
	Type      EventType
	Timestamp time.Time
	Message   string

	// Typed package version — populated for package-level events.
	PackageVersion *packagev1.PackageVersion

	// Analysis context
	AnalysisID string
	IsMalware  bool
	IsVerified bool

	// Freeform details for backward-compatible eventlog output.
	Details map[string]interface{}

	// Install context
	PackageManager string
	Args           []string
	PackageCount   int

	// Sandbox context
	ProfileName       string
	Overrides         []map[string]string
	SandboxViolations SandboxViolationReport

	// Proxy context
	HostObservation HostObservation
	NetworkDecision NetworkDecision
	Reason          string

	// Citation names the cloud policy that made the decision: the revision
	// and the rule or the field. It is nil for a decision of the tool
	// baseline or of a local rule.
	Citation *recordv1.DecisionCitation

	// Package rule context, for EventTypeRuleBlocked and EventTypeRuleTrusted
	RuleID string

	// Cooldown context
	PublishDate  time.Time
	CooldownDays int
	DaysAgo      int
	DaysLeft     int

	// Error context
	Error error

	// Session summary data — populated only for EventTypeSessionComplete
	SessionData *SessionData
}

// ProxyEntryPoint says how a connection reached the proxy, or that it did
// not reach it.
type ProxyEntryPoint string

const (
	// ProxyEntryPointExplicit is a client configured to use the proxy.
	ProxyEntryPointExplicit ProxyEntryPoint = "explicit"
	// ProxyEntryPointRedirectedHost is a connection kernel enforcement
	// redirected from a process on the host.
	ProxyEntryPointRedirectedHost ProxyEntryPoint = "redirected_host"
	// ProxyEntryPointRedirectedNamespace is a connection redirected from
	// another network namespace, such as a container.
	ProxyEntryPointRedirectedNamespace ProxyEntryPoint = "redirected_namespace"
	// ProxyEntryPointUnrouted is a connection to a port that kernel
	// enforcement does not route. It never reached the proxy. The kernel
	// recorded it.
	ProxyEntryPointUnrouted ProxyEntryPoint = "unrouted"
)

// ProxyClient is who opened a connection to the proxy. A zero field is
// unknown. A host process has a PID, a Comm and an Exe. A client in another
// network namespace has an Address.
type ProxyClient struct {
	PID       uint32
	Comm      string
	Exe       string
	Address   string
	Container container.Container
}

// IsZero reports whether nothing about the client is known.
func (c ProxyClient) IsZero() bool { return c == ProxyClient{} }

// NetworkDecision is one connection a deny rule of the network policy
// matched. Enforced says whether the proxy refused it.
type NetworkDecision struct {
	Hostname   string
	Port       uint16
	Rule       string
	Enforced   bool
	EntryPoint ProxyEntryPoint
	Client     ProxyClient
}

// SandboxViolationReport is the denials of one sandboxed run, the most
// relevant first. Each entry is one distinct denial.
type SandboxViolationReport struct {
	Driver     sandbox.DriverName
	Profile    string
	CleanExit  bool
	Violations []SandboxViolation
}

// SandboxViolation is one distinct denial and the number of times the run
// hit it. The kind decides which one of Path, Executable and Host is set.
// None is set when the driver reported no usable target. Rule is the profile
// rule that matched, when the driver knows it.
type SandboxViolation struct {
	Kind       sandbox.ViolationKind `json:"kind"`
	Path       string                `json:"path,omitempty"`
	Executable string                `json:"executable,omitempty"`
	Host       string                `json:"host,omitempty"`
	Port       *uint16               `json:"port,omitempty"`
	Rule       string                `json:"rule,omitempty"`
	Process    string                `json:"process,omitempty"`
	Count      int                   `json:"count"`
}

// HostObservation is one connection to a host outside the known
// registries. The proxy saw it, or kernel enforcement did for the unrouted
// entry point. An unrouted connection has the IP address in Hostname and no
// Method.
type HostObservation struct {
	Hostname   string
	Method     string
	Port       uint16
	EntryPoint ProxyEntryPoint
	Client     ProxyClient
}
