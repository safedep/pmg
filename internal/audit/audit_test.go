package audit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	packagev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/package/v1"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/container"
	"github.com/safedep/pmg/internal/runerror"
	"github.com/safedep/pmg/sandbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockSink struct {
	mu     sync.Mutex
	events []AuditEvent
	closed bool
}

func (m *mockSink) Handle(_ context.Context, event AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *mockSink) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

func (m *mockSink) getEvents() []AuditEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]AuditEvent, len(m.events))
	copy(cp, m.events)
	return cp
}

func testPackageVersion(name, version, ecosystem string) *packagev1.PackageVersion {
	eco := packagev1.Ecosystem_ECOSYSTEM_UNSPECIFIED
	switch ecosystem {
	case "npm":
		eco = packagev1.Ecosystem_ECOSYSTEM_NPM
	case "pypi":
		eco = packagev1.Ecosystem_ECOSYSTEM_PYPI
	}
	return &packagev1.PackageVersion{
		Package: &packagev1.Package{
			Name:      name,
			Ecosystem: eco,
		},
		Version: version,
	}
}

func TestAuditorDispatchesToAllSinks(t *testing.T) {
	s1 := &mockSink{}
	s2 := &mockSink{}
	a := newAuditor(s1, s2)

	event := AuditEvent{Type: EventTypeMalwareBlocked, Message: "test"}
	a.dispatch(context.Background(), event)

	assert.Len(t, s1.getEvents(), 1)
	assert.Len(t, s2.getEvents(), 1)
	assert.Equal(t, EventTypeMalwareBlocked, s1.getEvents()[0].Type)
	assert.Equal(t, EventTypeMalwareBlocked, s2.getEvents()[0].Type)
}

func TestAuditorSetsTimestamp(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)

	before := time.Now()
	a.dispatch(context.Background(), AuditEvent{Type: EventTypeError})
	after := time.Now()

	events := s.getEvents()
	require.Len(t, events, 1)
	assert.False(t, events[0].Timestamp.IsZero())
	assert.True(t, !events[0].Timestamp.Before(before))
	assert.True(t, !events[0].Timestamp.After(after))
}

func TestAuditorCloseClosesAllSinks(t *testing.T) {
	s1 := &mockSink{}
	s2 := &mockSink{}
	a := newAuditor(s1, s2)

	err := a.close()
	require.NoError(t, err)
	assert.True(t, s1.closed)
	assert.True(t, s2.closed)
}

func TestAuditorSessionTracking(t *testing.T) {
	a := newAuditor()

	// No session yet — record calls are no-ops
	a.recordAllowed()
	assert.Nil(t, a.getSession())

	a.startSession("npm", []string{"install", "lodash"})
	s := a.getSession()
	require.NotNil(t, s)
	assert.Equal(t, "npm", s.packageManager)
	assert.Equal(t, []string{"install", "lodash"}, s.args)

	a.recordAllowed()
	a.recordBlocked()
	a.recordConfirmed()
	a.recordTrustedSkipped()

	s.mu.Lock()
	defer s.mu.Unlock()
	assert.Equal(t, uint32(3), s.totalAnalyzed) // confirmed doesn't count — LogInstallAllowed does
	assert.Equal(t, uint32(1), s.allowedCount)
	assert.Equal(t, uint32(1), s.blockedCount)
	assert.Equal(t, uint32(1), s.confirmedCount)
	assert.Equal(t, uint32(1), s.trustedSkipped)
}

func TestPublicAPIDispatchesToSinks(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	pv := testPackageVersion("evil", "1.0.0", "npm")
	LogMalwareBlocked(pv, "malware", "analysis-1", "https://ref", true, false)

	events := s.getEvents()
	require.Len(t, events, 1)
	assert.Equal(t, EventTypeMalwareBlocked, events[0].Type)
	assert.Equal(t, pv, events[0].PackageVersion)
	assert.Equal(t, "malware", events[0].Details["reason"])
	assert.Equal(t, "analysis-1", events[0].AnalysisID)
	assert.Equal(t, true, events[0].IsMalware)
}

func TestPublicAPISilentWhenNotInitialized(t *testing.T) {
	resetGlobal()

	// None of these should panic
	LogMalwareBlocked(nil, "reason", "", "", false, false)
	LogMalwareConfirmed(nil, "", false, false)
	LogInstallAllowed(nil, 5)
	LogInstallTrustedAllowed(nil)
	LogInstallInsecureBypass(nil)
	LogInstallStarted("npm", []string{"install"})
	LogProxyHostObserved(HostObservation{Hostname: "host", Method: "GET"}, "reason", nil)
	LogSandboxOverride("profile", nil)
	LogError("err", nil)
	LogNoVerdictBlocked(nil, nil)
}

func TestLogNoVerdictBlocked(t *testing.T) {
	cases := []struct {
		name        string
		pv          *packagev1.PackageVersion
		wantMessage string
	}{
		{
			name:        "package",
			pv:          testPackageVersion("left-pad", "1.3.0", "npm"),
			wantMessage: "Blocked installation of left-pad@1.3.0 with no malware verdict",
		},
		{
			name:        "request with no package identity",
			wantMessage: "Blocked a request with no malware verdict",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &mockSink{}
			a := newAuditor(s)
			setGlobal(a)
			defer resetGlobal()
			a.startSession("npm", nil)

			LogNoVerdictBlocked(tc.pv, errors.New("unavailable"))

			events := s.getEvents()
			require.Len(t, events, 1)
			assert.Equal(t, EventTypeNoVerdictBlocked, events[0].Type)
			assert.Equal(t, tc.wantMessage, events[0].Message)
			assert.Equal(t, "unavailable", events[0].Details["error"])
			assert.Zero(t, a.getSession().blockedCount, "a heal can undo the block, so the session summary does not count it")
		})
	}
}

func TestLogInstallStartedInitializesSession(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	LogInstallStarted("pip", []string{"install", "requests"})

	sess := a.getSession()
	require.NotNil(t, sess)
	assert.Equal(t, "pip", sess.packageManager)
	assert.Equal(t, []string{"install", "requests"}, sess.args)
}

func TestLogExecStartedInitializesSession(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	LogExecStarted("exec", "claude", []string{"--resume"})

	sess := a.getSession()
	require.NotNil(t, sess)
	assert.Equal(t, "exec", sess.packageManager)

	require.Len(t, s.events, 1)
	assert.Equal(t, EventTypeExecStarted, s.events[0].Type)
	assert.Equal(t, "claude", s.events[0].Details["command"])
	assert.Equal(t, []string{"claude", "--resume"}, s.events[0].Args)
}

func TestLogInstallAllowedIncrementsSession(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	a.startSession("npm", nil)
	LogInstallAllowed(testPackageVersion("pkg", "1.0", "npm"), 3)

	sess := a.getSession()
	require.NotNil(t, sess)
	assert.Equal(t, uint32(1), sess.allowedCount)
	assert.Equal(t, uint32(1), sess.totalAnalyzed)
}

func TestLogMalwareBlockedIncrementsSession(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	a.startSession("npm", nil)
	LogMalwareBlocked(testPackageVersion("evil", "1.0", "npm"), "bad", "", "", true, false)

	sess := a.getSession()
	require.NotNil(t, sess)
	assert.Equal(t, uint32(1), sess.blockedCount)
	assert.Equal(t, uint32(1), sess.totalAnalyzed)
}

func TestLogMalwareConfirmedIncrementsSession(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	a.startSession("npm", nil)
	LogMalwareConfirmed(testPackageVersion("pkg", "1.0", "npm"), "a-1", true, false)

	sess := a.getSession()
	require.NotNil(t, sess)
	assert.Equal(t, uint32(1), sess.confirmedCount)
	assert.Equal(t, uint32(0), sess.totalAnalyzed) // confirmed doesn't increment — LogInstallAllowed does
}

func TestLogInstallTrustedAllowedIncrementsSession(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	a.startSession("npm", nil)
	LogInstallTrustedAllowed(testPackageVersion("pkg", "1.0", "npm"))

	sess := a.getSession()
	require.NotNil(t, sess)
	assert.Equal(t, uint32(1), sess.trustedSkipped)
	assert.Equal(t, uint32(1), sess.totalAnalyzed)
}

func TestLogCooldownSkippedEmitsEventWithReason(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	LogCooldownSkipped(testPackageVersion("pkg", "1.0", "npm"))

	events := s.getEvents()
	require.Len(t, events, 1)
	assert.Equal(t, EventTypeCooldownSkipped, events[0].Type)
	assert.Equal(t, "dependency_cooldown.skip", events[0].Reason)
	assert.Equal(t, "dependency_cooldown.skip", events[0].Details["reason"])
}

func TestLogSandboxViolationsEmitsEvent(t *testing.T) {
	s := &mockSink{}
	setGlobal(newAuditor(s))
	defer resetGlobal()

	report := SandboxViolationReport{
		Driver:     sandbox.DriverSeatbelt,
		Profile:    "npm-restrictive",
		CleanExit:  true,
		Violations: []SandboxViolation{{Kind: sandbox.ViolationKindFSRead, Path: "/Users/dev/.ssh/id_rsa", Process: "node", Count: 2}},
	}
	LogSandboxViolations(report)

	events := s.getEvents()
	require.Len(t, events, 1)
	assert.Equal(t, EventTypeSandboxViolation, events[0].Type)
	assert.Equal(t, report, events[0].SandboxViolations)
	assert.Equal(t, "seatbelt", events[0].Details["sandbox_driver"])
	assert.Equal(t, "npm-restrictive", events[0].Details["sandbox_profile"])
	assert.Equal(t, true, events[0].Details["clean_exit"])
	assert.Equal(t, report.Violations, events[0].Details["violations"])
}

func TestLogSessionCompleteDispatchesEvent(t *testing.T) {
	s := &mockSink{}
	a := newAuditor(s)
	setGlobal(a)
	defer resetGlobal()

	a.startSession("npm", []string{"install", "express"})
	LogInstallAllowed(testPackageVersion("express", "4.0.0", "npm"), 1)
	errorInfo := &runerror.Info{Reason: runerror.ReasonProxySetupFailed}
	LogSessionComplete(OutcomeSuccess, FlowTypeProxy, errorInfo)

	events := s.getEvents()
	require.Len(t, events, 2)
	assert.Equal(t, EventTypeSessionComplete, events[1].Type)
	require.NotNil(t, events[1].SessionData)
	assert.Equal(t, "npm", events[1].SessionData.PackageManager)
	assert.Equal(t, FlowTypeProxy, events[1].SessionData.FlowType)
	assert.Equal(t, OutcomeSuccess, events[1].SessionData.Outcome)
	assert.Equal(t, uint32(1), events[1].SessionData.AllowedCount)
	assert.Equal(t, errorInfo, events[1].SessionData.ErrorInfo)
}

func TestLogSessionCompleteSilentWhenNotInitialized(t *testing.T) {
	resetGlobal()
	// Should not panic
	LogSessionComplete(OutcomeSuccess, FlowTypeProxy, nil)
}

func TestLogSessionSummaryDispatchesEvent(t *testing.T) {
	s := &mockSink{}
	setGlobal(newAuditor(s))
	defer resetGlobal()

	// The persistent proxy daemon serves every package manager, so the summary
	// carries no single one.
	LogSessionSummary(SessionData{
		FlowType:      FlowTypeProxy,
		Outcome:       OutcomeBlocked,
		TotalAnalyzed: 3,
		BlockedCount:  1,
		AllowedCount:  2,
	})

	events := s.getEvents()
	require.Len(t, events, 1)
	assert.Equal(t, EventTypeSessionComplete, events[0].Type)
	require.NotNil(t, events[0].SessionData)
	assert.Empty(t, events[0].SessionData.PackageManager)
	assert.Equal(t, FlowTypeProxy, events[0].SessionData.FlowType)
	assert.Equal(t, OutcomeBlocked, events[0].SessionData.Outcome)
	assert.Equal(t, uint32(1), events[0].SessionData.BlockedCount)
}

func TestLogSessionSummarySilentWhenNotInitialized(t *testing.T) {
	resetGlobal()
	// Should not panic
	LogSessionSummary(SessionData{Outcome: OutcomeSuccess})
}

func TestInitializeWithCloudDisabled(t *testing.T) {
	resetGlobal()
	defer resetGlobal()

	cfg := config.Get()
	cfg.Config.Cloud.Enabled = false

	err := Initialize(cfg)
	require.NoError(t, err)
	require.NotNil(t, global)

	// Should have exactly one sink (eventlog)
	assert.Len(t, global.sinks, 1)
}

func TestLogProxyHostObservedCarriesTheClient(t *testing.T) {
	s := &mockSink{}
	setGlobal(newAuditor(s))
	defer resetGlobal()

	obs := HostObservation{
		Hostname:   "cdn.example.com",
		Method:     "CONNECT",
		Port:       8443,
		EntryPoint: ProxyEntryPointRedirectedHost,
		Client:     ProxyClient{PID: 42, Comm: "curl", Exe: "/usr/bin/curl"},
	}
	LogProxyHostObserved(obs, "audit_logger_interceptor", map[string]any{"request_id": "r1"})

	events := s.getEvents()
	require.Len(t, events, 1)
	e := events[0]
	assert.Equal(t, EventTypeProxyHostObserved, e.Type)
	assert.Equal(t, obs, e.HostObservation)
	assert.Equal(t, uint16(8443), e.Details["port"])
	assert.Equal(t, "redirected_host", e.Details["entry_point"])
	assert.Equal(t, uint32(42), e.Details["client_pid"])
	assert.Equal(t, "curl", e.Details["client_comm"])
	assert.Equal(t, "/usr/bin/curl", e.Details["client_exe"])
	assert.NotContains(t, e.Details, "client_address")
	assert.Equal(t, "r1", e.Details["request_id"])
}

func TestLogProxyHostObservedCarriesTheContainer(t *testing.T) {
	s := &mockSink{}
	setGlobal(newAuditor(s))
	defer resetGlobal()

	LogProxyHostObserved(HostObservation{
		Hostname:   "cdn.example.com",
		Method:     "CONNECT",
		EntryPoint: ProxyEntryPointRedirectedNamespace,
		Client: ProxyClient{
			Address:   "172.17.0.2",
			Container: container.Container{Runtime: container.RuntimeDocker, ID: "aaaa", Name: "web", Image: "node:22", ImageID: "sha256:1111"},
		},
	}, "audit_logger_interceptor", nil)

	events := s.getEvents()
	require.Len(t, events, 1)
	d := events[0].Details
	assert.Equal(t, "172.17.0.2", d["client_address"])
	assert.Equal(t, "docker", d["client_container_runtime"])
	assert.Equal(t, "aaaa", d["client_container_id"])
	assert.Equal(t, "web", d["client_container_name"])
	assert.Equal(t, "node:22", d["client_container_image"])
	assert.Equal(t, "sha256:1111", d["client_container_image_id"])
}

func TestLogProxyHostObservedLeavesUnknownFieldsOut(t *testing.T) {
	s := &mockSink{}
	setGlobal(newAuditor(s))
	defer resetGlobal()

	LogProxyHostObserved(HostObservation{Hostname: "cdn.example.com", Method: "GET"}, "r", nil)

	events := s.getEvents()
	require.Len(t, events, 1)
	for _, key := range []string{"port", "entry_point", "client_pid", "client_comm", "client_exe", "client_address", "client_container_id"} {
		assert.NotContains(t, events[0].Details, key)
	}
}

func TestLogProxyHostObservedNamesTheObserver(t *testing.T) {
	tests := []struct {
		name    string
		obs     HostObservation
		message string
	}{
		{
			name:    "a connection through the proxy",
			obs:     HostObservation{Hostname: "cdn.example.com", Method: "CONNECT", Port: 443, EntryPoint: ProxyEntryPointRedirectedHost},
			message: "Proxy observed outbound host: cdn.example.com",
		},
		{
			name:    "an unrouted IPv4 connection",
			obs:     HostObservation{Hostname: "203.0.113.7", Port: 8000, EntryPoint: ProxyEntryPointUnrouted},
			message: "Kernel enforcement observed an unrouted connection: 203.0.113.7:8000",
		},
		{
			name:    "an unrouted IPv6 connection",
			obs:     HostObservation{Hostname: "2001:db8::7", Port: 5432, EntryPoint: ProxyEntryPointUnrouted},
			message: "Kernel enforcement observed an unrouted connection: [2001:db8::7]:5432",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &mockSink{}
			setGlobal(newAuditor(s))
			defer resetGlobal()

			LogProxyHostObserved(tc.obs, "r", nil)

			events := s.getEvents()
			require.Len(t, events, 1)
			assert.Equal(t, tc.message, events[0].Message)
			if tc.obs.Method == "" {
				assert.NotContains(t, events[0].Details, "method")
				return
			}
			assert.Equal(t, tc.obs.Method, events[0].Details["method"])
		})
	}
}
