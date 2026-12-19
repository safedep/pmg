package audit

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	controltowerv1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/messages/controltower/v1"
	servicev1 "buf.build/gen/go/safedep/api/protocolbuffers/go/safedep/services/controltower/v1"
	"github.com/safedep/dry/cloud/endpointsync"
	"github.com/safedep/dry/environment"
	"github.com/safedep/pmg/internal/runerror"
	"github.com/safedep/pmg/sandbox"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockTransport struct {
	requests []*servicev1.SyncEventsRequest
	closed   bool
}

func (m *mockTransport) Send(_ context.Context, req *servicev1.SyncEventsRequest) (*servicev1.SyncEventsResponse, error) {
	m.requests = append(m.requests, req)
	confirmed := make([]string, 0, len(req.GetEvents()))
	for _, e := range req.GetEvents() {
		confirmed = append(confirmed, e.GetEventId())
	}
	return &servicev1.SyncEventsResponse{ConfirmedEventIds: confirmed}, nil
}

func (m *mockTransport) CheckIn(_ context.Context, _ *servicev1.CheckInRequest) (*servicev1.CheckInResponse, error) {
	return &servicev1.CheckInResponse{}, nil
}

func (m *mockTransport) Close() error {
	m.closed = true
	return nil
}

func newTestCloudSink(t *testing.T) (*cloudSink, string) {
	t.Helper()
	walPath := t.TempDir() + "/test-sync.db"
	sink := newTestCloudSinkAtPath(t, walPath)
	return sink, walPath
}

func newTestEventEmitter(walPath string) (*endpointsync.EventEmitterClient, error) {
	return endpointsync.NewEventEmitterClient("pmg", "test", cloudSyncOptions(walPath)...)
}

func newTestCloudSinkAtPath(t *testing.T, walPath string) *cloudSink {
	t.Helper()
	emitter, err := newTestEventEmitter(walPath)
	require.NoError(t, err)
	return &cloudSink{
		emitter:      emitter,
		invocationID: "test-invocation",
		workingDir:   t.TempDir(),
	}
}

// expireDedupWindows moves every open dedup window into the past. The
// emitter's clock is not injectable, so the test edits the DRY state table
// directly. DRY registers the sqlite driver.
func expireDedupWindows(t *testing.T, walPath string) {
	t.Helper()

	db, err := sql.Open("sqlite", walPath)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, db.Close())
	}()

	_, err = db.Exec("UPDATE dedup_state SET expires_at = 0")
	require.NoError(t, err)
}

// repeatCounts returns the repeat count of every carrier the transport received.
func repeatCounts(transport *mockTransport) []uint64 {
	var counts []uint64
	for _, req := range transport.requests {
		for _, event := range req.GetEvents() {
			if dedupContext := event.GetDedupContext(); dedupContext != nil {
				counts = append(counts, dedupContext.GetRepeatCount())
			}
		}
	}
	return counts
}

// drainWAL closes the sink (mirroring the real lifecycle, where audit.Close()
// runs before a sync process starts) and syncs the WAL at walPath through a
// SyncClient backed by transport, returning the number of events synced.
func drainWAL(t *testing.T, walPath string, transport endpointsync.EventTransport) int {
	t.Helper()
	syncClient, err := endpointsync.NewSyncClient("pmg", "test", transport,
		endpointsync.NewEndpointIdentityResolver(), cloudSyncOptions(walPath)...)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, syncClient.Close())
	}()

	synced, err := syncClient.Sync(context.Background())
	require.NoError(t, err)
	return synced
}

func TestCloudSinkEmitsTranslatableEvents(t *testing.T) {
	sink, _ := newTestCloudSink(t)
	defer func() {
		require.NoError(t, sink.Close())
	}()

	err := sink.Handle(context.Background(), AuditEvent{
		Type:      EventTypeMalwareBlocked,
		Timestamp: time.Now(),
		Message:   "blocked malware package",
	})
	assert.NoError(t, err)
}

func TestCloudSinkSkipsUntranslatableEvents(t *testing.T) {
	sink, _ := newTestCloudSink(t)
	defer func() {
		require.NoError(t, sink.Close())
	}()

	err := sink.Handle(context.Background(), AuditEvent{
		Type:            EventTypeProxyHostObserved,
		Timestamp:       time.Now(),
		Message:         "observed proxy host",
		HostObservation: HostObservation{Hostname: "example.com"},
	})
	assert.NoError(t, err)
}

func TestCloudSinkEmitAndSync(t *testing.T) {
	sink, walPath := newTestCloudSink(t)

	ctx := context.Background()
	err := sink.Handle(ctx, AuditEvent{
		Type:      EventTypeMalwareBlocked,
		Timestamp: time.Now(),
		Message:   "blocked malware package",
	})
	require.NoError(t, err)
	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	synced := drainWAL(t, walPath, transport)

	assert.Equal(t, 1, synced)
	assert.Equal(t, 1, len(transport.requests))
}

func TestCloudSinkSyncsSandboxViolationReports(t *testing.T) {
	sink, walPath := newTestCloudSink(t)
	ctx := context.Background()
	port := uint16(443)

	require.NoError(t, sink.Handle(ctx, AuditEvent{
		Type: EventTypeSandboxViolation,
		SandboxViolations: SandboxViolationReport{
			Driver:     sandbox.DriverLandlock,
			Profile:    "npm",
			Violations: []SandboxViolation{{Kind: sandbox.ViolationKindNetworkConnect, Host: "1.2.3.4", Port: &port, Process: "node", Count: 2}},
		},
	}))
	// A report whose only denial has no usable target sends no event.
	require.NoError(t, sink.Handle(ctx, AuditEvent{
		Type: EventTypeSandboxViolation,
		SandboxViolations: SandboxViolationReport{
			Driver:     sandbox.DriverLandlock,
			Violations: []SandboxViolation{{Kind: sandbox.ViolationKindFSRead, Count: 1}},
		},
	}))
	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	require.Equal(t, 1, drainWAL(t, walPath, transport))

	event := transport.requests[0].GetEvents()[0]
	assert.Equal(t, "test-invocation", event.GetInvocationId())
	assert.Equal(t, controltowerv1.PmgEventType_PMG_EVENT_TYPE_SANDBOX_VIOLATION, event.GetPmgEvent().GetEventType())

	report := event.GetPmgEvent().GetSandboxViolationReport()
	assert.Equal(t, controltowerv1.PmgSandboxDriver_PMG_SANDBOX_DRIVER_LANDLOCK, report.GetDriver())
	assert.Equal(t, controltowerv1.PmgSandboxExitStatus_PMG_SANDBOX_EXIT_STATUS_FAILED, report.GetExitStatus())
	require.Len(t, report.GetViolations(), 1)
	assert.Equal(t, "1.2.3.4", report.GetViolations()[0].GetHost())
	assert.Equal(t, uint32(443), report.GetViolations()[0].GetPort())
	assert.Equal(t, uint32(2), report.GetViolations()[0].GetCount())
}

func TestCloudSinkDeduplicatesOnlyMatchingHostObservations(t *testing.T) {
	sink, walPath := newTestCloudSink(t)
	ctx := context.Background()

	for range 3 {
		require.NoError(t, sink.Handle(ctx, AuditEvent{
			Type:            EventTypeProxyHostObserved,
			HostObservation: HostObservation{Hostname: "registry.example.com", Method: "CONNECT"},
		}))
	}

	require.NoError(t, sink.Handle(ctx, AuditEvent{
		Type:            EventTypeProxyHostObserved,
		HostObservation: HostObservation{Hostname: "registry.example.com", Method: "GET"},
	}))

	for range 2 {
		require.NoError(t, sink.Handle(ctx, AuditEvent{
			Type:      EventTypeMalwareBlocked,
			Timestamp: time.Now(),
			Message:   "blocked malware package",
		}))
	}

	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	assert.Equal(t, 4, drainWAL(t, walPath, transport))

	var hostObservations int
	var packageDecisions int
	for _, req := range transport.requests {
		for _, event := range req.GetEvents() {
			switch event.GetPmgEvent().GetEventType() {
			case controltowerv1.PmgEventType_PMG_EVENT_TYPE_HOST_OBSERVATION:
				hostObservations++
			case controltowerv1.PmgEventType_PMG_EVENT_TYPE_PACKAGE_DECISION:
				packageDecisions++
			}
		}
	}

	assert.Equal(t, 2, hostObservations)
	assert.Equal(t, 2, packageDecisions)

	// Four delivered events plus two repeats equal the six raw emits.
	expireDedupWindows(t, walPath)
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{2}, repeatCounts(transport))
}

func TestCloudSinkDeduplicatesAcrossInvocations(t *testing.T) {
	walPath := t.TempDir() + "/test-sync.db"

	first := newTestCloudSinkAtPath(t, walPath)
	require.NoError(t, first.Handle(context.Background(), AuditEvent{
		Type:            EventTypeProxyHostObserved,
		HostObservation: HostObservation{Hostname: "registry.example.com", Method: "CONNECT"},
	}))
	require.NoError(t, first.Close())

	second := newTestCloudSinkAtPath(t, walPath)
	second.invocationID = "second-invocation"
	require.NoError(t, second.Handle(context.Background(), AuditEvent{
		Type:            EventTypeProxyHostObserved,
		HostObservation: HostObservation{Hostname: "registry.example.com", Method: "CONNECT"},
	}))
	require.NoError(t, second.Close())

	transport := &mockTransport{}
	assert.Equal(t, 1, drainWAL(t, walPath, transport))

	// One delivered event plus one repeat equal the two raw emits.
	expireDedupWindows(t, walPath)
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{1}, repeatCounts(transport))
}

// A self-hosted runner keeps one WAL for many CI runs.
func TestCloudSinkKeepsCIRunsApart(t *testing.T) {
	walPath := t.TempDir() + "/test-sync.db"
	ciRun := func(repository, runID, attempt string) environment.CI {
		return environment.CI{
			Provider:   environment.CIProviderGitHubActions,
			Repository: repository,
			RunID:      runID,
			Metadata:   map[string]string{"run_attempt": attempt},
		}
	}

	for _, ci := range []environment.CI{
		ciRun("safedep/pmg", "101", "1"),
		ciRun("safedep/pmg", "101", "1"),
		ciRun("safedep/pmg", "101", "2"),
		ciRun("safedep/pmg", "102", "1"),
		ciRun("safedep/vet", "102", "1"),
	} {
		sink := newTestCloudSinkAtPath(t, walPath)
		sink.env = environment.New(ci)
		require.NoError(t, sink.Handle(context.Background(), AuditEvent{
			Type:            EventTypeProxyHostObserved,
			HostObservation: HostObservation{Hostname: "registry.example.com", Method: "CONNECT"},
		}))
		require.NoError(t, sink.Close())
	}

	transport := &mockTransport{}
	assert.Equal(t, 4, drainWAL(t, walPath, transport), "one event for each run and attempt")

	expireDedupWindows(t, walPath)
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{1}, repeatCounts(transport))
}

// Every sandboxed run in a repository with a saved overlay logs the same
// overrides. The translation lists them in map order, which changes from run
// to run, and the runs must still collapse.
func TestCloudSinkDeduplicatesSandboxOverridesAcrossInvocations(t *testing.T) {
	walPath := t.TempDir() + "/test-sync.db"
	overlay := []map[string]string{
		{"type": "read", "value": "/tmp/cache"},
		{"type": "write", "value": "./.gitignore"},
	}

	for i := range 5 {
		sink := newTestCloudSinkAtPath(t, walPath)
		sink.invocationID = fmt.Sprintf("invocation-%d", i)
		require.NoError(t, sink.Handle(context.Background(), AuditEvent{
			Type:        EventTypeSandboxOverride,
			ProfileName: "pnpm+overlay",
			Overrides:   overlay,
		}))
		require.NoError(t, sink.Close())
	}

	transport := &mockTransport{}
	assert.Equal(t, 1, drainWAL(t, walPath, transport))

	// One delivered event plus four repeats equal the five runs.
	expireDedupWindows(t, walPath)
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{4}, repeatCounts(transport))
}

// A routine denial gives the same report on every run, with other hit
// counts and in another order. Those runs collapse. A run that adds a new
// denial has a new key and goes out at once.
func TestCloudSinkDeduplicatesSandboxViolationReportsAcrossInvocations(t *testing.T) {
	walPath := t.TempDir() + "/test-sync.db"
	gitConfig := SandboxViolation{Kind: sandbox.ViolationKindFSRead, Path: "/repo/.git/config", Process: "git", Count: 1}
	npmrc := SandboxViolation{Kind: sandbox.ViolationKindFSRead, Path: "/Users/dev/.npmrc", Process: "node", Count: 1}
	sshKey := SandboxViolation{Kind: sandbox.ViolationKindFSRead, Path: "/Users/dev/.ssh/id_rsa", Process: "node", Count: 1}

	runs := [][]SandboxViolation{
		{gitConfig, npmrc},
		{npmrc, gitConfig},
		{gitConfig, {Kind: sandbox.ViolationKindFSRead, Path: "/Users/dev/.npmrc", Process: "node", Count: 7}},
		{sshKey, gitConfig, npmrc},
		{gitConfig, npmrc},
	}
	for i, violations := range runs {
		sink := newTestCloudSinkAtPath(t, walPath)
		sink.invocationID = fmt.Sprintf("invocation-%d", i)
		require.NoError(t, sink.Handle(context.Background(), AuditEvent{
			Type: EventTypeSandboxViolation,
			SandboxViolations: SandboxViolationReport{
				Driver:     sandbox.DriverSeatbelt,
				Profile:    "npm",
				CleanExit:  true,
				Violations: violations,
			},
		}))
		require.NoError(t, sink.Close())
	}

	transport := &mockTransport{}
	assert.Equal(t, 2, drainWAL(t, walPath, transport), "the first report and the one with a new denial")

	// The routine report repeats three times. The new denial never repeats.
	expireDedupWindows(t, walPath)
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{3}, repeatCounts(transport))
}

func TestCloudSinkDeduplicatesConcurrentInvocations(t *testing.T) {
	walPath := t.TempDir() + "/test-sync.db"
	first := newTestCloudSinkAtPath(t, walPath)
	second := newTestCloudSinkAtPath(t, walPath)

	start := make(chan struct{})
	errs := make(chan error, 40)
	var wg sync.WaitGroup
	for _, sink := range []*cloudSink{first, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 20 {
				errs <- sink.Handle(context.Background(), AuditEvent{
					Type:            EventTypeProxyHostObserved,
					HostObservation: HostObservation{Hostname: "registry.example.com", Method: "CONNECT"},
				})
			}
		}()
	}

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.NoError(t, first.Close())
	require.NoError(t, second.Close())

	transport := &mockTransport{}
	assert.Equal(t, 1, drainWAL(t, walPath, transport))

	// One delivered event plus 39 repeats equal the 40 raw emits.
	expireDedupWindows(t, walPath)
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{39}, repeatCounts(transport))
}

func TestCloudSinkFlushesRepeatCountAfterWindow(t *testing.T) {
	walPath := t.TempDir() + "/test-sync.db"
	sink := newTestCloudSinkAtPath(t, walPath)
	for range 4 {
		require.NoError(t, sink.Handle(context.Background(), AuditEvent{
			Type:            EventTypeProxyHostObserved,
			HostObservation: HostObservation{Hostname: "registry.example.com", Method: "CONNECT"},
		}))
	}

	// The emitter's Close sweeps the expired window and flushes the carrier.
	expireDedupWindows(t, walPath)
	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	assert.Equal(t, 2, drainWAL(t, walPath, transport))
	assert.Equal(t, []uint64{3}, repeatCounts(transport))
}

func TestCloudSinkSetsInvocationContextOnEveryEvent(t *testing.T) {
	sink, walPath := newTestCloudSink(t)

	ctx := context.Background()

	err := sink.Handle(ctx, AuditEvent{
		Type:           EventTypeInstallStarted,
		Timestamp:      time.Now(),
		PackageManager: "npm",
		Args:           []string{"install", "express"},
	})
	require.NoError(t, err)

	err = sink.Handle(ctx, AuditEvent{
		Type:      EventTypeMalwareBlocked,
		Timestamp: time.Now(),
		Message:   "blocked malware package",
	})
	require.NoError(t, err)

	err = sink.Handle(ctx, AuditEvent{
		Type:      EventTypeSessionComplete,
		Timestamp: time.Now(),
		SessionData: &SessionData{
			PackageManager: "npm",
			FlowType:       FlowTypeProxy,
			Outcome:        OutcomeSuccess,
			TotalAnalyzed:  1,
			AllowedCount:   1,
		},
	})
	require.NoError(t, err)

	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	synced := drainWAL(t, walPath, transport)
	assert.Equal(t, 2, synced)
	require.Equal(t, 1, len(transport.requests))

	events := transport.requests[0].GetEvents()
	require.Equal(t, 2, len(events))

	for _, event := range events {
		invCtx := event.GetInvocationContext()
		require.NotNil(t, invCtx, "event %s has no invocation context", event.GetPmgEvent().GetEventType())
		assert.Contains(t, invCtx.GetCommand(), "npm")
		assert.NotEmpty(t, invCtx.GetWorkingDirectory())
		assert.NotEmpty(t, invCtx.GetUsername())
		assert.NotEmpty(t, invCtx.GetUsernameUid())
	}
}

func TestCloudSinkReplaysSessionErrorInfo(t *testing.T) {
	sink, walPath := newTestCloudSink(t)
	exitCode := uint32(42)

	require.NoError(t, sink.Handle(context.Background(), AuditEvent{
		Type: EventTypeInstallStarted, PackageManager: "npm", Args: []string{"install", "broken-package"},
	}))
	require.NoError(t, sink.Handle(context.Background(), AuditEvent{
		Type: EventTypeSessionComplete,
		SessionData: &SessionData{
			PackageManager: "npm",
			FlowType:       FlowTypeProxy,
			Outcome:        OutcomeError,
			ErrorInfo: &runerror.Info{
				Source: runerror.SourceChildProcess, Reason: runerror.ReasonProcessExited,
				ExitCode: &exitCode,
			},
		},
	}))
	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	assert.Equal(t, 1, drainWAL(t, walPath, transport))
	require.Len(t, transport.requests, 1)
	require.Len(t, transport.requests[0].GetEvents(), 1)

	event := transport.requests[0].GetEvents()[0]
	assert.Equal(t, "test-invocation", event.GetInvocationId())
	assert.Contains(t, event.GetInvocationContext().GetCommand(), "npm install broken-package")
	info := event.GetPmgEvent().GetSessionSummary().GetErrorInfo()
	require.NotNil(t, info)
	assert.Equal(t, controltowerv1.PmgErrorSource_PMG_ERROR_SOURCE_CHILD_PROCESS, info.GetSource())
	assert.Equal(t, controltowerv1.PmgErrorReason_PMG_ERROR_REASON_PROCESS_EXITED, info.GetReason())
	require.True(t, info.HasExitCode())
	assert.Equal(t, uint32(42), info.GetExitCode())
}

func TestFailedChildQueuesSessionErrorBeforeExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the controlled child uses a POSIX shell script")
	}

	workDir := t.TempDir()
	pmgBin := filepath.Join(workDir, "pmg")
	buildCtx, cancelBuild := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancelBuild()
	build := exec.CommandContext(buildCtx, "go", "build", "-o", pmgBin, "./main.go")
	build.Dir = filepath.Join("..", "..")
	require.NoError(t, build.Run())

	binDir := filepath.Join(workDir, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "npm"), []byte("#!/bin/sh\nexit 42\n"), 0o755))

	configDir := filepath.Join(workDir, "config")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	// cloud.policy is off, so the command starts no background policy
	// fetch that writes into the config folder after the test ends.
	configYAML := []byte("proxy:\n  install_only: true\ncloud:\n  enabled: true\n  policy: false\n  auto_sync:\n    enabled: false\n")
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "config.yml"), configYAML, 0o600))

	runCtx, cancelRun := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelRun()
	cmd := exec.CommandContext(runCtx, pmgBin, "npm", "list")
	cmd.Env = append(os.Environ(),
		"HOME="+filepath.Join(workDir, "home"),
		"PMG_CONFIG_DIR="+configDir,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"SAFEDEP_API_KEY=",
		"SAFEDEP_TENANT_ID=",
	)
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	require.ErrorAsf(t, err, &exitErr, "pmg output: %s", output)
	assert.Equalf(t, 42, exitErr.ExitCode(), "pmg output: %s", output)

	transport := &mockTransport{}
	assert.Equal(t, 1, drainWAL(t, filepath.Join(configDir, "cloud-sync.db"), transport))
	require.Len(t, transport.requests, 1)
	require.Len(t, transport.requests[0].GetEvents(), 1)

	event := transport.requests[0].GetEvents()[0]
	assert.Contains(t, event.GetInvocationContext().GetCommand(), "npm list")
	info := event.GetPmgEvent().GetSessionSummary().GetErrorInfo()
	require.NotNil(t, info)
	assert.Equal(t, controltowerv1.PmgErrorSource_PMG_ERROR_SOURCE_CHILD_PROCESS, info.GetSource())
	assert.Equal(t, controltowerv1.PmgErrorReason_PMG_ERROR_REASON_PROCESS_EXITED, info.GetReason())
	require.True(t, info.HasExitCode())
	assert.Equal(t, uint32(42), info.GetExitCode())
}

// SafeDep Cloud links the events of one CI run or one Pod across tools by
// these fields, so every event must carry them.
func TestCloudSinkSetsHostContextOnEveryEvent(t *testing.T) {
	sink, walPath := newTestCloudSink(t)
	sink.env = environment.New(
		environment.CI{
			Provider:   environment.CIProviderGitHubActions,
			Hosted:     true,
			RunID:      "12345",
			Repository: "safedep/pmg",
		},
		environment.Kubernetes{
			Cluster:      "prod-eu",
			Namespace:    "payments",
			WorkloadName: "checkout",
			WorkloadKind: "Deployment",
			PodName:      "checkout-75d84f5bdf-abc12",
			PodUID:       "pod-uid-123",
		},
	)

	ctx := context.Background()

	require.NoError(t, sink.Handle(ctx, AuditEvent{
		Type:           EventTypeInstallStarted,
		Timestamp:      time.Now(),
		PackageManager: "npm",
		Args:           []string{"install", "express"},
	}))
	require.NoError(t, sink.Handle(ctx, AuditEvent{
		Type:      EventTypeMalwareBlocked,
		Timestamp: time.Now(),
		Message:   "blocked malware package",
	}))
	require.NoError(t, sink.Handle(ctx, AuditEvent{
		Type:      EventTypeSessionComplete,
		Timestamp: time.Now(),
		SessionData: &SessionData{
			PackageManager: "npm",
			FlowType:       FlowTypeProxy,
			Outcome:        OutcomeBlocked,
			TotalAnalyzed:  1,
			BlockedCount:   1,
		},
	}))
	require.NoError(t, sink.Close())

	transport := &mockTransport{}
	synced := drainWAL(t, walPath, transport)
	require.Equal(t, 2, synced)
	require.Equal(t, 1, len(transport.requests))

	events := transport.requests[0].GetEvents()
	require.Equal(t, 2, len(events))

	for _, event := range events {
		ci := event.GetInvocationContext().GetCi()
		require.NotNil(t, ci, "event %s has no CI context", event.GetPmgEvent().GetEventType())
		assert.Equal(t, controltowerv1.EndpointCIProvider_ENDPOINT_CI_PROVIDER_GITHUB_ACTIONS, ci.GetProvider())
		assert.Equal(t, "12345", ci.GetRunId())
		assert.Equal(t, "safedep/pmg", ci.GetRepository())

		k8s := event.GetInvocationContext().GetKubernetes()
		require.NotNil(t, k8s, "event %s has no Kubernetes context", event.GetPmgEvent().GetEventType())
		assert.Equal(t, "prod-eu", k8s.GetCluster())
		assert.Equal(t, "payments", k8s.GetNamespace())
		assert.Equal(t, "checkout", k8s.GetWorkloadName())
		assert.Equal(t, controltowerv1.EndpointKubernetesWorkloadKind_ENDPOINT_KUBERNETES_WORKLOAD_KIND_DEPLOYMENT, k8s.GetWorkloadKind())
		assert.Equal(t, "checkout-75d84f5bdf-abc12", k8s.GetPodName())
		assert.Equal(t, "pod-uid-123", k8s.GetPodUid())
	}
}

func TestCloudSinkCapturesExecCommand(t *testing.T) {
	sink, _ := newTestCloudSink(t)
	// Windows cannot delete the sqlite file while the emitter holds it open,
	// and t.TempDir cleanup fails on that.
	defer func() { require.NoError(t, sink.Close()) }()

	err := sink.Handle(context.Background(), AuditEvent{
		Type:           EventTypeExecStarted,
		Timestamp:      time.Now(),
		PackageManager: "exec",
		Args:           []string{"claude", "--resume"},
	})
	require.NoError(t, err)

	assert.Equal(t, "claude --resume", sink.command)
}
