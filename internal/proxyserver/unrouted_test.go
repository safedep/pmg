package proxyserver

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/netenforce"
	pmgproxy "github.com/safedep/pmg/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type eventRecorder struct {
	events []audit.AuditEvent
}

func (r *eventRecorder) Handle(_ context.Context, event audit.AuditEvent) error {
	r.events = append(r.events, event)
	return nil
}

func (r *eventRecorder) Close() error { return nil }

func TestUnroutedLogWritesOneHostObservation(t *testing.T) {
	tests := []struct {
		name    string
		record  netenforce.UnroutedRecord
		message string
		want    map[string]any
	}{
		{
			name: "a program with a path",
			record: netenforce.UnroutedRecord{
				Dst:     netip.MustParseAddrPort("203.0.113.7:8000"),
				ExePath: func() string { return "/usr/bin/curl" }, Comm: "curl", PID: 42,
			},
			message: "Kernel enforcement observed an unrouted connection: 203.0.113.7:8000",
			want: map[string]any{
				"hostname": "203.0.113.7", "port": uint16(8000), "reason": "kernel_enforcement",
				"entry_point": "unrouted", "client_pid": uint32(42), "client_comm": "curl", "client_exe": "/usr/bin/curl",
			},
		},
		{
			name: "an IPv6 destination and a program without a path",
			record: netenforce.UnroutedRecord{
				Dst:     netip.MustParseAddrPort("[2001:db8::7]:5432"),
				ExePath: func() string { return "" }, Comm: "psql", PID: 7,
			},
			message: "Kernel enforcement observed an unrouted connection: [2001:db8::7]:5432",
			want: map[string]any{
				"hostname": "2001:db8::7", "port": uint16(5432), "reason": "kernel_enforcement",
				"entry_point": "unrouted", "client_pid": uint32(7), "client_comm": "psql",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &eventRecorder{}
			t.Cleanup(audit.UseSinksForTest(rec))

			newUnroutedLog(io.Discard).record(tc.record)

			require.Len(t, rec.events, 1)
			e := rec.events[0]
			assert.Equal(t, audit.EventTypeProxyHostObserved, e.Type)
			assert.Equal(t, tc.message, e.Message)
			assert.Equal(t, "kernel_enforcement", e.Reason)
			assert.Equal(t, audit.ProxyEntryPointUnrouted, e.HostObservation.EntryPoint)
			assert.Equal(t, tc.want, e.Details)
		})
	}
}

func TestUnroutedLogBudgetAndWindow(t *testing.T) {
	const (
		budget = 3
		window = 15 * time.Minute
	)
	// step sends records at one time of the clock, counted from the start
	// of the test. With stop set, the daemon stops after the records.
	type step struct {
		at      time.Duration
		records int
		stop    bool
	}
	tests := []struct {
		name       string
		steps      []step
		wantEvents int
		// wantLimit is the number of warnings that name the limit.
		wantLimit int
		// wantLeftOut is the count in each warning for events left out.
		wantLeftOut []int
	}{
		{
			name:       "the budget is not used up",
			steps:      []step{{records: budget, stop: true}},
			wantEvents: budget,
		},
		{
			name:       "records over the budget in one window",
			steps:      []step{{records: budget + 5}},
			wantEvents: budget,
			wantLimit:  1,
		},
		{
			name:        "the stop reports the count",
			steps:       []step{{records: budget + 5, stop: true}},
			wantEvents:  budget,
			wantLimit:   1,
			wantLeftOut: []int{5},
		},
		{
			name:        "a record before the window ends is left out",
			steps:       []step{{records: budget + 5}, {at: window - time.Second, records: 1, stop: true}},
			wantEvents:  budget,
			wantLimit:   1,
			wantLeftOut: []int{6},
		},
		{
			name:        "the next window writes again and reports the last window",
			steps:       []step{{records: budget + 5}, {at: window, records: 1}},
			wantEvents:  budget + 1,
			wantLimit:   1,
			wantLeftOut: []int{5},
		},
		{
			name:        "each window has its own warnings",
			steps:       []step{{records: budget + 1}, {at: window, records: budget + 2, stop: true}},
			wantEvents:  2 * budget,
			wantLimit:   2,
			wantLeftOut: []int{1, 2},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &eventRecorder{}
			t.Cleanup(audit.UseSinksForTest(rec))
			var logs, out bytes.Buffer
			t.Cleanup(log.SwapGlobalForTest(&logs))

			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			clock := start
			l := &unroutedLog{out: &out, budget: budget, window: window, now: func() time.Time { return clock }}
			resolved := 0
			for _, s := range tc.steps {
				clock = start.Add(s.at)
				for range s.records {
					l.record(netenforce.UnroutedRecord{
						Dst:     netip.MustParseAddrPort("203.0.113.7:8000"),
						ExePath: func() string { resolved++; return "" },
					})
				}
				if s.stop {
					l.logLeftOut()
				}
			}

			assert.Len(t, rec.events, tc.wantEvents)
			assert.Equal(t, tc.wantEvents, resolved, "the log resolves the path only for a record that it writes")
			// The logger and the proxy log get each warning one time.
			for name, text := range map[string]string{"logger": logs.String(), "proxy log": out.String()} {
				assert.Equal(t, tc.wantLimit, strings.Count(text, "no more unrouted events"), name)
				assert.Equal(t, len(tc.wantLeftOut), strings.Count(text, "the daemon left out"), name)
				for _, n := range tc.wantLeftOut {
					assert.Contains(t, text, fmt.Sprintf("the daemon left out %d unrouted events", n), name)
				}
			}
			assert.Equal(t, tc.wantLimit+len(tc.wantLeftOut), strings.Count(out.String(), "\n"), "each warning is one line")
		})
	}
}

func TestUnroutedLogDelayed(t *testing.T) {
	tests := []struct {
		name    string
		delayed uint64
		want    string
	}{
		{"no record found a full ring buffer", 0, ""},
		{
			"records found a full ring buffer", 7,
			"2026-01-01T00:00:00Z enforce: the ring buffer was full for 7 unrouted records, the kernel sends the record of such a connection at its next connect\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs, out bytes.Buffer
			t.Cleanup(log.SwapGlobalForTest(&logs))
			l := newUnroutedLog(&out)
			l.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

			l.logDelayed(tc.delayed)

			assert.Equal(t, tc.want, out.String())
			assert.Equal(t, strings.Count(tc.want, "\n"), strings.Count(logs.String(), "the ring buffer was full for"))
		})
	}
}

func TestUnroutedLogIsSilentWhenTheEventLogIsOff(t *testing.T) {
	cfg := &config.Get().Config
	previous := cfg.SkipEventLogging
	cfg.SkipEventLogging = true
	t.Cleanup(func() { cfg.SkipEventLogging = previous })

	rec := &eventRecorder{}
	t.Cleanup(audit.UseSinksForTest(rec))
	var logs, out bytes.Buffer
	t.Cleanup(log.SwapGlobalForTest(&logs))
	l := &unroutedLog{out: &out, budget: 1, window: time.Minute, now: time.Now}
	resolved := 0

	for range 3 {
		l.record(netenforce.UnroutedRecord{
			Dst:     netip.MustParseAddrPort("203.0.113.7:8000"),
			ExePath: func() string { resolved++; return "" },
		})
	}
	l.logLeftOut()
	l.logDelayed(7)

	assert.Empty(t, rec.events)
	assert.Zero(t, resolved)
	assert.Empty(t, out.String())
	assert.Empty(t, logs.String())
}

func TestUnroutedWarning(t *testing.T) {
	tests := []struct {
		name  string
		cause string
		want  []string
	}{
		{"the kernel records unrouted connections", "", nil},
		{
			"the kernel refused the record",
			"map unrouted_events: invalid argument",
			[]string{"Unrouted connections are not recorded: map unrouted_events: invalid argument"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, unroutedWarnings(netenforce.Status{UnroutedRecordError: tc.cause}))
		})
	}
}

type recordOffHandle struct{ netenforce.Handle }

func (recordOffHandle) Status() netenforce.Status {
	return netenforce.Status{UnroutedRecordError: "map unrouted_events: invalid argument"}
}

type recordOffEnforcer struct{ netenforce.Enforcer }

func (recordOffEnforcer) Attach(context.Context, netenforce.Target, netenforce.Policy) (netenforce.Handle, error) {
	return recordOffHandle{}, nil
}

type addressOnlyServer struct{ pmgproxy.ProxyServer }

func (addressOnlyServer) Address() string               { return "127.0.0.1:8080" }
func (addressOnlyServer) AdditionalAddresses() []string { return nil }

func TestAttachEnforcementWarnsThatTheRecordIsOff(t *testing.T) {
	_, state, err := attachEnforcement(context.Background(), recordOffEnforcer{}, netenforce.Policy{}, addressOnlyServer{}, []string{"first"})
	require.NoError(t, err)
	assert.Equal(t, []string{"first", "Unrouted connections are not recorded: map unrouted_events: invalid argument"}, state.Warnings)
}
