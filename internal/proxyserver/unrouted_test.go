package proxyserver

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/netenforce"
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
				Dst: netip.MustParseAddrPort("203.0.113.7:8000"),
				Exe: "/usr/bin/curl", Comm: "curl", PID: 42,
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
				Dst:  netip.MustParseAddrPort("[2001:db8::7]:5432"),
				Comm: "psql", PID: 7,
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

			newUnroutedLog().record(tc.record)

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
			var logs bytes.Buffer
			t.Cleanup(log.SwapGlobalForTest(&logs))

			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			clock := start
			l := &unroutedLog{budget: budget, window: window, now: func() time.Time { return clock }}
			for _, s := range tc.steps {
				clock = start.Add(s.at)
				for range s.records {
					l.record(netenforce.UnroutedRecord{Dst: netip.MustParseAddrPort("203.0.113.7:8000")})
				}
				if s.stop {
					l.logLeftOut()
				}
			}

			assert.Len(t, rec.events, tc.wantEvents)
			assert.Equal(t, tc.wantLimit, strings.Count(logs.String(), "no more unrouted events"))
			assert.Equal(t, len(tc.wantLeftOut), strings.Count(logs.String(), "the daemon left out"))
			for _, n := range tc.wantLeftOut {
				assert.Contains(t, logs.String(), fmt.Sprintf("the daemon left out %d unrouted events", n))
			}
		})
	}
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
