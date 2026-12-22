package proxyserver

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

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

			(&unroutedLog{budget: 1}).record(tc.record)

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

func TestUnroutedLogStopsAtTheBudget(t *testing.T) {
	const budget = 3
	rec := &eventRecorder{}
	t.Cleanup(audit.UseSinksForTest(rec))
	var logs bytes.Buffer
	t.Cleanup(log.SwapGlobalForTest(&logs))

	l := &unroutedLog{budget: budget}
	for port := range uint16(budget + 5) {
		l.record(netenforce.UnroutedRecord{Dst: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), 8000+port)})
	}

	require.Len(t, rec.events, budget)
	assert.Equal(t, uint16(8000+budget-1), rec.events[budget-1].HostObservation.Port, "the daemon keeps the first records")
	assert.Equal(t, 1, strings.Count(logs.String(), "no more unrouted events"), "one warning tells the operator")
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
