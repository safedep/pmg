package proxyserver

import (
	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/netenforce"
)

// unroutedEventBudget is the largest number of unrouted events that one
// daemon run writes. It is a stop until the daemon has the event window
// and its limits.
const unroutedEventBudget = 1000

// unroutedLog writes the unrouted records of one daemon run to the event
// log. One goroutine calls record, so the counter needs no lock.
type unroutedLog struct {
	budget int
	seen   int
}

// record writes the host observation of one record. The destination has
// no host name, because the connection never reached the proxy.
func (l *unroutedLog) record(r netenforce.UnroutedRecord) {
	l.seen++
	if l.seen > l.budget {
		if l.seen == l.budget+1 {
			log.Warnf("enforce: the daemon writes no more unrouted events in this run, the limit is %d", l.budget)
		}
		return
	}
	audit.LogProxyHostObserved(audit.HostObservation{
		Hostname:   r.Dst.Addr().String(),
		Port:       r.Dst.Port(),
		EntryPoint: audit.ProxyEntryPointUnrouted,
		Client:     audit.ProxyClient{PID: r.PID, Comm: r.Comm, Exe: r.Exe},
	}, "kernel_enforcement", nil)
}

// unroutedWarnings tells the operator that the kernel refused the record.
// Enforcement of the routed ports stays on in that case.
func unroutedWarnings(s netenforce.Status) []string {
	if s.UnroutedRecordError == "" {
		return nil
	}
	return []string{"Unrouted connections are not recorded: " + s.UnroutedRecordError}
}
