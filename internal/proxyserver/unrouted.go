package proxyserver

import (
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/internal/audit"
	"github.com/safedep/pmg/internal/netenforce"
)

// The daemon writes at most unroutedEventBudget unrouted events in one
// unroutedEventWindow. The budget limits how fast a job can grow the event
// log. It is a stop until the daemon has the 15-minute event window of the
// design.
const (
	unroutedEventBudget = 1000
	unroutedEventWindow = 15 * time.Minute
)

// unroutedLog writes unrouted records to the event log, at most budget
// events in one window. A window starts at the first record after the last
// window ended. One goroutine calls record, and logLeftOut runs at stop
// after that goroutine ended, so the fields need no lock.
type unroutedLog struct {
	budget int
	window time.Duration
	now    func() time.Time

	windowEnd time.Time
	written   int
	leftOut   int
}

func newUnroutedLog() *unroutedLog {
	return &unroutedLog{budget: unroutedEventBudget, window: unroutedEventWindow, now: time.Now}
}

// record writes the host observation of one record. The destination has
// no host name, because the connection never reached the proxy.
func (l *unroutedLog) record(r netenforce.UnroutedRecord) {
	if now := l.now(); !now.Before(l.windowEnd) {
		l.logLeftOut()
		l.windowEnd, l.written = now.Add(l.window), 0
	}
	if l.written == l.budget {
		if l.leftOut == 0 {
			log.Warnf("enforce: the daemon writes no more unrouted events in this window, the limit is %d events in %s", l.budget, l.window)
		}
		l.leftOut++
		return
	}
	l.written++
	audit.LogProxyHostObserved(audit.HostObservation{
		Hostname:   r.Dst.Addr().String(),
		Port:       r.Dst.Port(),
		EntryPoint: audit.ProxyEntryPointUnrouted,
		Client:     audit.ProxyClient{PID: r.PID, Comm: r.Comm, Exe: r.Exe},
	}, "kernel_enforcement", nil)
}

// logLeftOut reports the events that the window left out. It runs when a
// window ends and when the daemon stops.
func (l *unroutedLog) logLeftOut() {
	if l.leftOut == 0 {
		return
	}
	log.Warnf("enforce: the daemon left out %d unrouted events, the limit is %d events in %s", l.leftOut, l.budget, l.window)
	l.leftOut = 0
}

// unroutedWarnings tells the operator that the kernel refused the record.
// Enforcement of the routed ports stays on in that case.
func unroutedWarnings(s netenforce.Status) []string {
	if s.UnroutedRecordError == "" {
		return nil
	}
	return []string{"Unrouted connections are not recorded: " + s.UnroutedRecordError}
}
