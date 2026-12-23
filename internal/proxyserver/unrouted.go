package proxyserver

import (
	"fmt"
	"io"
	"time"

	"github.com/safedep/dry/log"
	"github.com/safedep/pmg/config"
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
// window ended. One goroutine calls record, and the stop calls logLeftOut
// and logDelayed after that goroutine ended, so the fields need no lock.
//
// It writes each warning to out and to the logger. The daemon passes
// stderr, which is the proxy log of a detached daemon, because the logger
// is off by default.
type unroutedLog struct {
	out    io.Writer
	budget int
	window time.Duration
	now    func() time.Time

	windowEnd time.Time
	written   int
	leftOut   int
}

func newUnroutedLog(out io.Writer) *unroutedLog {
	return &unroutedLog{out: out, budget: unroutedEventBudget, window: unroutedEventWindow, now: time.Now}
}

// record writes the host observation of one record. The destination has
// no host name, because the connection never reached the proxy. It resolves
// the path of the program only for a record that it writes. With the event
// log off it counts nothing, because the budget is for that log.
func (l *unroutedLog) record(r netenforce.UnroutedRecord) {
	if eventLogOff() {
		return
	}
	if now := l.now(); !now.Before(l.windowEnd) {
		l.logLeftOut()
		l.windowEnd, l.written = now.Add(l.window), 0
	}
	if l.written == l.budget {
		if l.leftOut == 0 {
			l.warn("enforce: the daemon writes no more unrouted events in this window, the limit is %d events in %s", l.budget, l.window)
		}
		l.leftOut++
		return
	}
	l.written++
	audit.LogProxyHostObserved(audit.HostObservation{
		Hostname:   r.Dst.Addr().String(),
		Port:       r.Dst.Port(),
		EntryPoint: audit.ProxyEntryPointUnrouted,
		Client:     audit.ProxyClient{PID: r.PID, Comm: r.Comm, Exe: r.ExePath()},
	}, "kernel_enforcement", nil)
}

// logLeftOut reports the events that the window left out. It runs when a
// window ends and when the daemon stops.
func (l *unroutedLog) logLeftOut() {
	if l.leftOut == 0 {
		return
	}
	l.warn("enforce: the daemon left out %d unrouted events, the limit is %d events in %s", l.leftOut, l.budget, l.window)
	l.leftOut = 0
}

// logDelayed reports the records that found a full ring buffer. Such a
// record is not lost when the program connects to that destination again.
func (l *unroutedLog) logDelayed(n uint64) {
	if n > 0 && !eventLogOff() {
		l.warn("enforce: the ring buffer was full for %d unrouted records, the kernel sends the record of such a connection at its next connect", n)
	}
}

func eventLogOff() bool {
	return config.Get().Config.SkipEventLogging
}

func (l *unroutedLog) warn(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	log.Warnf("%s", line)
	if _, err := fmt.Fprintf(l.out, "%s %s\n", l.now().UTC().Format(time.RFC3339), line); err != nil {
		log.Warnf("failed to write the unrouted warning line: %v", err)
	}
}

// unroutedWarnings tells the operator that the kernel refused the record.
// Enforcement of the routed ports stays on in that case.
func unroutedWarnings(s netenforce.Status) []string {
	if s.UnroutedRecordError == "" {
		return nil
	}
	return []string{"Unrouted connections are not recorded: " + s.UnroutedRecordError}
}
