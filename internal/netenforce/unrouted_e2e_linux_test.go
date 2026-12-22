//go:build linux && ebpf_e2e

package netenforce

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/safedep/pmg/internal/netenforce/bpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The unrouted tests connect to ports that the policy does not name. The
// hook must record such a connection and must never refuse or rewrite it.
// A helper that needs no answer uses tcp4-loop, which does not wait for the
// peer. Its process can exit before the daemon reads the record. A test
// that checks the path of the program uses tcp4-delayed, so the daemon
// learns the path from the exec event before the helper connects.

func TestE2E_UnroutedConnectionIsRecorded(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	tests := []struct {
		name    string
		action  string
		wrapper []string
		dst     func(t *testing.T) netip.AddrPort
		// reached means that a listener answers at the destination.
		reached bool
		wantExe bool
	}{
		{
			name:    "a destination that no host routes",
			action:  "tcp4-delayed",
			dst:     func(*testing.T) netip.AddrPort { return netip.MustParseAddrPort("192.0.2.13:8080") },
			wantExe: true,
		},
		{
			name:    "a listener on an address of this host",
			action:  "tcp4",
			dst:     listenOnHostAddr,
			reached: true,
		},
		{
			name:   "a destination in the skip list of the policy",
			action: "tcp4-loop",
			dst:    func(*testing.T) netip.AddrPort { return netip.MustParseAddrPort("192.0.2.200:8080") },
		},
		{
			name:   "an IPv4-mapped destination on an IPv6 socket",
			action: "tcp6-mapped",
			dst: func(t *testing.T) netip.AddrPort {
				requireIPv6Sockets(t)
				return netip.MustParseAddrPort("192.0.2.20:8080")
			},
		},
		{
			name:   "an IPv6 destination",
			action: "tcp6",
			dst: func(t *testing.T) netip.AddrPort {
				requireIPv6Sockets(t)
				return netip.MustParseAddrPort("[2001:db8::13]:8080")
			},
		},
		{
			// unshare without a fork runs the helper in its own process.
			name:    "a process in another network namespace",
			action:  "tcp4-loop",
			wrapper: []string{"unshare", "-n"},
			dst: func(t *testing.T) netip.AddrPort {
				requireUnshare(t)
				return netip.MustParseAddrPort("192.0.2.21:8080")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dst := tc.dst(t)
			e := newE2E(t)
			assert.Empty(t, e.handle.Status().UnroutedRecordError)

			pid, out := e.run(tc.action, dst, tc.wrapper...)
			assert.NotContains(t, out, "operation not permitted", "the hook never refuses an unrouted connection")
			if tc.reached {
				assert.Contains(t, out, "helper: ok", "the connection goes to its own destination")
			}

			r := e.recordTo(dst)
			assert.Equal(t, dst, r.Dst)
			assert.Equal(t, uint32(pid), r.PID)
			assert.Equal(t, truncateComm(filepath.Base(os.Args[0])), r.Comm)
			if tc.wantExe {
				assert.Equal(t, exe, r.ExePath())
			}

			// The record of a later connection shows that the reader is
			// past the second connection.
			e.run(tc.action, dst, tc.wrapper...)
			last := netip.MustParseAddrPort("192.0.2.99:8080")
			e.run("tcp4-loop", last)
			e.recordTo(last)
			assert.Len(t, e.recordsTo(dst), 1, "a second connection of the same program gives no second record")
			assert.Equal(t, uint64(2), e.counter(ActionUnroutedRecord))
			assert.False(t, e.acceptedFor(dst, 100*time.Millisecond), "the proxy never gets an unrouted connection")
		})
	}
}

// listenOnHostAddr answers each connection on an unrouted port of an
// address of this host that is not loopback.
func listenOnHostAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	addr, ok := hostAddr()
	if !ok {
		t.Skip("this host has only loopback and link-local addresses")
	}
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(addr, 0).String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("direct\n"))
			_ = conn.Close()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func TestE2E_UnroutedConnectionThatIsNotRecorded(t *testing.T) {
	tests := []struct {
		name   string
		action string
		dst    string
	}{
		{"loopback in the built-in skip list", "tcp4-loop", "127.0.0.1:1"},
		{"link-local in the built-in skip list", "tcp4-loop", "169.254.1.1:8080"},
		{"UDP", "udp4", "192.0.2.12:5353"},
	}
	e := newE2E(t)
	for _, tc := range tests {
		_, out := e.run(tc.action, netip.MustParseAddrPort(tc.dst))
		assert.NotContains(t, out, "operation not permitted", "%s: the hook does not refuse the connection", tc.name)
	}

	// The record of a later connection shows that the reader is past the
	// connections above.
	last := netip.MustParseAddrPort("192.0.2.15:8080")
	e.run("tcp4-loop", last)
	e.recordTo(last)
	for _, tc := range tests {
		assert.Empty(t, e.recordsTo(netip.MustParseAddrPort(tc.dst)), tc.name)
	}
	assert.Equal(t, uint64(1), e.counter(ActionUnroutedRecord))
}

// The record follows the exemptions of the policy. The hook adds no key for
// an exempt connection, so the counter of new keys stays at zero.
func TestE2E_UnroutedExemptConnectionIsNotRecorded(t *testing.T) {
	uid := os.Getuid()
	tests := []struct {
		name       string
		change     func(*Policy)
		fromDaemon bool
	}{
		{"the daemon itself", func(*Policy) {}, true},
		{"an exempt user", func(p *Policy) { p.ExemptUsers = []string{strconv.Itoa(uid)} }, false},
		{"a user that is not eligible", func(p *Policy) { p.EligibleUsers = []string{strconv.Itoa(uid + 1)} }, false},
	}
	dst := netip.MustParseAddrPort("192.0.2.22:8080")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newE2E(t, tc.change)
			if tc.fromDaemon {
				require.NoError(t, helperConnectLoop(dst, false))
			} else {
				_, out := e.run("tcp4-loop", dst)
				require.Contains(t, out, "helper: ok", "the hook does not refuse the connection")
			}
			assert.Zero(t, e.counter(ActionUnroutedRecord))
		})
	}
}

func TestE2E_UnroutedExemptProgramIsNotRecorded(t *testing.T) {
	e := newE2E(t)
	dst := netip.MustParseAddrPort("192.0.2.16:8080")

	runner := filepath.Join(e.exeDir, "Runner.x")
	src, err := os.ReadFile(os.Args[0])
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(runner, src, 0o755))

	// The exec hook reports the new inode, and the daemon exempts it before
	// the delayed connect happens.
	e.runBinary(runner, "tcp4-delayed", dst)
	require.Len(t, e.handle.Status().ExemptExecutables, 1)

	pid, _ := e.run("tcp4-loop", dst)
	r := e.recordTo(dst)
	assert.Equal(t, uint32(pid), r.PID, "the only record is the one of the program that is not exempt")
	assert.Len(t, e.recordsTo(dst), 1)
	assert.Equal(t, uint64(1), e.counter(ActionUnroutedRecord))
}

// Each case makes the kernel refuse the programs with the record. The
// second load has no record, and enforcement of the routed ports must
// still attach.
func TestE2E_RecordThatDoesNotLoadKeepsEnforcement(t *testing.T) {
	tests := []struct {
		name   string
		change func(*ebpf.CollectionSpec)
	}{
		{
			// The size of a ring buffer must be a power of two of the page size.
			name: "the kernel refuses the ring buffer",
			change: func(spec *ebpf.CollectionSpec) {
				spec.Maps[bpf.EnforceMapUnroutedEvents].MaxEntries = 3
			},
		},
		{
			// Only the record code reads the clock. The call stays wrong in
			// the second load, so that load passes only when the verifier
			// does not check the record code.
			name: "the verifier refuses the record code",
			change: func(spec *ebpf.CollectionSpec) {
				for _, prog := range spec.Programs {
					for i, ins := range prog.Instructions {
						if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnKtimeGetNs) {
							prog.Instructions[i].Constant = 1 << 20
						}
					}
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			changeSpec(t, tc.change)
			e := newE2E(t)
			assert.NotEmpty(t, e.handle.Status().UnroutedRecordError)

			routed := netip.MustParseAddrPort("192.0.2.17:80")
			_, out := e.run("tcp4", routed)
			assert.Contains(t, out, "helper: ok", "a routed port still goes to the proxy")
			assert.True(t, e.acceptedFor(routed, 2*time.Second))

			unrouted := netip.MustParseAddrPort("192.0.2.17:8080")
			_, out = e.run("tcp4-loop", unrouted)
			assert.Contains(t, out, "helper: ok", "an unrouted port still passes")
			assert.Never(t, func() bool { return len(e.recordsTo(unrouted)) > 0 }, 300*time.Millisecond, 50*time.Millisecond)
			assert.Zero(t, e.counter(ActionUnroutedRecord))
			assert.Equal(t, uint32(1), e.handle.objs.UnroutedSeen.MaxEntries(), "the map of the record has its smallest size")

			e.assertLaterExecutableExempt(netip.MustParseAddrPort("192.0.2.17:443"))
		})
	}
}

// The trace ring buffer has a wrong size in each load, and each load has a
// different one. The record has no part in the failure, so the load without
// the record fails too.
func TestE2E_AttachReturnsTheFirstErrorWhenNoLoadPasses(t *testing.T) {
	enforcer := e2eEnforcer(t)
	size := uint32(3)
	changeSpec(t, func(spec *ebpf.CollectionSpec) {
		spec.Maps[bpf.EnforceMapEvents].MaxEntries = size
		size += 2
	})
	policy := DefaultPolicy()
	policy.CgroupPath = privateCgroup(t)

	_, err := enforcer.Attach(context.Background(), Target{Addr: netip.MustParseAddrPort("127.0.0.1:1")}, policy)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ring map size 3 ")
	assert.NotContains(t, err.Error(), "ring map size 5 ")

	on, err := enforcer.Attached(policy.CgroupPath)
	require.NoError(t, err)
	assert.False(t, on, "a load that fails attaches nothing")
}

// Close must give each record that is in the ring buffer to the policy. The
// test holds the reader at the first record, so the other records are in
// the buffer when Close starts.
func TestE2E_CloseReadsTheRecordsInTheBuffer(t *testing.T) {
	const connections = 64
	e := newE2E(t)

	release := e.holdReader()
	t.Setenv(helperCount, strconv.Itoa(connections))
	_, out := e.run("tcp4-loop-ports", netip.MustParseAddrPort("192.0.2.18:10000"))
	require.Contains(t, out, "helper: ok")
	require.Equal(t, uint64(connections), e.counter(ActionUnroutedRecord))

	closed := make(chan error, 1)
	go func() { closed <- e.handle.Close() }()
	// A Close that does not wait for the reader ends in this time, and the
	// reader then finds a closed buffer.
	time.Sleep(200 * time.Millisecond)
	release()
	require.NoError(t, <-closed)

	e.mu.Lock()
	defer e.mu.Unlock()
	assert.Len(t, e.unrouted, connections)
}

// The ring buffer is one page here, and the test holds the reader, so the
// buffer fills. The hook must let each connection pass. A destination whose
// record the buffer did not take must not stay silent: the record comes
// when the same program connects to that destination again.
func TestE2E_UnroutedRingBufferFullDelaysTheRecord(t *testing.T) {
	page := os.Getpagesize()
	changeSpec(t, func(spec *ebpf.CollectionSpec) {
		spec.Maps[bpf.EnforceMapUnroutedEvents].MaxEntries = uint32(page)
	})
	e := newE2E(t)
	require.Empty(t, e.handle.Status().UnroutedRecordError)

	// One record is 80 bytes with its header, so this is 10 times the
	// number of records that one page holds.
	connections := page / 8
	first := netip.MustParseAddrPort("192.0.2.23:10000")
	connect := func() {
		t.Helper()
		_, out := e.run("tcp4-loop-ports", first)
		require.Contains(t, out, "helper: ok", "a full ring buffer refuses no connection")
	}
	destinations := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		seen := map[netip.AddrPort]struct{}{}
		for _, r := range e.unrouted {
			seen[r.Dst] = struct{}{}
		}
		return len(seen)
	}

	release := e.holdReader()
	t.Setenv(helperCount, strconv.Itoa(connections))
	connect()
	delayed := e.counter(ActionUnroutedDelayed)
	assert.Greater(t, delayed, uint64(connections/2), "most records find a full buffer")
	assert.Equal(t, uint64(connections), e.counter(ActionUnroutedRecord))

	release()
	require.Eventually(t, func() bool { return destinations() == connections-int(delayed) }, 5*time.Second, 10*time.Millisecond,
		"each record that the buffer took reaches the policy")

	// The reader is free now. One page does not hold the records of all
	// the destinations that are left, so the program connects until each
	// destination has its record.
	deadline := time.Now().Add(5 * time.Second)
	for destinations() < connections {
		require.True(t, time.Now().Before(deadline),
			"a destination with a delayed record gets it at a later connect: %d of %d destinations have a record", destinations(), connections)
		connect()
	}

	delayed = e.counter(ActionUnroutedDelayed)
	assert.Zero(t, e.handle.UnroutedDelayed(), "the handle has the count only after Close")
	require.NoError(t, e.handle.Close())
	e.mu.Lock()
	defer e.mu.Unlock()
	assert.Len(t, e.unrouted, connections, "each destination has one record")
	assert.Equal(t, delayed, e.handle.UnroutedDelayed(), "Close keeps the count for the daemon")
}

func TestE2E_AttachAfterCloseRecordsAgain(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.19:8080")
	for attach := range 2 {
		e := newE2E(t)
		e.run("tcp4-loop", dst)
		e.recordTo(dst)
		assert.Equal(t, uint64(1), e.counter(ActionUnroutedRecord), "attach %d has maps of its own", attach)
		require.NoError(t, e.handle.Close())
	}
}

// BenchmarkE2E_Connect reports the time of one connect call in ns/connect,
// with the unrouted record and without it. Each case attaches the programs
// one time and connects b.N times from one helper. The destination is an
// address of this host when there is one, so no packet leaves the host.
//
// Run as root: go test -tags ebpf_e2e -run '^$' -bench E2E_Connect -benchtime 20000x ./internal/netenforce/
func BenchmarkE2E_Connect(b *testing.B) {
	remote := netip.MustParseAddr("192.0.2.13")
	if addr, ok := hostAddr(); ok {
		remote = addr
	}
	cases := []struct {
		name   string
		action string
		dst    netip.AddrPort
	}{
		{"new-destination", "tcp4-loop-ports", netip.AddrPortFrom(remote, 10000)},
		{"known-destination", "tcp4-loop", netip.AddrPortFrom(remote, 8080)},
		{"loopback", "tcp4-loop", netip.MustParseAddrPort("127.0.0.1:1")},
	}
	for _, record := range []string{"on", "off"} {
		for _, tc := range cases {
			b.Run(fmt.Sprintf("record=%s/%s", record, tc.name), func(b *testing.B) {
				if record == "off" {
					changeSpec(b, func(spec *ebpf.CollectionSpec) {
						require.NoError(b, spec.Variables[bpf.EnforceVarUnroutedOn].Set(uint8(0)))
					})
				}
				// The trace is off, as in a daemon that does not debug.
				e := newE2E(b, func(p *Policy) { p.TraceDecisions = false })
				b.Setenv(helperCount, strconv.Itoa(b.N))

				b.ResetTimer()
				_, out := e.run(tc.action, tc.dst)
				b.StopTimer()

				_, after, found := strings.Cut(out, helperConnectTime)
				require.True(b, found, out)
				line, _, _ := strings.Cut(after, "\n")
				ns, err := strconv.ParseFloat(line, 64)
				require.NoError(b, err)
				b.ReportMetric(ns, "ns/connect")
				// A connect that finds a full ring buffer sends no record,
				// so it costs less than one that sends it.
				b.ReportMetric(float64(e.counter(ActionUnroutedDelayed)), "delayed")
			})
		}
	}
}

// A kernel can take the cgroup programs and refuse the exec tracepoint. The
// test gives the collection an exec program of another type, so the load
// passes and the attach of the tracepoint fails.
func TestE2E_ExecTracepointThatDoesNotAttach(t *testing.T) {
	breakExecAttach := func(spec *ebpf.CollectionSpec) {
		p := spec.Programs[bpf.EnforceProgPmgExec]
		p.Type, p.AttachType, p.AttachTo = ebpf.SocketFilter, ebpf.AttachNone, ""
		p.Instructions = asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}
	}

	t.Run("with no exempt executables enforcement and the record stay on", func(t *testing.T) {
		changeSpec(t, breakExecAttach)
		e := newE2E(t, func(p *Policy) { p.ExemptExecutables = nil })
		assert.Empty(t, e.handle.Status().UnroutedRecordError)

		routed := netip.MustParseAddrPort("192.0.2.40:80")
		_, out := e.run("tcp4", routed)
		assert.Contains(t, out, "helper: ok", "a routed port still goes to the proxy")
		assert.True(t, e.acceptedFor(routed, 2*time.Second))

		unrouted := netip.MustParseAddrPort("192.0.2.40:8080")
		e.run("tcp4-loop", unrouted)
		e.recordTo(unrouted)
	})

	t.Run("with exempt executables Attach fails and attaches nothing", func(t *testing.T) {
		changeSpec(t, breakExecAttach)
		enforcer := e2eEnforcer(t)
		policy := DefaultPolicy()
		policy.CgroupPath = privateCgroup(t)
		policy.ExemptExecutables = []string{filepath.Join(t.TempDir(), "Runner.*")}

		_, err := enforcer.Attach(context.Background(), Target{Addr: netip.MustParseAddrPort("127.0.0.1:1")}, policy)
		require.ErrorContains(t, err, "attach the exec tracepoint")
		on, err := enforcer.Attached(policy.CgroupPath)
		require.NoError(t, err)
		assert.False(t, on, "an attach that fails leaves nothing on the cgroup")
	})
}

// Only the exec event can give the path of a program that exited before the
// daemon read its record. A copy of the test binary holds the reader, so no
// record of a live process with the executable of the helper comes first.
func TestE2E_UnroutedRecordGetsThePathFromTheExecEvent(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Policy)
	}{
		{"with exempt executables", func(*Policy) {}},
		{"with no exempt executables", func(p *Policy) { p.ExemptExecutables = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newE2E(t, tc.change)
			exe, err := os.Executable()
			require.NoError(t, err)
			src, err := os.ReadFile(exe)
			require.NoError(t, err)
			other := filepath.Join(t.TempDir(), "other")
			require.NoError(t, os.WriteFile(other, src, 0o755))

			release := e.holdReader()
			e.runBinary(other, "tcp4-loop", netip.MustParseAddrPort("192.0.2.26:8080"))
			dst := netip.MustParseAddrPort("192.0.2.27:8080")
			e.run("tcp4-delayed", dst)
			release()

			assert.Equal(t, exe, e.recordTo(dst).ExePath())
		})
	}
}

func TestE2E_UnroutedIPv6ConnectionThatIsNotRecorded(t *testing.T) {
	requireIPv6Sockets(t)
	tests := []struct {
		name   string
		action string
		dst    string
	}{
		{"loopback in the built-in skip list", "tcp6", "[::1]:1"},
		{"UDP", "udp6", "[2001:db8::12]:5353"},
	}
	e := newE2E(t)
	for _, tc := range tests {
		_, out := e.run(tc.action, netip.MustParseAddrPort(tc.dst))
		assert.NotContains(t, out, "operation not permitted", "%s: the hook does not refuse the connection", tc.name)
	}

	last := netip.MustParseAddrPort("192.0.2.25:8080")
	e.run("tcp4-loop", last)
	e.recordTo(last)
	for _, tc := range tests {
		assert.Empty(t, e.recordsTo(netip.MustParseAddrPort(tc.dst)), tc.name)
	}
	assert.Equal(t, uint64(1), e.counter(ActionUnroutedRecord))
}
