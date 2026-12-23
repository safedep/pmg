//go:build linux

package netenforce

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"github.com/safedep/pmg/internal/netenforce/bpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// unroutedFixture writes a record at the byte offsets of struct
// unrouted_event, so the test fails when the layout of the C struct and
// the Go type differ.
func unroutedFixture(dev, ino uint64, addr []byte, family, port uint16, tgid, uid uint32, comm string) []byte {
	raw := make([]byte, 72)
	binary.LittleEndian.PutUint64(raw[0:], dev)
	binary.LittleEndian.PutUint64(raw[8:], ino)
	copy(raw[16:32], addr)
	binary.LittleEndian.PutUint16(raw[32:], family)
	binary.LittleEndian.PutUint16(raw[34:], port)
	binary.LittleEndian.PutUint64(raw[40:], 12345)
	binary.LittleEndian.PutUint32(raw[48:], tgid)
	binary.LittleEndian.PutUint32(raw[52:], uid)
	copy(raw[56:71], comm)
	return raw
}

func TestDecodeUnrouted(t *testing.T) {
	// No process has this id, so only the cache can name the executable.
	// The cache gives a path only for a file that is there, so the test
	// uses its own binary.
	const noProcess = 1 << 30
	self := selfIdentity(t)
	exe, err := os.Readlink("/proc/self/exe")
	require.NoError(t, err)
	v6 := netip.MustParseAddr("2001:db8::7")
	tests := []struct {
		name    string
		raw     []byte
		wantDst netip.AddrPort
		wantExe string
		comm    string
		pid     uint32
	}{
		{
			name:    "IPv4",
			raw:     unroutedFixture(self.Dev, self.Inode, []byte{203, 0, 113, 7}, unix.AF_INET, 8000, noProcess, 1000, "curl"),
			wantDst: netip.MustParseAddrPort("203.0.113.7:8000"),
			wantExe: exe,
			comm:    "curl",
			pid:     noProcess,
		},
		{
			name:    "IPv6",
			raw:     unroutedFixture(1, 2, v6.AsSlice(), unix.AF_INET6, 5432, 0, 0, "a-name-of-15-ch"),
			wantDst: netip.AddrPortFrom(v6, 5432),
			comm:    "a-name-of-15-ch",
		},
	}
	paths, err := newExePaths()
	require.NoError(t, err)
	paths.cache.Add(bpf.EnforceExeKey{Dev: self.Dev, Ino: self.Inode}, exe)
	h := &linuxHandle{paths: paths}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := decodeUnrouted(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, uint64(12345), ev.FirstNs)
			r := h.unroutedRecord(ev)
			assert.Equal(t, tc.wantDst, r.Dst)
			assert.Equal(t, tc.wantExe, r.ExePath())
			assert.Equal(t, tc.comm, r.Comm)
			assert.Equal(t, tc.pid, r.PID)
		})
	}
}

// The record reads the path when the caller asks for it, and it asks the
// process before the cache.
func TestUnroutedRecordResolvesThePathAtTheCall(t *testing.T) {
	self := selfIdentity(t)
	exe, err := os.Readlink("/proc/self/exe")
	require.NoError(t, err)
	paths, err := newExePaths()
	require.NoError(t, err)
	h := &linuxHandle{paths: paths}
	record := func(tgid uint32) UnroutedRecord {
		ev := bpf.EnforceUnroutedEvent{Tgid: tgid}
		ev.Key.ExeDev, ev.Key.ExeIno = self.Dev, self.Inode
		return h.unroutedRecord(ev)
	}

	// No process has this id, and the cache is empty at this time.
	late := record(1 << 30)
	assert.Equal(t, exe, record(uint32(os.Getpid())).ExePath(), "a live process that the cache does not know")
	assert.Equal(t, exe, late.ExePath(), "the cache learned the path after the handle made the record")
}

func TestDecodeUnroutedRefusesAShortRecord(t *testing.T) {
	_, err := decodeUnrouted(make([]byte, 71))
	assert.Error(t, err)
}
