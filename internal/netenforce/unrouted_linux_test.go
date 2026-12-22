//go:build linux

package netenforce

import (
	"encoding/binary"
	"net/netip"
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
	const noProcess = 1 << 30
	v6 := netip.MustParseAddr("2001:db8::7")
	tests := []struct {
		name string
		raw  []byte
		want UnroutedRecord
	}{
		{
			name: "IPv4",
			raw:  unroutedFixture(66306, 4242, []byte{203, 0, 113, 7}, unix.AF_INET, 8000, noProcess, 1000, "curl"),
			want: UnroutedRecord{Dst: netip.MustParseAddrPort("203.0.113.7:8000"), Exe: "/usr/bin/curl", Comm: "curl", PID: noProcess},
		},
		{
			name: "IPv6",
			raw:  unroutedFixture(1, 2, v6.AsSlice(), unix.AF_INET6, 5432, 0, 0, "a-name-of-15-ch"),
			want: UnroutedRecord{Dst: netip.AddrPortFrom(v6, 5432), Comm: "a-name-of-15-ch"},
		},
	}
	paths, err := newExePaths()
	require.NoError(t, err)
	paths.cache.Add(bpf.EnforceExeKey{Dev: 66306, Ino: 4242}, "/usr/bin/curl")
	h := &linuxHandle{paths: paths}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := decodeUnrouted(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, uint64(12345), ev.FirstNs)
			assert.Equal(t, tc.want, h.unroutedRecord(ev))
		})
	}
}

func TestDecodeUnroutedRefusesAShortRecord(t *testing.T) {
	_, err := decodeUnrouted(make([]byte, 71))
	assert.Error(t, err)
}
